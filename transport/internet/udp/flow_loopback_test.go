package udp_test

import (
	"encoding/binary"
	"fmt"
	"io"
	gonet "net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
)

// The PC chain of a UDP flow on loopback, in real time (netloss step 8):
// client -> B (dokodemo UDP in, socks out; stands in for the helper's tun
// core) -> A (socks in with UDP, like the user-mode tun-socks-in; socks out)
// -> a loopback SOCKS5 server with UDP ASSOCIATE (stands in for the mieru
// client) -> a UDP echo. The SOCKS5 server counts the associations and the
// echo the source ports. Only 127.0.0.1 sockets; every port is :0.
//
// Long: XRAY_UDP_FLOW_SECONDS=150 go test -run TestUDPFlowLoopback -timeout 20m

type assoc struct {
	start     time.Time
	end       atomic.Int64 // unix ns, 0 while open
	up, down  atomic.Int64
	relayPort int
}

type socksStub struct {
	ln     gonet.Listener
	mu     sync.Mutex
	assocs []*assoc
}

func (s *socksStub) list() []*assoc {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*assoc(nil), s.assocs...)
}

func (s *socksStub) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

// handle serves one no-auth UDP ASSOCIATE; the association lives as long as
// the control conn, like the mieru client's.
func (s *socksStub) handle(c gonet.Conn) {
	defer c.Close()
	b := make([]byte, 262)
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return
	}
	if _, err := io.ReadFull(c, b[:b[1]]); err != nil {
		return
	}
	c.Write([]byte{5, 0})
	if _, err := io.ReadFull(c, b[:4]); err != nil || b[1] != 3 || b[3] != 1 {
		return
	}
	if _, err := io.ReadFull(c, b[:6]); err != nil {
		return
	}
	in, err := gonet.ListenUDP("udp", &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	defer in.Close()
	relay, err := gonet.ListenUDP("udp", &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	defer relay.Close()
	a := &assoc{start: time.Now(), relayPort: relay.LocalAddr().(*gonet.UDPAddr).Port}
	s.mu.Lock()
	s.assocs = append(s.assocs, a)
	s.mu.Unlock()
	defer func() { a.end.Store(time.Now().UnixNano()) }()
	rep := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(rep[8:], uint16(in.LocalAddr().(*gonet.UDPAddr).Port))
	if _, err := c.Write(rep); err != nil {
		return
	}
	var client atomic.Pointer[gonet.UDPAddr]
	go func() { // client -> echo
		p := make([]byte, 65536)
		for {
			n, from, err := in.ReadFromUDP(p)
			if err != nil {
				if isClosed(err) {
					return
				}
				continue
			}
			if n < 10 || p[3] != 1 {
				continue
			}
			client.Store(from)
			dst := &gonet.UDPAddr{IP: gonet.IP(p[4:8]), Port: int(binary.BigEndian.Uint16(p[8:10]))}
			a.up.Add(1)
			relay.WriteToUDP(p[10:n], dst)
		}
	}()
	go func() { // echo -> client
		p := make([]byte, 65536)
		for {
			n, from, err := relay.ReadFromUDP(p[10:])
			if err != nil {
				if isClosed(err) {
					return
				}
				continue
			}
			to := client.Load()
			if to == nil {
				continue
			}
			copy(p, []byte{0, 0, 0, 1})
			copy(p[4:8], from.IP.To4())
			binary.BigEndian.PutUint16(p[8:10], uint16(from.Port))
			a.down.Add(1)
			in.WriteToUDP(p[:10+n], to)
		}
	}()
	io.Copy(io.Discard, c)
}

func isClosed(err error) bool { return strings.Contains(err.Error(), "use of closed") }

// echo answers every packet when reply is set and records the source ports.
type echo struct {
	conn  *gonet.UDPConn
	reply atomic.Bool
	mu    sync.Mutex
	ports map[int]int
}

func (e *echo) serve() {
	p := make([]byte, 65536)
	for {
		n, from, err := e.conn.ReadFromUDP(p)
		if err != nil {
			if isClosed(err) {
				return
			}
			continue
		}
		e.mu.Lock()
		e.ports[from.Port]++
		e.mu.Unlock()
		if e.reply.Load() {
			e.conn.WriteToUDP(p[:n], from)
		}
	}
}

func (e *echo) portCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.ports)
}

// freePorts returns n ports free on loopback for TCP and UDP both (a socks
// inbound with UDP binds both). It holds every socket until all are chosen,
// so the ports differ.
func freePorts(t *testing.T, n int) []int {
	var ps []int
	for tries := 0; len(ps) < n; tries++ {
		if tries == 100 {
			t.Fatal("no free loopback port for TCP and UDP")
		}
		l, err := gonet.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		port := l.Addr().(*gonet.TCPAddr).Port
		u, err := gonet.ListenUDP("udp", &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			continue
		}
		defer u.Close()
		ps = append(ps, port)
	}
	return ps
}

func (a *assoc) ended() time.Time {
	if ns := a.end.Load(); ns != 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

func startXray(t *testing.T, cfg string) *core.Instance {
	c, err := serial.LoadJSONConfig(strings.NewReader(cfg))
	if err != nil {
		t.Fatal(err)
	}
	x, err := core.New(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { x.Close() })
	return x
}

type flowRig struct {
	stub   *socksStub
	echo   *echo
	client *gonet.UDPConn
	got    atomic.Int64
}

func newFlowRig(t *testing.T) *flowRig {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stub := &socksStub{ln: ln}
	go stub.serve()
	ec, err := gonet.ListenUDP("udp", &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	e := &echo{conn: ec, ports: map[int]int{}}
	go e.serve()
	t.Cleanup(func() { ln.Close(); ec.Close() })

	ps := freePorts(t, 2)
	pa, pb := ps[0], ps[1]
	stubPort := ln.Addr().(*gonet.TCPAddr).Port
	echoPort := ec.LocalAddr().(*gonet.UDPAddr).Port
	// A: as the generated user-mode config's tun-socks-in (with the sniffing
	// it gets when a block rule exists) and the socks "proxy" outbound.
	startXray(t, fmt.Sprintf(`{
  "log": {"loglevel": "warning"},
  "inbounds": [{"tag": "tun-socks-in", "listen": "127.0.0.1", "port": %d, "protocol": "socks",
    "settings": {"auth": "noauth", "udp": true},
    "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true}}],
  "outbounds": [{"tag": "proxy", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": %d}]}}],
  "routing": {"rules": [{"type": "field", "inboundTag": ["tun-socks-in"], "outboundTag": "proxy"}]}
}`, pa, stubPort))
	// B: the helper's hop, socks outbound to A.
	startXray(t, fmt.Sprintf(`{
  "log": {"loglevel": "warning"},
  "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": %d, "protocol": "dokodemo-door",
    "settings": {"address": "127.0.0.1", "port": %d, "network": "udp"}}],
  "outbounds": [{"tag": "proxy", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": %d}]}}]
}`, pb, echoPort, pa))

	cc, err := gonet.DialUDP("udp", nil, &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: pb})
	if err != nil {
		t.Fatal(err)
	}
	r := &flowRig{stub: stub, echo: e, client: cc}
	t.Cleanup(func() { cc.Close() })
	go func() {
		p := make([]byte, 2048)
		for {
			if _, err := cc.Read(p); err != nil {
				if isClosed(err) {
					return
				}
				continue
			}
			r.got.Add(1)
		}
	}()
	return r
}

// send sends at 50 pps for d.
func (r *flowRig) send(d time.Duration) {
	tk := time.NewTicker(20 * time.Millisecond)
	defer tk.Stop()
	end := time.Now().Add(d)
	p := make([]byte, 160)
	for now := range tk.C {
		if now.After(end) {
			return
		}
		r.client.Write(p)
	}
}

func (r *flowRig) report(t *testing.T) {
	for i, a := range r.stub.list() {
		end := "open"
		if e := a.ended(); !e.IsZero() {
			end = e.Sub(a.start).Round(time.Second).String()
		}
		t.Logf("assoc %d: relay port %d, up %d, down %d, lived %s", i, a.relayPort, a.up.Load(), a.down.Load(), end)
	}
	t.Logf("echo source ports %d, client got %d", r.echo.portCount(), r.got.Load())
}

func flowSeconds(t *testing.T) time.Duration {
	s := os.Getenv("XRAY_UDP_FLOW_SECONDS")
	if s == "" {
		t.Skip("set XRAY_UDP_FLOW_SECONDS (150) for the real-time loopback flow")
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return time.Duration(n) * time.Second
}

func TestUDPFlowLoopbackTwoWay(t *testing.T) {
	d := flowSeconds(t)
	r := newFlowRig(t)
	r.echo.reply.Store(true)
	r.send(d)
	r.report(t)
	if n := len(r.stub.list()); n != 1 || r.echo.portCount() != 1 {
		t.Fatalf("two-way flow: %d associations, %d source ports; want 1 and 1", n, r.echo.portCount())
	}
}

func TestUDPFlowLoopbackUplinkOnly(t *testing.T) {
	d := flowSeconds(t)
	r := newFlowRig(t)
	r.send(d)
	r.report(t)
	if n := len(r.stub.list()); n != 1 || r.echo.portCount() != 1 {
		t.Fatalf("uplink-only flow: %d associations, %d source ports; want 1 and 1", n, r.echo.portCount())
	}
}

// After the last packet either way the flow goes within two idle periods
// (the timer checks once a period; the last packet's mark survives one check).
func TestUDPFlowLoopbackIdleTornDown(t *testing.T) {
	flowSeconds(t)
	r := newFlowRig(t)
	r.echo.reply.Store(true)
	r.send(5 * time.Second)
	last := time.Now()
	for time.Since(last) < 125*time.Second {
		time.Sleep(time.Second)
		as := r.stub.list()
		if len(as) != 1 {
			continue
		}
		if e := as[0].ended(); !e.IsZero() {
			r.report(t)
			t.Logf("torn down %s after the last packet", e.Sub(last).Round(time.Second))
			if e.Sub(last) < 55*time.Second {
				t.Fatal("torn down before an idle period")
			}
			return
		}
	}
	r.report(t)
	t.Fatal("idle flow not torn down within 125 s")
}

// Downlink pauses for two idle periods while the uplink goes on (a call where
// the far side is silent for a while): the flow stays. The timer checks once a
// period and a downlink mark survives one check, so a pause shorter than two
// periods would pass even if uplink did not count.
func TestUDPFlowLoopbackDownlinkPause(t *testing.T) {
	flowSeconds(t)
	r := newFlowRig(t)
	r.echo.reply.Store(true)
	r.send(20 * time.Second)
	r.echo.reply.Store(false)
	r.send(125 * time.Second)
	r.echo.reply.Store(true)
	r.send(10 * time.Second)
	r.report(t)
	if n := len(r.stub.list()); n != 1 || r.echo.portCount() != 1 {
		t.Fatalf("flow with a 125 s downlink pause: %d associations, %d source ports; want 1 and 1", n, r.echo.portCount())
	}
}
