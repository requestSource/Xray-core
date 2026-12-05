package tun

import (
	"context"
	"encoding/binary"
	"io"
	gonet "net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/socks"
)

// The PC chain of a UDP flow in real time through this package's own stack (netloss step 10):
// a test tun -> the stack and Handler.HandleConnection with the helper core's dispatcher and
// sniffing (socks out) -> the user-mode core (tun-socks-in, socks out) -> a loopback SOCKS5 server
// with UDP ASSOCIATE (stands in for the mieru client) -> a UDP echo. The SOCKS5 server counts the
// associations, the echo the source ports. Only 127.0.0.1 sockets; no Wintun, no WFP.
//
// Long: XRAY_UDP_FLOW_SECONDS=150 go test -run TestTunUDPFlow -timeout 20m ./proxy/tun/

type flowAssoc struct {
	start    time.Time
	end      atomic.Int64
	up, down atomic.Int64
}

// flowStub sends every datagram to echo whatever its target, and answers as that target: the
// tun stack takes no loopback address, so the flow's target is a public one.
type flowStub struct {
	ln     gonet.Listener
	echo   *gonet.UDPAddr
	mu     sync.Mutex
	assocs []*flowAssoc
}

func (s *flowStub) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.assocs)
}

func flowClosed(err error) bool { return strings.Contains(err.Error(), "use of closed") }

func (s *flowStub) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

// handle serves one no-auth UDP ASSOCIATE that lives as long as its control conn.
func (s *flowStub) handle(c gonet.Conn) {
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
	a := &flowAssoc{start: time.Now()}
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
	var target atomic.Pointer[[6]byte]
	go func() {
		p := make([]byte, 65536)
		for {
			n, from, err := in.ReadFromUDP(p)
			if err != nil {
				if flowClosed(err) {
					return
				}
				continue
			}
			if n < 10 || p[3] != 1 {
				continue
			}
			client.Store(from)
			var tg [6]byte
			copy(tg[:], p[4:10])
			target.Store(&tg)
			a.up.Add(1)
			relay.WriteToUDP(p[10:n], s.echo)
		}
	}()
	go func() {
		p := make([]byte, 65536)
		for {
			n, _, err := relay.ReadFromUDP(p[10:])
			if err != nil {
				if flowClosed(err) {
					return
				}
				continue
			}
			to, tg := client.Load(), target.Load()
			if to == nil || tg == nil {
				continue
			}
			copy(p, []byte{0, 0, 0, 1})
			copy(p[4:10], tg[:])
			a.down.Add(1)
			in.WriteToUDP(p[:10+n], to)
		}
	}()
	io.Copy(io.Discard, c)
}

type flowEcho struct {
	conn  *gonet.UDPConn
	reply atomic.Bool
	mu    sync.Mutex
	ports map[int]int
}

func (e *flowEcho) serve() {
	p := make([]byte, 65536)
	for {
		n, from, err := e.conn.ReadFromUDP(p)
		if err != nil {
			if flowClosed(err) {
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

func (e *flowEcho) portCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.ports)
}

// flowStartXray runs a core with an optional socks inbound (UDP on, as tun-socks-in) and a socks outbound.
// Protobuf, not JSON: infra/conf imports this package.
func flowStartXray(t *testing.T, inPort, outPort int) *core.Instance {
	c := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*core.OutboundHandlerConfig{{Tag: "proxy", ProxySettings: serial.ToTypedMessage(&socks.ClientConfig{
			Server: &protocol.ServerEndpoint{Address: net.NewIPOrDomain(net.LocalHostIP), Port: uint32(outPort)},
		})}},
	}
	if inPort != 0 {
		c.Inbound = []*core.InboundHandlerConfig{{
			Tag: "tun-socks-in",
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(net.Port(inPort))}},
				Listen:   net.NewIPOrDomain(net.LocalHostIP),
			}),
			ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{AuthType: socks.AuthType_NO_AUTH, UdpEnabled: true}),
		}}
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

// flowFreePort is a port free on loopback for TCP and UDP both (a socks inbound with UDP binds both).
func flowFreePort(t *testing.T) int {
	for tries := 0; tries < 100; tries++ {
		l, err := gonet.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*gonet.TCPAddr).Port
		u, err := gonet.ListenUDP("udp", &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: port})
		l.Close()
		if err != nil {
			continue
		}
		u.Close()
		return port
	}
	t.Fatal("no free loopback port for TCP and UDP")
	return 0
}

type tunFlowRig struct {
	stub *flowStub
	echo *flowEcho
	l    *link
	src  netip.AddrPort
	dst  netip.AddrPort
	got  atomic.Int64
}

func newTunFlowRig(t *testing.T) *tunFlowRig {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ec, err := gonet.ListenUDP("udp", &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	stub := &flowStub{ln: ln, echo: ec.LocalAddr().(*gonet.UDPAddr)}
	go stub.serve()
	e := &flowEcho{conn: ec, ports: map[int]int{}}
	go e.serve()
	t.Cleanup(func() { ln.Close(); ec.Close() })

	pa := flowFreePort(t)
	// user-mode core: tun-socks-in and the socks "proxy" outbound (to the mieru client's socks)
	flowStartXray(t, pa, ln.Addr().(*gonet.TCPAddr).Port)
	// helper core: its tun inbound is this package's stack below, its outbound socks to the user-mode core
	hx := flowStartXray(t, 0, pa)

	ctx := context.WithValue(context.Background(), core.XrayKey(1), hx)
	h := &Handler{
		ctx:        ctx,
		config:     &Config{},
		tag:        "tun-in",
		dispatcher: hx.GetFeature(routing.DispatcherType()).(routing.Dispatcher),
		// as the generated helper config: sniffing http/tls/quic, route only
		sniffingRequest: session.SniffingRequest{Enabled: true, RouteOnly: true, OverrideDestinationForProtocol: []string{"http", "tls", "quic"}},
	}
	r := &tunFlowRig{
		stub: stub, echo: e, l: newLink(),
		src: netip.MustParseAddrPort("10.0.0.2:40000"),
		dst: netip.MustParseAddrPort("198.51.100.7:50007"), // never dialed: the stub sends to the echo
	}
	r.l.out = func([]byte) { r.got.Add(1) }
	s, err := NewStack(ctx, StackOptions{Tun: r.l, MTU: 1500}, h)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(); r.l.Close() })
	return r
}

// send puts 50 pps of 160 bytes from src to dst into the tun for d.
func (r *tunFlowRig) send(d time.Duration) { r.sendEvery(d, 20*time.Millisecond) }

func (r *tunFlowRig) sendEvery(d, every time.Duration) {
	tk := time.NewTicker(every)
	defer tk.Stop()
	end := time.Now().Add(d)
	p := make([]byte, 160)
	for now := range tk.C {
		if now.After(end) {
			return
		}
		r.l.in <- udpPacket(r.src, r.dst, p)
	}
}

func (r *tunFlowRig) report(t *testing.T) {
	r.stub.mu.Lock()
	for i, a := range r.stub.assocs {
		lived := "open"
		if ns := a.end.Load(); ns != 0 {
			lived = time.Unix(0, ns).Sub(a.start).Round(time.Second).String()
		}
		t.Logf("assoc %d: up %d, down %d, lived %s", i, a.up.Load(), a.down.Load(), lived)
	}
	r.stub.mu.Unlock()
	t.Logf("echo source ports %d, tun got %d", r.echo.portCount(), r.got.Load())
}

// checkDownlink fails unless the replies came back through the tun: the flow is two-way.
func (r *tunFlowRig) checkDownlink(t *testing.T) {
	var up int64
	r.stub.mu.Lock()
	for _, a := range r.stub.assocs {
		up += a.up.Load()
	}
	r.stub.mu.Unlock()
	if got := r.got.Load(); up == 0 || got*10 < up*9 {
		t.Fatalf("downlink: tun got %d of %d uplink packets answered, want at least 90%%", got, up)
	}
}

func tunFlowSeconds(t *testing.T) time.Duration {
	s := os.Getenv("XRAY_UDP_FLOW_SECONDS")
	if s == "" {
		t.Skip("set XRAY_UDP_FLOW_SECONDS (150) for the real-time tun flow")
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return time.Duration(n) * time.Second
}

func TestTunUDPFlowTwoWay(t *testing.T) {
	d := tunFlowSeconds(t)
	r := newTunFlowRig(t)
	r.echo.reply.Store(true)
	r.send(d)
	r.report(t)
	r.checkDownlink(t)
	if n := r.stub.count(); n != 1 || r.echo.portCount() != 1 {
		t.Fatalf("two-way flow through the tun: %d associations, %d source ports; want 1 and 1", n, r.echo.portCount())
	}
}

// A call while this side is mostly silent: one uplink packet every 2 s, each answered.
func TestTunUDPFlowSparseUplink(t *testing.T) {
	d := tunFlowSeconds(t)
	r := newTunFlowRig(t)
	r.echo.reply.Store(true)
	r.sendEvery(d, 2*time.Second)
	r.report(t)
	r.checkDownlink(t)
	if n := r.stub.count(); n != 1 || r.echo.portCount() != 1 {
		t.Fatalf("sparse two-way flow through the tun: %d associations, %d source ports; want 1 and 1", n, r.echo.portCount())
	}
}
