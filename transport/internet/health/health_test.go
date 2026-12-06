package health

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func newManager(t *testing.T) *stats.Manager {
	t.Helper()
	m, err := statsManager()
	common.Must(err)
	return m
}

func statsManager() (*stats.Manager, error) {
	return stats.NewManager(context.Background(), &stats.Config{})
}

func value(m *stats.Manager, tag, name string) int64 {
	c := m.GetCounter(Name("outbound", tag, name))
	if c == nil {
		return -1
	}
	return c.Value()
}

// waitIdle waits until nothing is registered and the poller has stopped, so a test may change the
// package's clock and interval.
func waitIdle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(pollInterval + 2*time.Second)
	for {
		runtime.GC()
		registry.Lock()
		left, running := len(registry.socks)+len(registry.streams)+len(registry.udps)+len(registry.quics)+len(registry.wgs), registry.running
		registry.Unlock()
		if left == 0 && !running {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("registry still holds %d sources, poller running=%v", left, running)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// fakeClock replaces now for one test.
func fakeClock(t *testing.T) *atomic.Int64 {
	t.Helper()
	waitIdle(t)
	var clock atomic.Int64
	clock.Store(1)
	old := now
	now = clock.Load
	t.Cleanup(func() { now = old })
	return &clock
}

func TestNewOutboundCounters(t *testing.T) {
	m := newManager(t)
	NewOutbound(m, "s", KindStream)
	NewOutbound(m, "q", KindQUIC)
	NewOutbound(m, "w", KindWG)
	for _, name := range []string{"dial_ok", "dial_fail_timeout", "dial_fail_refused", "dial_fail_reset", "dial_fail_tls", "dial_fail_other", "stalls"} {
		if value(m, "s", name) != 0 {
			t.Errorf("stream outbound lacks %s", name)
		}
	}
	// TCP counters appear with the first system TCP socket (a stream outbound over kcp/h3 has none)
	for _, name := range []string{"rst_midstream", "tcp_bytes_out", "rtt_lt50ms"} {
		if got := value(m, "s", name); got != -1 {
			t.Errorf("stream outbound has %s before any TCP socket", name)
		}
	}
	NewOutbound(m, "s", KindStream).enableTCP()
	if value(m, "s", "rst_midstream") != 0 {
		t.Error("rst_midstream not registered with the first TCP socket")
	}
	for _, name := range []string{"tcp_bytes_out", "tcp_bytes_retrans", "rtt_lt50ms", "rtt_ge800ms"} {
		if got := value(m, "s", name); (got == 0) != tcpInfoSupported {
			t.Errorf("stream outbound %s = %d with tcpInfoSupported=%v", name, got, tcpInfoSupported)
		}
	}
	if got := value(m, "s", "tcp_timeouts"); (got == 0) != tcpTimeoutsSupported {
		t.Errorf("stream outbound tcp_timeouts = %d with tcpTimeoutsSupported=%v", got, tcpTimeoutsSupported)
	}
	for _, name := range []string{"quic_pkts_sent", "quic_pkts_lost", "rtt_lt100ms"} {
		if value(m, "q", name) != 0 {
			t.Errorf("QUIC outbound lacks %s", name)
		}
	}
	if value(m, "q", "rst_midstream") != -1 || value(m, "q", "tcp_bytes_out") != -1 {
		t.Error("QUIC outbound has TCP counters")
	}
	if value(m, "w", "wg_last_hs_unix") != 0 || value(m, "w", "wg_hs_total") != 0 || value(m, "w", "dial_ok") != -1 {
		t.Error("WG outbound counters are wrong")
	}
	if NewOutbound(nil, "x", KindStream) != nil || NewOutbound(m, "", KindStream) != nil {
		t.Error("outbound without stats manager or tag")
	}
}

func TestStallCountedOncePerEpisode(t *testing.T) {
	clock := fakeClock(t)
	m := newManager(t)
	s := &stream{o: NewOutbound(m, "t", KindStream)}
	sec := int64(time.Second)

	// downlink answers in time: no stall
	s.onWrite()
	clock.Add(2 * sec)
	s.onRead(1)
	s.check(now())

	// uplink waits 6 s: the poll counts it once, the late answer and later polls do not
	s.onWrite()
	clock.Add(3 * sec)
	s.check(now())
	s.onWrite() // more uplink in the same episode
	clock.Add(3 * sec)
	s.check(now())
	s.check(now())
	s.onRead(1)
	s.check(now())
	if got := value(m, "t", "stalls"); got != 1 {
		t.Fatalf("stalls after a polled episode = %d, want 1", got)
	}

	// an episode that ends before a poll sees it is counted by the read
	s.onWrite()
	clock.Add(7 * sec)
	s.onRead(1)
	s.check(now())
	if got := value(m, "t", "stalls"); got != 2 {
		t.Fatalf("stalls after a read-ended episode = %d, want 2", got)
	}

	// close during an episode counts it once
	s.onWrite()
	clock.Add(5 * sec)
	s.check(now())
	s.check(now())
	if got := value(m, "t", "stalls"); got != 3 {
		t.Fatalf("stalls after a closed episode = %d, want 3", got)
	}
}

func TestStallDownOncePerGap(t *testing.T) {
	clock := fakeClock(t)
	m := newManager(t)
	o := NewOutbound(m, "g", KindStream)
	ms := int64(time.Millisecond)
	// busy downlink: 80 KiB in the 2 s before the gap
	busy := func(s *stream) {
		for range 8 {
			clock.Add(200 * ms)
			s.onRead(10 << 10)
		}
	}
	want := int64(0)
	check := func(what string, counted bool) {
		t.Helper()
		if counted {
			want++
		}
		if got := value(m, "g", "stalls_down"); got != want {
			t.Fatalf("%s: stalls_down = %d, want %d", what, got, want)
		}
	}

	s := &stream{o: o}
	busy(s)
	clock.Add(5100 * ms)
	s.onRead(1000)
	check("resume after a 5 s gap", true)
	clock.Add(100 * ms)
	s.onRead(1000)
	clock.Add(6000 * ms)
	s.onRead(1000)
	check("the same resume and a gap after a quiet downlink", false)

	s = &stream{o: o}
	busy(s)
	clock.Add(4900 * ms)
	s.onRead(1000)
	check("a gap under 5 s", false)

	s = &stream{o: o}
	busy(s)
	clock.Add(2000 * ms)
	s.onWrite()
	clock.Add(4000 * ms)
	s.onRead(1000)
	check("a gap with an uplink write in it", false)

	s = &stream{o: o}
	for range 8 {
		clock.Add(200 * ms)
		s.onRead(7 << 10)
	}
	clock.Add(6000 * ms)
	s.onRead(1000)
	check("a gap after 56 KiB", false)

	s = &stream{o: o}
	s.onRead(100 << 10)
	clock.Add(2500 * ms)
	s.onRead(1)
	clock.Add(6000 * ms)
	s.onRead(1)
	check("a gap after a burst older than 2 s", false)

	s = &stream{o: o}
	busy(s)
	clock.Add(6000 * ms)
	s.onReadError(io.EOF)
	check("a clean EOF after a gap", false)

	s = &stream{o: o}
	busy(s)
	clock.Add(6000 * ms)
	s.onReadError(syscall.ECONNRESET)
	s.onReadError(syscall.ECONNRESET)
	clock.Add(6000 * ms)
	s.onRead(1)
	check("a reset after a gap, counted once", true)

	s = &stream{o: o}
	busy(s)
	clock.Add(6000 * ms)
	s.closing()
	s.onReadError(net.ErrClosed)
	s.onRead(1)
	check("our close after a gap", false)

	// through the connection Dial returns
	c, err := o.Dial(context.Background(), false, func(ctx context.Context) (stat.Connection, error) {
		return &gapConn{}, nil
	}, nil, nil)
	common.Must(err)
	buf := make([]byte, 10<<10)
	for range 8 {
		clock.Add(200 * ms)
		c.Read(buf)
	}
	clock.Add(6000 * ms)
	c.Read(buf)
	check("resume through the connection", true)
	clock.Add(6000 * ms)
	c.Close()
	c.Read(buf)
	check("our close through the connection", false)
}

// gapConn reads full buffers until closed, then fails like a closed socket.
type gapConn struct {
	net.TCPConn
	closed bool
}

func (c *gapConn) Read(b []byte) (int, error) {
	if c.closed {
		return 0, net.ErrClosed
	}
	return len(b), nil
}

func (c *gapConn) Close() error { c.closed = true; return nil }

func TestDialCountsAndClassifies(t *testing.T) {
	m := newManager(t)
	o := NewOutbound(m, "d", KindStream)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	addr := ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	dial := func(ctx context.Context) (stat.Connection, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", addr)
		return SystemDialed(ctx, c, err)
	}
	conn, err := o.Dial(context.Background(), false, dial, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	cc, ok := conn.(*stat.CounterConnection)
	if !ok {
		t.Fatalf("dial returned %T, want *stat.CounterConnection", conn)
	}
	if _, ok := cc.Connection.(*tcpConn); !ok {
		t.Fatalf("system socket is %T, want the health wrapper", cc.Connection)
	}
	if _, ok := UnwrapTCP(cc.Connection).(*net.TCPConn); !ok {
		t.Fatal("UnwrapTCP does not return the *net.TCPConn")
	}
	conn.Close()
	conn.Close()
	ln.Close()

	if _, err := o.Dial(context.Background(), false, dial, nil, nil); err == nil {
		t.Fatal("dial to a closed port succeeded")
	}
	// cancelled: neither ok nor failed
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	o.Dial(ctx, false, dial, nil, nil)
	// TCP up, then the handshake fails
	o.Dial(context.Background(), false, func(ctx context.Context) (stat.Connection, error) {
		probeFrom(ctx).rawUp.Store(true)
		return nil, errors.New("reality verification failed")
	}, nil, nil)
	// a transport that fails in the background and still returns a connection (XHTTP)
	o.Dial(context.Background(), false, func(ctx context.Context) (stat.Connection, error) {
		DialFailed(ctx, &net.OpError{Op: "dial", Err: timeoutErr{}})
		return &net.TCPConn{}, nil
	}, nil, nil)

	// a failure on the dial's ctx after Dial returned (XHTTP packet-up upload) is not a second outcome
	var later context.Context
	o.Dial(context.Background(), false, func(ctx context.Context) (stat.Connection, error) {
		later = ctx
		return &net.TCPConn{}, nil
	}, nil, nil)
	DialFailed(later, errors.New("upload failed"))
	SystemDialed(later, nil, errors.New("redial failed"))
	// a datagram flow: counted, the gap watch and no stall watch
	if c, _ := o.Dial(context.Background(), true, func(ctx context.Context) (stat.Connection, error) {
		return &net.TCPConn{}, nil
	}, nil, nil); c == nil {
		t.Fatal("UDP dial returned nil")
	} else if cc, ok := c.(*stat.CounterConnection); !ok || cc.OnReadError != nil {
		t.Error("UDP dial: want the gap watch without the stall watch")
	} else if _, gap := cc.ReadCounter.(*udpCounter); !gap {
		t.Errorf("UDP dial: read counter is %T, want *udpCounter", cc.ReadCounter)
	} else {
		cc.OnClose()
	}

	want := map[string]int64{"dial_ok": 3, "dial_fail_refused": 1, "dial_fail_tls": 1, "dial_fail_timeout": 1, "dial_fail_reset": 0, "dial_fail_other": 0}
	for name, w := range want {
		if got := value(m, "d", name); got != w {
			t.Errorf("%s = %d, want %d", name, got, w)
		}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestSystemDialedWithoutProbe(t *testing.T) {
	c := &net.TCPConn{}
	got, err := SystemDialed(context.Background(), c, nil)
	if got != net.Conn(c) || err != nil {
		t.Fatal("a dial outside an outbound with health was changed")
	}
}

func TestWGHandshakes(t *testing.T) {
	m := newManager(t)
	o := NewOutbound(m, "w", KindWG)
	dump := "private_key=x\npublic_key=aa\nlast_handshake_time_sec=0\npublic_key=bb\nlast_handshake_time_sec=0\n"
	d := &wgDevice{o: o, ipc: func() (string, error) { return dump, nil }, last: map[string]int64{}}
	d.poll()
	if value(m, "w", "wg_hs_total") != 0 || value(m, "w", "wg_last_hs_unix") != 0 {
		t.Fatal("handshakes counted before any happened")
	}
	dump = "public_key=aa\nlast_handshake_time_sec=1000\npublic_key=bb\nlast_handshake_time_sec=0\n"
	d.poll()
	d.poll()
	dump = "public_key=aa\nlast_handshake_time_sec=1120\npublic_key=bb\nlast_handshake_time_sec=1100\n"
	d.poll()
	if got := value(m, "w", "wg_hs_total"); got != 3 {
		t.Errorf("wg_hs_total = %d, want 3", got)
	}
	m.GetCounter(Name("outbound", "w", "wg_last_hs_unix")).Set(0) // a query with reset
	d.poll()
	if got := value(m, "w", "wg_last_hs_unix"); got != 1120 {
		t.Errorf("wg_last_hs_unix = %d, want 1120", got)
	}
}

func TestQUICPollAndCloseNoDoubleCount(t *testing.T) {
	m := newManager(t)
	o := NewOutbound(m, "q", KindQUIC)
	var sent, lost atomic.Uint64
	ctx := context.WithValue(context.Background(), probeKey{}, &probe{o: o})
	connCtx, closeConn := context.WithCancel(context.Background())
	TrackQUIC(ctx, connCtx, func() QUICSample {
		return QUICSample{Sent: sent.Load(), Lost: lost.Load(), RxBytes: 10 * sent.Load(), RxPkts: sent.Load(), SRTT: 120 * time.Millisecond}
	})
	var q *quicConn
	registry.Lock()
	for k := range registry.quics {
		q = k
	}
	registry.Unlock()
	sent.Store(100)
	lost.Store(3)
	q.poll()
	q.poll()
	sent.Store(250)
	lost.Store(5)
	closeConn()
	deadline := time.Now().Add(time.Second)
	for {
		registry.Lock()
		n := len(registry.quics)
		registry.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("closed QUIC conn is still registered")
		}
		time.Sleep(time.Millisecond)
	}
	q.poll()
	if value(m, "q", "quic_pkts_sent") != 250 || value(m, "q", "quic_pkts_lost") != 5 {
		t.Errorf("sent/lost = %d/%d, want 250/5", value(m, "q", "quic_pkts_sent"), value(m, "q", "quic_pkts_lost"))
	}
	if value(m, "q", "underlay_rx_bytes") != 2500 || value(m, "q", "underlay_rx_pkts") != 250 {
		t.Errorf("underlay rx bytes/pkts = %d/%d, want 2500/250", value(m, "q", "underlay_rx_bytes"), value(m, "q", "underlay_rx_pkts"))
	}
	// polls at 0 and 0 again, close: 3 RTT samples in [100, 200) ms
	if got := value(m, "q", "rtt_lt200ms"); got != 3 {
		t.Errorf("rtt_lt200ms = %d, want 3", got)
	}
}

// netloss step 10 B: between full polls the rx tick reads only the QUIC underlay receive, so a
// gap of a few seconds is bracketed by fresh rx reads while sent, lost and RTT keep the poll cadence.
func TestQUICRxTickReadsOnlyRx(t *testing.T) {
	m := newManager(t)
	o := NewOutbound(m, "qrx", KindQUIC)
	var rx atomic.Uint64
	ctx := context.WithValue(context.Background(), probeKey{}, &probe{o: o})
	connCtx, closeConn := context.WithCancel(context.Background())
	defer closeConn()
	TrackQUIC(ctx, connCtx, func() QUICSample {
		return QUICSample{Sent: 40, Lost: 2, RxBytes: rx.Load(), RxPkts: rx.Load() / 100, SRTT: 30 * time.Millisecond}
	})
	var s snapshot
	rx.Store(1200)
	s.rxTick()
	rx.Store(5000)
	s.rxTick()
	if value(m, "qrx", "underlay_rx_bytes") != 5000 || value(m, "qrx", "underlay_rx_pkts") != 50 {
		t.Errorf("underlay rx bytes/pkts = %d/%d, want 5000/50", value(m, "qrx", "underlay_rx_bytes"), value(m, "qrx", "underlay_rx_pkts"))
	}
	if value(m, "qrx", "quic_pkts_sent") != 0 || value(m, "qrx", "quic_pkts_lost") != 0 || value(m, "qrx", "rtt_lt50ms") != 0 {
		t.Errorf("rx tick moved sent/lost/rtt: %d/%d/%d", value(m, "qrx", "quic_pkts_sent"), value(m, "qrx", "quic_pkts_lost"), value(m, "qrx", "rtt_lt50ms"))
	}
}
