package outbound_test

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	. "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	feature_stats "github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/transport/internet/health"
	"github.com/xtls/xray-core/transport/internet/stat"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
)

// healthHandler builds an outbound handler with the given system stats policy.
func healthHandler(t *testing.T, sys *policy.SystemPolicy_Stats, tag string, proxy *serial.TypedMessage) (*Handler, feature_stats.Manager, context.Context) {
	t.Helper()
	v, err := core.New(&core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&stats.Config{}),
		serial.ToTypedMessage(&policy.Config{System: &policy.SystemPolicy{Stats: sys}}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	v.AddFeature(outbound.Manager(new(Manager)))
	ctx := context.WithValue(context.Background(), xrayKey, v)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
	h, err := NewHandler(ctx, &core.OutboundHandlerConfig{Tag: tag, ProxySettings: proxy})
	if err != nil {
		t.Fatal(err)
	}
	return h.(*Handler), v.GetFeature(feature_stats.ManagerType()).(feature_stats.Manager), ctx
}

func socksProxy() *serial.TypedMessage {
	return serial.ToTypedMessage(&socks.ClientConfig{Server: &protocol.ServerEndpoint{
		Address: net.NewIPOrDomain(net.LocalHostIP), Port: 1080,
	}})
}

func healthCounters(sm feature_stats.Manager) map[string]int64 {
	got := map[string]int64{}
	sm.VisitCounters(func(name string, c feature_stats.Counter) bool {
		if strings.Contains(name, ">>>health>>>") {
			got[name] = c.Value()
		}
		return true
	})
	return got
}

// loopbackServer accepts on 127.0.0.1 and echoes.
func loopbackServer(t *testing.T) (net.Destination, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return net.TCPDestination(net.LocalHostIP, net.Port(ln.Addr().(*net.TCPAddr).Port)), func() { ln.Close() }
}

func TestHealthGateOff(t *testing.T) {
	dest, stop := loopbackServer(t)
	defer stop()
	for _, sys := range []*policy.SystemPolicy_Stats{
		{},
		{OutboundUplink: true, OutboundDownlink: true},
	} {
		h, sm, ctx := healthHandler(t, sys, "proxy", socksProxy())
		conn, err := h.Dial(ctx, dest)
		if err != nil {
			t.Fatal(err)
		}
		if cc, ok := conn.(*stat.CounterConnection); ok && cc.OnClose != nil {
			t.Error("gate off: connection has a health close hook")
		}
		if _, ok := stat.TryUnwrapStatsConn(conn).(*net.TCPConn); !ok {
			t.Errorf("gate off: system socket is %T, want *net.TCPConn", stat.TryUnwrapStatsConn(conn))
		}
		conn.Close()
		if got := healthCounters(sm); len(got) != 0 {
			t.Errorf("gate off: health counters registered: %v", got)
		}
	}
}

func TestHealthDialOKAndRefused(t *testing.T) {
	dest, stop := loopbackServer(t)
	h, sm, ctx := healthHandler(t, &policy.SystemPolicy_Stats{OutboundUplink: true, OutboundDownlink: true, Health: true}, "proxy", socksProxy())

	conn, err := h.Dial(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := stat.TryUnwrapStatsConn(conn).(*net.TCPConn); ok {
		t.Error("gate on: system socket is not wrapped")
	}
	if _, ok := health.UnwrapTCP(stat.TryUnwrapStatsConn(conn)).(*net.TCPConn); !ok {
		t.Error("gate on: wrapper does not unwrap to *net.TCPConn")
	}
	msg := []byte("ping")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, len(msg))); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if up := sm.GetCounter("outbound>>>proxy>>>traffic>>>uplink").Value(); up != int64(len(msg)) {
		t.Errorf("traffic uplink = %d, want %d (health counters must forward)", up, len(msg))
	}

	stop()
	if _, err := h.Dial(ctx, dest); err == nil {
		t.Fatal("dial to a closed loopback port succeeded")
	}

	got := healthCounters(sm)
	for name, want := range map[string]int64{"dial_ok": 1, "dial_fail_refused": 1, "dial_fail_timeout": 0, "dial_fail_reset": 0, "dial_fail_tls": 0, "dial_fail_other": 0, "stalls": 0, "rst_midstream": 0} {
		if v, ok := got["outbound>>>proxy>>>health>>>"+name]; !ok || v != want {
			t.Errorf("%s = %d (registered %v), want %d", name, v, ok, want)
		}
	}
}

func TestHealthNoStallWatchOnUDPTarget(t *testing.T) {
	dest, stop := loopbackServer(t)
	defer stop()
	h, _, ctx := healthHandler(t, &policy.SystemPolicy_Stats{Health: true}, "proxy", socksProxy())
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: net.UDPDestination(net.LocalHostIP, 53)}})
	conn, err := h.Dial(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if cc, ok := conn.(*stat.CounterConnection); ok && cc.OnClose != nil {
		t.Error("UDP target got a stall watch")
	}
}

func TestHealthNotOnDirect(t *testing.T) {
	_, sm, _ := healthHandler(t, &policy.SystemPolicy_Stats{Health: true}, "direct",
		serial.ToTypedMessage(&freedom.Config{FinalRules: []*freedom.FinalRuleConfig{{Action: freedom.RuleAction_Allow}}}))
	if got := healthCounters(sm); len(got) != 0 {
		t.Errorf("freedom outbound has health counters: %v", got)
	}
}

func BenchmarkDialCopyHealthOn(b *testing.B) {
	benchDialCopy(b, &policy.SystemPolicy_Stats{OutboundUplink: true, OutboundDownlink: true, Health: true})
}
