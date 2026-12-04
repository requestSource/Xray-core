package outbound_test

import (
	"context"
	"io"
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
	"github.com/xtls/xray-core/proxy/socks"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
)

// BenchmarkDialCopy dials a loopback echo server through Handler.Dial, sends and reads back 64 KiB,
// and closes. It builds on the upstream tag too, to compare the flag-off cost with it.
// The server closes first, so TIME_WAIT stays on the listener's port and no ephemeral ports pile up.
func BenchmarkDialCopy(b *testing.B) {
	benchDialCopy(b, &policy.SystemPolicy_Stats{OutboundUplink: true, OutboundDownlink: true})
}

const benchPayload = 64 << 10

func benchDialCopy(b *testing.B, sys *policy.SystemPolicy_Stats) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, benchPayload)
				if _, err := io.ReadFull(c, buf); err == nil {
					c.Write(buf)
				}
				c.Close()
			}()
		}
	}()
	dest := net.TCPDestination(net.LocalHostIP, net.Port(ln.Addr().(*net.TCPAddr).Port))

	v, err := core.New(&core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&stats.Config{}),
		serial.ToTypedMessage(&policy.Config{System: &policy.SystemPolicy{Stats: sys}}),
	}})
	if err != nil {
		b.Fatal(err)
	}
	v.AddFeature(outbound.Manager(new(Manager)))
	ctx := context.WithValue(context.Background(), core.XrayKey(1), v)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
	h, err := NewHandler(ctx, &core.OutboundHandlerConfig{Tag: "proxy", ProxySettings: serial.ToTypedMessage(&socks.ClientConfig{
		Server: &protocol.ServerEndpoint{Address: net.NewIPOrDomain(net.LocalHostIP), Port: 1080},
	})})
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, benchPayload)
	back := make([]byte, len(payload))
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conn, err := h.(*Handler).Dial(ctx, dest)
		if err != nil {
			b.Fatal(err)
		}
		go conn.Write(payload)
		if _, err := io.ReadFull(conn, back); err != nil {
			b.Fatal(err)
		}
		conn.Read(back[:1]) // EOF: the server closed first
		conn.Close()
	}
}
