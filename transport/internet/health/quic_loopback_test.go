package health

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
)

// lossyRelay forwards UDP between one client and a server on 127.0.0.1, holding every packet
// for delay and dropping every 20th one past the handshake in the chosen directions.
type lossyRelay struct {
	pc                 net.PacketConn
	server             *net.UDPAddr
	client             atomic.Pointer[net.UDPAddr]
	delay              time.Duration
	dropUp, dropDown   bool
	up, down           atomic.Int64
	dropped            atomic.Int64
	stop               atomic.Bool // no more drops: the teardown's single CONNECTION_CLOSE must arrive
	toServer, toClient chan delayed
}

// delayed is a packet held in order until due, so the delay does not reorder (quic-go would
// read a reorder of three packets as a loss).
type delayed struct {
	due time.Time
	p   []byte
	to  *net.UDPAddr
}

func (r *lossyRelay) line(ch chan delayed) {
	for d := range ch {
		time.Sleep(time.Until(d.due))
		r.pc.WriteTo(d.p, d.to)
	}
}

func dropNth(n int64) bool { return n > 40 && n%20 == 0 }

func (r *lossyRelay) run() {
	r.toServer, r.toClient = make(chan delayed, 1<<16), make(chan delayed, 1<<16)
	defer close(r.toServer)
	defer close(r.toClient)
	go r.line(r.toServer)
	go r.line(r.toClient)
	buf := make([]byte, 65536)
	for {
		n, from, err := r.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		p := append([]byte(nil), buf[:n]...)
		due := time.Now().Add(r.delay)
		if from.String() == r.server.String() {
			to := r.client.Load()
			if to == nil {
				continue
			}
			if r.dropDown && !r.stop.Load() && dropNth(r.down.Add(1)) {
				r.dropped.Add(1)
				continue
			}
			r.toClient <- delayed{due, p, to}
		} else {
			r.client.Store(from.(*net.UDPAddr))
			if r.dropUp && !r.stop.Load() && dropNth(r.up.Add(1)) {
				r.dropped.Add(1)
				continue
			}
			r.toServer <- delayed{due, p, r.server}
		}
	}
}

type quicCase struct {
	name             string
	oneWay           time.Duration
	dropUp, dropDown bool
	brutal           bool
	upBytes          int // client to server; else the server sends downBytes
	downBytes        int
}

// runQUICLoopback moves the case's bytes over real quic-go through a lossyRelay, with the
// controller and stats read the hysteria dialer uses, and returns the health Outbound's manager.
func runQUICLoopback(t *testing.T, tc quicCase) func(name string) int64 {
	t.Helper()
	c, _ := cert.MustGenerate(nil)
	key := common.Must2(x509.ParsePKCS8PrivateKey(c.PrivateKey))
	serverTLS := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{c.Certificate}, PrivateKey: key}}, NextProtos: []string{"h3"}}
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}
	qc := &quic.Config{MaxIdleTimeout: 10 * time.Second}

	spc := common.Must2(net.ListenPacket("udp", "127.0.0.1:0"))
	spc.(*net.UDPConn).SetReadBuffer(8 << 20) // no drops on the loopback itself
	defer spc.Close()
	str := &quic.Transport{Conn: spc}
	defer str.Close()
	ln := common.Must2(str.Listen(serverTLS, qc))
	defer ln.Close()

	rpc := common.Must2(net.ListenPacket("udp", "127.0.0.1:0"))
	rpc.(*net.UDPConn).SetReadBuffer(8 << 20) // no drops on the loopback itself
	defer rpc.Close()
	relay := &lossyRelay{pc: rpc, server: spc.LocalAddr().(*net.UDPAddr), delay: tc.oneWay, dropUp: tc.dropUp, dropDown: tc.dropDown}
	go relay.run()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		st, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		if tc.upBytes > 0 {
			io.Copy(io.Discard, st)
			st.Write([]byte{1})
		} else {
			var b [1]byte
			io.ReadFull(st, b[:])
			st.Write(make([]byte, tc.downBytes))
		}
		st.Close()
		<-conn.Context().Done()
	}()

	m := newManager(t)
	o := NewOutbound(m, "q", KindQUIC)
	ctx := context.WithValue(context.Background(), probeKey{}, &probe{o: o})

	cpc := common.Must2(net.ListenPacket("udp", "127.0.0.1:0"))
	cpc.(*net.UDPConn).SetReadBuffer(8 << 20) // no drops on the loopback itself
	defer cpc.Close()
	ctr := &quic.Transport{Conn: cpc}
	defer ctr.Close()
	dctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := ctr.Dial(dctx, rpc.LocalAddr(), clientTLS, qc)
	if err != nil {
		t.Fatal(err)
	}
	lost := new(congestion.Lost)
	if tc.brutal {
		congestion.UseBrutalCounted(conn, 20<<20, false, lost)
	} else {
		congestion.UseBBRCounted(conn, bbr.ProfileStandard, lost)
	}
	TrackQUIC(ctx, conn.Context(), func() QUICSample {
		s := lost.Stats(conn)
		return QUICSample{Sent: s.PacketsSent, Lost: s.PacketsLost, RxBytes: s.BytesReceived, RxPkts: s.PacketsReceived, SRTT: s.SmoothedRTT}
	})

	st := common.Must2(conn.OpenStreamSync(dctx))
	if tc.upBytes > 0 {
		common.Must2(st.Write(make([]byte, tc.upBytes)))
		st.Close()
		var b [1]byte
		if _, err := io.ReadFull(st, b[:]); err != nil {
			t.Fatal(err)
		}
	} else {
		common.Must2(st.Write([]byte{1}))
		st.Close()
		if n, err := io.Copy(io.Discard, st); err != nil || n != int64(tc.downBytes) {
			t.Fatalf("downlink %d bytes, err %v", n, err)
		}
	}
	if s := conn.ConnectionStats(); s.PacketsLost != 0 {
		t.Logf("quic-go PacketsLost %d under a replaced controller", s.PacketsLost)
	}
	relay.stop.Store(true)
	conn.CloseWithError(0, "") // samples the stats once more and unregisters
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
	<-serverDone
	t.Logf("relay dropped %d", relay.dropped.Load())
	return func(name string) int64 { return value(m, "q", name) }
}

// TestQUICLossAndRTTLoopback injects delay and loss on 127.0.0.1 and checks what quic_pkts_* and
// the RTT histogram read. Loss is the client's own: a packet the server sent and the path dropped
// is not seen here (the downlink case), so a 0% line says nothing about the downlink.
func TestQUICLossAndRTTLoopback(t *testing.T) {
	cases := []struct {
		quicCase
		lossMin, lossMax float64 // percent of quic_pkts_sent
		rttBucket        string  // the only bucket with samples
	}{
		{quicCase{name: "bbr 5% up 20ms", oneWay: 10 * time.Millisecond, dropUp: true, upBytes: 2 << 20}, 3, 8, "rtt_lt50ms"},
		{quicCase{name: "brutal 5% up 20ms", oneWay: 10 * time.Millisecond, dropUp: true, brutal: true, upBytes: 2 << 20}, 3, 8, "rtt_lt50ms"},
		{quicCase{name: "bbr clean 120ms", oneWay: 60 * time.Millisecond, upBytes: 1 << 20}, 0, 0, "rtt_lt200ms"},
		{quicCase{name: "bbr 5% down only", oneWay: 10 * time.Millisecond, dropDown: true, downBytes: 2 << 20}, 0, 1, "rtt_lt50ms"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := runQUICLoopback(t, c.quicCase)
			sent, lost := v("quic_pkts_sent"), v("quic_pkts_lost")
			if sent <= 0 {
				t.Fatalf("quic_pkts_sent = %d", sent)
			}
			pct := float64(lost) * 100 / float64(sent)
			t.Logf("sent %d lost %d (%.1f%%)", sent, lost, pct)
			if v("underlay_rx_pkts") <= 0 || v("underlay_rx_bytes") <= v("underlay_rx_pkts") {
				t.Errorf("underlay rx bytes/pkts = %d/%d, want the packets the client received", v("underlay_rx_bytes"), v("underlay_rx_pkts"))
			}
			if pct < c.lossMin || pct > c.lossMax {
				t.Errorf("lost %.1f%%, want [%.1f, %.1f]", pct, c.lossMin, c.lossMax)
			}
			for _, n := range rttNames {
				got := v(n)
				if n == c.rttBucket && got < 1 {
					t.Errorf("%s = %d, want samples there", n, got)
				}
				if n != c.rttBucket && got != 0 {
					t.Errorf("%s = %d, want 0", n, got)
				}
			}
		})
	}
}
