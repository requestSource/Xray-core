package health

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
)

// loopbackPair returns a client socket and the accepted server side, both on 127.0.0.1.
func loopbackPair(t *testing.T) (*net.TCPConn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	common.Must(err)
	return c.(*net.TCPConn), <-accepted
}

func TestTCPInfoLoopbackSane(t *testing.T) {
	c, s := loopbackPair(t)
	defer s.Close()
	go io.Copy(io.Discard, s)
	payload := make([]byte, 256<<10)
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	info, rtt, ok := readTCPInfo(c)
	if !ok {
		t.Fatal("SIO_TCP_INFO v0 failed on a loopback socket")
	}
	if info.bytesOut < uint64(len(payload)) || info.bytesOut > uint64(len(payload))*2 {
		t.Errorf("BytesOut = %d after writing %d", info.bytesOut, len(payload))
	}
	if rtt < 0 || rtt > time.Second {
		t.Errorf("RTT = %v on loopback", rtt)
	}
	c.Close()
	if _, _, ok := readTCPInfo(c); ok {
		t.Error("SIO_TCP_INFO read a closed socket")
	}
}

// TestTCPPollAndCloseNoDoubleCount: periodic reads and the read at close add up to the socket's
// BytesOut once, the state is freed at close and the poller stops when nothing is left.
func TestTCPPollAndCloseNoDoubleCount(t *testing.T) {
	waitIdle(t)
	oldInterval := pollInterval
	registry.Lock()
	pollInterval = 20 * time.Millisecond
	registry.Unlock()
	defer func() {
		waitIdle(t)
		registry.Lock()
		pollInterval = oldInterval
		registry.Unlock()
	}()

	m := newManager(t)
	o := NewOutbound(m, "t", KindStream)
	raw, s := loopbackPair(t)
	defer s.Close()
	go io.Copy(io.Discard, s)
	c := newTCPConn(o, raw).(*tcpConn)

	var written int
	chunk := make([]byte, 64<<10)
	for i := 0; i < 8; i++ {
		n, err := c.Write(chunk)
		common.Must(err)
		written += n
		time.Sleep(15 * time.Millisecond) // the poller reads between writes
	}
	time.Sleep(60 * time.Millisecond)
	c.poll(now())
	c.poll(now())
	final, _, ok := readTCPInfo(raw)
	if !ok {
		t.Fatal("SIO_TCP_INFO failed")
	}
	common.Must(c.Close())
	c.Close()
	c.poll(now() + int64(time.Hour))

	// BytesOut is a little more than the payload; summed deltas must equal it, not twice it
	if got := value(m, "t", "tcp_bytes_out"); got != int64(final.bytesOut) || got < int64(written) {
		t.Errorf("tcp_bytes_out = %d, socket BytesOut = %d, written %d", got, final.bytesOut, written)
	}
	if got := value(m, "t", "tcp_bytes_retrans"); got != 0 {
		t.Errorf("tcp_bytes_retrans = %d on loopback", got)
	}
	var samples int64
	for _, n := range rttNames {
		samples += value(m, "t", n)
	}
	if samples < 3 {
		t.Errorf("RTT samples = %d, want polls + close", samples)
	}
	waitIdle(t) // state freed at close, poller gone
}

func TestRSTMidstream(t *testing.T) {
	m := newManager(t)
	o := NewOutbound(m, "r", KindStream)
	raw, s := loopbackPair(t)
	c := newTCPConn(o, raw).(*tcpConn)
	defer c.Close()
	s.Write([]byte("hello"))
	buf := make([]byte, 16)
	if _, err := c.Read(buf); err != nil {
		t.Fatal(err)
	}
	s.(*net.TCPConn).SetLinger(0)
	s.Close() // RST
	for i := 0; i < 3; i++ {
		if _, err := c.Read(buf); err != nil {
			continue
		}
	}
	if got := value(m, "r", "rst_midstream"); got != 1 {
		t.Errorf("rst_midstream = %d, want 1", got)
	}
}
