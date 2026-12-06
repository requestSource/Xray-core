package health

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
)

func loopbackPairLinux(t *testing.T) (*net.TCPConn, net.Conn) {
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

func TestTCPInfoLinuxLoopbackSane(t *testing.T) {
	c, s := loopbackPairLinux(t)
	defer s.Close()
	go io.Copy(io.Discard, s)
	payload := make([]byte, 256<<10)
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	info, rtt, ok := readTCPInfo(c)
	if !ok {
		t.Fatal("TCP_INFO failed on a loopback socket")
	}
	if info.bytesOut < uint64(len(payload)) || info.bytesOut > uint64(len(payload))*2 {
		t.Errorf("bytes_sent = %d after writing %d", info.bytesOut, len(payload))
	}
	if rtt <= 0 || rtt > time.Second {
		t.Errorf("RTT = %v on loopback", rtt)
	}
	c.Close()
	if _, _, ok := readTCPInfo(c); ok {
		t.Error("TCP_INFO read a closed socket")
	}
}

// On Linux tcp_timeouts is not registered (absent = not measurable); the other TCP counters are,
// and the read at close adds the socket's bytes.
func TestTCPLinuxCountersAndClose(t *testing.T) {
	waitIdle(t)
	m := newManager(t)
	o := NewOutbound(m, "lx", KindStream)
	raw, s := loopbackPairLinux(t)
	defer s.Close()
	go io.Copy(io.Discard, s)
	c := newTCPConn(o, raw)
	_, err := c.Write(make([]byte, 64<<10))
	common.Must(err)
	time.Sleep(50 * time.Millisecond)
	c.Close()
	if got := value(m, "lx", "tcp_timeouts"); got != -1 {
		t.Errorf("tcp_timeouts registered on Linux (value %d)", got)
	}
	if got := value(m, "lx", "tcp_bytes_out"); got < 64<<10 {
		t.Errorf("tcp_bytes_out = %d after 64 KiB and close", got)
	}
	if got := value(m, "lx", "tcp_bytes_retrans"); got != 0 {
		t.Errorf("tcp_bytes_retrans = %d on loopback", got)
	}
	waitIdle(t)
}

func TestKernelAtLeast(t *testing.T) {
	for rel, want := range map[string]bool{
		"5.15.123-android13-4-g1234": true, "4.19.0": true, "4.14.190-perf+": false,
		"3.18.140": false, "6.8.0-49-generic": true, "4.20": true, "": false, "x": false,
	} {
		if got := kernelAtLeast(rel, 4, 19); got != want {
			t.Errorf("%q: %v, want %v", rel, got, want)
		}
	}
}
