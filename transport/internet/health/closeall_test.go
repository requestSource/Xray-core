package health

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// holdServer accepts loopback connections and keeps them open; each accepted conn is sent on the channel.
func holdServer(t *testing.T) (string, <-chan net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan net.Conn, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			accepted <- c
		}
	}()
	return ln.Addr().String(), accepted
}

func systemDial(addr string) func(context.Context) (stat.Connection, error) {
	return func(ctx context.Context) (stat.Connection, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", addr)
		return SystemDialed(ctx, c, err)
	}
}

// waitEOF fails the test unless the peer side of a closed socket sees it within a second.
func waitEOF(t *testing.T, peer net.Conn) {
	t.Helper()
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !isReset(err) {
		t.Fatalf("peer read = %v, want EOF: the socket was not closed", err)
	}
}

func TestCloseAllClosesOpenSockets(t *testing.T) {
	m := newManager(t)
	o := NewOutbound(m, "c", KindStream)
	addr, accepted := holdServer(t)

	idle, err := o.Dial(context.Background(), false, systemDial(addr), nil, nil)
	common.Must(err)
	busy, err := o.Dial(context.Background(), false, systemDial(addr), nil, nil)
	common.Must(err)
	done, err := o.Dial(context.Background(), false, systemDial(addr), nil, nil)
	common.Must(err)
	peers := []net.Conn{<-accepted, <-accepted, <-accepted}
	done.Close() // a socket closed on its own leaves the set
	o.socks.mu.Lock()
	n := len(o.socks.conns)
	o.socks.mu.Unlock()
	if n != 2 {
		t.Fatalf("tracked %d sockets, want 2", n)
	}

	readErr := make(chan error, 1)
	go func() {
		_, err := busy.Read(make([]byte, 1)) // a session parked on the server, as after a VPN stop
		readErr <- err
	}()
	o.CloseAll()
	select {
	case <-readErr:
	case <-time.After(time.Second):
		t.Fatal("a read on an open socket did not return after CloseAll")
	}
	waitEOF(t, peers[0])
	waitEOF(t, peers[1])
	idle.Close()

	if _, err := o.Dial(context.Background(), false, systemDial(addr), nil, nil); !errors.Is(err, ErrOutboundClosed) {
		t.Fatalf("dial after CloseAll = %v, want ErrOutboundClosed", err)
	}
	o.CloseAll()
	(*Outbound)(nil).CloseAll()
	for _, name := range classNames {
		if got := value(m, "c", name); got != 0 {
			t.Errorf("%s = %d after our own close, want 0", name, got)
		}
	}
	if got := value(m, "c", "dial_ok"); got != 3 {
		t.Errorf("dial_ok = %d, want 3", got)
	}
}

// A dial that is still connecting when the handler closes (a session retrying on a context the
// instance never cancels) must not hand a live socket to the dead instance.
func TestCloseAllClosesLateSocket(t *testing.T) {
	m := newManager(t)
	o := NewOutbound(m, "l", KindStream)
	addr, accepted := holdServer(t)

	closed := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		_, err := o.Dial(context.Background(), false, func(ctx context.Context) (stat.Connection, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, "tcp", addr)
			<-closed
			return SystemDialed(ctx, c, err)
		}, nil, nil)
		result <- err
	}()
	peer := <-accepted
	o.CloseAll()
	close(closed)
	if err := <-result; !errors.Is(err, ErrOutboundClosed) {
		t.Fatalf("late dial = %v, want ErrOutboundClosed", err)
	}
	waitEOF(t, peer)
	for _, name := range classNames {
		if got := value(m, "l", name); got != 0 {
			t.Errorf("%s = %d after our own close, want 0", name, got)
		}
	}
}
