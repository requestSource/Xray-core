package wireguard

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"golang.org/x/crypto/curve25519"

	"github.com/xtls/xray-core/transport/internet"
)

// cardSocket stops sending and receiving when its card is gone, without
// closing, as a socket bound to a disabled card does.
type cardSocket struct {
	net.PacketConn
	gone *atomic.Bool
}

func (s cardSocket) WriteTo(p []byte, a net.Addr) (int, error) {
	if s.gone.Load() {
		return 0, errors.New("network is unreachable")
	}
	return s.PacketConn.WriteTo(p, a)
}

func (s cardSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, a, err := s.PacketConn.ReadFrom(p)
		if err != nil || !s.gone.Load() {
			return n, a, err
		}
	}
}

// A connection through the tunnel goes on when the card its UDP socket is bound
// to goes away and another one takes over.
func TestTunnelMovesToOtherInterface(t *testing.T) {
	key := func(b byte) (private, public string) {
		k := make([]byte, 32)
		k[0], k[31] = b<<3, 64
		p, err := curve25519.X25519(k, curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(k), hex.EncodeToString(p)
	}
	clientKey, clientPub := key(1)
	serverKey, serverPub := key(2)
	quiet := device.NewLogger(device.LogLevelSilent, "")
	loopback := func() net.PacketConn {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	serverSocket := loopback()
	serverTun, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1420, testServer{})
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(serverTun, &bind{ctx: context.Background(),
		listenFunc: func(context.Context) (net.PacketConn, error) { return serverSocket, nil }}, quiet)
	defer server.Close()
	if err := server.IpcSet("private_key=" + serverKey + "\npublic_key=" + clientPub + "\nallowed_ip=10.9.0.2/32\n"); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	clientTun, clientNet, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.2")}, nil, 1420, nil)
	if err != nil {
		t.Fatal(err)
	}
	blocked := newblockup(clientTun)
	var opened atomic.Int32
	var refuse atomic.Bool
	refused := make(chan struct{}, 10)
	first := new(atomic.Bool)
	b := &bind{listenFunc: func(ctx context.Context) (net.PacketConn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if refuse.Load() {
			refused <- struct{}{}
			return nil, errors.New("the new card has no address yet")
		}
		gone := new(atomic.Bool)
		if opened.Add(1) == 1 {
			gone = first
		}
		return cardSocket{loopback(), gone}, nil
	}}
	h := &Handler{canup: blocked.canup, tnet: clientNet, bind: b, dev: device.NewDevice(blocked, b, quiet),
		ipc: "private_key=" + clientKey + "\npublic_key=" + serverPub + "\nendpoint=" + serverSocket.LocalAddr().String() + "\nallowed_ip=0.0.0.0/0\n"}
	h.followInterface()
	defer h.Close()

	// The connection that brought the tunnel up is long over when the card goes.
	ctx, cancel := context.WithCancel(context.Background())
	if err := h.up(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()

	conn, err := clientNet.Dial("tcp", "10.9.0.1:7")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The stack's connections know no deadline.
	echo := func(word string) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			if _, err := conn.Write([]byte(word)); err != nil {
				done <- err
				return
			}
			got := make([]byte, len(word))
			_, err := io.ReadFull(conn, got)
			if err == nil && string(got) != word {
				err = errors.New("got " + string(got))
			}
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s: %v", word, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: nothing came back", word)
		}
	}
	echo("before the card goes")
	first.Store(true)
	internet.InterfaceChanged()
	echo("after the card went")
	if n := opened.Load(); n != 2 {
		t.Fatalf("%d sockets opened, want 2", n)
	}

	// The card is there, but no socket can be opened on it yet. The next
	// connection opens it, and the ones in the tunnel go on too.
	refuse.Store(true)
	internet.InterfaceChanged()
	select {
	case <-refused:
	case <-time.After(5 * time.Second):
		t.Fatal("no socket was asked for")
	}
	if err := h.up(context.Background()); err == nil {
		t.Fatal("up without a socket")
	}
	refuse.Store(false)
	if err := h.up(context.Background()); err != nil {
		t.Fatal(err)
	}
	echo("open connection after a failed change")
	open := conn
	if conn, err = clientNet.Dial("tcp", "10.9.0.1:7"); err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	echo("new connection after a failed change")

	h.Close()
	internet.InterfaceChanged() // nobody there any more
	time.Sleep(50 * time.Millisecond)
	if n := opened.Load(); n != 3 {
		t.Fatalf("a closed outbound opened a socket")
	}
}
