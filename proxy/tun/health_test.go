package tun

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

func TestHealthMalformedAndQueueDrops(t *testing.T) {
	m, _ := stats.NewManager(context.Background(), &stats.Config{})
	malformed, _ := m.GetOrRegisterCounter("malformed")
	drops, _ := m.GetOrRegisterCounter("drops")
	made, err := NewStack(context.Background(), StackOptions{MTU: 1500, Malformed: malformed, UDPQueueDrops: drops}, handler(func(net.Conn, net.Destination) {}))
	if err != nil {
		t.Fatal(err)
	}
	s := made.(*stack)

	s.Input([]byte{0x00})                      // no IP version
	s.Input([]byte{0x45, 0, 0, 20, 0, 0, 0, 0}) // IPv4 header cut short
	if got := malformed.Value(); got != 2 {
		t.Errorf("malformed = %d, want 2", got)
	}

	// a full-cone flow whose reader never reads: packets above the queue limit are dropped
	src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 5000)
	dst := net.UDPDestination(net.ParseAddress("1.1.1.1"), 53)
	for i := 0; i < udpQueueLimit+3; i++ {
		s.udp.HandlePacket(src, dst, buf.New())
	}
	if got := drops.Value(); got != 3 {
		t.Errorf("udp_queue_drops = %d, want 3", got)
	}
}

func TestHealthTunOffCountsNothing(t *testing.T) {
	made, _ := NewStack(context.Background(), StackOptions{MTU: 1500}, handler(func(net.Conn, net.Destination) {}))
	s := made.(*stack)
	if s.malformed != nil || s.udp.queueDrops != nil {
		t.Fatal("stack without health counters has counters")
	}
	s.Input([]byte{0x00})
}
