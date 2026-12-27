package tun

import (
	"net"
	"strings"
	"testing"
	"time"
)

// Without an outbound interface (its card was disabled or unplugged) a local
// upstream must still be reachable, and nothing else.
func TestBindOutboundWithoutInterface(t *testing.T) {
	old := updater
	updater = &InterfaceUpdater{}
	defer func() { updater = old }()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	d := net.Dialer{Timeout: 3 * time.Second, Control: bindOutbound}
	c, err := d.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("loopback refused: %v", err)
	}
	c.Close()

	for _, addr := range []string{"192.0.2.1:9", "10.0.0.1:9"} {
		c, err := d.Dial("tcp4", addr)
		if err == nil {
			c.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "iface not found") {
			t.Fatalf("%s: %v, want a refusal before anything is sent", addr, err)
		}
	}
}
