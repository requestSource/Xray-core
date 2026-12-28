//go:build windows

package tun

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
)

// cards stands in for the PC: its interfaces and default routes.
type cards struct {
	list   []net.Interface
	routes []defaultRoute
}

func (c *cards) set(index int, name string, up bool) {
	flags := net.Flags(0)
	if up {
		flags = net.FlagUp
	}
	for i := range c.list {
		if c.list[i].Index == index {
			c.list[i].Flags = flags
			return
		}
	}
	c.list = append(c.list, net.Interface{Index: index, Name: name, Flags: flags})
}

func (c *cards) remove(index int) {
	for i := range c.list {
		if c.list[i].Index == index {
			c.list = append(c.list[:i], c.list[i+1:]...)
			return
		}
	}
}

func (c *cards) find(match func(net.Interface) bool) (*net.Interface, error) {
	for _, i := range c.list {
		if match(i) {
			return &i, nil
		}
	}
	return nil, errors.New("no such network interface")
}

const testTun = 29

// pc has two cards and the TUN, and an updater told to use "Ethernet".
func pc(t *testing.T) (*cards, *InterfaceUpdater) {
	t.Helper()
	c := &cards{}
	c.set(13, "Ethernet", true)
	c.set(19, "Ethernet 2", true)
	c.set(testTun, "tun", true)
	tun := defaultRoute{index: testTun, onLink: true, up: true, tunnel: true}
	c.routes = []defaultRoute{tun, {index: 13, metric: 276, up: true}, {index: 19, metric: 336, up: true}}

	name, index, routes := interfaceByName, interfaceByIndex, listDefaultRoutes
	t.Cleanup(func() { interfaceByName, interfaceByIndex, listDefaultRoutes = name, index, routes })
	interfaceByName = func(n string) (*net.Interface, error) {
		return c.find(func(i net.Interface) bool { return i.Name == n })
	}
	interfaceByIndex = func(n int) (*net.Interface, error) {
		return c.find(func(i net.Interface) bool { return i.Index == n })
	}
	listDefaultRoutes = func() ([]defaultRoute, error) { return c.routes, nil }
	return c, &InterfaceUpdater{tunIndex: testTun, fixedName: "Ethernet"}
}

func wantCard(t *testing.T, when string, u *InterfaceUpdater, want int) {
	t.Helper()
	u.Update()
	got := 0
	if i := u.Get(); i != nil {
		got = i.Index
	}
	if got != want {
		t.Fatalf("%s: interface %d, want %d", when, got, want)
	}
}

func TestNamedCardGoneAndBack(t *testing.T) {
	c, u := pc(t)
	all := c.routes
	wantCard(t, "both cards", u, 13)

	c.remove(13)
	c.routes = []defaultRoute{all[0], all[2]}
	wantCard(t, "named card missing", u, 19)

	c.set(13, "Ethernet", false)
	wantCard(t, "named card there, still down", u, 19)

	c.set(13, "Ethernet", true)
	c.routes = all
	wantCard(t, "named card back", u, 13)
}

// Sockets that live on hear of every change of the card, and of nothing else.
func TestCardChangeIsTold(t *testing.T) {
	c, u := pc(t)
	told := make(chan struct{}, 10)
	stop := internet.OnInterfaceChange(func() { told <- struct{}{} })
	defer stop()
	want := func(when string, n int) {
		t.Helper()
		for range n {
			select {
			case <-told:
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: not told", when)
			}
		}
		select {
		case <-told:
			t.Fatalf("%s: told without a change", when)
		case <-time.After(20 * time.Millisecond):
		}
	}
	all := c.routes
	wantCard(t, "first", u, 13)
	want("first", 0)
	wantCard(t, "nothing new", u, 13)
	want("nothing new", 0)

	c.remove(13)
	c.routes = []defaultRoute{all[0], all[2]}
	wantCard(t, "card gone", u, 19)
	want("card gone", 1)

	c.remove(19)
	c.routes = all[:1]
	wantCard(t, "no card", u, 0)
	want("no card", 0)
	c.set(19, "Ethernet 2", true)
	c.routes = []defaultRoute{all[0], all[2]}
	wantCard(t, "the same card back", u, 19)
	want("the same card back", 1)
}

func TestNamedCardDown(t *testing.T) {
	c, u := pc(t)
	c.set(13, "Ethernet", false) // cable out; Windows may still list its route
	c.routes[1].up = false
	wantCard(t, "cable out", u, 19)
}

// The name wins while its card is up, whatever the metrics say.
func TestNamedCardUpKeepsIt(t *testing.T) {
	c, u := pc(t)
	c.routes[2].metric = 1
	wantCard(t, "other card with a better route", u, 13)
}

func TestOnlyTunnelsLeft(t *testing.T) {
	c, u := pc(t)
	wantCard(t, "before", u, 13)
	c.remove(13)
	c.remove(19)
	c.set(40, "other VPN", true)
	c.routes = []defaultRoute{
		c.routes[0],
		{index: testTun, metric: 1, up: true}, // ours, even if it looked like a card
		{index: 40, metric: 1, up: true, tunnel: true},
		{index: 40, metric: 2, up: true, onLink: true},
	}
	wantCard(t, "only tunnels", u, 0)

	old := updater
	updater = u
	defer func() { updater = old }()
	if err := bindOutbound("tcp4", "192.0.2.1:443", nil); err == nil {
		t.Fatal("a connection past the TUN was allowed with only tunnels left")
	}
	if err := bindOutbound("tcp4", "127.0.0.1:10809", nil); err != nil {
		t.Fatalf("loopback refused: %v", err)
	}
}

func TestBestDefaultRoute(t *testing.T) {
	three := []defaultRoute{
		{index: 1, metric: 50, up: true}, {index: 2, metric: 20, up: true}, {index: 3, metric: 10},
	}
	if got := bestDefaultRoute(three, testTun); got != 2 {
		t.Fatalf("got %d, want 2: lowest metric among those that are up", got)
	}
	if got := bestDefaultRoute(nil, testTun); got != 0 {
		t.Fatalf("no route: got %d", got)
	}
}

func TestIsTunnel(t *testing.T) {
	for _, c := range []struct {
		ifType uint32
		names  string
		want   bool
	}{
		{windows.IF_TYPE_ETHERNET_CSMACD, "Ethernet Realtek PCIe GbE", false},
		{windows.IF_TYPE_IEEE80211, "Wi-Fi Intel(R) AX210", false},
		{windows.IF_TYPE_ETHERNET_CSMACD, "Ethernet 3 TAP-Windows Adapter V9", true},
		{windows.IF_TYPE_TUNNEL, "Teredo", true},
		{53, "NoNameVPN-WG Wintun Userspace Tunnel", true},
		{53, "office WireGuard Tunnel", true},
	} {
		if got := isTunnel(c.ifType, c.names); got != c.want {
			t.Errorf("%d %q: %v, want %v", c.ifType, c.names, got, c.want)
		}
	}
}

// The real table can be read, and never offers a tunnel.
func TestSystemDefaultRoutes(t *testing.T) {
	routes, err := systemDefaultRoutes()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%+v -> %d", routes, bestDefaultRoute(routes, 0))
}
