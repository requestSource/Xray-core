//go:build windows

package tun

import (
	"net"
	"strings"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// defaultRoute is an IPv4 default route with what matters about its interface.
type defaultRoute struct {
	index  int
	metric uint64 // route plus interface
	onLink bool   // no gateway, as on a tunnel
	up     bool
	tunnel bool
}

// Seams for tests.
var (
	interfaceByName   = net.InterfaceByName
	interfaceByIndex  = net.InterfaceByIndex
	listDefaultRoutes = systemDefaultRoutes
)

// namedInterface returns the interface called name. While that one is missing
// or down, it returns the one that carries the default route instead: a
// disabled or unplugged card must not take the TUN with it. Connections keep
// the interface they were opened on, so coming back to name cuts none.
func namedInterface(tunIndex int, name string) (*net.Interface, error) {
	named, err := interfaceByName(name)
	if err == nil && named.Flags&net.FlagUp != 0 {
		return named, nil
	}
	if routes, routesErr := listDefaultRoutes(); routesErr == nil {
		if index := bestDefaultRoute(routes, tunIndex); index != 0 {
			if other, otherErr := interfaceByIndex(index); otherErr == nil {
				return other, nil
			}
		}
	}
	return named, err
}

// bestDefaultRoute returns the interface index of the usable route with the
// lowest metric, 0 if there is none. The TUN itself and other tunnels are not
// usable: Xray's own connections would end up in them.
func bestDefaultRoute(routes []defaultRoute, tunIndex int) int {
	best := -1
	for i, r := range routes {
		if r.index == tunIndex || r.onLink || r.tunnel || !r.up {
			continue
		}
		if best < 0 || r.metric < routes[best].metric {
			best = i
		}
	}
	if best < 0 {
		return 0
	}
	return routes[best].index
}

func systemDefaultRoutes() ([]defaultRoute, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil, err
	}
	var routes []defaultRoute
	for i := range rows {
		if rows[i].DestinationPrefix.PrefixLength != 0 {
			continue
		}
		// An interface that cannot be looked at is not known to be safe.
		row, err := rows[i].InterfaceLUID.Interface()
		if err != nil {
			continue
		}
		ipif, err := rows[i].InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil {
			continue
		}
		routes = append(routes, defaultRoute{
			index:  int(rows[i].InterfaceIndex),
			metric: uint64(rows[i].Metric) + uint64(ipif.Metric),
			onLink: rows[i].NextHop.Addr().IsUnspecified(),
			up:     row.OperStatus == winipcfg.IfOperStatusUp,
			tunnel: isTunnel(uint32(row.Type), row.Alias()+" "+row.Description()),
		})
	}
	return routes, nil
}

// isTunnel goes by the interface type, and by name for the drivers that call
// themselves Ethernet or have a type of their own.
func isTunnel(ifType uint32, names string) bool {
	switch ifType {
	case windows.IF_TYPE_TUNNEL, windows.IF_TYPE_SOFTWARE_LOOPBACK:
		return true
	}
	names = strings.ToLower(names)
	for _, driver := range []string{"wintun", "wireguard", "tap-", "openvpn", "xray"} {
		if strings.Contains(names, driver) {
			return true
		}
	}
	return false
}
