//go:build !windows && !linux

package health

import (
	"net"
	"time"
)

// tcpInfoSupported is false: tcp_* and the TCP RTT counters are not registered on this OS.
const tcpInfoSupported = false

const tcpTimeoutsSupported = false

func tcpBytesSupported() bool { return false }

func readTCPInfo(*net.TCPConn) (tcpTotals, time.Duration, bool) {
	return tcpTotals{}, 0, false
}
