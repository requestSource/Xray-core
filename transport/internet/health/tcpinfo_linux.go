package health

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// tcpInfoSupported is true: TCP_INFO gives the bytes sent (retransmits included, as on Windows),
// the bytes retransmitted and the smoothed RTT (Linux 4.19+, every Android 10+ kernel).
const tcpInfoSupported = true

// tcpTimeoutsSupported is false: a per-socket RTO count is tcpi_total_rto, Linux 6.7+, and an older
// kernel leaves it 0, which would read as a measured zero. tcp_timeouts is not registered here.
const tcpTimeoutsSupported = false

// readTCPInfo reads TCP_INFO of the socket. It fails once the socket is closed.
func readTCPInfo(tc *net.TCPConn) (tcpTotals, time.Duration, bool) {
	rc, err := tc.SyscallConn()
	if err != nil {
		return tcpTotals{}, 0, false
	}
	var info *unix.TCPInfo
	var soErr error
	if err := rc.Control(func(fd uintptr) {
		info, soErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil || soErr != nil {
		return tcpTotals{}, 0, false
	}
	return tcpTotals{bytesOut: info.Bytes_sent, bytesRetrans: info.Bytes_retrans},
		time.Duration(info.Rtt) * time.Microsecond, true
}
