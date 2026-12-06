package health

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// tcpInfoSupported is true: TCP_INFO gives the smoothed RTT on every kernel, and the bytes sent
// (retransmits included, as on Windows) and retransmitted from Linux 4.19 (tcpBytesSupported).
const tcpInfoSupported = true

var tcpBytesOnce = sync.OnceValue(func() bool {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return false
	}
	return kernelAtLeast(unix.ByteSliceToString(u.Release[:]), 4, 19)
})

// tcpBytesSupported: tcpi_bytes_sent and tcpi_bytes_retrans came in Linux 4.19. An older kernel
// (Android 7-11 phones run 3.18-4.14) copies a shorter TCP_INFO and leaves them 0, which would read
// as a measured zero, so tcp_bytes_out and tcp_bytes_retrans are not registered there.
func tcpBytesSupported() bool { return tcpBytesOnce() }

// kernelAtLeast parses a uname release such as "5.15.123-android13-4-g1234" or "4.14.190-perf+".
func kernelAtLeast(release string, major, minor int) bool {
	f := strings.FieldsFunc(release, func(r rune) bool { return r < '0' || r > '9' })
	if len(f) < 2 {
		return false
	}
	ma, err1 := strconv.Atoi(f[0])
	mi, err2 := strconv.Atoi(f[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return ma > major || ma == major && mi >= minor
}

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
