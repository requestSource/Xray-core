package health

import (
	"net"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const tcpInfoSupported = true

// tcpTimeoutsSupported: TimeoutEpisodes is in TCP_INFO_v0.
const tcpTimeoutsSupported = true

// tcpBytesSupported: BytesOut and BytesRetrans are in TCP_INFO_v0.
func tcpBytesSupported() bool { return true }

// sioTCPInfo is SIO_TCP_INFO, _WSAIORW(IOC_VENDOR, 39).
const sioTCPInfo = 0xD8000027

// tcpInfoV0 is TCP_INFO_v0 (mstcpip.h).
type tcpInfoV0 struct {
	State             int32
	Mss               uint32
	ConnectionTimeMs  uint64
	TimestampsEnabled uint8
	RttUs             uint32
	MinRttUs          uint32
	BytesInFlight     uint32
	Cwnd              uint32
	SndWnd            uint32
	RcvWnd            uint32
	RcvBuf            uint32
	BytesOut          uint64
	BytesIn           uint64
	BytesReordered    uint32
	BytesRetrans      uint32
	FastRetrans       uint32
	DupAcksIn         uint32
	TimeoutEpisodes   uint32
	SynRetrans        uint8
}

// readTCPInfo reads SIO_TCP_INFO v0 of the socket. It fails once the socket is closed.
func readTCPInfo(tc *net.TCPConn) (tcpTotals, time.Duration, bool) {
	rc, err := tc.SyscallConn()
	if err != nil {
		return tcpTotals{}, 0, false
	}
	var info tcpInfoV0
	var ioErr error
	if err := rc.Control(func(fd uintptr) {
		var version uint32 // v0
		var ret uint32
		ioErr = windows.WSAIoctl(windows.Handle(fd), sioTCPInfo, (*byte)(unsafe.Pointer(&version)), uint32(unsafe.Sizeof(version)),
			(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), &ret, nil, 0)
	}); err != nil || ioErr != nil {
		return tcpTotals{}, 0, false
	}
	return tcpTotals{bytesOut: info.BytesOut, bytesRetrans: uint64(info.BytesRetrans), timeouts: uint64(info.TimeoutEpisodes)},
		time.Duration(info.RttUs) * time.Microsecond, true
}
