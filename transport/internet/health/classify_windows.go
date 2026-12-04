package health

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// Winsock reports its own codes; syscall.ECONNREFUSED and friends do not match them on Windows.
var (
	// ConnectEx and overlapped reads may report the Win32 codes instead of the WSA ones
	refusedErrnos = []syscall.Errno{windows.WSAECONNREFUSED, windows.ERROR_CONNECTION_REFUSED}
	resetErrnos   = []syscall.Errno{windows.WSAECONNRESET, windows.WSAECONNABORTED, windows.WSAENETRESET,
		windows.ERROR_NETNAME_DELETED, windows.ERROR_CONNECTION_ABORTED}
	timeoutErrnos = []syscall.Errno{windows.WSAETIMEDOUT}
)
