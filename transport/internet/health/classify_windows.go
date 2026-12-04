package health

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// Winsock reports its own codes; syscall.ECONNREFUSED and friends do not match them on Windows.
var (
	refusedErrnos = []syscall.Errno{windows.WSAECONNREFUSED}
	resetErrnos   = []syscall.Errno{windows.WSAECONNRESET, windows.WSAECONNABORTED, windows.WSAENETRESET}
	timeoutErrnos = []syscall.Errno{windows.WSAETIMEDOUT}
)
