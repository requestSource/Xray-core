//go:build !windows

package health

import "syscall"

var (
	refusedErrnos = []syscall.Errno{syscall.ECONNREFUSED}
	resetErrnos   = []syscall.Errno{syscall.ECONNRESET, syscall.ECONNABORTED, syscall.EPIPE}
	timeoutErrnos = []syscall.Errno{syscall.ETIMEDOUT}
)
