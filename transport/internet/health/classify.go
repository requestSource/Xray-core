package health

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
)

// classify maps a dial error to its dial_fail_* class. ok is false for a dial that was cancelled
// (the request went away), which is neither a success nor a failure. rawUp tells that the system
// socket had connected, so a failure that is not a reset or timeout came from TLS/REALITY/QUIC.
func classify(err error, rawUp bool) (class int, ok bool) {
	switch {
	case errors.Is(err, context.Canceled):
		return 0, false
	case errnoIn(err, refusedErrnos):
		return classRefused, true
	case isReset(err):
		return classReset, true
	case isTimeout(err):
		return classTimeout, true
	case rawUp:
		return classTLS, true
	}
	return classOther, true
}

func isReset(err error) bool {
	return errnoIn(err, resetErrnos)
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) || errnoIn(err, timeoutErrnos) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func errnoIn(err error, set []syscall.Errno) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	for _, e := range set {
		if errno == e {
			return true
		}
	}
	return false
}
