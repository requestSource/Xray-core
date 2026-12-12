package health

import (
	"errors"
	"runtime"
	"sync"
	"weak"
)

// ErrOutboundClosed is the error of a dial of an outbound whose handler was closed.
var ErrOutboundClosed = errors.New("health: outbound closed")

// sockets are the system TCP sockets an outbound's dials opened and have not closed yet. Closing
// the handler closes them: sessions run on contexts that the instance's Close does not cancel
// (dialerProxy, XHTTP), so without this they keep their sockets until an idle timeout.
// The set is weak: a socket its dialer dropped without Close (a failed TLS or REALITY handshake)
// is still freed, and closed, by the GC as before; its entry goes with it.
type sockets struct {
	mu     sync.Mutex
	closed bool
	conns  map[weak.Pointer[tcpConn]]struct{}
}

// track adds c, or reports false once the outbound is closed.
func (o *Outbound) track(c *tcpConn) bool {
	s := &o.socks
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.conns == nil {
		s.conns = make(map[weak.Pointer[tcpConn]]struct{})
	}
	w := weak.Make(c)
	s.conns[w] = struct{}{}
	runtime.AddCleanup(c, o.untrackWeak, w)
	return true
}

func (o *Outbound) untrack(c *tcpConn) {
	o.untrackWeak(weak.Make(c))
}

func (o *Outbound) untrackWeak(w weak.Pointer[tcpConn]) {
	s := &o.socks
	s.mu.Lock()
	delete(s.conns, w)
	s.mu.Unlock()
}

func (o *Outbound) isClosed() bool {
	s := &o.socks
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// CloseAll closes the outbound's open sockets, and every socket its dials still in flight return
// later; a new dial fails with ErrOutboundClosed. The outbound's handler calls it from Close.
// Safe on a nil Outbound and more than once.
func (o *Outbound) CloseAll() {
	if o == nil {
		return
	}
	s := &o.socks
	s.mu.Lock()
	s.closed = true
	conns := s.conns
	s.conns = nil
	s.mu.Unlock()
	for w := range conns {
		if c := w.Value(); c != nil {
			c.Close()
		}
	}
}
