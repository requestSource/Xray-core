package health

import (
	"errors"
	"sync"
)

// ErrOutboundClosed is the error of a dial of an outbound whose handler was closed.
var ErrOutboundClosed = errors.New("health: outbound closed")

// sockets are the system TCP sockets an outbound's dials opened and have not closed yet. Closing
// the handler closes them: sessions run on contexts that the instance's Close does not cancel
// (dialerProxy, XHTTP), so without this they keep their sockets until an idle timeout.
type sockets struct {
	mu     sync.Mutex
	closed bool
	conns  map[*tcpConn]struct{}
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
		s.conns = make(map[*tcpConn]struct{})
	}
	s.conns[c] = struct{}{}
	return true
}

func (o *Outbound) untrack(c *tcpConn) {
	s := &o.socks
	s.mu.Lock()
	delete(s.conns, c)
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
	for c := range conns {
		c.Close()
	}
}
