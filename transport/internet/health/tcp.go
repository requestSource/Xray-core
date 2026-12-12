package health

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"weak"
)

// tcpConn is an outbound's system TCP socket. It embeds net.Conn, not *net.TCPConn, so reads go
// through Read (no readv, no splice on Linux while the flag is on) and resets after data are seen.
type tcpConn struct {
	net.Conn
	tc      *net.TCPConn
	o       *Outbound
	readAny atomic.Bool
	rstDone atomic.Bool
	opened  int64
	once    sync.Once

	mu     sync.Mutex
	closed bool
	last   tcpTotals
}

// tcpTotals are the cumulative values of one socket's TCP info that are summed as deltas.
type tcpTotals struct {
	bytesOut, bytesRetrans, timeouts uint64
}

func newTCPConn(o *Outbound, tc *net.TCPConn) net.Conn {
	o.enableTCP()
	c := &tcpConn{Conn: tc, tc: tc, o: o, opened: now()}
	if tcpInfoSupported {
		w := weak.Make(c)
		register(func() { registry.socks[w] = struct{}{} })
	}
	return c
}

// UnwrapTCP returns the system socket under a wrapper of this package, or conn itself.
func UnwrapTCP(conn net.Conn) net.Conn {
	if c, ok := conn.(*tcpConn); ok {
		return c.tc
	}
	return conn
}

func (c *tcpConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && !c.readAny.Load() {
		c.readAny.Store(true)
	}
	if err != nil {
		c.checkReset(err)
	}
	return n, err
}

func (c *tcpConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil {
		c.checkReset(err)
	}
	return n, err
}

// WriteTo keeps io.Copy from a wrapped socket on Read.
func (c *tcpConn) WriteTo(w io.Writer) (int64, error) {
	return io.Copy(w, struct{ io.Reader }{c})
}

func (c *tcpConn) CloseWrite() error {
	return c.tc.CloseWrite()
}

func (c *tcpConn) CloseRead() error {
	return c.tc.CloseRead()
}

func (c *tcpConn) checkReset(err error) {
	if c.readAny.Load() && isReset(err) && c.rstDone.CompareAndSwap(false, true) {
		c.o.rst.Add(1)
	}
}

func (c *tcpConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.sample()
		c.closed = true
		c.mu.Unlock()
		c.o.untrack(c)
		if tcpInfoSupported {
			w := weak.Make(c)
			unregister(func() { delete(registry.socks, w) })
		}
	})
	return c.Conn.Close()
}

// poll reads a socket that has been open for a poll interval.
func (c *tcpConn) poll(ts int64) {
	if ts-c.opened < int64(pollInterval) {
		return
	}
	c.mu.Lock()
	if !c.closed {
		c.sample()
	}
	c.mu.Unlock()
}

// sample adds what the socket's TCP info grew by since the last read, and one RTT sample. c.mu held.
func (c *tcpConn) sample() {
	info, rtt, ok := readTCPInfo(c.tc)
	if !ok {
		return
	}
	addDelta(c.o.tcpOut, info.bytesOut, &c.last.bytesOut)
	addDelta(c.o.tcpRetrans, info.bytesRetrans, &c.last.bytesRetrans)
	addDelta(c.o.tcpTimeouts, info.timeouts, &c.last.timeouts)
	c.o.rttSample(rtt)
}

func addDelta(counter interface{ Add(int64) int64 }, value uint64, last *uint64) {
	if counter != nil && value > *last {
		counter.Add(int64(value - *last))
		*last = value
	}
}
