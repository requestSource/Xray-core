package health

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"weak"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Dial runs one dial of the outbound and counts its result. The returned connection is a
// *stat.CounterConnection whose counters forward to up and down (either may be nil) and watch the
// stream for stalls, so code that unwraps CounterConnection (XTLS Vision) keeps working.
// A UDP destination (a datagram flow carried by the proxy) gets no stall watch: no reply is normal there.
func (o *Outbound) Dial(ctx context.Context, udp bool, dial func(context.Context) (stat.Connection, error), up, down stats.Counter) (stat.Connection, error) {
	p := &probe{o: o}
	conn, err := dial(context.WithValue(ctx, probeKey{}, p))
	if err != nil {
		p.fail(err)
		return nil, err
	}
	if p.settled.CompareAndSwap(false, true) {
		o.dialOK.Add(1)
	}
	if udp {
		if up == nil && down == nil {
			return conn, nil
		}
		return &stat.CounterConnection{Connection: conn, ReadCounter: down, WriteCounter: up}, nil
	}
	s := &stream{o: o}
	w := weak.Make(s)
	register(func() { registry.streams[w] = struct{}{} })
	return &stat.CounterConnection{
		Connection:   conn,
		ReadCounter:  &streamCounter{base: down, s: s, down: true},
		WriteCounter: &streamCounter{base: up, s: s},
		OnClose: func() {
			s.once.Do(func() {
				s.check(now())
				unregister(func() { delete(registry.streams, w) })
			})
		},
	}, nil
}

// SystemDialed is called by internet.DialSystem with its result. For a dial of an outbound with
// health counters it counts a failed connect, and wraps a TCP socket to read its TCP info and see
// resets. Anything else is returned as it is.
func SystemDialed(ctx context.Context, conn net.Conn, err error) (net.Conn, error) {
	p := probeFrom(ctx)
	if p == nil {
		return conn, err
	}
	if err != nil {
		p.fail(err)
		return conn, err
	}
	tc, isTCP := conn.(*net.TCPConn)
	if !isTCP && !isSocket(conn) {
		// dialerProxy hands back a pipe to another outbound before anything connected; that outbound's own
		// system dial, on this ctx, marks the socket
		return conn, err
	}
	p.rawUp.Store(true)
	if !isTCP || p.o.kind != KindStream {
		return conn, err
	}
	return newTCPConn(p.o, tc), nil
}

// isSocket tells a system UDP socket that DialSystem returns from a pipe or any other stand-in.
func isSocket(conn net.Conn) bool {
	switch conn.(type) {
	case *net.UDPConn, *xnet.PacketConnWrapper:
		return true
	}
	return false
}

// stream is one connection that Dial returned. state is 0 when no uplink write waits for a
// downlink byte; otherwise the time of the first such write << 1, with bit 0 set once the episode
// was counted as a stall.
type stream struct {
	o     *Outbound
	state atomic.Int64
	once  sync.Once
}

func (s *stream) onWrite() {
	if s.state.Load() == 0 {
		s.state.CompareAndSwap(0, now()<<1)
	}
}

func (s *stream) onRead() {
	if old := s.state.Swap(0); old != 0 && old&1 == 0 && now()-old>>1 >= int64(stallThreshold) {
		s.o.stalls.Add(1)
	}
}

// check counts a stall that is still going on at ts, once per episode.
func (s *stream) check(ts int64) {
	if old := s.state.Load(); old != 0 && old&1 == 0 && ts-old>>1 >= int64(stallThreshold) && s.state.CompareAndSwap(old, old|1) {
		s.o.stalls.Add(1)
	}
}

func (s *stream) poll(ts int64) {
	s.check(ts)
}

// streamCounter is the per-connection counter in CounterConnection: it marks the stream and
// forwards to the handler's traffic counter, if there is one.
type streamCounter struct {
	base stats.Counter
	s    *stream
	down bool
}

func (c *streamCounter) Value() int64 {
	if c.base != nil {
		return c.base.Value()
	}
	return 0
}

func (c *streamCounter) Set(v int64) int64 {
	if c.base != nil {
		return c.base.Set(v)
	}
	return 0
}

func (c *streamCounter) Add(d int64) int64 {
	if d > 0 {
		if c.down {
			c.s.onRead()
		} else {
			c.s.onWrite()
		}
	}
	if c.base != nil {
		return c.base.Add(d)
	}
	return 0
}
