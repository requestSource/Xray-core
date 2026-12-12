package health

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Dial runs one dial of the outbound and counts its result. The returned connection is a
// *stat.CounterConnection whose counters forward to up and down (either may be nil) and watch the
// stream for stalls, so code that unwraps CounterConnection (XTLS Vision) keeps working.
// A UDP destination (a datagram flow carried by the proxy) gets no stall watch, since no reply is
// normal there; it is watched for downlink gaps instead (udp.go).
func (o *Outbound) Dial(ctx context.Context, udp bool, dial func(context.Context) (stat.Connection, error), up, down stats.Counter) (stat.Connection, error) {
	if o.isClosed() {
		return nil, ErrOutboundClosed
	}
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
		f := newUDPFlow(o)
		w := weak.Make(f)
		var once sync.Once
		return &stat.CounterConnection{
			Connection:   conn,
			ReadCounter:  &udpCounter{base: down, f: f, down: true},
			WriteCounter: &udpCounter{base: up, f: f},
			OnClose: func() {
				once.Do(func() {
					f.closed.Store(true)
					f.endGap(now())
					unregister(func() { delete(registry.udps, w) })
				})
			},
		}, nil
	}
	s := &stream{o: o}
	w := weak.Make(s)
	register(func() { registry.streams[w] = struct{}{} })
	return &stat.CounterConnection{
		Connection:   conn,
		ReadCounter:  &streamCounter{base: down, s: s, down: true},
		WriteCounter: &streamCounter{base: up, s: s},
		OnReadError:  s.onReadError,
		OnClose: func() {
			s.closing()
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
	if p.o.isClosed() {
		conn.Close()
		return nil, ErrOutboundClosed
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
	c := newTCPConn(p.o, tc).(*tcpConn)
	if !p.o.track(c) { // CloseAll ran since the check above
		c.Close()
		return nil, ErrOutboundClosed
	}
	return c, nil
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
	o         *Outbound
	state     atomic.Int64
	once      sync.Once
	lastWrite atomic.Int64
	mu        sync.Mutex // guards down
	down      downlink
}

// downlink is what stalls_down needs: the time of the newest downlink byte, the bytes of the
// 250 ms slots up to it, and whether we are closing the stream ourselves.
type downlink struct {
	last    int64
	slot    [8]int64
	bytes   [8]int64
	closing bool
}

const downSlot = int64(250 * time.Millisecond)

func (d *downlink) add(ts, n int64) {
	k := ts / downSlot
	i := k % int64(len(d.slot))
	if d.slot[i] != k {
		d.slot[i], d.bytes[i] = k, 0
	}
	d.bytes[i] += n
	d.last = ts
}

// before is the downlink of the 2 s up to and including the slot of t.
func (d *downlink) before(t int64) (sum int64) {
	k := t / downSlot
	for i, slot := range d.slot {
		if slot <= k && slot > k-int64(len(d.slot)) {
			sum += d.bytes[i]
		}
	}
	return sum
}

func (s *stream) onWrite() {
	ts := now()
	s.lastWrite.Store(ts)
	if s.state.Load() == 0 {
		s.state.CompareAndSwap(0, ts<<1)
	}
}

func (s *stream) onRead(n int64) {
	ts := now()
	if old := s.state.Swap(0); old != 0 && old&1 == 0 && ts-old>>1 >= int64(stallThreshold) {
		s.o.stalls.Add(1)
	}
	s.mu.Lock()
	s.gapEnded(ts)
	s.down.add(ts, n)
	s.mu.Unlock()
}

// gapEnded counts stalls_down when the downlink resumes, or fails from the server side, after a
// gap of stallThreshold with no uplink write in it, following a busy downlink. s.mu is held.
func (s *stream) gapEnded(ts int64) {
	d := &s.down
	if d.last != 0 && !d.closing && ts-d.last >= int64(stallThreshold) && s.lastWrite.Load() <= d.last && d.before(d.last) >= stallDownMin {
		s.o.stallsDn.Add(1)
	}
}

// onReadError ends a downlink gap with an error: a clean EOF and our own close are not stalls
// (net.ErrClosed covers a close of the socket that ran before OnClose marked the stream closing).
func (s *stream) onReadError(err error) {
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return
	}
	s.mu.Lock()
	s.gapEnded(now())
	s.down.last = 0
	s.mu.Unlock()
}

func (s *stream) closing() {
	s.mu.Lock()
	s.down.closing = true
	s.mu.Unlock()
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
			c.s.onRead(d)
		} else {
			c.s.onWrite()
		}
	}
	if c.base != nil {
		return c.base.Add(d)
	}
	return 0
}

// SpliceSource is the reader the splice copy of a stream should read from (proxy.CopyRawConnIfExist).
// That copy reports its bytes to the read counter once, when it returns: a stream watched here would
// see an uplink write during a long download and no downlink byte for its whole length, a false
// stall (Linux and Android, where Vision splices). When c is the read counter of a watched stream,
// the returned reader adds each read to c as it happens, and passes a read error on as Read would;
// counted is then true and the caller must not add the copy's total to c again. Otherwise it
// returns r and false. The wrapped socket under a watched stream never splices anyway (tcpConn
// hides *net.TCPConn), so the copy keeps its cost.
func SpliceSource(r io.Reader, c stats.Counter) (src io.Reader, counted bool) {
	sc, ok := c.(*streamCounter)
	if !ok || !sc.down {
		return r, false
	}
	return &spliceReader{r: r, c: sc}, true
}

type spliceReader struct {
	r io.Reader
	c *streamCounter
}

func (s *spliceReader) Read(b []byte) (int, error) {
	n, err := s.r.Read(b)
	if n > 0 {
		s.c.Add(int64(n))
	}
	if err != nil {
		s.c.s.onReadError(err)
	}
	return n, err
}
