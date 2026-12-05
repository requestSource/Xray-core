package health

import (
	"context"
	"sync"
	"time"
)

// QUICSample is one read of a QUIC connection: its cumulative packets sent and lost, what it
// received (bytes and packets, the underlay receive of netloss step 10 B) and its smoothed RTT.
type QUICSample struct {
	Sent, Lost, RxBytes, RxPkts uint64
	SRTT                        time.Duration
}

// QUICStats reads a QUIC connection.
type QUICStats func() QUICSample

type quicConn struct {
	o                           *Outbound
	read                        QUICStats
	mu                          sync.Mutex
	closed                      bool
	sent, lost, rxBytes, rxPkts uint64
}

// TrackQUIC follows a QUIC connection that the dial in ctx opened, every poll interval and once
// when connCtx (the connection's context) is done.
func TrackQUIC(ctx, connCtx context.Context, read QUICStats) {
	if !active.Load() {
		return
	}
	p := probeFrom(ctx)
	if p == nil || p.o.kind != KindQUIC {
		return
	}
	q := &quicConn{o: p.o, read: read}
	register(func() { registry.quics[q] = struct{}{} })
	context.AfterFunc(connCtx, func() {
		q.mu.Lock()
		q.sample()
		q.closed = true
		q.mu.Unlock()
		unregister(func() { delete(registry.quics, q) })
	})
}

func (q *quicConn) poll() {
	q.mu.Lock()
	if !q.closed {
		q.sample()
	}
	q.mu.Unlock()
}

// pollRx adds only the underlay receive since the last read.
func (q *quicConn) pollRx() {
	q.mu.Lock()
	if !q.closed {
		s := q.read()
		addDelta(q.o.rxBytes, s.RxBytes, &q.rxBytes)
		addDelta(q.o.rxPkts, s.RxPkts, &q.rxPkts)
	}
	q.mu.Unlock()
}

// sample adds the packet deltas since the last read and one RTT sample. q.mu held.
func (q *quicConn) sample() {
	s := q.read()
	addDelta(q.o.quicSent, s.Sent, &q.sent)
	addDelta(q.o.quicLost, s.Lost, &q.lost)
	addDelta(q.o.rxBytes, s.RxBytes, &q.rxBytes)
	addDelta(q.o.rxPkts, s.RxPkts, &q.rxPkts)
	q.o.rttSample(s.SRTT)
}
