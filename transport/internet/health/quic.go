package health

import (
	"context"
	"sync"
	"time"
)

// QUICStats reads a QUIC connection's cumulative packet counters and smoothed RTT.
type QUICStats func() (sent, lost uint64, srtt time.Duration)

type quicConn struct {
	o          *Outbound
	read       QUICStats
	mu         sync.Mutex
	closed     bool
	sent, lost uint64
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

// sample adds the packet deltas since the last read and one RTT sample. q.mu held.
func (q *quicConn) sample() {
	sent, lost, srtt := q.read()
	addDelta(q.o.quicSent, sent, &q.sent)
	addDelta(q.o.quicLost, lost, &q.lost)
	q.o.rttSample(srtt)
}
