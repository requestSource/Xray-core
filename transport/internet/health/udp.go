package health

import (
	"sync/atomic"
	"time"
	"weak"

	"github.com/xtls/xray-core/features/stats"
)

// udpGapThreshold is how long a datagram flow may go without a downlink packet, while its uplink
// keeps sending, before the silence counts as a gap.
var udpGapThreshold = 3 * time.Second

// udpFlow is one datagram flow that Dial returned (a UDP target carried by the proxy). Every field
// is an atomic: its hooks run on each packet.
//
// A gap needs a downlink before it (lastDown), and an uplink that kept sending through the silence:
// runFrom is the first uplink packet of the current run, a run ending when the uplink pauses for
// udpGapThreshold. The silence starts at the later of the two, so a flow idle both ways that sends
// one request and gets its reply is no gap, however long it was idle.
type udpFlow struct {
	o        *Outbound
	lastDown atomic.Int64
	lastUp   atomic.Int64
	runFrom  atomic.Int64 // 0: no uplink since the newest downlink
	gapFrom  atomic.Int64 // 0: no gap open; else the time the gap is counted in udp_gap_ms up to
	closed   atomic.Bool
}

func newUDPFlow(o *Outbound) *udpFlow {
	f := &udpFlow{o: o}
	w := weak.Make(f)
	register(func() { registry.udps[w] = struct{}{} })
	return f
}

// onDown ends an open gap and starts a new silence clock.
func (f *udpFlow) onDown(ts int64) {
	f.lastDown.Store(ts)
	f.runFrom.Store(0)
	f.endGap(ts)
}

// onUp opens a gap once the uplink has sent through udpGapThreshold of downlink silence.
func (f *udpFlow) onUp(ts int64) {
	if f.closed.Load() {
		return
	}
	down := f.lastDown.Load()
	// lastUp moves only after an open gap is closed at the pause, so a poll or endGap racing
	// this still sees the pause
	prevUp := f.lastUp.Load()
	run := f.runFrom.Load()
	if ts-prevUp >= int64(udpGapThreshold) {
		// the uplink paused before this packet (between polls): an open gap ended at its last
		// packet, also when a downlink packet is closing it right now (it would end it there too)
		if from := f.gapFrom.Swap(0); from != 0 {
			addGapMs(f.o, prevUp-from)
		}
	}
	f.lastUp.Store(ts)
	if run == 0 || ts-prevUp >= int64(udpGapThreshold) {
		if f.gapFrom.Load() != 0 {
			return // a downlink packet is closing the gap
		}
		f.runFrom.Store(ts)
		if f.lastDown.Load() != down {
			// a downlink packet came in meanwhile and cleared the run: this uplink was before it
			f.runFrom.CompareAndSwap(ts, 0)
		}
		return
	}
	if down == 0 || f.gapFrom.Load() != 0 {
		return
	}
	from := max(down, run)
	// a downlink packet racing this one only ends the gap at once: it was a real silence of the threshold
	if ts-from >= int64(udpGapThreshold) && f.gapFrom.CompareAndSwap(0, from) {
		f.o.udpGaps.Add(1)
		if f.closed.Load() {
			f.endGap(ts) // the flow closed meanwhile: nothing would end this gap
		}
	}
}

// endGap closes an open gap at ts, or at the newest uplink packet if the uplink paused before ts:
// a gap is downlink silence while the uplink keeps sending, so a flow silent both ways stops adding.
func (f *udpFlow) endGap(ts int64) {
	if from := f.gapFrom.Swap(0); from != 0 {
		addGapMs(f.o, min(ts, f.upEnd(ts))-from)
	}
}

// upEnd is ts, or the newest uplink packet when the uplink has paused for the threshold.
func (f *udpFlow) upEnd(ts int64) int64 {
	if up := f.lastUp.Load(); ts-up >= int64(udpGapThreshold) {
		return up
	}
	return ts
}

// poll adds the time of an open gap so far (up to the newest uplink packet), so a long gap shows
// while it lasts; a gap whose uplink has paused for the threshold ends at its newest uplink packet.
func (f *udpFlow) poll(ts int64) {
	from := f.gapFrom.Load()
	if from == 0 {
		return
	}
	if end := f.upEnd(ts); end < ts {
		if f.gapFrom.CompareAndSwap(from, 0) {
			addGapMs(f.o, end-from)
		}
		return
	}
	// counted up to the newest uplink packet: if the uplink is pausing now, the rest is not a gap yet
	if up := min(ts, f.lastUp.Load()); up > from && f.gapFrom.CompareAndSwap(from, up) {
		addGapMs(f.o, up-from)
	}
}

func addGapMs(o *Outbound, d int64) {
	if d > 0 {
		o.udpGapMs.Add(d / int64(time.Millisecond))
	}
}

// udpCounter is the per-flow counter in CounterConnection: it marks the flow and forwards to the
// handler's traffic counter, if there is one.
type udpCounter struct {
	base stats.Counter
	f    *udpFlow
	down bool
}

func (c *udpCounter) Value() int64 {
	if c.base != nil {
		return c.base.Value()
	}
	return 0
}

func (c *udpCounter) Set(v int64) int64 {
	if c.base != nil {
		return c.base.Set(v)
	}
	return 0
}

func (c *udpCounter) Add(d int64) int64 {
	if d > 0 {
		if c.down {
			c.f.onDown(now())
		} else {
			c.f.onUp(now())
		}
	}
	if c.base != nil {
		return c.base.Add(d)
	}
	return 0
}
