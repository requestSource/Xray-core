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
	prevUp := f.lastUp.Swap(ts)
	run := f.runFrom.Load()
	if run == 0 || ts-prevUp >= int64(udpGapThreshold) {
		if f.gapFrom.Load() != 0 {
			return
		}
		f.runFrom.Store(ts)
		return
	}
	down := f.lastDown.Load()
	if down == 0 || f.gapFrom.Load() != 0 {
		return
	}
	from := max(down, run)
	if ts-from < int64(udpGapThreshold) || !f.gapFrom.CompareAndSwap(0, from) {
		return
	}
	if f.lastDown.Load() != down {
		// a downlink packet came in between: no gap
		f.gapFrom.CompareAndSwap(from, 0)
		return
	}
	f.o.udpGaps.Add(1)
}

// endGap adds the rest of an open gap to udp_gap_ms and closes it.
func (f *udpFlow) endGap(ts int64) {
	if from := f.gapFrom.Swap(0); from != 0 {
		addGapMs(f.o, ts-from)
	}
}

// poll adds the time of an open gap so far, so a long gap shows while it lasts.
func (f *udpFlow) poll(ts int64) {
	if from := f.gapFrom.Load(); from != 0 && ts > from && f.gapFrom.CompareAndSwap(from, ts) {
		addGapMs(f.o, ts-from)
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
