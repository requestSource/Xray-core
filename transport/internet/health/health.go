// Package health keeps the fork's net health counters (policy.system.statsHealth).
//
// Counters are registered in the stats manager as
// outbound>>>TAG>>>health>>>NAME and inbound>>>TAG>>>health>>>NAME. They are
// cumulative since the process started, except wg_last_hs_unix, which is a gauge. udp_gaps counts
// datagram flows that went 3 s without a downlink packet while their uplink kept sending; udp_gap_ms
// is the time they spent so, added at the gap's end and at every poll while it is open.
// A counter that is not registered is not measurable on that path or OS.
//
// Nothing here runs unless an Outbound was created: with the flag off there are
// no wrappers, no poller goroutine and no counters.
package health

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/xtls/xray-core/features/stats"
)

// Kind is what an outbound carries, which decides the counters it has.
type Kind int

const (
	// KindStream is a stream outbound over TCP (raw, TLS, REALITY, XHTTP over h1/h2, ...).
	KindStream Kind = iota
	// KindQUIC is a stream outbound over QUIC (Hysteria2).
	KindQUIC
	// KindWG is the xray wireguard outbound.
	KindWG
)

// Dial failure classes, in the order of the dial_fail_* counters.
const (
	classTimeout = iota
	classRefused
	classReset
	classTLS
	classOther
	numClasses
)

var classNames = [numClasses]string{"dial_fail_timeout", "dial_fail_refused", "dial_fail_reset", "dial_fail_tls", "dial_fail_other"}

// RTT histogram buckets: each counts the samples in its own range.
var (
	rttBounds = [...]time.Duration{50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond, 800 * time.Millisecond}
	rttNames  = [len(rttBounds) + 1]string{"rtt_lt50ms", "rtt_lt100ms", "rtt_lt200ms", "rtt_lt400ms", "rtt_lt800ms", "rtt_ge800ms"}
)

var (
	// pollInterval is how often live sockets, QUIC conns, streams and WG devices are read.
	pollInterval = 5 * time.Second
	// stallThreshold is how long a stream may wait for a downlink byte after an uplink write.
	stallThreshold = 5 * time.Second
	// stallDownMin is how much downlink the 2 s before a downlink gap must carry for the gap to count
	// as stalls_down: a stream that was moving data, not one that finished a response and went idle.
	stallDownMin int64 = 64 << 10

	epoch = time.Now()
	// now returns monotonic nanoseconds since epoch, always > 0.
	now = func() int64 { return int64(time.Since(epoch)) + 1 }

	// active is set once any Outbound exists in this process; until then DialSystem does one atomic load.
	active atomic.Bool
)

// Name returns the stats name of a health counter.
func Name(direction, tag, name string) string {
	return direction + ">>>" + tag + ">>>health>>>" + name
}

// Outbound holds the health counters of one outbound handler. A nil counter is not measured.
type Outbound struct {
	kind     Kind
	dialOK   stats.Counter
	dialFail [numClasses]stats.Counter
	rst      stats.Counter
	stalls   stats.Counter
	stallsDn stats.Counter

	udpGaps, udpGapMs stats.Counter

	tcpOut, tcpRetrans, tcpTimeouts stats.Counter
	quicSent, quicLost              stats.Counter
	rxBytes, rxPkts                 stats.Counter // underlay receive (QUIC)
	rtt                             [len(rttNames)]stats.Counter

	wgLastHS, wgHSTotal stats.Counter

	// tcpOnce registers the TCP counters when the first system TCP socket of this outbound is seen,
	// so a stream outbound over UDP (kcp, XHTTP h3) does not show them as measured zero
	tcpOnce sync.Once
	reg     func(string) stats.Counter

	socks sockets // open system TCP sockets, closed by CloseAll
}

// enableTCP registers rst_midstream and, where TCP info can be read (SIO_TCP_INFO, Linux TCP_INFO),
// tcp_* and the RTT histogram; tcp_timeouts only where the OS counts timeouts per socket.
func (o *Outbound) enableTCP() {
	o.tcpOnce.Do(func() {
		o.rst = o.reg("rst_midstream")
		if tcpInfoSupported {
			if tcpBytesSupported() {
				o.tcpOut = o.reg("tcp_bytes_out")
				o.tcpRetrans = o.reg("tcp_bytes_retrans")
			}
			if tcpTimeoutsSupported {
				o.tcpTimeouts = o.reg("tcp_timeouts")
			}
			for i := range o.rtt {
				o.rtt[i] = o.reg(rttNames[i])
			}
		}
	})
}

// NewOutbound registers the counters of an outbound of the given kind. It returns nil when there is
// no stats manager (stats app absent) or no tag.
func NewOutbound(sm stats.Manager, tag string, kind Kind) *Outbound {
	if sm == nil || len(tag) == 0 {
		return nil
	}
	reg := func(name string) stats.Counter {
		c, _ := sm.GetOrRegisterCounter(Name("outbound", tag, name))
		return c
	}
	o := &Outbound{kind: kind, reg: reg}
	if kind == KindWG {
		if o.wgLastHS = reg("wg_last_hs_unix"); o.wgLastHS == nil {
			return nil
		}
		o.wgHSTotal = reg("wg_hs_total")
		return o
	}
	if o.dialOK = reg("dial_ok"); o.dialOK == nil {
		return nil
	}
	for i := range o.dialFail {
		o.dialFail[i] = reg(classNames[i])
	}
	o.stalls = reg("stalls")
	o.stallsDn = reg("stalls_down")
	o.udpGaps = reg("udp_gaps")
	o.udpGapMs = reg("udp_gap_ms")
	if kind == KindQUIC {
		o.quicSent = reg("quic_pkts_sent")
		o.quicLost = reg("quic_pkts_lost")
		o.rxBytes = reg("underlay_rx_bytes")
		o.rxPkts = reg("underlay_rx_pkts")
		for i := range o.rtt {
			o.rtt[i] = reg(rttNames[i])
		}
	}
	active.Store(true)
	return o
}

func (o *Outbound) rttSample(d time.Duration) {
	if d <= 0 || o.rtt[0] == nil {
		return
	}
	i := 0
	for i < len(rttBounds) && d >= rttBounds[i] {
		i++
	}
	o.rtt[i].Add(1)
}

// probe is one outbound dial: what DialSystem and the transports saw while it ran.
type probe struct {
	o     *Outbound
	rawUp atomic.Bool // a system socket of this dial connected
	// settled is set by the one outcome counted for this dial: the first failure, or the success that
	// Dial returns. What fails later on this ctx (XHTTP packet-up uploads, pool redials) is not counted
	settled atomic.Bool
}

type probeKey struct{}

func probeFrom(ctx context.Context) *probe {
	p, _ := ctx.Value(probeKey{}).(*probe)
	return p
}

func (p *probe) fail(err error) {
	if p.o.isClosed() {
		return // our own close, not a failure of the network
	}
	class, ok := classify(err, p.rawUp.Load())
	if ok && p.settled.CompareAndSwap(false, true) {
		p.o.dialFail[class].Add(1)
	}
}

// Active reports whether any Outbound exists in this process.
func Active() bool {
	return active.Load()
}

// DialFailed counts a failed dial of the outbound in ctx that the transport does not return as an
// error to the outbound handler (XHTTP opens its HTTP connections in the background).
func DialFailed(ctx context.Context, err error) {
	if !active.Load() || err == nil {
		return
	}
	if p := probeFrom(ctx); p != nil {
		p.fail(err)
	}
}

// registry is what the poller reads. Sockets and streams are held weakly, so one that its owner
// drops without closing is collected as it would be without this package.
var registry struct {
	sync.Mutex
	running bool
	socks   map[weak.Pointer[tcpConn]]struct{}
	streams map[weak.Pointer[stream]]struct{}
	udps    map[weak.Pointer[udpFlow]]struct{}
	quics   map[*quicConn]struct{}
	wgs     map[*wgDevice]struct{}
}

func register(add func()) {
	registry.Lock()
	add()
	if !registry.running {
		registry.running = true
		go pollLoop(pollInterval)
	}
	registry.Unlock()
}

func unregister(del func()) {
	registry.Lock()
	del()
	registry.Unlock()
}

// rxPolls is how many times per poll a QUIC conn's underlay receive is read: a NET freeze line
// brackets a gap of a few seconds with these reads (netloss step 10 B).
const rxPolls = 5

func pollLoop(interval time.Duration) {
	t := time.NewTicker(interval / rxPolls)
	defer t.Stop()
	var s snapshot
	for n := 1; ; n++ {
		<-t.C
		if n%rxPolls != 0 {
			s.rxTick()
			continue
		}
		if !s.tick() {
			return
		}
	}
}

// rxTick reads the underlay receive of every live QUIC conn, between full ticks.
func (s *snapshot) rxTick() {
	s.quics = s.quics[:0]
	registry.Lock()
	for q := range registry.quics {
		s.quics = append(s.quics, q)
	}
	registry.Unlock()
	for _, q := range s.quics {
		q.pollRx()
	}
}

// snapshot is what one tick reads; its slices are reused from tick to tick.
type snapshot struct {
	socks   []*tcpConn
	streams []*stream
	udps    []*udpFlow
	quics   []*quicConn
	wgs     []*wgDevice
}

// tick reads every live source once. It returns false, and marks the poller stopped, when nothing
// is registered.
func (s *snapshot) tick() bool {
	s.socks, s.streams, s.udps, s.quics, s.wgs = s.socks[:0], s.streams[:0], s.udps[:0], s.quics[:0], s.wgs[:0]
	registry.Lock()
	for w := range registry.socks {
		if c := w.Value(); c != nil {
			s.socks = append(s.socks, c)
		} else {
			delete(registry.socks, w)
		}
	}
	for w := range registry.streams {
		if st := w.Value(); st != nil {
			s.streams = append(s.streams, st)
		} else {
			delete(registry.streams, w)
		}
	}
	for w := range registry.udps {
		if f := w.Value(); f != nil {
			s.udps = append(s.udps, f)
		} else {
			delete(registry.udps, w)
		}
	}
	for q := range registry.quics {
		s.quics = append(s.quics, q)
	}
	for d := range registry.wgs {
		s.wgs = append(s.wgs, d)
	}
	if len(s.socks)+len(s.streams)+len(s.udps)+len(s.quics)+len(s.wgs) == 0 {
		registry.running = false
		registry.Unlock()
		return false
	}
	registry.Unlock()

	ts := now()
	for _, c := range s.socks {
		c.poll(ts)
	}
	for _, st := range s.streams {
		st.poll(ts)
	}
	for _, f := range s.udps {
		f.poll(ts)
	}
	for _, q := range s.quics {
		q.poll()
	}
	for _, d := range s.wgs {
		d.poll()
	}
	clear(s.socks)
	clear(s.streams)
	clear(s.udps)
	clear(s.quics)
	clear(s.wgs)
	return true
}

func init() {
	registry.socks = make(map[weak.Pointer[tcpConn]]struct{})
	registry.streams = make(map[weak.Pointer[stream]]struct{})
	registry.udps = make(map[weak.Pointer[udpFlow]]struct{})
	registry.quics = make(map[*quicConn]struct{})
	registry.wgs = make(map[*wgDevice]struct{})
}
