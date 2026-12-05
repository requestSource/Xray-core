package health

import (
	"testing"
	"time"
)

func TestUDPGap(t *testing.T) {
	clock := fakeClock(t)
	m := newManager(t)
	o := NewOutbound(m, "u", KindStream)
	ms := int64(time.Millisecond)
	f := &udpFlow{o: o} // not registered: the test polls by hand
	// a voice-like flow: 20 ms both ways
	talk := func(d int64) {
		for end := clock.Load() + d; clock.Load() < end; {
			clock.Add(20 * ms)
			f.onUp(now())
			f.onDown(now())
		}
	}
	// uplink only: the downlink went silent
	send := func(d int64) {
		for end := clock.Load() + d; clock.Load() < end; {
			clock.Add(20 * ms)
			f.onUp(now())
		}
	}
	check := func(step string, gaps, gapMs int64) {
		t.Helper()
		if g, gm := value(m, "u", "udp_gaps"), value(m, "u", "udp_gap_ms"); g != gaps || gm != gapMs {
			t.Fatalf("%s: udp_gaps=%d udp_gap_ms=%d, want %d and %d", step, g, gm, gaps, gapMs)
		}
	}

	talk(2000 * ms)
	send(2900 * ms) // shorter than the threshold
	check("2.9 s of silence", 0, 0)
	talk(1000 * ms)

	// 4 s of silence: the gap opens at 3 s; polls add while it lasts; the downlink ends it
	start := clock.Load() + 20*ms // the first uplink packet of the silence
	send(3500 * ms)
	check("open gap before a poll", 1, 0)
	f.poll(now())
	check("open gap at a poll", 1, (clock.Load()-start)/ms)
	send(500 * ms)
	clock.Add(20 * ms)
	f.onDown(now())
	check("gap ended by the downlink", 1, (clock.Load()-start)/ms)
	f.poll(now())
	check("poll after the end", 1, (clock.Load()-start)/ms)
	total := (clock.Load() - start) / ms

	// a gap that the flow's close ends
	talk(1000 * ms)
	start = clock.Load() + 20*ms
	send(5000 * ms)
	f.endGap(now()) // what OnClose does
	f.endGap(now())
	check("gap ended by close", 2, total+(clock.Load()-start)/ms)
}

func TestUDPNoGapWithoutUplinkThroughSilence(t *testing.T) {
	clock := fakeClock(t)
	m := newManager(t)
	o := NewOutbound(m, "n", KindStream)
	ms := int64(time.Millisecond)
	f := &udpFlow{o: o}

	// no downlink yet: a flow that was never answered has no gap
	for range 300 {
		clock.Add(20 * ms)
		f.onUp(now())
	}
	clock.Add(20 * ms)
	f.onDown(now())

	// idle both ways for 10 s, then a request answered in 50 ms: no gap
	clock.Add(10000 * ms)
	f.onUp(now())
	clock.Add(50 * ms)
	f.onDown(now())

	// sparse uplink (a keepalive every 15 s) that nothing answers: no gap
	for range 4 {
		clock.Add(15000 * ms)
		f.onUp(now())
	}

	// one unanswered request, then silence both ways: no gap
	clock.Add(20 * ms)
	f.onDown(now())
	clock.Add(1000 * ms)
	f.onUp(now())
	clock.Add(10000 * ms)
	f.poll(now())

	if g, gm := value(m, "n", "udp_gaps"), value(m, "n", "udp_gap_ms"); g != 0 || gm != 0 {
		t.Fatalf("udp_gaps=%d udp_gap_ms=%d, want 0 and 0", g, gm)
	}

	// idle 10 s, then a run of uplink that gets no answer for 3 s: a gap counted from the run
	start := clock.Load() + 20*ms
	for range 160 {
		clock.Add(20 * ms)
		f.onUp(now())
	}
	clock.Add(20 * ms)
	f.onDown(now())
	if g, gm := value(m, "n", "udp_gaps"), value(m, "n", "udp_gap_ms"); g != 1 || gm != (clock.Load()-start)/ms {
		t.Fatalf("after an unanswered run: udp_gaps=%d udp_gap_ms=%d, want 1 and %d", g, gm, (clock.Load()-start)/ms)
	}
}

func TestUDPCountersRegistered(t *testing.T) {
	m := newManager(t)
	NewOutbound(m, "s", KindStream)
	NewOutbound(m, "q", KindQUIC)
	NewOutbound(m, "w", KindWG)
	for _, tag := range []string{"s", "q"} {
		for _, name := range []string{"udp_gaps", "udp_gap_ms"} {
			if value(m, tag, name) != 0 {
				t.Errorf("%s outbound lacks %s", tag, name)
			}
		}
	}
	if value(m, "w", "udp_gaps") != -1 {
		t.Error("wireguard outbound has udp_gaps")
	}
}

// A gap whose uplink stops too (the call was hung up) ends at the last uplink packet: the idle tail
// until the flow's close adds nothing.
func TestUDPGapEndsWhenUplinkStops(t *testing.T) {
	clock := fakeClock(t)
	m := newManager(t)
	o := NewOutbound(m, "s", KindStream)
	ms := int64(time.Millisecond)
	f := &udpFlow{o: o}
	for range 50 {
		clock.Add(20 * ms)
		f.onUp(now())
		f.onDown(now())
	}
	start := clock.Load() + 20*ms
	for range 250 { // 5 s of uplink into silence
		clock.Add(20 * ms)
		f.onUp(now())
	}
	lastUp := clock.Load()
	clock.Add(2000 * ms)
	f.poll(now()) // uplink paused 2 s: still open
	clock.Add(30000 * ms)
	f.poll(now()) // paused 32 s: ends at the last uplink
	f.poll(now())
	f.closed.Store(true)
	f.endGap(now())
	f.onUp(now()) // after close: nothing
	if g, gm := value(m, "s", "udp_gaps"), value(m, "s", "udp_gap_ms"); g != 1 || gm != (lastUp-start)/ms {
		t.Fatalf("udp_gaps=%d udp_gap_ms=%d, want 1 and %d", g, gm, (lastUp-start)/ms)
	}
}

// An uplink pause of 3-5 s between polls ends the open gap at its last uplink packet.
func TestUDPGapEndsAtPauseBetweenPolls(t *testing.T) {
	clock := fakeClock(t)
	m := newManager(t)
	o := NewOutbound(m, "s", KindStream)
	ms := int64(time.Millisecond)
	f := &udpFlow{o: o}
	for range 50 {
		clock.Add(20 * ms)
		f.onUp(now())
		f.onDown(now())
	}
	start := clock.Load() + 20*ms
	for range 250 {
		clock.Add(20 * ms)
		f.onUp(now())
	}
	lastUp := clock.Load()
	clock.Add(4000 * ms)
	f.onUp(now()) // the uplink comes back after 4 s, before any poll
	clock.Add(1000 * ms)
	f.poll(now())
	if g, gm := value(m, "s", "udp_gaps"), value(m, "s", "udp_gap_ms"); g != 1 || gm != (lastUp-start)/ms {
		t.Fatalf("udp_gaps=%d udp_gap_ms=%d, want 1 and %d", g, gm, (lastUp-start)/ms)
	}
}
