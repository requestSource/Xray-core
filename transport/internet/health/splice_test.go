package health

import (
	"context"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// timedReader hands out chunk bytes per Read and moves the fake clock by step before each, so a
// copy over it lasts n*step; poll runs after each read, as the poller would. After n reads it
// returns err (io.EOF for a clean end), after moving the clock by errAfter.
type timedReader struct {
	clock    interface{ Add(int64) int64 }
	step     int64
	chunk    int
	n        int
	err      error
	errAfter int64
	poll     func()
}

func (r *timedReader) Read(b []byte) (int, error) {
	if r.n == 0 {
		r.clock.Add(r.errAfter)
		r.errAfter = 0
		return 0, r.err
	}
	r.n--
	r.clock.Add(r.step)
	if r.poll != nil {
		r.poll()
	}
	return min(r.chunk, len(b)), nil
}

func dialWatched(t *testing.T, o *Outbound, down stats.Counter) *stat.CounterConnection {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	conn, err := o.Dial(context.Background(), false, func(context.Context) (stat.Connection, error) { return a, nil }, nil, down)
	common.Must(err)
	return conn.(*stat.CounterConnection)
}

// c6: the splice copy of CopyRawConnIfExist (Linux/Android, Vision) reported its bytes once at the
// end. An uplink write at the start of a 10 s download then read as a stall at every poll.
// SpliceSource counts each read, so the download is no stall, and its bytes are counted once.
func TestSpliceCopyNoFalseStall(t *testing.T) {
	clock := fakeClock(t)
	m := newManager(t)
	o := NewOutbound(m, "sp", KindStream)
	sec := int64(time.Second)

	down, err := m.RegisterCounter("outbound>>>sp>>>traffic>>>downlink")
	common.Must(err)
	run := func(useSource bool) {
		down.Set(0)
		conn := dialWatched(t, o, down)
		s := conn.ReadCounter.(*streamCounter).s
		conn.WriteCounter.Add(100) // Vision writes uplink while the download runs
		r := &timedReader{clock: clock, step: sec, chunk: 32 << 10, n: 10, err: io.EOF, poll: func() { s.check(now()) }}
		src, counted := io.Reader(r), false
		if useSource {
			src, counted = SpliceSource(r, conn.ReadCounter)
		}
		w, err := io.Copy(io.Discard, src)
		common.Must(err)
		if !counted {
			conn.ReadCounter.Add(w) // what CopyRawConnIfExist does without SpliceSource
		}
		if useSource != counted {
			t.Fatalf("SpliceSource counted=%v for a watched stream", counted)
		}
		if got := down.Value(); w == 0 || got != w {
			t.Fatalf("useSource=%v: downlink = %d, want the copied bytes once (%d)", useSource, got, w)
		}
		conn.Close()
	}

	run(false)
	if got := value(m, "sp", "stalls"); got != 1 {
		t.Fatalf("one total at the end: stalls = %d, want the false stall (1)", got)
	}
	run(true)
	if got := value(m, "sp", "stalls"); got != 1 {
		t.Fatalf("per-read counting: stalls = %d, want no new stall (still 1)", got)
	}
}

// A spliced download that freezes after a busy start and ends with a server reset is a stalls_down,
// as it is on the buffered copy (the splice copy's error never reached OnReadError before).
func TestSpliceCopyResetEndsDownGap(t *testing.T) {
	clock := fakeClock(t)
	m := newManager(t)
	o := NewOutbound(m, "sr", KindStream)
	conn := dialWatched(t, o, nil)
	ms := int64(time.Millisecond)
	// 8 x 16 KiB in 1.6 s, then 6 s of nothing, then a reset from the server
	r := &timedReader{clock: clock, step: 200 * ms, chunk: 16 << 10, n: 8, err: syscall.ECONNRESET, errAfter: 6000 * ms}
	src, counted := SpliceSource(r, conn.ReadCounter)
	if !counted {
		t.Fatal("SpliceSource did not take a watched stream")
	}
	if _, err := io.Copy(io.Discard, src); err == nil {
		t.Fatal("the copy did not return the reset")
	}
	if got := value(m, "sr", "stalls_down"); got != 1 {
		t.Fatalf("reset after a 6 s gap following 128 KiB: stalls_down = %d, want 1", got)
	}
}

// Our own close of the raw socket before OnClose ran (net.ErrClosed) ends the download, no stall.
func TestSpliceCopyOwnCloseNoStall(t *testing.T) {
	clock := fakeClock(t)
	m := newManager(t)
	o := NewOutbound(m, "sc", KindStream)
	conn := dialWatched(t, o, nil)
	ms := int64(time.Millisecond)
	r := &timedReader{clock: clock, step: 200 * ms, chunk: 16 << 10, n: 8, err: net.ErrClosed, errAfter: 6000 * ms}
	src, _ := SpliceSource(r, conn.ReadCounter)
	_, _ = io.Copy(io.Discard, src)
	if got := value(m, "sc", "stalls_down"); got != 0 {
		t.Fatalf("own close after a 6 s gap: stalls_down = %d, want 0", got)
	}
}

// A counter that is not a watched stream's (flag off, or no health) keeps the plain source.
func TestSpliceSourceUnwatched(t *testing.T) {
	r := &timedReader{}
	src, counted := SpliceSource(r, nil)
	if counted || src != io.Reader(r) {
		t.Fatal("SpliceSource wrapped a reader with no watched counter")
	}
}
