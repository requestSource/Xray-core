package udp_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/transport"
	. "github.com/xtls/xray-core/transport/internet/udp"
	"github.com/xtls/xray-core/transport/pipe"
)

// idleRig dispatches into fresh pipes; the uplink is drained, nothing comes
// back unless the test writes to down.
type idleRig struct {
	links atomic.Int32
	down  atomic.Pointer[pipe.Writer]
	d     *Dispatcher
}

func newIdleRig() *idleRig {
	r := &idleRig{}
	td := &TestDispatcher{OnDispatch: func(ctx context.Context, dest net.Destination) (*transport.Link, error) {
		r.links.Add(1)
		upR, upW := pipe.New(pipe.WithSizeLimit(1 << 16))
		downR, downW := pipe.New(pipe.WithSizeLimit(1 << 16))
		r.down.Store(downW)
		go func() {
			for {
				mb, err := upR.ReadMultiBuffer()
				if err != nil {
					return
				}
				buf.ReleaseMulti(mb)
			}
		}()
		return &transport.Link{Reader: downR, Writer: upW}, nil
	}}
	r.d = NewDispatcher(td, func(ctx context.Context, p *udp.Packet) { p.Payload.Release() })
	return r
}

func (r *idleRig) send() {
	b := buf.New()
	b.WriteString("abcd")
	r.d.Dispatch(context.Background(), net.UDPDestination(net.LocalHostIP, 53), b)
}

func TestDispatcherUplinkKeepsFlow(t *testing.T) {
	defer SetIdleTimeoutForTest(100 * time.Millisecond)()
	r := newIdleRig()
	defer r.d.RemoveRay()
	end := time.Now().Add(time.Second) // ten idle periods, uplink only
	for time.Now().Before(end) {
		r.send()
		time.Sleep(10 * time.Millisecond)
	}
	if n := r.links.Load(); n != 1 {
		t.Fatalf("uplink-only flow rebuilt: %d links, want 1", n)
	}
}

func TestDispatcherDownlinkKeepsFlow(t *testing.T) {
	defer SetIdleTimeoutForTest(100 * time.Millisecond)()
	r := newIdleRig()
	defer r.d.RemoveRay()
	r.send()
	end := time.Now().Add(time.Second)
	for time.Now().Before(end) {
		b := buf.New()
		b.WriteString("efgh")
		r.down.Load().WriteMultiBuffer(buf.MultiBuffer{b})
		time.Sleep(10 * time.Millisecond)
	}
	r.send()
	if n := r.links.Load(); n != 1 {
		t.Fatalf("downlink flow rebuilt: %d links, want 1", n)
	}
}

func TestDispatcherIdleFlowTornDown(t *testing.T) {
	defer SetIdleTimeoutForTest(100 * time.Millisecond)()
	r := newIdleRig()
	defer r.d.RemoveRay()
	r.send()
	time.Sleep(350 * time.Millisecond) // more than two periods without a packet
	r.send()
	if n := r.links.Load(); n != 2 {
		t.Fatalf("idle flow kept: %d links, want 2", n)
	}
}
