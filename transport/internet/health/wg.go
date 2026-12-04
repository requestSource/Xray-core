package health

import (
	"bufio"
	"strconv"
	"strings"
	"sync"
)

type wgDevice struct {
	o    *Outbound
	ipc  func() (string, error)
	mu   sync.Mutex
	last map[string]int64 // peer public key -> last handshake, unix seconds
}

// TrackWG reads the device's UAPI dump every poll interval until stop is called: the newest peer
// handshake goes to wg_last_hs_unix, every change of a peer's handshake time to wg_hs_total.
func (o *Outbound) TrackWG(ipcGet func() (string, error)) (stop func()) {
	d := &wgDevice{o: o, ipc: ipcGet, last: make(map[string]int64)}
	register(func() { registry.wgs[d] = struct{}{} })
	return func() { unregister(func() { delete(registry.wgs, d) }) }
}

func (d *wgDevice) poll() {
	dump, err := d.ipc()
	if err != nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var newest int64
	var key string
	sc := bufio.NewScanner(strings.NewReader(dump))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			key = v
		case "last_handshake_time_sec":
			secs, err := strconv.ParseInt(v, 10, 64)
			if err != nil || key == "" {
				continue
			}
			if secs > d.last[key] {
				if secs != 0 {
					d.o.wgHSTotal.Add(1)
				}
				d.last[key] = secs
			}
			newest = max(newest, secs)
		}
	}
	// a gauge: set on every tick, so a stats query with reset does not leave it at 0
	d.o.wgLastHS.Set(newest)
}
