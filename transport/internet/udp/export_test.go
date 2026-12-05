package udp

import "time"

// SetIdleTimeoutForTest shortens the flow idle timeout; it returns the restore.
func SetIdleTimeoutForTest(d time.Duration) func() {
	old := idleTimeout
	idleTimeout = d
	return func() { idleTimeout = old }
}
