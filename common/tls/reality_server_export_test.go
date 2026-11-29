//go:build with_utls

package tls

import "time"

// SetRealityFallbackIdleTimeout overrides the fallback idle timeout for tests
// and returns a function restoring the previous value.
func SetRealityFallbackIdleTimeout(timeout time.Duration) func() {
	previous := realityFallbackIdleTimeout
	realityFallbackIdleTimeout = timeout
	return func() { realityFallbackIdleTimeout = previous }
}
