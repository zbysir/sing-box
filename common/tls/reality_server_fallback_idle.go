//go:build with_utls

package tls

import (
	"net"
	"time"
)

// realityFallbackIdleTimeout bounds how long a fallback connection to the
// handshake destination may stay silent.
//
// utls' RealityServer forwards an unauthenticated client to the destination
// with two io.Copy loops and only closes either side once BOTH loops return.
// When the client goes away (RST, NAT timeout, a phone dropping off the
// network), the client->dest loop returns, but the dest->client loop keeps
// blocking on a Read from the destination. A keep-alive HTTP server behind it
// has nothing more to say, so that Read never returns: the destination
// connection, the dead client socket and both goroutines leak forever. On a
// relay that fronts real websites this piles up thousands of idle connections
// and eventually OOM-kills whatever sits behind the fallback.
//
// Any traffic in either direction extends the deadline, so a fallback
// connection that is actually in use (a slow download, a WebSocket with
// pings) is not cut.
var realityFallbackIdleTimeout = 10 * time.Minute

type realityFallbackConn struct {
	net.Conn
	timeout time.Duration
}

func newRealityFallbackConn(conn net.Conn, timeout time.Duration) net.Conn {
	if timeout <= 0 {
		return conn
	}
	return &realityFallbackConn{Conn: conn, timeout: timeout}
}

func (c *realityFallbackConn) Read(b []byte) (int, error) {
	c.Conn.SetReadDeadline(time.Now().Add(c.timeout))
	return c.Conn.Read(b)
}

func (c *realityFallbackConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		// Client->dest traffic counts as activity too: push out the deadline a
		// concurrent Read is blocked on.
		c.Conn.SetReadDeadline(time.Now().Add(c.timeout))
	}
	return n, err
}
