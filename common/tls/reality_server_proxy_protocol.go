//go:build with_utls

package tls

import (
	"context"
	"net"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/pires/go-proxyproto"
)

type clientConnKey struct{}

func contextWithClientConn(ctx context.Context, conn net.Conn) context.Context {
	return context.WithValue(ctx, clientConnKey{}, conn)
}

// writeProxyProtocolHeader prefixes a freshly dialed handshake connection with a
// PROXY protocol header describing the client that triggered the fallback, so the
// destination behind it can recover the real client address instead of seeing the
// address of whatever dialed it.
func writeProxyProtocolHeader(ctx context.Context, conn net.Conn, version uint8) error {
	clientConn, loaded := ctx.Value(clientConnKey{}).(net.Conn)
	if !loaded {
		return E.New("reality: missing client connection in context")
	}
	sourceAddr := tcpAddrOf(clientConn.RemoteAddr())
	destAddr := tcpAddrOf(clientConn.LocalAddr())
	if sourceAddr == nil || destAddr == nil {
		return E.New("reality: client connection is not TCP, cannot write proxy protocol header")
	}
	header := proxyproto.HeaderProxyFromAddrs(version, sourceAddr, destAddr)
	// HeaderProxyFromAddrs silently falls back to the LOCAL command when it cannot
	// infer addresses; such a header carries no address at all, which downstream
	// ignores — it would look like success while changing nothing.
	if header.Command != proxyproto.PROXY {
		return E.New("reality: refusing to send a proxy protocol header without address information")
	}
	_, err := header.WriteTo(conn)
	if err != nil {
		return E.Cause(err, "reality: write proxy protocol header")
	}
	return nil
}

func tcpAddrOf(addr net.Addr) *net.TCPAddr {
	if tcpAddr, isTCP := addr.(*net.TCPAddr); isTCP {
		return tcpAddr
	}
	socksaddr := M.SocksaddrFromNet(addr)
	if !socksaddr.IsValid() {
		return nil
	}
	return socksaddr.TCPAddr()
}
