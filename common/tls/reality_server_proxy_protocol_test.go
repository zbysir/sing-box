//go:build with_utls

package tls_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"testing"
	"time"

	singtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/require"
)

// testRealityPrivateKey is an arbitrary 32-byte key; the fallback path under test
// never completes a Reality key exchange.
const testRealityPrivateKey = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"

// TestRealityHandshakeProxyProtocol asserts that a fallback connection to the
// handshake destination is prefixed with a PROXY protocol header carrying the real
// client address, which is what lets a TCP-passthrough proxy chain recover it.
func TestRealityHandshakeProxyProtocol(t *testing.T) {
	t.Parallel()

	destListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer destListener.Close()

	type headerResult struct {
		header *proxyproto.Header
		err    error
	}
	headerChan := make(chan headerResult, 1)
	go func() {
		conn, aErr := destListener.Accept()
		if aErr != nil {
			headerChan <- headerResult{err: aErr}
			return
		}
		defer conn.Close()
		header, rErr := proxyproto.Read(bufio.NewReader(conn))
		headerChan <- headerResult{header: header, err: rErr}
		// Keep the connection open so the fallback mirror does not error early.
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		var buf [512]byte
		for {
			if _, err := conn.Read(buf[:]); err != nil {
				return
			}
		}
	}()

	destAddr := destListener.Addr().(*net.TCPAddr)
	serverConfig, err := singtls.NewServer(context.Background(), nil, option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "example.com",
		Reality: &option.InboundRealityOptions{
			Enabled: true,
			Handshake: option.InboundRealityHandshakeOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: uint16(destAddr.Port),
				},
				ProxyProtocol: 2,
			},
			PrivateKey: testRealityPrivateKey,
			ShortID:    badoption.Listable[string]{"0123456789abcdef"},
		},
	})
	require.NoError(t, err)

	// A real TCP pair is required: the header can only be built from *net.TCPAddr.
	clientListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer clientListener.Close()

	go func() {
		serverConn, aErr := clientListener.Accept()
		if aErr != nil {
			return
		}
		defer serverConn.Close()
		// Fallback keeps mirroring until the client goes away; the error is expected.
		//nolint:errcheck
		singtls.ServerHandshake(context.Background(), serverConn, serverConfig)
	}()

	clientConn, err := net.Dial("tcp", clientListener.Addr().String())
	require.NoError(t, err)
	defer clientConn.Close()

	// A plain TLS client fails Reality authentication, which is what triggers the
	// fallback to the handshake destination.
	go func() {
		tlsClient := tls.Client(clientConn, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true})
		//nolint:errcheck
		tlsClient.HandshakeContext(context.Background())
	}()

	var result headerResult
	select {
	case result = <-headerChan:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for the handshake connection")
	}
	require.NoError(t, result.err)
	require.NotNil(t, result.header)

	require.EqualValues(t, 2, result.header.Version)
	require.Equal(t, proxyproto.PROXY, result.header.Command,
		"a LOCAL header carries no client address and would silently change nothing")

	localAddr := clientConn.LocalAddr().(*net.TCPAddr)
	sourceAddr, headerDestAddr, ok := result.header.TCPAddrs()
	require.True(t, ok)
	require.Equal(t, netip.MustParseAddr("127.0.0.1"), sourceAddr.AddrPort().Addr())
	require.Equal(t, localAddr.Port, sourceAddr.Port,
		"the header must carry the real client port, not the dialed connection's")
	require.Equal(t, clientListener.Addr().(*net.TCPAddr).Port, headerDestAddr.Port,
		"the destination must be the address the client connected to")
}

// TestRealityHandshakeWithoutProxyProtocol asserts the default stays byte-identical
// to upstream: no header is written when the option is absent.
func TestRealityHandshakeWithoutProxyProtocol(t *testing.T) {
	t.Parallel()

	destListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer destListener.Close()

	firstBytes := make(chan []byte, 1)
	go func() {
		conn, aErr := destListener.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 16)
		n, rErr := conn.Read(buf)
		if rErr != nil {
			return
		}
		firstBytes <- buf[:n]
		var sink [512]byte
		for {
			if _, err := conn.Read(sink[:]); err != nil {
				return
			}
		}
	}()

	destAddr := destListener.Addr().(*net.TCPAddr)
	serverConfig, err := singtls.NewServer(context.Background(), nil, option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "example.com",
		Reality: &option.InboundRealityOptions{
			Enabled: true,
			Handshake: option.InboundRealityHandshakeOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: uint16(destAddr.Port),
				},
			},
			PrivateKey: testRealityPrivateKey,
			ShortID:    badoption.Listable[string]{"0123456789abcdef"},
		},
	})
	require.NoError(t, err)

	clientListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer clientListener.Close()

	go func() {
		serverConn, aErr := clientListener.Accept()
		if aErr != nil {
			return
		}
		defer serverConn.Close()
		//nolint:errcheck
		singtls.ServerHandshake(context.Background(), serverConn, serverConfig)
	}()

	clientConn, err := net.Dial("tcp", clientListener.Addr().String())
	require.NoError(t, err)
	defer clientConn.Close()

	go func() {
		tlsClient := tls.Client(clientConn, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true})
		//nolint:errcheck
		tlsClient.HandshakeContext(context.Background())
	}()

	select {
	case got := <-firstBytes:
		// The mirrored ClientHello must arrive as-is: a TLS record starts with 0x16.
		require.EqualValues(t, 0x16, got[0], "expected a raw TLS record, got %x", got)
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for the handshake connection")
	}
}
