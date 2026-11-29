//go:build with_utls

package tls_test

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	singtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

// TestRealityFallbackReleasesDeadClient reproduces the leak seen on a relay
// fronting real websites: the client of a fallback connection disappears while
// the destination (a keep-alive server) has nothing to send. Without an idle
// bound the destination connection and the handshake goroutines stay forever.
func TestRealityFallbackReleasesDeadClient(t *testing.T) {
	defer singtls.SetRealityFallbackIdleTimeout(500 * time.Millisecond)()

	destListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer destListener.Close()

	gotData := make(chan struct{})
	destClosed := make(chan struct{})
	go func() {
		conn, aErr := destListener.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		var buf [4096]byte
		first := true
		for {
			// Never writes, never times out on its own: like an HTTP server
			// waiting for the next request on a kept-alive connection.
			if _, rErr := conn.Read(buf[:]); rErr != nil {
				close(destClosed)
				return
			}
			if first {
				first = false
				close(gotData)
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

	handshakeDone := make(chan struct{})
	go func() {
		defer close(handshakeDone)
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
	go func() {
		tlsClient := tls.Client(clientConn, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true})
		//nolint:errcheck
		tlsClient.HandshakeContext(context.Background())
	}()

	select {
	case <-gotData:
	case <-time.After(5 * time.Second):
		t.Fatal("client hello never reached the fallback destination")
	}
	// The client vanishes without a FIN, the way a dropped mobile client or an
	// expired NAT mapping does.
	clientConn.(*net.TCPConn).SetLinger(0)
	clientConn.Close()

	select {
	case <-destClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("fallback connection to the destination was never closed after the client went away")
	}
	select {
	case <-handshakeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("ServerHandshake never returned after the client went away")
	}
}
