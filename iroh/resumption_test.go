package iroh

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/qng/qngtest"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// proxiedPair is a server endpoint that echoes one stream per connection and
// a client endpoint whose only path to it is a udpProxy.
type proxiedPair struct {
	server, client *Endpoint
	proxy          *udpProxy
	alpn           string
}

func newProxiedPair(t *testing.T, ctx context.Context, serverOpts, clientOpts []Option) *proxiedPair {
	t.Helper()
	const alpn = "proxied-test/0"
	loopback := WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0"))
	server, err := Bind(ctx, append([]Option{WithALPNs(alpn), loopback}, serverOpts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Shutdown(context.Background()) })
	proxy := newUDPProxy(t, server.LocalAddr())
	// Only the proxy may carry the connection: NAT traversal would otherwise
	// find the server's loopback address and bypass it.
	onlyProxy := WithPathFilter(func(_ key.EndpointID, addr netaddr.TransportAddr) bool {
		ip, ok := addr.(netaddr.IPAddr)
		return ok && ip.Addr == proxy.Addr()
	})
	client, err := Bind(ctx, append([]Option{loopback, onlyProxy}, clientOpts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Shutdown(context.Background()) })
	go func() {
		for {
			conn, err := server.Accept(ctx)
			if err != nil {
				if ctx.Err() != nil || server.isClosed() {
					return
				}
				continue
			}
			go func() {
				for {
					s, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func() {
						b, _ := io.ReadAll(s)
						s.Write(b)
						s.Close()
					}()
				}
			}()
		}
	}()
	return &proxiedPair{server: server, client: client, proxy: proxy, alpn: alpn}
}

func (p *proxiedPair) addr() netaddr.EndpointAddr {
	return netaddr.NewEndpointAddr(p.server.ID()).WithIP(p.proxy.Addr())
}

// echo dials the server, waits for the full handshake, and completes one
// stream round trip, returning the connection.
func (p *proxiedPair) echo(ctx context.Context, t *testing.T) *Conn {
	t.Helper()
	conn, err := p.client.Connect(ctx, p.addr(), p.alpn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	select {
	case <-conn.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	echoOnStream(ctx, t, conn)
	return conn
}

func echoOnStream(ctx context.Context, t *testing.T, conn *Conn) {
	t.Helper()
	if err := echoStream(ctx, conn); err != nil {
		t.Fatal(err)
	}
}

// echoStream sends "ping" on a new stream and expects it echoed back.
func echoStream(ctx context.Context, conn *Conn) error {
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	if _, err := s.Write([]byte("ping")); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	s.Close()
	b, err := io.ReadAll(s)
	if err != nil || string(b) != "ping" {
		return fmt.Errorf("echo: %q, %v", b, err)
	}
	return nil
}

// count0RTT counts 0-RTT packets among captured datagrams.
func count0RTT(dgs []capturedDatagram) int {
	n := 0
	for _, d := range dgs {
		for _, p := range qngtest.Packets(d.data) {
			if p.Type == qngtest.Type0RTT {
				n++
			}
		}
	}
	return n
}

// TestSessionResumptionControl shows that the capture sees 0-RTT when it is on:
// without WithoutSessionResumption a repeated dial resumes and sends early
// data.
func TestSessionResumptionControl(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p := newProxiedPair(t, ctx, nil, nil)
	p.echo(ctx, t).CloseWithError(0, "")
	p.proxy.datagrams()

	connecting, err := p.client.ConnectEarly(ctx, p.addr(), p.alpn)
	if err != nil {
		t.Fatal(err)
	}
	conn, ok := connecting.Into0RTT()
	if !ok {
		t.Fatal("no 0-RTT window on a repeated dial with resumption on")
	}
	echoOnStream(ctx, t, conn)
	<-conn.HandshakeComplete()
	if !conn.Used0RTT() {
		t.Fatal("server did not accept 0-RTT")
	}
	if n := count0RTT(p.proxy.datagrams()); n == 0 {
		t.Fatal("capture saw no 0-RTT packet although 0-RTT was used")
	}
}

// TestWithoutSessionResumption checks F6: with the option on either side, a
// repeated dial is a full handshake and no 0-RTT packet is ever sent.
func TestWithoutSessionResumption(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		serverOpts, clientOpts []Option
	}{
		{"both", []Option{WithoutSessionResumption()}, []Option{WithoutSessionResumption()}},
		{"server", []Option{WithoutSessionResumption()}, nil},
		{"client", nil, []Option{WithoutSessionResumption()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			p := newProxiedPair(t, ctx, tc.serverOpts, tc.clientOpts)
			for i := range 3 {
				conn := p.echo(ctx, t)
				if conn.Used0RTT() {
					t.Fatalf("dial %d used 0-RTT", i)
				}
				conn.CloseWithError(0, "")
			}
			// The early API finds no session to resume either.
			connecting, err := p.client.ConnectEarly(ctx, p.addr(), p.alpn)
			if err != nil {
				t.Fatal(err)
			}
			conn, ok := connecting.Into0RTT()
			if ok {
				t.Fatal("Into0RTT found a resumable session")
			}
			echoOnStream(ctx, t, conn)
			conn.CloseWithError(0, "")
			if n := count0RTT(p.proxy.datagrams()); n != 0 {
				t.Fatalf("captured %d 0-RTT packets", n)
			}
			if c := p.client.sessionCache; c != nil && c.Len() != 0 {
				t.Fatalf("client cached %d session tickets", c.Len())
			}
		})
	}
}
