package iroh

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/relayclient"
	"github.com/tmc/go-iroh/internal/relayproto"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
	"github.com/tmc/go-iroh/relayserver"
)

// captureInitial returns the first datagram an endpoint sends when it dials
// id for alpn at an address where nobody answers: a genuine QUIC Initial
// carrying a ClientHello for id.
func captureInitial(t *testing.T, ctx context.Context, id key.EndpointID, alpn string) []byte {
	t.Helper()
	sink, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	ep, err := Bind(ctx, WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Shutdown(context.Background())
	dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	go ep.Connect(dctx, netaddr.NewEndpointAddr(id).WithIP(sink.LocalAddr().(*net.UDPAddr).AddrPort()), alpn)
	sink.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 2048)
	n, _, err := sink.ReadFromUDP(b)
	if err != nil {
		t.Fatalf("capture Initial: %v", err)
	}
	return b[:n]
}

// relayWatch counts, from one reader goroutine, the datagram frames a raw
// relay client receives and whether an EndpointGone for gone arrived. (A
// cancelled read closes the relay connection, so one reader must run for the
// whole test.)
type relayWatch struct {
	datagrams atomic.Int64
	gone      atomic.Bool
}

func watchRelay(ctx context.Context, c *relayclient.Client, gone key.EndpointID) *relayWatch {
	w := &relayWatch{}
	go func() {
		for {
			msg, err := c.Recv(ctx)
			if err != nil {
				return
			}
			switch msg.Type {
			case relayproto.FrameRelayToClientDatagram, relayproto.FrameRelayToClientDatagramBat:
				w.datagrams.Add(1)
			case relayproto.FrameEndpointGone:
				if msg.EndpointGone.Equal(gone) {
					w.gone.Store(true)
				}
			}
		}
	}()
	return w
}

// TestRelayAdmissionStranger checks F3 at the relay: a stranger connected to
// the same relay sends the endpoint a genuine Initial. Refused by
// WithRelayAdmission, it receives no datagram at all and, when the endpoint
// goes offline, no EndpointGone; the drop is counted. Admitted (control), the
// same Initial draws the server flight and the departure notice.
func TestRelayAdmissionStranger(t *testing.T) {
	for _, tc := range []struct {
		name  string
		admit bool
	}{
		{"refused", false},
		{"control", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			rs := relayserver.New()
			ts := httptest.NewServer(rs)
			defer ts.Close()
			relayURL, err := netaddr.ParseRelayURL(ts.URL)
			if err != nil {
				t.Fatal(err)
			}
			const alpn = "relay-admission-test/0"
			var asked atomic.Int64
			server, err := Bind(ctx,
				WithALPNs(alpn),
				WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")),
				WithRelayMode(relay.ModeCustom(relay.MapFromURLs(relayURL))),
				WithRelayAdmission(func(key.EndpointID) bool { asked.Add(1); return tc.admit }),
			)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Shutdown(context.Background())
			if err := server.Online(ctx); err != nil {
				t.Fatal(err)
			}
			go func() {
				for {
					if _, err := server.Accept(ctx); err != nil && (ctx.Err() != nil || server.isClosed()) {
						return
					}
				}
			}()
			initial := captureInitial(t, ctx, server.ID(), alpn)

			sk, _ := key.GenerateSecretKey()
			stranger, err := relayclient.Connect(ctx, relayURL, relayclient.Options{SecretKey: sk})
			if err != nil {
				t.Fatal(err)
			}
			defer stranger.Close()
			watch := watchRelay(ctx, stranger, server.ID())
			if err := stranger.Send(ctx, relayproto.ClientToRelayMsg{
				Type:          relayproto.FrameClientToRelayDatagram,
				DstEndpointID: server.ID(),
				Datagrams:     relayproto.Datagrams{Contents: initial},
			}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * time.Second)
			got := watch.datagrams.Load()
			if err := server.Shutdown(ctx); err != nil && !errors.Is(err, ErrEndpointClosed) {
				t.Fatal(err)
			}
			time.Sleep(2 * time.Second)
			gone := watch.gone.Load()
			refused := server.Metrics().Socket.RecvRelayRefused
			if asked.Load() == 0 {
				t.Fatal("admission predicate never asked")
			}
			if tc.admit {
				if got == 0 || !gone {
					t.Fatalf("control: stranger got %d datagrams, EndpointGone %v; the test cannot see either", got, gone)
				}
				if refused != 0 {
					t.Fatalf("control: %d refusals counted", refused)
				}
				return
			}
			if got != 0 {
				t.Fatalf("refused stranger received %d datagrams", got)
			}
			if gone {
				t.Fatal("refused stranger received EndpointGone")
			}
			if refused == 0 {
				t.Fatal("refusal not counted")
			}
		})
	}
}

// TestRelayAdmissionOutbound checks that an endpoint refusing every relay
// source can still dial over the relay: the endpoint it dials is admitted for
// the life of the dial and its connection, and only then.
func TestRelayAdmissionOutbound(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	refuseAll := WithRelayAdmission(func(key.EndpointID) bool { return false })
	p := newRelayPair(t, ctx, nil, []Option{refuseAll, WithoutIPTransports()})
	conn := p.dial(ctx, t)
	echoOnStream(ctx, t, conn)
	if !p.client.outbound.has(p.server.ID()) {
		t.Fatal("dialed endpoint not admitted while connected")
	}
	conn.CloseWithError(0, "")
	deadline := time.Now().Add(5 * time.Second)
	for p.client.outbound.has(p.server.ID()) {
		if time.Now().After(deadline) {
			t.Fatal("dialed endpoint still admitted after close")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The server, a stranger to the client now, cannot reach it.
	sctx, scancel := context.WithTimeout(ctx, 3*time.Second)
	defer scancel()
	before := p.client.Metrics().Socket.RecvRelayRefused
	back, err := p.server.Connect(sctx, netaddr.NewEndpointAddr(p.client.ID()).WithRelayURL(p.relayURL), p.alpn)
	if err == nil {
		back.CloseWithError(0, "")
		t.Fatal("refused endpoint reached the client over the relay")
	}
	if p.client.Metrics().Socket.RecvRelayRefused == before {
		t.Fatal("refusal not counted")
	}
}
