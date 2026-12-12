package iroh

// A connection dialed knowing only the relay must reach a validated,
// SELECTED direct path shortly after the handshake — punch-on-ready, not the
// 60s upgrade tick. Selection is what carries the bytes.

import (
	"context"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
	"github.com/tmc/go-iroh/relayserver"
)

func TestRelayToDirectUpgrade(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	srv := newEchoRelayServer(t)
	relayURL := srv.url(t)
	mode := relay.ModeCustom(relay.MapFromURLs(relayURL))
	const alpn = "upgrade-test/0"

	srvKey, _ := key.GenerateSecretKey()
	server, err := Bind(ctx,
		WithSecretKey(srvKey),
		WithALPNs(alpn),
		WithRelayMode(mode),
		WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(ctx)

	client, err := Bind(ctx,
		WithRelayMode(mode),
		WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Shutdown(ctx)

	if err := server.Online(ctx); err != nil {
		t.Fatalf("server online: %v", err)
	}
	if err := client.Online(ctx); err != nil {
		t.Fatalf("client online: %v", err)
	}

	go func() {
		conn, err := server.Accept(ctx)
		if err != nil {
			return
		}
		<-conn.Context().Done()
	}()

	// Relay-only address, as when the relay wins a candidate race: everything
	// direct must be learned over the connection itself.
	addr := netaddr.NewEndpointAddr(server.ID()).WithRelayURL(relayURL)
	conn, err := client.Connect(ctx, addr, alpn)
	if err != nil {
		t.Fatalf("relay connect: %v", err)
	}
	defer conn.CloseWithError(0, "")

	for _, p := range conn.Paths() {
		if !p.Relayed {
			t.Fatalf("premise broken: direct path present right after a relay-only dial: %+v", p)
		}
	}

	// ~5s locally (ADD_ADDRESS round trip + 5s heartbeat reselect); 30s is
	// CI headroom. First-punch-at-60s fails this bound.
	deadline := time.Now().Add(30 * time.Second)
	start := time.Now()
	for time.Now().Before(deadline) {
		for _, p := range conn.Paths() {
			if !p.Relayed && p.Selected && p.HasAddr && p.Validated {
				t.Logf("direct path selected after %v: %v", time.Since(start).Round(time.Second), p.Addr)
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	for _, p := range conn.Paths() {
		t.Logf("path: relayed=%v addr=%v validated=%v selected=%v", p.Relayed, p.Addr, p.Validated, p.Selected)
	}
	t.Fatal("relay-only connection never migrated to a selected direct path")
}

// An idle connection that has moved to a direct path must stay there. The
// QNT migration fallback judged the direct route dead after 5 s without a
// received packet, which is exactly the default keep-alive interval: every
// idle period sent the connection back to the relay, the relay carried all
// later traffic, and Paths kept reporting the direct path as selected.
func TestRelayToDirectSurvivesIdle(t *testing.T) {
	if testing.Short() {
		t.Skip("idles for 13 s")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	rs := relayserver.New()
	ts := httptest.NewServer(rs)
	defer ts.Close()
	relayURL, err := netaddr.ParseRelayURL(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	mode := relay.ModeCustom(relay.MapFromURLs(relayURL))
	const alpn = "upgrade-idle-test/0"
	loopback := WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0"))

	server, err := Bind(ctx, WithALPNs(alpn), WithRelayMode(mode), loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(ctx)
	client, err := Bind(ctx, WithRelayMode(mode), loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Shutdown(ctx)
	if err := server.Online(ctx); err != nil {
		t.Fatal(err)
	}
	if err := client.Online(ctx); err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := server.Accept(ctx)
		if err != nil {
			return
		}
		<-conn.Context().Done()
	}()

	conn, err := client.Connect(ctx, netaddr.NewEndpointAddr(server.ID()).WithRelayURL(relayURL), alpn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	direct := func() bool {
		ra, ok := conn.RemoteAddr().(*net.UDPAddr)
		return ok && ra.AddrPort().Addr().Unmap() == netip.MustParseAddr("127.0.0.1")
	}
	deadline := time.Now().Add(20 * time.Second)
	for !direct() {
		if time.Now().After(deadline) {
			t.Fatal("connection never moved its traffic to the direct path")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Let the migration settle, then idle for more than one keep-alive interval.
	time.Sleep(500 * time.Millisecond)
	before := rs.Snapshot()["datagrams_forwarded"]
	time.Sleep(2*HeartbeatInterval + 3*time.Second)
	if !direct() {
		t.Fatalf("idle connection fell back to the relay: remote address %v", conn.RemoteAddr())
	}
	if n := rs.Snapshot()["datagrams_forwarded"] - before; n != 0 {
		t.Fatalf("relay forwarded %d datagrams of an idle direct connection", n)
	}
}
