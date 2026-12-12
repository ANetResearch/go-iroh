package iroh

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
	"github.com/tmc/go-iroh/relayserver"
)

// TestWithRelayDialContext checks F9: the endpoint's relay connection is
// opened through the dial hook with the relay's host:port, and a hook that
// refuses the address keeps the endpoint off the relay.
func TestWithRelayDialContext(t *testing.T) {
	rs := relayserver.New()
	ts := httptest.NewServer(rs)
	defer ts.Close()
	relayURL, err := netaddr.ParseRelayURL(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(ts.URL)
	for _, refuse := range []bool{false, true} {
		var mu sync.Mutex
		var addrs []string
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			addrs = append(addrs, addr)
			mu.Unlock()
			if refuse {
				return nil, errors.New("relay address refused")
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		ep, err := Bind(ctx,
			WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")),
			WithRelayMode(relay.ModeCustom(relay.MapFromURLs(relayURL))),
			WithRelayDialContext(dial),
		)
		if err != nil {
			t.Fatal(err)
		}
		octx, ocancel := context.WithTimeout(ctx, 3*time.Second)
		err = ep.Online(octx)
		ocancel()
		mu.Lock()
		got := append([]string(nil), addrs...)
		mu.Unlock()
		ep.Shutdown(context.Background())
		cancel()
		if len(got) == 0 {
			t.Fatalf("refuse=%v: dial hook never called", refuse)
		}
		for _, a := range got {
			if a != u.Host {
				t.Fatalf("refuse=%v: dial hook called for %q, want %q", refuse, a, u.Host)
			}
		}
		if refuse && err == nil {
			t.Fatal("endpoint came online although the hook refused the relay")
		}
		if !refuse && err != nil {
			t.Fatalf("Online: %v", err)
		}
	}
}
