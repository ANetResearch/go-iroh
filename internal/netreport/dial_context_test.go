package netreport

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/tmc/go-iroh/netaddr"
)

// TestProbesUseDialContext checks that the HTTPS probe and the captive portal
// check open their connections with the dialer of WithDialContext, that a
// refusal fails the probe, and that a proxied probe does not use it.
func TestProbesUseDialContext(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c := r.Header.Get(challengeHeader); c != "" {
			w.Header().Set(responseHeader, "response "+c)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	plain := httptest.NewServer(srv.Config.Handler)
	defer plain.Close()
	u, err := netaddr.ParseRelayURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	pu, err := netaddr.ParseRelayURL(plain.URL)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var calls []string
	refuse := false
	errRefused := errors.New("refused by test dialer")
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		calls = append(calls, addr)
		r := refuse
		mu.Unlock()
		if r {
			return nil, errRefused
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	host := func(s string) string { x, _ := url.Parse(s); return x.Host }
	snapshot := func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), calls...) }

	if _, err := runHTTPSProbeDial(context.Background(), u, tlsInsecure(), nil, dial); err != nil {
		t.Fatalf("HTTPS probe: %v", err)
	}
	if has, err := checkCaptivePortalDial(context.Background(), pu, nil, nil, dial); err != nil || has {
		t.Fatalf("captive portal check: %v, %v", has, err)
	}
	if got := snapshot(); len(got) != 2 || got[0] != host(srv.URL) || got[1] != host(plain.URL) {
		t.Fatalf("dial calls = %v, want [%s %s]", got, host(srv.URL), host(plain.URL))
	}

	mu.Lock()
	refuse = true
	mu.Unlock()
	if _, err := runHTTPSProbeDial(context.Background(), u, tlsInsecure(), nil, dial); !errors.Is(err, errRefused) {
		t.Fatalf("HTTPS probe with refusing dialer: %v", err)
	}

	// Behind a proxy the probe dials the proxy itself, not through dial.
	mu.Lock()
	calls = nil
	mu.Unlock()
	proxyURL, _ := url.Parse(plain.URL)
	proxy := func(*url.URL) (*url.URL, error) { return proxyURL, nil }
	runHTTPSProbeDial(context.Background(), u, tlsInsecure(), proxy, dial)
	if got := snapshot(); len(got) != 0 {
		t.Fatalf("proxied probe used the dialer: %v", got)
	}
}
