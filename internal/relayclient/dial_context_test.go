package relayclient

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/tmc/go-iroh/key"
)

// recordingDial is a DialContext that records the addresses it was asked
// for and refuses with errRefused when refuse is set.
type recordingDial struct {
	mu     sync.Mutex
	addrs  []string
	refuse bool
}

var errRefused = errors.New("address refused by test dialer")

func (d *recordingDial) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, network+" "+addr)
	refuse := d.refuse
	d.mu.Unlock()
	if refuse {
		return nil, errRefused
	}
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

func (d *recordingDial) calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

// TestConnectDialContext checks that Options.DialContext opens the relay's
// TCP connection for ws and wss, receives the relay's host:port, and that its
// refusal fails the dial.
func TestConnectDialContext(t *testing.T) {
	plain := fakeRelay(t, false)
	defer plain.Close()
	secure := fakeRelayTLS(t, nil)
	defer secure.Close()
	roots := secure.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	for _, tc := range []struct {
		name string
		opts Options
		ts   *httptest.Server
	}{
		{name: "ws", ts: plain},
		{name: "wss", opts: Options{TLSConfig: &tls.Config{RootCAs: roots}}, ts: secure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, _ := url.Parse(tc.ts.URL)
			sk, _ := key.GenerateSecretKey()
			d := &recordingDial{}
			opts := tc.opts
			opts.SecretKey = sk
			opts.DialContext = d.dial
			ru := relayURL(t, tc.ts)
			c, err := Connect(context.Background(), ru, opts)
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			c.Close()
			if got := d.calls(); len(got) != 1 || got[0] != "tcp "+u.Host {
				t.Fatalf("DialContext calls = %v, want [tcp %s]", got, u.Host)
			}
			d.refuse = true
			if _, err := Connect(context.Background(), ru, opts); !errors.Is(err, errRefused) {
				t.Fatalf("Connect with refusing DialContext: err = %v, want errRefused", err)
			}
		})
	}
}

// TestConnectDialContextNotUsedForProxy checks that a proxied connection
// dials the proxy directly and does not call DialContext.
func TestConnectDialContextNotUsedForProxy(t *testing.T) {
	relayServer := fakeRelayTLS(t, nil)
	defer relayServer.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "proxy refuses", http.StatusProxyAuthRequired)
	}))
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	sk, _ := key.GenerateSecretKey()
	d := &recordingDial{}
	_, err := Connect(context.Background(), relayURL(t, relayServer), Options{
		SecretKey:   sk,
		TLSConfig:   &tls.Config{InsecureSkipVerify: true},
		Proxy:       func(*url.URL) (*url.URL, error) { return proxyURL, nil },
		DialContext: d.dial,
	})
	if err == nil {
		t.Fatal("Connect through a refusing proxy succeeded")
	}
	if got := d.calls(); len(got) != 0 {
		t.Fatalf("DialContext called for a proxied relay: %v", got)
	}
}
