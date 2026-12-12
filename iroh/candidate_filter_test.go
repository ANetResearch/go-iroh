package iroh

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
	"github.com/tmc/go-iroh/relayserver"
)

// relayPair is two endpoints with loopback sockets and one in-process relay;
// the client dials the server knowing only its relay URL, so every direct
// address is learned through NAT traversal.
type relayPair struct {
	server, client *Endpoint
	rs             *relayserver.Server
	relayURL       netaddr.RelayURL
	alpn           string
	accepted       chan *Conn
}

func newRelayPair(t *testing.T, ctx context.Context, serverOpts, clientOpts []Option) *relayPair {
	t.Helper()
	rs := relayserver.New()
	ts := httptest.NewServer(rs)
	t.Cleanup(ts.Close)
	relayURL, err := netaddr.ParseRelayURL(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	mode := WithRelayMode(relay.ModeCustom(relay.MapFromURLs(relayURL)))
	loopback := WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0"))
	const alpn = "relay-pair-test/0"
	server, err := Bind(ctx, append([]Option{WithALPNs(alpn), mode, loopback}, serverOpts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Shutdown(context.Background()) })
	client, err := Bind(ctx, append([]Option{mode, loopback}, clientOpts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Shutdown(context.Background()) })
	if err := server.Online(ctx); err != nil {
		t.Fatal(err)
	}
	if err := client.Online(ctx); err != nil {
		t.Fatal(err)
	}
	p := &relayPair{server: server, client: client, rs: rs, relayURL: relayURL, alpn: alpn, accepted: make(chan *Conn, 16)}
	go func() {
		for {
			conn, err := server.Accept(ctx)
			if err != nil {
				if ctx.Err() != nil || server.isClosed() {
					return
				}
				continue
			}
			p.accepted <- conn
			go func() {
				for {
					s, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func() {
						b := make([]byte, 4096)
						for {
							n, err := s.Read(b)
							if n > 0 {
								s.Write(b[:n])
							}
							if err != nil {
								s.Close()
								return
							}
						}
					}()
				}
			}()
		}
	}()
	return p
}

func (p *relayPair) dial(ctx context.Context, t *testing.T) *Conn {
	t.Helper()
	conn, err := p.client.Connect(ctx, netaddr.NewEndpointAddr(p.server.ID()).WithRelayURL(p.relayURL), p.alpn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	return conn
}

// waitDirect waits until the client connection reports a selected direct
// path.
func waitDirect(ctx context.Context, t *testing.T, conn *Conn) {
	t.Helper()
	for {
		for _, p := range conn.Paths() {
			if !p.Relayed && p.Selected && p.Validated {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("no direct path")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// TestCandidateFilter checks F2: addresses the filter refuses appear neither
// in Addr nor in any ADD_ADDRESS or REACH_OUT frame either side sends, while
// allowed ones still produce a direct path.
func TestCandidateFilter(t *testing.T) {
	refused := netip.MustParseAddrPort("192.0.2.10:4433") // TEST-NET-1, stands for a LAN address
	allowed := netip.MustParseAddrPort("203.0.113.7:4433")
	filter := func(a netip.AddrPort) bool { return !netip.MustParsePrefix("192.0.2.0/24").Contains(a.Addr()) }

	for _, tc := range []struct {
		name     string
		filtered bool
		wantSeen bool
	}{
		{name: "control", filtered: false, wantSeen: true},
		{name: "filtered", filtered: true, wantSeen: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			var sq, cq qlogCollector
			sopts := []Option{WithQLOG(sq.sink)}
			copts := []Option{WithQLOG(cq.sink)}
			if tc.filtered {
				sopts = append(sopts, WithCandidateFilter(filter))
				copts = append(copts, WithCandidateFilter(filter))
			}
			p := newRelayPair(t, ctx, sopts, copts)
			for _, ep := range []*Endpoint{p.server, p.client} {
				ep.AddExternalAddr(refused)
				ep.AddExternalAddr(allowed)
				has := func(a netip.AddrPort) bool {
					for _, ip := range ep.Addr().IPAddrs() {
						if ip == a {
							return true
						}
					}
					return false
				}
				if has(refused) != tc.wantSeen || !has(allowed) {
					t.Fatalf("Addr %v: refused present %v, allowed present %v", ep.Addr(), has(refused), has(allowed))
				}
			}
			conn := p.dial(ctx, t)
			defer conn.CloseWithError(0, "")
			waitDirect(ctx, t, conn)
			time.Sleep(300 * time.Millisecond) // let the traversal round finish
			frames := append(sq.sentFrames("add_address", "reach_out"), cq.sentFrames("add_address", "reach_out")...)
			var sawAdd, sawReach, sawRefused bool
			for _, f := range frames {
				switch f.Type {
				case "add_address":
					sawAdd = true
				case "reach_out":
					sawReach = true
				}
				if f.IP == refused.Addr().String() {
					sawRefused = true
				}
			}
			if !sawAdd || !sawReach {
				t.Fatalf("traversal frames missing: ADD_ADDRESS %v, REACH_OUT %v", sawAdd, sawReach)
			}
			if sawRefused != tc.wantSeen {
				t.Fatalf("refused address in traversal frames: %v, want %v (%v)", sawRefused, tc.wantSeen, frames)
			}
		})
	}
}
