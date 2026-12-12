package iroh

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// TestIdleChurnMultiHomed measures R3 (ANet connectivity v2, 4.6): the idle
// traffic of one connection between two endpoints bound to the wildcard
// address on a host with several interfaces (container bridges, VPN), with a
// relay configured. It runs only when IROH_R3_WINDOW is set to the idle
// window (for example 3m) and logs bytes per hour for three cases:
//
//   - relay: go-iroh's own candidates (with a relay, no interface addresses);
//   - pinned: every local IPv4 interface address added as a candidate, as a
//     LAN-capable configuration would;
//   - filtered: as pinned, with WithCandidateFilter allowing only the
//     address of the default route (F2).
func TestIdleChurnMultiHomed(t *testing.T) {
	window, err := time.ParseDuration(os.Getenv("IROH_R3_WINDOW"))
	if err != nil || window <= 0 {
		t.Skip("set IROH_R3_WINDOW to run the R3 measurement")
	}
	uplink := defaultRouteAddr(t)
	var ifaddrs []netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			ifaddrs = append(ifaddrs, p.Addr())
		}
	}
	t.Logf("%d local IPv4 interface addresses; default route source %v", len(ifaddrs), uplink)

	for _, tc := range []struct {
		name   string
		pin    bool
		filter bool
	}{
		{"relay", false, false},
		{"pinned", true, false},
		{"filtered", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), window+time.Minute)
			defer cancel()
			var sq, cq qlogCollector
			wildcard := WithBindAddr(netip.MustParseAddrPort("0.0.0.0:0"))
			sopts := []Option{wildcard, WithQLOG(sq.sink)}
			copts := []Option{wildcard, WithQLOG(cq.sink)}
			if tc.filter {
				f := WithCandidateFilter(func(a netip.AddrPort) bool { return a.Addr() == uplink })
				sopts = append(sopts, f)
				copts = append(copts, f)
			}
			p := newRelayPair(t, ctx, sopts, copts)
			if tc.pin {
				for _, ep := range []*Endpoint{p.server, p.client} {
					for _, a := range ifaddrs {
						ep.AddExternalAddr(netip.AddrPortFrom(a, ep.LocalAddr().Port()))
					}
				}
			}
			target := p.server.Addr().WithRelayURL(p.relayURL)
			t.Logf("server advertises %d direct addresses", len(target.IPAddrs()))
			conn, err := p.client.Connect(ctx, target, p.alpn)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseWithError(0, "")
			echoOnStream(ctx, t, conn)
			var server *Conn
			select {
			case server = <-p.accepted:
			case <-ctx.Done():
				t.Fatal("no accepted connection")
			}
			var events atomic.Int64
			if ch, err := conn.WatchPaths(ctx); err == nil {
				go func() {
					for range ch {
						events.Add(1)
					}
				}()
			}
			time.Sleep(5 * time.Second) // let setup traffic (MTU probes, first round) settle
			cs0, ss0 := conn.Stats(), server.Stats()
			r0 := p.rs.Snapshot()["datagrams_forwarded"]
			f0 := len(cq.sentFrames(natFrames...)) + len(sq.sentFrames(natFrames...))
			e0 := events.Load()
			time.Sleep(window)
			cs1, ss1 := conn.Stats(), server.Stats()
			perHour := func(b uint64) float64 { return float64(b) / window.Hours() / 1024 }
			route, direct := conn.DirectRoute()
			t.Logf("%s: client %.1f KiB/h sent, %.1f KiB/h received; server %.1f KiB/h sent; relay %d datagrams; %d traversal frames; %d path events; direct %v %v",
				tc.name,
				perHour(cs1.BytesSent-cs0.BytesSent), perHour(cs1.BytesReceived-cs0.BytesReceived),
				perHour(ss1.BytesSent-ss0.BytesSent),
				p.rs.Snapshot()["datagrams_forwarded"]-r0,
				len(cq.sentFrames(natFrames...))+len(sq.sentFrames(natFrames...))-f0,
				events.Load()-e0, direct, route)
		})
	}
}

// defaultRouteAddr returns the source address the host uses for its
// default route. Connecting a UDP socket sends nothing.
func defaultRouteAddr(t *testing.T) netip.Addr {
	t.Helper()
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		t.Skipf("no default route: %v", err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
}
