package iroh

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// retirePair is a relay-first connection whose only direct route runs
// through a UDP proxy in front of the server, so the test can black-hole
// it. The client advertises a single unreachable candidate, so the server
// cannot open a route around the proxy.
type retirePair struct {
	*relayPair
	proxy  *udpProxy
	relays *relayCutter
	conn   *Conn // the client's
	server *Conn // the server's
}

// relayCutter is a relay dial hook (WithRelayDialContext) that can cut every
// relay connection it opened and refuse new ones.
type relayCutter struct {
	mu    sync.Mutex
	conns []net.Conn
	cut   bool
}

func (r *relayCutter) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cut {
		return nil, errors.New("relay cut by the test")
	}
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err == nil {
		r.conns = append(r.conns, c)
	}
	return c, err
}

func (r *relayCutter) cutAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cut = true
	for _, c := range r.conns {
		c.Close()
	}
}

func newRetirePair(t *testing.T, ctx context.Context, retire time.Duration, serverOpts, clientOpts []Option) *retirePair {
	t.Helper()
	var proxyAddr netip.AddrPort
	var mu sync.Mutex
	onlyProxy := WithCandidateFilter(func(a netip.AddrPort) bool {
		mu.Lock()
		defer mu.Unlock()
		return a == proxyAddr
	})
	unreachable := netip.MustParseAddrPort("192.0.2.77:9")
	onlyUnreachable := WithCandidateFilter(func(a netip.AddrPort) bool { return a == unreachable })
	relays := &relayCutter{}
	p := newRelayPair(t, ctx,
		append([]Option{onlyProxy, WithRetireRelayPathAfter(retire), WithRelayDialContext(relays.dial)}, serverOpts...),
		append([]Option{onlyUnreachable, WithRetireRelayPathAfter(retire), WithRelayDialContext(relays.dial)}, clientOpts...))
	proxy := newUDPProxy(t, p.server.LocalAddr())
	mu.Lock()
	proxyAddr = proxy.Addr()
	mu.Unlock()
	p.server.AddExternalAddr(proxy.Addr())
	p.client.AddExternalAddr(unreachable)
	conn := p.dial(ctx, t)
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	var server *Conn
	select {
	case server = <-p.accepted:
	case <-ctx.Done():
		t.Fatal("no accepted connection")
	}
	rp := &retirePair{relayPair: p, proxy: proxy, relays: relays, conn: conn, server: server}
	// Traffic makes the client move onto the route and the server follow.
	for {
		echoOnStream(ctx, t, conn)
		c, okc := conn.DirectRoute()
		_, oks := server.DirectRoute()
		if okc && oks {
			if c != proxy.Addr() {
				t.Fatalf("client route %v, want the proxy %v", c, proxy.Addr())
			}
			return rp
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no direct route: client %v, server %v", okc, oks)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// TestRelayPathRetirement checks F10 (rev 3): the relay carries nothing while
// the direct route works, the relay path counts as retired after d, and when
// the route is black-holed a delivery in flight completes over the relay
// within 5 s, which counts as a reopening.
func TestRelayPathRetirement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const retire = 2 * time.Second
	p := newRetirePair(t, ctx, retire, nil, nil)
	movedAt := time.Now()

	atMove := p.rs.Snapshot()["datagrams_forwarded"]
	for !p.conn.RelayPathRetired() {
		if time.Since(movedAt) > retire+2*time.Second {
			st := p.conn.qc.RouteState()
			t.Fatalf("relay path not retired: route %v since %v ago, %d failovers", st.Route, time.Since(st.Since), st.Failovers)
		}
		echoOnStream(ctx, t, p.conn)
		time.Sleep(100 * time.Millisecond)
	}
	before := p.rs.Snapshot()["datagrams_forwarded"]
	t.Logf("relay forwarded %d datagrams between the move to the direct route and retirement", before-atMove)
	for end := time.Now().Add(time.Second); time.Now().Before(end); {
		echoOnStream(ctx, t, p.conn)
		time.Sleep(20 * time.Millisecond)
	}
	if n := p.rs.Snapshot()["datagrams_forwarded"] - before; n != 0 {
		t.Fatalf("relay forwarded %d datagrams after the relay path was retired", n)
	}
	waitUntil(t, 3*time.Second, "retirement counted", func() bool { return p.client.Metrics().RelayPathsRetired >= 1 })

	// A delivery in flight: 1 MiB echoed back through the server. The proxy
	// black-holes the direct route itself after 128 KiB of it, so the cut
	// falls mid-transfer on any host (a fast host finished the whole
	// transfer before a polling wait saw it under way).
	p.proxy.blackholeAfter(128 << 10)
	payload := make([]byte, 1<<20)
	rand.Read(payload)
	s, err := p.conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Read the echo while writing; the server echoes as it reads, so a
	// writer that does not read would stall on flow control.
	done := make(chan error, 2)
	var got bytes.Buffer
	go func() {
		_, err := io.Copy(&got, s)
		done <- err
	}()
	go func() {
		_, err := s.Write(payload)
		if err == nil {
			err = s.Close()
		}
		if err != nil {
			done <- err
		}
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("delivery: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("delivery did not complete within 15 s of the black-holing")
	}
	holed := p.proxy.holed()
	if holed.IsZero() {
		t.Fatal("the direct route was not black-holed during the transfer")
	}
	took := time.Since(holed)
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatalf("echo differs: %d bytes back", got.Len())
	}
	t.Logf("delivery completed %v after the black-holing", took)
	if took > 5*time.Second && !raceEnabled {
		t.Fatalf("delivery completed %v after the black-holing, want at most 5 s", took)
	}
	if _, direct := p.conn.DirectRoute(); direct {
		t.Fatal("client still reports the black-holed direct route")
	}
	if p.conn.RelayPathRetired() {
		t.Fatal("relay path still reported retired")
	}
	if n := p.rs.Snapshot()["datagrams_forwarded"] - before; n == 0 {
		t.Fatal("the relay carried nothing after the black-holing")
	}
	waitUntil(t, 3*time.Second, "reopening counted", func() bool { return p.client.Metrics().RelayPathsReopened >= 1 })
}

// TestRelayFailoverClosesWithoutRelay checks the last clause of F10: when the
// direct route fails and the relay does not answer either, the connection
// closes instead of hanging.
func TestRelayFailoverClosesWithoutRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	p := newRetirePair(t, ctx, time.Second, nil, nil)
	// Take the relay away, then the direct route.
	p.relays.cutAll()
	p.proxy.setBlackhole(true)
	holed := time.Now()
	s, err := p.conn.OpenStreamSync(ctx)
	if err == nil {
		s.Write([]byte("in flight"))
	}
	select {
	case <-p.conn.Context().Done():
	case <-time.After(15 * time.Second):
		t.Fatal("connection still open 15 s after losing both paths")
	}
	took := time.Since(holed)
	t.Logf("connection closed %v after losing both paths", took)
	if took > 2*RelayFailoverAckTimeout+2*time.Second {
		t.Fatalf("connection closed after %v", took)
	}
	var nerr net.Error
	if cause := context.Cause(p.conn.Context()); !errors.As(cause, &nerr) || !nerr.Timeout() {
		t.Fatalf("close cause %v, want a timeout", cause)
	}
}

// waitUntil polls cond until it holds or d passes.
func waitUntil(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestRelayPathRetired0RTT reads RelayPathRetired on a 0-RTT connection
// while the AfterHandshake hooks, which store the retirement duration, still
// run on their own goroutine. Under -race it fails if that store is not
// synchronised.
func TestRelayPathRetired0RTT(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	retire := WithRetireRelayPathAfter(time.Second)
	p := newProxiedPair(t, ctx, []Option{retire}, []Option{retire})
	p.echo(ctx, t).CloseWithError(0, "") // obtain a session ticket
	c, err := p.client.ConnectEarly(ctx, p.addr(), p.alpn)
	if err != nil {
		t.Fatal(err)
	}
	conn, ok := c.Into0RTT()
	if !ok {
		t.Skip("no 0-RTT window: the session was not resumed")
	}
	defer conn.CloseWithError(0, "")
	deadline := time.After(2 * time.Second)
	for done := false; !done; {
		conn.RelayPathRetired()
		select {
		case <-deadline:
			done = true
		case <-time.After(time.Millisecond):
		}
	}
	echoOnStream(ctx, t, conn)
}
