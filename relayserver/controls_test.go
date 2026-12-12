package relayserver

import (
	"context"
	"errors"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/relayclient"
	"github.com/tmc/go-iroh/internal/relayproto"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// Tests of the relay traffic controls of fork patch F8: Disconnect, the
// unsolicited-traffic limit, the per-destination inbound cap and the client
// bound.

type testRelay struct {
	srv *Server
	ts  *httptest.Server
	url netaddr.RelayURL
}

func newTestRelay(t *testing.T, opts ...Option) *testRelay {
	t.Helper()
	srv := NewWithOptions(opts...)
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	u, err := netaddr.ParseRelayURL(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &testRelay{srv: srv, ts: ts, url: u}
}

func (r *testRelay) connect(t *testing.T, ctx context.Context) (*relayclient.Client, key.EndpointID) {
	t.Helper()
	sk, _ := key.GenerateSecretKey()
	c, err := relayclient.Connect(ctx, r.url, relayclient.Options{SecretKey: sk})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c, sk.Public().EndpointID()
}

func sendDatagram(t *testing.T, ctx context.Context, c *relayclient.Client, dst key.EndpointID, payload string) {
	t.Helper()
	if err := c.Send(ctx, relayproto.ClientToRelayMsg{
		Type:          relayproto.FrameClientToRelayDatagram,
		DstEndpointID: dst,
		Datagrams:     relayproto.DatagramsFromBytes([]byte(payload)),
	}); err != nil {
		t.Fatalf("send: %v", err)
	}
}

// inbox reads c on its own goroutine until ctx ends, so that tests can wait
// for messages with a timeout without closing the WebSocket (a read whose
// context expires closes it).
func inbox(ctx context.Context, c *relayclient.Client) <-chan relayproto.RelayToClientMsg {
	ch := make(chan relayproto.RelayToClientMsg, 1024)
	go func() {
		defer close(ch)
		for {
			msg, err := c.Recv(ctx)
			if err != nil {
				return
			}
			ch <- msg
		}
	}()
	return ch
}

// drain counts the datagrams that arrive on in until nothing arrives for
// quiet. Pongs are skipped.
func drain(in <-chan relayproto.RelayToClientMsg, quiet time.Duration) (n int) {
	for {
		select {
		case msg, ok := <-in:
			if !ok {
				return n
			}
			if msg.Type == relayproto.FrameRelayToClientDatagram {
				n++
			}
		case <-time.After(quiet):
			return n
		}
	}
}

// barrier makes a round trip through c's session, so every frame c sent
// before it has been handled by the server; in receives c's messages.
func barrier(t *testing.T, ctx context.Context, c *relayclient.Client, in <-chan relayproto.RelayToClientMsg) {
	t.Helper()
	var p [8]byte
	copy(p[:], "barrier!")
	if err := c.Send(ctx, relayproto.ClientToRelayMsg{Type: relayproto.FramePing, Ping: p}); err != nil {
		t.Fatalf("send ping: %v", err)
	}
	for msg := range in {
		if msg.Type == relayproto.FramePong && msg.Ping == p {
			return
		}
	}
	t.Fatal("connection closed before the pong")
}

func TestDisconnectEndsSession(t *testing.T) {
	r := newTestRelay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, aID := r.connect(t, ctx)
	b, bID := r.connect(t, ctx)
	sendDatagram(t, ctx, a, bID, "hello")
	if msg, err := b.Recv(ctx); err != nil || msg.Type != relayproto.FrameRelayToClientDatagram {
		t.Fatalf("b recv = %+v, %v", msg, err)
	}

	if !r.srv.Disconnect(aID) {
		t.Fatal("Disconnect of a connected endpoint returned false")
	}
	if _, err := a.Recv(ctx); err == nil {
		t.Fatal("disconnected client still receives")
	}
	// b, which a sent to, learns that a is gone.
	msg, err := b.Recv(ctx)
	if err != nil || msg.Type != relayproto.FrameEndpointGone || !msg.EndpointGone.Equal(aID) {
		t.Fatalf("b recv = %+v, %v; want endpoint gone for a", msg, err)
	}
	waitClients(t, r.srv, 1)
	if r.srv.Disconnect(aID) {
		t.Fatal("Disconnect of an endpoint no longer connected returned true")
	}
	if got := r.srv.Snapshot()["clients_disconnected"]; got != 1 {
		t.Fatalf("clients_disconnected = %d, want 1", got)
	}
}

func waitClients(t *testing.T, srv *Server, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for srv.Clients() != want {
		if time.Now().After(deadline) {
			t.Fatalf("clients = %d, want %d", srv.Clients(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// banList is an access control the test can change, as the hub's admission
// table is.
type banList struct {
	mu     sync.Mutex
	banned map[key.EndpointID]bool
	// hold, if set, blocks the next access check until it is closed.
	hold    chan struct{}
	holding chan struct{}
}

// check decides, then, if a hold is set, blocks before returning the
// decision: a decision taken before a ban that reaches the server after it.
func (b *banList) check(ctx context.Context, id key.EndpointID) error {
	b.mu.Lock()
	banned := b.banned[id]
	hold, holding := b.hold, b.holding
	b.hold = nil
	b.mu.Unlock()
	if hold != nil {
		close(holding)
		<-hold
	}
	if banned {
		return errors.New("banned")
	}
	return nil
}

func (b *banList) ban(id key.EndpointID) {
	b.mu.Lock()
	b.banned[id] = true
	b.mu.Unlock()
}

func TestDisconnectWithAccessControlRefusesReconnect(t *testing.T) {
	bans := &banList{banned: map[key.EndpointID]bool{}}
	r := newTestRelay(t, WithAccessControl(bans.check))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sk, _ := key.GenerateSecretKey()
	id := sk.Public().EndpointID()
	c, err := relayclient.Connect(ctx, r.url, relayclient.Options{SecretKey: sk})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	bans.ban(id)
	if !r.srv.Disconnect(id) {
		t.Fatal("Disconnect returned false")
	}
	if _, err := c.Recv(ctx); err == nil {
		t.Fatal("banned client still connected")
	}
	if c2, err := relayclient.Connect(ctx, r.url, relayclient.Options{SecretKey: sk}); err == nil {
		c2.Close()
		t.Fatal("banned endpoint reconnected")
	}
	if got := r.srv.Snapshot()["clients_denied"]; got != 1 {
		t.Fatalf("clients_denied = %d, want 1", got)
	}
}

// TestDisconnectDuringHandshake covers a ban that lands while the endpoint's
// handshake is between the access check and registration: Disconnect finds no
// session, and the handshake must notice and check again.
func TestDisconnectDuringHandshake(t *testing.T) {
	bans := &banList{
		banned:  map[key.EndpointID]bool{},
		hold:    make(chan struct{}),
		holding: make(chan struct{}),
	}
	hold, holding := bans.hold, bans.holding
	r := newTestRelay(t, WithAccessControl(bans.check))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sk, _ := key.GenerateSecretKey()
	id := sk.Public().EndpointID()

	type result struct {
		c   *relayclient.Client
		err error
	}
	done := make(chan result, 1)
	go func() {
		c, err := relayclient.Connect(ctx, r.url, relayclient.Options{SecretKey: sk})
		done <- result{c, err}
	}()
	<-holding // the access check is running and will pass
	bans.ban(id)
	if r.srv.Disconnect(id) {
		t.Fatal("Disconnect found a session before registration")
	}
	close(hold) // the first check passes: it decided before the ban
	res := <-done
	if res.err == nil {
		res.c.Close()
		t.Fatal("handshake completed after a Disconnect issued during it")
	}
	waitClients(t, r.srv, 0)
	snap := r.srv.Snapshot()
	if snap["clients_accepted"] != 0 || snap["clients_denied"] != 1 {
		t.Fatalf("clients_accepted = %d, clients_denied = %d; want 0 and 1 (the second check)", snap["clients_accepted"], snap["clients_denied"])
	}
}

// TestDisconnectWithoutAccessControlChange shows the documented contract: a
// Disconnect alone does not refuse the endpoint, which may connect again.
func TestDisconnectWithoutAccessControlChange(t *testing.T) {
	r := newTestRelay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sk, _ := key.GenerateSecretKey()
	c, err := relayclient.Connect(ctx, r.url, relayclient.Options{SecretKey: sk})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r.srv.Disconnect(sk.Public().EndpointID())
	c2, err := relayclient.Connect(ctx, r.url, relayclient.Options{SecretKey: sk})
	if err != nil {
		t.Fatalf("reconnect after Disconnect without a ban: %v", err)
	}
	c2.Close()
}

func TestUnsolicitedLimitEndToEnd(t *testing.T) {
	r := newTestRelay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a, aID := r.connect(t, ctx)
	b, bID := r.connect(t, ctx)
	aIn, bIn := inbox(ctx, a), inbox(ctx, b)

	// a sends 100 datagrams to b, which has never sent to a.
	for range 100 {
		sendDatagram(t, ctx, a, bID, "unsolicited")
	}
	barrier(t, ctx, a, aIn)
	if got := drain(bIn, 200*time.Millisecond); got != DefaultUnsolicitedLimit {
		t.Fatalf("b received %d unsolicited datagrams, want %d", got, DefaultUnsolicitedLimit)
	}
	if got := r.srv.Snapshot()["datagrams_unsolicited_dropped"]; got != 100-DefaultUnsolicitedLimit {
		t.Fatalf("datagrams_unsolicited_dropped = %d, want %d", got, 100-DefaultUnsolicitedLimit)
	}

	// Once b answers, a is no longer limited toward b.
	sendDatagram(t, ctx, b, aID, "answer")
	barrier(t, ctx, b, bIn)
	if got := drain(aIn, 200*time.Millisecond); got != 1 {
		t.Fatalf("a received %d answers, want 1", got)
	}
	for range 100 {
		sendDatagram(t, ctx, a, bID, "solicited")
	}
	barrier(t, ctx, a, aIn)
	if got := drain(bIn, 200*time.Millisecond); got != 100 {
		t.Fatalf("b received %d datagrams after answering, want 100", got)
	}
	// b's own traffic to a was never limited: a had sent to b first.
	if got := r.srv.Snapshot()["datagrams_unsolicited_dropped"]; got != 100-DefaultUnsolicitedLimit {
		t.Fatalf("datagrams_unsolicited_dropped = %d after answering, want unchanged", got)
	}
}

// unsolicitedPair builds a server with the given limit and two registered
// sessions without network connections.
func unsolicitedPair(t *testing.T, opts ...Option) (*Server, *session, *session) {
	t.Helper()
	srv := NewWithOptions(append([]Option{WithInboundRate(0)}, opts...)...)
	newSess := func() *session {
		sk, _ := key.GenerateSecretKey()
		return &session{id: sk.Public().EndpointID(), send: make(chan *[]byte, 1024), maxQueuedBytes: 1 << 30}
	}
	src, dst := newSess(), newSess()
	srv.register(src)
	srv.register(dst)
	return srv, src, dst
}

func TestUnsolicitedWindowResets(t *testing.T) {
	srv, src, dst := unsolicitedPair(t, WithUnsolicitedLimit(4, 10*time.Second))
	t0 := time.Unix(1_000_000, 0)
	for i := range 4 {
		if !srv.admitUnsolicited(src, dst, 1, t0.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("datagram %d refused within the limit", i)
		}
	}
	if srv.admitUnsolicited(src, dst, 1, t0.Add(9*time.Second)) {
		t.Fatal("fifth datagram in the window admitted")
	}
	if !srv.admitUnsolicited(src, dst, 1, t0.Add(10*time.Second)) {
		t.Fatal("datagram in the next window refused")
	}
}

func TestUnsolicitedCountsBatchDatagrams(t *testing.T) {
	srv, src, dst := unsolicitedPair(t)
	// One batch frame of 40 datagrams exceeds the limit of 32 as a whole.
	batch := relayproto.Datagrams{SegmentSize: 100, Contents: make([]byte, 40*100-50)}
	if n := unsolicitedCost(batch); n != 40 {
		t.Fatalf("unsolicitedCost = %d, want 40", n)
	}
	srv.handleClientMsg(src, relayproto.ClientToRelayMsg{
		Type:          relayproto.FrameClientToRelayDatagramBat,
		DstEndpointID: dst.id,
		Datagrams:     batch,
	})
	if got := srv.Snapshot()["datagrams_unsolicited_dropped"]; got != 1 {
		t.Fatalf("datagrams_unsolicited_dropped = %d, want 1 (one frame)", got)
	}
	if len(dst.send) != 0 {
		t.Fatal("over-limit batch was forwarded")
	}
	// A batch that fits passes.
	srv.handleClientMsg(src, relayproto.ClientToRelayMsg{
		Type:          relayproto.FrameClientToRelayDatagramBat,
		DstEndpointID: dst.id,
		Datagrams:     relayproto.Datagrams{SegmentSize: 100, Contents: make([]byte, 32*100)},
	})
	if len(dst.send) != 1 {
		t.Fatal("batch within the limit was not forwarded")
	}
}

// TestUnsolicitedCountsBytes checks that the limit bounds bytes as well as
// datagrams: a datagram counts once per 1,500 bytes or part thereof, so a
// stranger cannot send 32 maximum-size datagrams.
func TestUnsolicitedCountsBytes(t *testing.T) {
	for _, tc := range []struct {
		d    relayproto.Datagrams
		want int
	}{
		{relayproto.Datagrams{Contents: make([]byte, 1)}, 1},
		{relayproto.Datagrams{Contents: make([]byte, 1500)}, 1},
		{relayproto.Datagrams{Contents: make([]byte, 1501)}, 2},
		{relayproto.Datagrams{Contents: make([]byte, 64*1024)}, 44},
		{relayproto.Datagrams{SegmentSize: 1200, Contents: make([]byte, 10*1200)}, 10},
		{relayproto.Datagrams{SegmentSize: 65535, Contents: make([]byte, 64*1024)}, 44},
		{relayproto.Datagrams{}, 1},
	} {
		if got := unsolicitedCost(tc.d); got != tc.want {
			t.Errorf("unsolicitedCost(segment %d, %d bytes) = %d, want %d", tc.d.SegmentSize, len(tc.d.Contents), got, tc.want)
		}
	}

	srv, src, dst := unsolicitedPair(t)
	send := func(size int) {
		srv.handleClientMsg(src, relayproto.ClientToRelayMsg{
			Type:          relayproto.FrameClientToRelayDatagram,
			DstEndpointID: dst.id,
			Datagrams:     relayproto.Datagrams{Contents: make([]byte, size)},
		})
	}
	send(relayproto.MaxPacketSize) // 44 units: more than the whole window
	if len(dst.send) != 0 {
		t.Fatal("unsolicited maximum-size datagram was forwarded")
	}
	for range DefaultUnsolicitedLimit + 1 {
		send(unsolicitedUnit)
	}
	if got := len(dst.send); got != DefaultUnsolicitedLimit {
		t.Fatalf("forwarded %d unsolicited 1,500-byte datagrams, want %d", got, DefaultUnsolicitedLimit)
	}
	if got := srv.Snapshot()["datagrams_unsolicited_dropped"]; got != 2 {
		t.Fatalf("datagrams_unsolicited_dropped = %d, want 2 frames", got)
	}
}

// TestUnsolicitedTableBounded checks that a source cannot reset its windows by
// addressing more destinations than its table holds.
func TestUnsolicitedTableBounded(t *testing.T) {
	srv, src, _ := unsolicitedPair(t, WithUnsolicitedLimit(1, 10*time.Second))
	now := time.Unix(1_000_000, 0)
	dsts := make([]*session, maxUnsolicited+1)
	for i := range dsts {
		sk, _ := key.GenerateSecretKey()
		dsts[i] = &session{id: sk.Public().EndpointID()}
		srv.register(dsts[i])
	}
	for i, d := range dsts[:maxUnsolicited] {
		if !srv.admitUnsolicited(src, d, 1, now) {
			t.Fatalf("first datagram to destination %d refused", i)
		}
	}
	if srv.admitUnsolicited(src, dsts[maxUnsolicited], 1, now) {
		t.Fatal("datagram to a destination beyond the full table admitted")
	}
	if srv.admitUnsolicited(src, dsts[0], 1, now) {
		t.Fatal("second datagram to the first destination admitted in its window")
	}
	if len(src.state.out) > maxUnsolicited {
		t.Fatalf("table size %d exceeds %d", len(src.state.out), maxUnsolicited)
	}
	later := now.Add(10 * time.Second)
	if !srv.admitUnsolicited(src, dsts[maxUnsolicited], 1, later) {
		t.Fatal("datagram refused after the windows ended")
	}
}

func TestUnsolicitedLimitDisabled(t *testing.T) {
	srv, src, dst := unsolicitedPair(t, WithUnsolicitedLimit(0, 0))
	for i := range 1000 {
		if !srv.admitUnsolicited(src, dst, 1, time.Now()) {
			t.Fatalf("datagram %d refused with the limit disabled", i)
		}
	}
}

func TestInboundCapAcrossSources(t *testing.T) {
	const rate = 64 * 1024
	srv := NewWithOptions(WithUnsolicitedLimit(0, 0), WithInboundRate(rate))
	sk, _ := key.GenerateSecretKey()
	dst := &session{
		id:             sk.Public().EndpointID(),
		send:           make(chan *[]byte, 4096),
		maxQueuedBytes: 1 << 30,
		inbound:        newRateLimiter(rate, rate/8),
	}
	srv.register(dst)
	var sources []*session
	for range 4 {
		k, _ := key.GenerateSecretKey()
		src := &session{id: k.Public().EndpointID()}
		srv.register(src)
		sources = append(sources, src)
	}
	payload := make([]byte, 1000)
	var wg sync.WaitGroup
	for _, src := range sources {
		wg.Go(func() {
			for range 100 {
				srv.handleClientMsg(src, relayproto.ClientToRelayMsg{
					Type:          relayproto.FrameClientToRelayDatagram,
					DstEndpointID: dst.id,
					Datagrams:     relayproto.Datagrams{Contents: payload},
				})
			}
		})
	}
	wg.Wait()
	// 400 KB offered at once against a burst of 8 KiB plus what the bucket
	// refills while the loop runs.
	forwarded := srv.Snapshot()["datagrams_forwarded"]
	dropped := srv.Snapshot()["datagrams_inbound_dropped"]
	if forwarded+dropped != 400 || dropped == 0 || forwarded > 40 {
		t.Fatalf("forwarded %d, inbound-dropped %d; want the cap to drop most of 400", forwarded, dropped)
	}
}

func TestRateLimiter(t *testing.T) {
	l := newRateLimiter(1000, 500)
	now := l.last
	if !l.allow(500, now) {
		t.Fatal("burst refused")
	}
	if l.allow(1, now) {
		t.Fatal("token taken from an empty bucket")
	}
	if !l.allow(100, now.Add(100*time.Millisecond)) {
		t.Fatal("refilled tokens refused")
	}
	if l.allow(1000, now.Add(10*time.Second)) {
		t.Fatal("more than the burst taken at once")
	}
	if !l.allow(500, now.Add(10*time.Second)) {
		t.Fatal("full bucket refused")
	}
	// A clock that goes backwards adds nothing.
	if l.allow(1, now) {
		t.Fatal("token taken after the clock went backwards")
	}
}

func TestInboundCapDefaultBurst(t *testing.T) {
	r := newTestRelay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, id := r.connect(t, ctx)
	sess := r.srv.lookup(id)
	if sess == nil || sess.inbound == nil {
		t.Fatal("session has no inbound cap by default")
	}
	if sess.inbound.rate != DefaultInboundRate || sess.inbound.burst != DefaultInboundRate/8 {
		t.Fatalf("inbound cap = %v B/s, burst %v; want %d, %d", sess.inbound.rate, sess.inbound.burst, DefaultInboundRate, DefaultInboundRate/8)
	}
	r2 := newTestRelay(t, WithInboundRate(0))
	_, id2 := r2.connect(t, ctx)
	if s2 := r2.srv.lookup(id2); s2 == nil || s2.inbound != nil {
		t.Fatal("WithInboundRate(0) left an inbound cap")
	}
}

func TestMaxClients(t *testing.T) {
	r := newTestRelay(t, WithMaxClients(1))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r.connect(t, ctx)
	sk, _ := key.GenerateSecretKey()
	if c, err := relayclient.Connect(ctx, r.url, relayclient.Options{SecretKey: sk}); err == nil {
		c.Close()
		t.Fatal("client beyond WithMaxClients accepted")
	}
	if got := r.srv.Snapshot()["clients_refused_full"]; got != 1 {
		t.Fatalf("clients_refused_full = %d, want 1", got)
	}
}

// TestDisconnectConcurrentWithTraffic runs Disconnect against sessions that
// are sending and receiving, for the race detector.
func TestDisconnectConcurrentWithTraffic(t *testing.T) {
	r := newTestRelay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const n = 8
	clients := make([]*relayclient.Client, n)
	ids := make([]key.EndpointID, n)
	for i := range n {
		clients[i], ids[i] = r.connect(t, ctx)
	}
	var stop atomic.Bool
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			for !stop.Load() {
				if clients[i].Send(ctx, relayproto.ClientToRelayMsg{
					Type:          relayproto.FrameClientToRelayDatagram,
					DstEndpointID: ids[(i+1)%n],
					Datagrams:     relayproto.DatagramsFromBytes([]byte("x")),
				}) != nil {
					return
				}
			}
		})
		wg.Go(func() {
			for {
				if _, err := clients[i].Recv(ctx); err != nil {
					return
				}
			}
		})
	}
	time.Sleep(50 * time.Millisecond)
	for _, id := range ids {
		r.srv.Disconnect(id)
	}
	stop.Store(true)
	for _, c := range clients {
		c.Close()
	}
	wg.Wait()
	waitClients(t, r.srv, 0)
}
