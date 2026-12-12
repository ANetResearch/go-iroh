package relayserver

import (
	"context"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/relayclient"
	"github.com/tmc/go-iroh/internal/relayproto"
	"github.com/tmc/go-iroh/key"
)

// Tests of the per-endpoint state behind the unsolicited-traffic limit
// (connectivity-v2 revision 3): the limit must survive a reconnect and the
// reset of the departure-notice table sentTo.

// TestUnsolicitedAfterDestinationReconnects checks that a destination's record
// of whom it has answered survives its reconnect, and is gone once its state
// has expired after its last session.
func TestUnsolicitedAfterDestinationReconnects(t *testing.T) {
	srv, src, dst := unsolicitedPair(t, WithUnsolicitedLimit(2, time.Hour))
	now := time.Now()
	dst.state.noteAnswered(src.id)
	for i := range 10 {
		if !srv.admitUnsolicited(src, dst, 1, now) {
			t.Fatalf("solicited datagram %d refused", i)
		}
	}
	// dst reconnects: its old session ends, a new one registers.
	srv.unregister(dst)
	dst2 := &session{id: dst.id, send: make(chan *[]byte, 16), maxQueuedBytes: 1 << 20}
	srv.register(dst2)
	for i := range 10 {
		if !srv.admitUnsolicited(src, dst2, 1, now) {
			t.Fatalf("datagram %d to the reconnected destination refused", i)
		}
	}
	// dst stays away longer than the retention (here the one-hour window):
	// a later session starts afresh, and src's cached solicitation no longer
	// applies.
	srv.unregister(dst2)
	srv.mu.Lock()
	srv.sweepLocked(time.Now().Add(time.Hour - time.Second))
	_, early := srv.states[dst.id]
	srv.sweepLocked(time.Now().Add(time.Hour))
	_, kept := srv.states[dst.id]
	srv.mu.Unlock()
	if !early {
		t.Fatal("state dropped before a window longer than stateRetention ended")
	}
	if kept {
		t.Fatal("state retained past its retention")
	}
	dst3 := &session{id: dst.id, send: make(chan *[]byte, 16), maxQueuedBytes: 1 << 20}
	srv.register(dst3)
	admitted := 0
	for range 10 {
		if srv.admitUnsolicited(src, dst3, 1, now) {
			admitted++
		}
	}
	if admitted != 2 {
		t.Fatalf("admitted %d datagrams to a destination with fresh state, want 2", admitted)
	}
}

// TestUnsolicitedSurvivesSentToReset: the table of peers that get a departure
// notice (sentTo) is cleared at maxSentTo entries, and that must not turn a
// peer the destination has answered into a stranger.
func TestUnsolicitedSurvivesSentToReset(t *testing.T) {
	srv, src, dst := unsolicitedPair(t, WithUnsolicitedLimit(2, time.Hour))
	send := func(from *session, to key.EndpointID) {
		srv.handleClientMsg(from, relayproto.ClientToRelayMsg{
			Type: relayproto.FrameClientToRelayDatagram, DstEndpointID: to,
			Datagrams: relayproto.DatagramsFromBytes([]byte("x")),
		})
	}
	// dst answers src, then addresses maxSentTo other peers, each of which
	// has written to dst first, which clears dst's sentTo table. dst keeps
	// answering src meanwhile, as an endpoint with a connection to it does;
	// src's own record of answering dst lets those answers through.
	src.state.noteAnswered(dst.id)
	send(dst, src.id)
	for i := range maxSentTo {
		k, _ := key.GenerateSecretKey()
		other := &session{id: k.Public().EndpointID(), send: make(chan *[]byte, 4), maxQueuedBytes: 1 << 20}
		srv.register(other)
		other.state.noteAnswered(dst.id)
		send(dst, other.id)
		if i%64 == 0 {
			send(dst, src.id)
		}
	}
	if dst.sentTo[src.id] {
		t.Fatal("test setup: sentTo was not reset")
	}
	// src has never sent to dst, so it has no cached solicitation either:
	// only dst's answered set can admit it.
	if len(src.state.out) != 0 {
		t.Fatal("test setup: src has a cached solicitation")
	}
	for i := range 10 {
		if !srv.admitUnsolicited(src, dst, 1, time.Now()) {
			t.Fatalf("datagram %d from an answered peer refused after the sentTo reset", i)
		}
	}
}

// TestUnsolicitedSurvivesSourceReconnect checks that a source cannot reset its
// window by reconnecting.
func TestUnsolicitedSurvivesSourceReconnect(t *testing.T) {
	r := newTestRelay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, bID := r.connect(t, ctx)
	bIn := inbox(ctx, b)
	sk, _ := key.GenerateSecretKey()
	for round := range 3 {
		a, err := relayclient.Connect(ctx, r.url, relayclient.Options{SecretKey: sk})
		if err != nil {
			t.Fatalf("round %d: connect: %v", round, err)
		}
		aIn := inbox(ctx, a)
		for range DefaultUnsolicitedLimit {
			sendDatagram(t, ctx, a, bID, "unsolicited")
		}
		barrier(t, ctx, a, aIn)
		a.Close()
		waitClients(t, r.srv, 1)
	}
	if got := drain(bIn, 200*time.Millisecond); got != DefaultUnsolicitedLimit {
		t.Fatalf("b received %d datagrams over three connections of a, want %d", got, DefaultUnsolicitedLimit)
	}
	if got := r.srv.Snapshot()["datagrams_unsolicited_dropped"]; got != 2*DefaultUnsolicitedLimit {
		t.Fatalf("datagrams_unsolicited_dropped = %d, want %d", got, 2*DefaultUnsolicitedLimit)
	}
}

// TestAnsweredSurvivesDestinationReconnectEndToEnd: b answers a, reconnects,
// and a's traffic to b is still not limited.
func TestAnsweredSurvivesDestinationReconnectEndToEnd(t *testing.T) {
	r := newTestRelay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a, aID := r.connect(t, ctx)
	aIn := inbox(ctx, a)
	bKey, _ := key.GenerateSecretKey()
	bID := bKey.Public().EndpointID()
	b, err := relayclient.Connect(ctx, r.url, relayclient.Options{SecretKey: bKey})
	if err != nil {
		t.Fatal(err)
	}
	bIn := inbox(ctx, b)
	sendDatagram(t, ctx, b, aID, "answer")
	barrier(t, ctx, b, bIn)
	b.Close()
	waitClients(t, r.srv, 1)

	b2, err := relayclient.Connect(ctx, r.url, relayclient.Options{SecretKey: bKey})
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	b2In := inbox(ctx, b2)
	for range 100 {
		sendDatagram(t, ctx, a, bID, "established")
	}
	barrier(t, ctx, a, aIn)
	if got := drain(b2In, 200*time.Millisecond); got != 100 {
		t.Fatalf("reconnected b received %d datagrams, want 100", got)
	}
}

// TestAnsweredSetBounded checks the bound of the answered set and that a peer
// answered regularly survives the evictions, however fast the answers come.
func TestAnsweredSetBounded(t *testing.T) {
	p := &peerState{gen: 1}
	k, _ := key.GenerateSecretKey()
	active := k.Public().EndpointID()
	for i := range 4 * maxAnswered {
		k, _ := key.GenerateSecretKey()
		p.noteAnswered(k.Public().EndpointID())
		if i%answeredRefresh == 0 {
			p.noteAnswered(active)
		}
		if n := len(p.answered); n > maxAnswered {
			t.Fatalf("answered set has %d entries, want at most %d", n, maxAnswered)
		}
	}
	if !p.hasAnswered(active) {
		t.Fatalf("a peer answered every %d insertions was evicted", answeredRefresh)
	}
	// An eviction halves the set exactly.
	q := &peerState{gen: 2}
	for range maxAnswered + 1 {
		k, _ := key.GenerateSecretKey()
		q.noteAnswered(k.Public().EndpointID())
	}
	if n := len(q.answered); n != maxAnswered/2+1 {
		t.Fatalf("answered set has %d entries after an eviction, want %d", n, maxAnswered/2+1)
	}
	// Repeated answers to one peer do not rewrite its entry each time.
	tick := q.answerTick
	for range 100 {
		q.noteAnswered(active)
	}
	if q.answerTick != tick+1 {
		t.Fatalf("100 answers to one peer took %d writes, want 1", q.answerTick-tick)
	}
}

// TestRetainedStatesExpire checks that the state of a departed endpoint is
// kept for stateRetention and then dropped.
func TestRetainedStatesExpire(t *testing.T) {
	srv := New()
	k, _ := key.GenerateSecretKey()
	sess := &session{id: k.Public().EndpointID()}
	srv.register(sess)
	srv.unregister(sess)
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if _, ok := srv.retained[sess.id]; !ok {
		t.Fatal("departed endpoint's state not retained")
	}
	srv.sweepLocked(time.Now().Add(stateRetention / 2))
	if _, ok := srv.states[sess.id]; !ok {
		t.Fatal("state dropped before stateRetention")
	}
	srv.sweepLocked(time.Now().Add(stateRetention + time.Second))
	if len(srv.states) != 0 || len(srv.retained) != 0 {
		t.Fatalf("after stateRetention: %d states, %d retained; want none", len(srv.states), len(srv.retained))
	}
}

// TestStateSharedDuringReplacement checks that a session replacing another of
// the same endpoint uses the same state, and that the state is kept while
// either is registered.
func TestStateSharedDuringReplacement(t *testing.T) {
	srv := New()
	k, _ := key.GenerateSecretKey()
	id := k.Public().EndpointID()
	first := &session{id: id, replaced: make(chan []byte, 1)}
	srv.register(first)
	second := &session{id: id}
	if old, _ := srv.register(second); old != first {
		t.Fatal("second session did not replace the first")
	}
	if first.state != second.state {
		t.Fatal("replacing session got a new state")
	}
	srv.unregister(first) // the replaced session's deferred unregister
	srv.mu.Lock()
	_, retained := srv.retained[id]
	srv.mu.Unlock()
	if retained {
		t.Fatal("state marked departed while a session still uses it")
	}
}
