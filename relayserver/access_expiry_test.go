package relayserver

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/relayclient"
	"github.com/tmc/go-iroh/key"
)

// Tests of WithAccessExpiry: access enforced at the time of each frame, not
// only at the handshake.

// expiryTable is an access decision with an end per endpoint, as the hub's
// admission table has; an endpoint absent from it is refused.
type expiryTable struct {
	mu    sync.Mutex
	until map[key.EndpointID]time.Time
	asked map[key.EndpointID]int
}

func newExpiryTable() *expiryTable {
	return &expiryTable{until: map[key.EndpointID]time.Time{}, asked: map[key.EndpointID]int{}}
}

func (e *expiryTable) set(id key.EndpointID, until time.Time) {
	e.mu.Lock()
	e.until[id] = until
	e.mu.Unlock()
}

func (e *expiryTable) check(_ context.Context, id key.EndpointID) (time.Time, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.asked[id]++
	u, ok := e.until[id]
	if !ok {
		return time.Time{}, errors.New("not admitted")
	}
	return u, nil
}

func (e *expiryTable) askedFor(id key.EndpointID) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.asked[id]
}

func (e *expiryTable) connect(t *testing.T, ctx context.Context, r *testRelay, until time.Time) (*relayclient.Client, key.EndpointID) {
	t.Helper()
	sk, _ := key.GenerateSecretKey()
	id := sk.Public().EndpointID()
	e.set(id, until)
	c, err := relayclient.Connect(ctx, r.url, relayclient.Options{SecretKey: sk})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c, id
}

// A session whose access has ended neither sends nor receives another
// datagram, and ends, without any Disconnect.
func TestAccessExpiryEndsSessionAtTheNextFrame(t *testing.T) {
	tab := newExpiryTable()
	r := newTestRelay(t, WithAccessExpiry(tab.check))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	end := time.Now().Add(400 * time.Millisecond)
	a, aID := tab.connect(t, ctx, r, end)
	b, bID := tab.connect(t, ctx, r, time.Time{}) // no end
	c, _ := tab.connect(t, ctx, r, time.Time{})
	aIn, bIn, cIn := inbox(ctx, a), inbox(ctx, b), inbox(ctx, c)

	sendDatagram(t, ctx, a, bID, "before")
	sendDatagram(t, ctx, b, aID, "before")
	if n := drain(bIn, 100*time.Millisecond); n != 1 {
		t.Fatalf("b received %d datagrams before a's end, want 1", n)
	}
	if n := drain(aIn, 100*time.Millisecond); n != 1 {
		t.Fatalf("a received %d datagrams before its end, want 1", n)
	}
	if tab.askedFor(aID) != 1 {
		t.Fatalf("access asked %d times for a before its end, want 1 (the handshake)", tab.askedFor(aID))
	}

	time.Sleep(time.Until(end) + 50*time.Millisecond)
	tab.mu.Lock()
	delete(tab.until, aID) // a's admission is gone, as after an expiry
	tab.mu.Unlock()

	// A datagram addressed to a is dropped and ends a's session.
	sendDatagram(t, ctx, c, aID, "after")
	barrier(t, ctx, c, cIn)
	for range aIn { // a's inbox closes when its session ends
	}
	waitClients(t, r.srv, 2)
	snap := r.srv.Snapshot()
	if snap["clients_expired"] != 1 {
		t.Fatalf("clients_expired = %d, want 1", snap["clients_expired"])
	}
	if snap["clients_disconnected"] != 0 {
		t.Fatalf("clients_disconnected = %d, want 0 (no Disconnect was called)", snap["clients_disconnected"])
	}
	if n := drain(cIn, 50*time.Millisecond); n != 0 {
		t.Fatalf("c received %d datagrams", n)
	}
}

// A sender whose access has ended has its next datagram dropped.
func TestAccessExpiryDropsTheSendersDatagram(t *testing.T) {
	tab := newExpiryTable()
	r := newTestRelay(t, WithAccessExpiry(tab.check))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	end := time.Now().Add(300 * time.Millisecond)
	a, aID := tab.connect(t, ctx, r, end)
	b, bID := tab.connect(t, ctx, r, time.Time{})
	aIn, bIn := inbox(ctx, a), inbox(ctx, b)
	sendDatagram(t, ctx, b, aID, "answer") // a is solicited
	barrier(t, ctx, b, bIn)
	drain(aIn, 50*time.Millisecond)

	time.Sleep(time.Until(end) + 50*time.Millisecond)
	tab.mu.Lock()
	delete(tab.until, aID)
	tab.mu.Unlock()
	sendDatagram(t, ctx, a, bID, "after")
	for range aIn {
	}
	if n := drain(bIn, 100*time.Millisecond); n != 0 {
		t.Fatalf("b received %d datagrams from a after a's access ended", n)
	}
	if got := r.srv.Snapshot()["clients_expired"]; got != 1 {
		t.Fatalf("clients_expired = %d, want 1", got)
	}
}

// An access extended before its end continues without a reconnect: the
// session asks again once at the old end and keeps the new one.
func TestAccessExpiryExtended(t *testing.T) {
	tab := newExpiryTable()
	r := newTestRelay(t, WithAccessExpiry(tab.check))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	end := time.Now().Add(300 * time.Millisecond)
	a, aID := tab.connect(t, ctx, r, end)
	b, bID := tab.connect(t, ctx, r, time.Time{})
	aIn, bIn := inbox(ctx, a), inbox(ctx, b)
	tab.set(aID, time.Now().Add(time.Hour))
	time.Sleep(time.Until(end) + 50*time.Millisecond)
	for i := 0; i < 5; i++ {
		sendDatagram(t, ctx, a, bID, "after")
	}
	barrier(t, ctx, a, aIn)
	if n := drain(bIn, 100*time.Millisecond); n != 5 {
		t.Fatalf("b received %d datagrams, want 5", n)
	}
	if got := tab.askedFor(aID); got != 2 {
		t.Fatalf("access asked %d times for a, want 2 (handshake, old end)", got)
	}
	if got := r.srv.Snapshot()["clients_expired"]; got != 0 {
		t.Fatalf("clients_expired = %d, want 0", got)
	}
}

// An access whose end has already passed at the handshake is refused, as is
// an endpoint the decision refuses.
func TestAccessExpiryRefusesAtTheHandshake(t *testing.T) {
	tab := newExpiryTable()
	r := newTestRelay(t, WithAccessExpiry(tab.check))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, until := range []*time.Time{ptr(time.Now().Add(-time.Second)), nil} {
		sk, _ := key.GenerateSecretKey()
		if until != nil {
			tab.set(sk.Public().EndpointID(), *until)
		}
		if c, err := relayclient.Connect(ctx, r.url, relayclient.Options{SecretKey: sk}); err == nil {
			c.Close()
			t.Fatalf("until %v: connected", until)
		}
	}
	if got := r.srv.Snapshot()["clients_denied"]; got != 2 {
		t.Fatalf("clients_denied = %d, want 2", got)
	}
}

func ptr[T any](v T) *T { return &v }

