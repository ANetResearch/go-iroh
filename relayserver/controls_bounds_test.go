package relayserver

import (
	"encoding/binary"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tmc/go-iroh/key"
)

// Tests of the resource bounds of the traffic controls: the cost of a
// datagram while a source's table is full, the memory of the per-endpoint
// state, and Disconnect of replaced sessions.

var testIDSeq atomic.Uint64

// testID returns a distinct endpoint ID without generating a key pair.
func testID() key.EndpointID {
	var b [key.PublicKeySize]byte
	binary.BigEndian.PutUint64(b[:], testIDSeq.Add(1))
	b[31] = 0xa5
	return key.UncheckedEndpointID(b)
}

// registered registers a session without a network connection for id.
func registered(t testing.TB, srv *Server, id key.EndpointID) *session {
	t.Helper()
	sess := &session{id: id, send: make(chan *[]byte, 16), maxQueuedBytes: 1 << 20}
	if _, ok := srv.register(sess); !ok {
		t.Fatal("register refused")
	}
	return sess
}

// fullTable returns a server and a source whose table of unsolicited
// destinations is full of live windows (started at now), plus a destination
// that is not in the table and has not answered the source, and one that has
// answered it.
func fullTable(t testing.TB, now time.Time) (srv *Server, src, stranger, answerer *session) {
	t.Helper()
	srv = NewWithOptions(WithInboundRate(0))
	src = registered(t, srv, testID())
	for i := range maxUnsolicited {
		d := registered(t, srv, testID())
		if !srv.admitUnsolicited(src, d, 1, now) {
			t.Fatalf("first datagram to destination %d refused", i)
		}
	}
	stranger = registered(t, srv, testID())
	answerer = registered(t, srv, testID())
	answerer.state.noteAnswered(src.id)
	return srv, src, stranger, answerer
}

// TestUnsolicitedFullTableSkipsScan checks that a table found full of live
// windows is not scanned again until the earliest window ends: an entry made
// evictable in the meantime is evicted only then.
func TestUnsolicitedFullTableSkipsScan(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	srv, src, stranger, answerer := fullTable(t, now)
	if srv.admitUnsolicited(src, stranger, 1, now) {
		t.Fatal("datagram to a destination beyond the full table admitted")
	}
	src.state.mu.Lock()
	until := src.state.noScanUntil
	// Make one entry evictable behind the memo's back: a scan would now find
	// room.
	for _, st := range src.state.out {
		st.solicitedBy = 1
		break
	}
	src.state.mu.Unlock()
	if want := now.Add(DefaultUnsolicitedWindow); !until.Equal(want) {
		t.Fatalf("noScanUntil = %v, want %v (the earliest window end)", until, want)
	}
	for range 1000 {
		if srv.admitUnsolicited(src, stranger, 1, now.Add(time.Second)) {
			t.Fatal("full table scanned again before its earliest window ended")
		}
	}
	// A destination that has answered is admitted, without a cache entry.
	if !srv.admitUnsolicited(src, answerer, 1, now.Add(time.Second)) {
		t.Fatal("datagram to a destination that answered refused while the table is full")
	}
	if len(src.state.out) != maxUnsolicited {
		t.Fatalf("table holds %d entries, want %d", len(src.state.out), maxUnsolicited)
	}
	// Once the earliest window has ended the table is scanned again.
	if !srv.admitUnsolicited(src, stranger, 1, until) {
		t.Fatal("datagram refused after the earliest window ended")
	}
}

// TestUnsolicitedScanRate covers a source that frees one entry of its full
// table at a time, by having a destination in it answer: each freed entry
// would allow one more scan of the whole table, so scans are also bounded in
// time, to one per window/unsolicitedScanDivisor.
func TestUnsolicitedScanRate(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	window := DefaultUnsolicitedWindow
	srv := NewWithOptions(WithInboundRate(0))
	src := registered(t, srv, testID())
	var inTable []*session
	for range maxUnsolicited {
		d := registered(t, srv, testID())
		srv.admitUnsolicited(src, d, 1, now)
		inTable = append(inTable, d)
	}
	// free turns the window toward d into a cached solicitation: d answers
	// src, and src sends to d again.
	free := func(d *session, at time.Time) {
		d.state.noteAnswered(src.id)
		if !srv.admitUnsolicited(src, d, 1, at) {
			t.Fatal("datagram to a destination that answered refused")
		}
	}
	at := now.Add(time.Second)
	free(inTable[0], at)
	if !srv.admitUnsolicited(src, registered(t, srv, testID()), 1, at) {
		t.Fatal("new destination refused although a scan could free an entry")
	}
	admitted := 0
	for i := 1; i <= 100; i++ {
		free(inTable[i], at)
		if srv.admitUnsolicited(src, registered(t, srv, testID()), 1, at) {
			admitted++
		}
	}
	if admitted != 0 {
		t.Fatalf("%d of 100 new destinations admitted within one scan interval, want 0", admitted)
	}
	if !srv.admitUnsolicited(src, registered(t, srv, testID()), 1, at.Add(window/unsolicitedScanDivisor)) {
		t.Fatal("new destination refused one scan interval later, with freed entries in the table")
	}
}

// benchmarkFullTable measures one datagram from a source whose table is full
// of live windows, to a destination that has not answered it (dropped) or
// one that has (admitted).
func benchmarkFullTable(b *testing.B, answered bool) {
	now := time.Now()
	srv, src, stranger, answerer := fullTable(b, now)
	dst, want := stranger, false
	if answered {
		dst, want = answerer, true
	}
	b.ResetTimer()
	for range b.N {
		if srv.admitUnsolicited(src, dst, 1, now) != want {
			b.Fatal("unexpected decision")
		}
	}
}

// maxFullTableNs is the most a datagram may cost the unsolicited-traffic
// limit while the source's table is full. A scan of the full table costs
// tens of microseconds; the normal path costs well under one.
const maxFullTableNs = 3000

func BenchmarkUnsolicitedFullTable(b *testing.B) {
	for _, tc := range []struct {
		name     string
		answered bool
	}{{"stranger", false}, {"answered", true}} {
		b.Run(tc.name, func(b *testing.B) {
			benchmarkFullTable(b, tc.answered)
			if b.N > 1000 {
				if ns := b.Elapsed().Nanoseconds() / int64(b.N); ns > maxFullTableNs {
					b.Fatalf("%d ns per datagram with a full table, want at most %d", ns, maxFullTableNs)
				}
			}
		})
	}
}

// TestUnsolicitedFullTableCost fails if a datagram costs the limit more
// than maxFullTableNs while the source's table is full (the best of three
// rounds, so that a busy machine does not fail it).
func TestUnsolicitedFullTableCost(t *testing.T) {
	if raceEnabled || testing.Short() {
		t.Skip("timing assertion; covered by TestUnsolicitedFullTableSkipsScan")
	}
	const calls = 100_000
	for _, answered := range []bool{false, true} {
		now := time.Now()
		srv, src, stranger, answerer := fullTable(t, now)
		dst := stranger
		if answered {
			dst = answerer
		}
		best := time.Duration(-1)
		for range 3 {
			start := time.Now()
			for range calls {
				srv.admitUnsolicited(src, dst, 1, now)
			}
			if d := time.Since(start); best < 0 || d < best {
				best = d
			}
		}
		ns := best.Nanoseconds() / calls
		t.Logf("answered=%v: %d ns per datagram with a full table", answered, ns)
		if ns > maxFullTableNs {
			t.Fatalf("answered=%v: %d ns per datagram with a full table, want at most %d", answered, ns, maxFullTableNs)
		}
	}
}

// fillState fills p's tables to their bounds: maxAnswered answered peers and
// maxUnsolicited live windows.
func fillState(p *peerState, now time.Time) {
	for range maxAnswered {
		p.noteAnswered(testID())
	}
	p.mu.Lock()
	for range maxUnsolicited {
		p.newUnsolicitedLocked(testID(), now, time.Hour)
	}
	p.mu.Unlock()
}

func heapAlloc() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// maxStateBytes is the heap a peerState filled to both bounds may hold. The
// measured value is about 81 KiB (Go 1.26, 64-bit); the review of the first
// version measured 526 KiB with the earlier bounds.
const maxStateBytes = 90 << 10

// TestPeerStateMemory measures the heap of a state filled to both bounds.
func TestPeerStateMemory(t *testing.T) {
	now := time.Now()
	const n = 100
	states := make([]*peerState, n)
	before := heapAlloc()
	for i := range states {
		states[i] = &peerState{gen: uint64(i + 1)}
		fillState(states[i], now)
	}
	per := (heapAlloc() - before) / n
	runtime.KeepAlive(states)
	t.Logf("full peerState: %.1f KiB", float64(per)/1024)
	if per > maxStateBytes {
		t.Fatalf("full peerState holds %d bytes, want at most %d", per, maxStateBytes)
	}
}

// TestRetainedStateCompacted checks that a departing endpoint's state keeps
// only its live windows and its answered set, and that the retained entries
// are accounted.
func TestRetainedStateCompacted(t *testing.T) {
	srv := NewWithOptions(WithInboundRate(0), WithUnsolicitedLimit(32, 10*time.Second))
	sess := registered(t, srv, testID())
	p := sess.state
	now := time.Now()
	p.mu.Lock()
	for range 10 { // live windows
		p.newUnsolicitedLocked(testID(), now, srv.unsolicitedWindow)
	}
	for range 20 { // ended windows
		p.newUnsolicitedLocked(testID(), now.Add(-time.Minute), srv.unsolicitedWindow)
	}
	for range 30 { // cached solicitations
		p.newUnsolicitedLocked(testID(), now, srv.unsolicitedWindow).solicitedBy = 7
	}
	p.mu.Unlock()
	for range 5 {
		p.noteAnswered(testID())
	}
	srv.unregister(sess)
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(p.out) != 10 || len(p.answered) != 5 {
		t.Fatalf("retained state holds %d windows and %d answered, want 10 and 5", len(p.out), len(p.answered))
	}
	if srv.retainedEntries != 15 {
		t.Fatalf("retainedEntries = %d, want 15", srv.retainedEntries)
	}
}

// TestRetainedStatesBounded checks both bounds of the retained states, and
// that the state retained longest is the one dropped.
func TestRetainedStatesBounded(t *testing.T) {
	t.Run("count", func(t *testing.T) {
		srv := New()
		srv.maxRetained = 4
		var ids []key.EndpointID
		for range 6 {
			sess := registered(t, srv, testID())
			ids = append(ids, sess.id)
			srv.unregister(sess)
		}
		srv.mu.Lock()
		defer srv.mu.Unlock()
		if len(srv.retained) != 4 || len(srv.states) != 4 || srv.retainedAge.Len() != 4 {
			t.Fatalf("retained %d, states %d, age list %d; want 4 each", len(srv.retained), len(srv.states), srv.retainedAge.Len())
		}
		for i, id := range ids {
			if _, ok := srv.states[id]; ok != (i >= 2) {
				t.Fatalf("state %d retained = %v, want %v (the oldest two dropped)", i, ok, i >= 2)
			}
		}
	})
	t.Run("entries", func(t *testing.T) {
		srv := New()
		srv.retainedBudget = 2 * maxAnswered
		var ids []key.EndpointID
		for range 3 {
			sess := registered(t, srv, testID())
			for range maxAnswered {
				sess.state.noteAnswered(testID())
			}
			ids = append(ids, sess.id)
			srv.unregister(sess)
		}
		srv.mu.Lock()
		defer srv.mu.Unlock()
		if srv.retainedEntries != 2*maxAnswered || len(srv.retained) != 2 {
			t.Fatalf("retainedEntries = %d in %d states, want %d in 2", srv.retainedEntries, len(srv.retained), 2*maxAnswered)
		}
		if _, ok := srv.states[ids[0]]; ok {
			t.Fatal("the state retained longest was kept over the budget")
		}
	})
	t.Run("reconnect", func(t *testing.T) {
		srv := New()
		sess := registered(t, srv, testID())
		sess.state.noteAnswered(testID())
		srv.unregister(sess)
		again := registered(t, srv, sess.id)
		srv.mu.Lock()
		defer srv.mu.Unlock()
		if again.state != sess.state || srv.retainedEntries != 0 || len(srv.retained) != 0 {
			t.Fatalf("after a reconnect: same state %v, retainedEntries %d, retained %d; want true, 0, 0",
				again.state == sess.state, srv.retainedEntries, len(srv.retained))
		}
	})
}

// TestStateMemoryWorstCase fills every connected endpoint's state to both
// bounds and cycles many more endpoints with full states through
// disconnection, then checks the heap of all states against the documented
// bound: live clients times maxStateBytes, plus the retained entries' budget
// and the per-state overhead of the retained count bound.
func TestStateMemoryWorstCase(t *testing.T) {
	const (
		live        = 32
		retainedMax = 64
		budget      = 8 * (maxAnswered + maxUnsolicited)
		departed    = 400
		// Per retained entry and per retained state, with margin: a
		// compacted state's tables are sized for their entries.
		entryBytes = 160
		stateBytes = 1024
	)
	before := heapAlloc()
	srv := NewWithOptions(WithMaxClients(live+1), WithInboundRate(0))
	srv.maxRetained = retainedMax
	srv.retainedBudget = budget
	now := time.Now()
	for range live {
		fillState(registered(t, srv, testID()).state, now)
	}
	for range departed {
		sess := registered(t, srv, testID())
		fillState(sess.state, now)
		srv.unregister(sess)
	}
	used := heapAlloc() - before
	srv.mu.Lock()
	retained, entries, states := len(srv.retained), srv.retainedEntries, len(srv.states)
	srv.mu.Unlock()
	if retained > retainedMax || entries > budget || states != live+retained {
		t.Fatalf("retained %d (max %d), entries %d (budget %d), states %d (want %d)", retained, retainedMax, entries, budget, states, live+retained)
	}
	bound := uint64(live*maxStateBytes + budget*entryBytes + retainedMax*stateBytes)
	t.Logf("%d live and %d departed endpoints with full tables: %.1f MiB of state, bound %.1f MiB; %d states retained with %d entries",
		live, departed, float64(used)/(1<<20), float64(bound)/(1<<20), retained, entries)
	if used > bound {
		t.Fatalf("state holds %d bytes, want at most %d", used, bound)
	}
	runtime.KeepAlive(srv)
}

// TestDisconnectEndsReplacedSession checks that Disconnect also ends a
// session that a newer session of the same endpoint replaced and that has
// not ended yet.
func TestDisconnectEndsReplacedSession(t *testing.T) {
	srv := New()
	id := testID()
	var ended [2]atomic.Bool
	first := &session{id: id, replaced: make(chan []byte, 1), cancel: func() { ended[0].Store(true) }}
	second := &session{id: id, cancel: func() { ended[1].Store(true) }}
	srv.register(first)
	if old, _ := srv.register(second); old != first {
		t.Fatal("second session did not replace the first")
	}
	if !srv.Disconnect(id) {
		t.Fatal("Disconnect returned false")
	}
	if !ended[0].Load() || !ended[1].Load() {
		t.Fatalf("replaced session ended %v, current session ended %v; want both", ended[0].Load(), ended[1].Load())
	}
	if got := srv.Snapshot()["clients_disconnected"]; got != 2 {
		t.Fatalf("clients_disconnected = %d, want 2", got)
	}
	// Once both have unregistered, nothing is left to end.
	srv.unregister(first)
	srv.unregister(second)
	if srv.Disconnect(id) {
		t.Fatal("Disconnect found a session after both ended")
	}
}

// TestMaxClientsHardBound checks that registration enforces WithMaxClients,
// which the check before the WebSocket upgrade cannot do alone for
// handshakes that run concurrently, and that a replacing session does not
// count twice.
func TestMaxClientsHardBound(t *testing.T) {
	srv := NewWithOptions(WithMaxClients(1))
	first := registered(t, srv, testID())
	if _, ok := srv.register(&session{id: testID()}); ok {
		t.Fatal("second endpoint registered beyond WithMaxClients(1)")
	}
	if old, ok := srv.register(&session{id: first.id}); !ok || old != first {
		t.Fatal("session replacing the only client was refused")
	}
}
