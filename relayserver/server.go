// Package relayserver implements the server side of the iroh relay protocol.
//
// It accepts relay WebSocket clients, authenticates them with the relay
// challenge protocol, and forwards relay datagrams between connected endpoint
// ids. It is intentionally small: persistence, metrics, access control, and
// clustering belong above this package.
//
// Between clients the server applies traffic controls: a source may send a
// destination that has not answered it only a few datagrams per window
// ([WithUnsolicitedLimit]), each destination receives at most a set number of
// bytes per second over all sources ([WithInboundRate]), and the number of
// clients can be bounded ([WithMaxClients]). [Server.Disconnect] ends a
// client's sessions, for a host that withdraws an endpoint's access.
//
// # Memory
//
// An idle client costs the server about 72 KiB (measured with
// internal/relayload at 10,000 clients). The traffic controls keep state per
// endpoint, for at most 256 destinations it sends to unsolicited and 512 peers
// it has answered, which matches a node's own bound of 256 connections. A
// state filled to both bounds holds about 81 KiB of heap (TestPeerStateMemory),
// so connected clients that all fill their tables add at most about 81 KiB
// each; their send queues (up to 8 MiB each) bound more. A state outlives its
// endpoint's last session by a minute, with its expired entries removed and
// its tables shrunk to what remains. The states so retained hold at most
// 2^20 table entries together (about 120 MiB) and number at most
// max(4096, n) for a server bounded to n clients ([WithMaxClients]); past
// either bound the state retained longest is dropped
// (TestStateMemoryWorstCase). At 20,000 clients the worst case of all
// traffic-control state is thus about 1.7 GiB.
//
// The Go API is not stable before v1 and may change in any v0 release.
package relayserver

import (
	"container/list"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/tmc/go-iroh/internal/relayproto"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/metrics"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
)

// HTTP headers used by [HTTPAccessControl] requests (upstream
// n0-computer/iroh#4586). Both headers carry the connecting endpoint's ID so
// existing auth services that still read X-Iroh-NodeId continue working.
const (
	HeaderEndpointID = "X-Iroh-Endpoint-Id"
	// HeaderNodeID is deprecated; use [HeaderEndpointID].
	HeaderNodeID = "X-Iroh-NodeId"
)

const (
	captivePortalPath            = "generate_204"
	captivePortalChallengeHeader = "X-Iroh-Challenge"
	captivePortalResponseHeader  = "X-Iroh-Response"
	maxFrameSize                 = 1024 * 1024
	defaultEstablishTimeout      = 30 * time.Second
	defaultCaptivePortalTimeout  = 30 * time.Second
	defaultWriteTimeout          = 2 * time.Second
	defaultClientRate            = 64 * 1024 * 1024
	defaultMaxQueuedBytes        = 8 * 1024 * 1024
	defaultMaxPendingAuth        = 256
)

// Defaults of the traffic controls a relay applies between its clients. The
// values are those of ANet's connectivity design (fork patch F8, review
// finding SR-15).
const (
	// DefaultUnsolicitedLimit and DefaultUnsolicitedWindow bound unsolicited
	// traffic: until a destination has sent a datagram to a source, the
	// source may send it at most DefaultUnsolicitedLimit datagrams of up to
	// 1,500 bytes per DefaultUnsolicitedWindow.
	DefaultUnsolicitedLimit  = 32
	DefaultUnsolicitedWindow = 10 * time.Second
	// DefaultInboundRate bounds the bytes per second the relay forwards to
	// one destination, over all sources together.
	DefaultInboundRate = 8 * 1024 * 1024
)

// maxSentTo bounds a session's destination table. Its keys are chosen by the
// client itself -- one entry per distinct connected peer it addresses -- so the
// table is grown by the sender's own traffic and cannot be left unbounded. A
// full table is cleared rather than grown: the session then remembers only the
// peers it addresses after the reset, so a departure notice can be lost but is
// never sent to a peer that was not written to. A peer that misses the notice
// keeps a relay route until its own loss recovery tears the path down, the same
// as when the notice is dropped by a full send queue.
const maxSentTo = 1024

// Bounds of the per-endpoint state of the unsolicited-traffic limit
// (peerState). They follow a node's own bound of at most 256 connections
// (connectivity-v2 4.1.8): an endpoint has no use for more peers than that.
const (
	// maxUnsolicited bounds an endpoint's table of destinations it sends to
	// unsolicited. Entries whose window has ended and entries that merely
	// cache a solicitation are evicted when the table is full; if every entry
	// is a live window, a datagram to yet another destination is dropped, so
	// a source cannot reset its windows by cycling through more destinations
	// than the table holds. A full table is scanned for entries to evict at
	// most once per unsolicitedScanDivisor-th of a window, and not again
	// before its earliest window ends if the scan found none
	// (peerState.noScanUntil).
	maxUnsolicited = 256
	// unsolicitedScanDivisor sets the least interval between two scans of
	// a source's full table: the window divided by it, 312 ms at the
	// default window. A source that frees one entry at a time, by getting
	// a destination to answer it, therefore cannot make a scan follow every
	// few datagrams.
	unsolicitedScanDivisor = 32
	// maxAnswered bounds an endpoint's set of peers it has sent to. Unlike
	// sentTo it is never cleared: when it is full, the less recently
	// answered half is evicted, so the 256 peers the endpoint answered last
	// stay in it.
	maxAnswered = 512
	// answeredRefresh is how much older than the newest entry, counted in
	// writes to the set, an entry must be before an answer to its peer
	// records the answer again. An entry is therefore rewritten at most once
	// per answeredRefresh writes, and a peer the endpoint answers at least
	// once per answeredRefresh writes is never older than 2*answeredRefresh
	// = maxAnswered/2 writes, which keeps it in the newer half.
	answeredRefresh = maxAnswered / 4
	// stateRetention is how long an endpoint's state outlives its last
	// session, or the unsolicited window if that is longer. A session of the
	// same endpoint that starts within it takes the state over, so a
	// reconnect neither resets the endpoint's windows as a source nor
	// forgets whom it has answered as a destination.
	stateRetention = time.Minute
	// minRetained is the least number of states kept for endpoints without a
	// session; the bound is max(minRetained, the WithMaxClients bound). Past
	// it, the state that has been retained longest is dropped.
	minRetained = 4096
	// maxRetainedEntries bounds the table entries (answered peers and live
	// windows) of all retained states together, so that departed endpoints
	// cannot hold more than about 120 MiB however full their tables were.
	// Past it, the states retained longest are dropped.
	maxRetainedEntries = 1 << 20
	// unsolicitedUnit is the payload size counted as one datagram by the
	// unsolicited-traffic limit: a QUIC packet is at most this large on
	// common paths, and a larger datagram counts once per unit or part of
	// one.
	unsolicitedUnit = 1500
)

// Server is an iroh relay protocol HTTP handler.
type Server struct {
	mu                   sync.Mutex
	clients              map[key.EndpointID]*session
	establishTimeout     time.Duration
	captivePortalTimeout time.Duration
	writeTimeout         time.Duration
	clientRate           int64
	maxQueuedBytes       int64
	pendingAuth          chan struct{}
	accessControl        func(ctx context.Context, id key.EndpointID) error
	// accessExpiry, when set, decides access in place of accessControl and
	// also says until when it holds (WithAccessExpiry).
	accessExpiry       func(ctx context.Context, id key.EndpointID) (time.Time, error)
	minProtocolVersion relay.ProtocolVersion
	relayURLs          atomic.Pointer[relayproto.RelayURLs]
	maxClients         int
	unsolicitedLimit   int
	unsolicitedWindow  time.Duration
	inboundRate        int64
	// retention is max(stateRetention, unsolicitedWindow); maxRetained is
	// max(minRetained, maxClients); retainedBudget is maxRetainedEntries. All
	// are set once options have applied.
	retention      time.Duration
	maxRetained    int
	retainedBudget int
	// disconnectEpoch counts Disconnect calls. A handshake that saw a call
	// between its access check and its registration checks access again, so
	// a session cannot slip past a Disconnect issued while it was being set
	// up.
	disconnectEpoch atomic.Uint64
	// states holds the traffic-control state of every endpoint with a
	// session, and of endpoints whose last session ended less than retention
	// ago. The latter are also in retained, which points into retainedAge, a
	// list of *retainedState ordered by the time the last session ended,
	// oldest first. Guarded by mu.
	states      map[key.EndpointID]*peerState
	retained    map[key.EndpointID]*list.Element
	retainedAge list.List
	// retainedEntries is the sum of retainedState.entries.
	retainedEntries int
	// stateGen numbers peerStates (peerState.gen).
	stateGen atomic.Uint64
	metrics  relayMetrics
}

// retainedState records when the last session of an endpoint ended, and the
// table entries its state holds once compacted (0 until then).
type retainedState struct {
	id      key.EndpointID
	ended   time.Time
	entries int
}

type relayMetrics struct {
	clientsAccepted     atomic.Uint64
	clientsDenied       atomic.Uint64
	clientsRefusedFull  atomic.Uint64
	clientsDisconnected atomic.Uint64
	clientsExpired      atomic.Uint64
	pings               atomic.Uint64
	datagramsForwarded  atomic.Uint64
	datagramsDropped    atomic.Uint64
	unsolicitedDropped  atomic.Uint64
	inboundCapDropped   atomic.Uint64
}

// Option configures a [Server].
type Option func(*Server)

// WithClientRate sets the per-client receive rate limit in bytes per
// second (default 64 MiB/s); <= 0 disables it.
func WithClientRate(bytesPerSecond int64) Option {
	return func(s *Server) { s.clientRate = bytesPerSecond }
}

// WithAccessControl sets a callback invoked after authentication to decide
// whether an endpoint may connect to the relay. Returning a non-nil error
// denies the connection with a ServerDeniesAuth frame.
func WithAccessControl(fn func(ctx context.Context, id key.EndpointID) error) Option {
	return func(s *Server) { s.accessControl = fn }
}

// WithAccessExpiry sets, in place of [WithAccessControl], a callback invoked
// after authentication that decides whether an endpoint may connect and until
// when that holds: a zero time means no end. Returning a non-nil error denies
// the connection with a ServerDeniesAuth frame.
//
// Access is also enforced at the time of each datagram, not only at the
// handshake: once the time a session's access holds until has passed, the
// relay asks fn again before it forwards the next datagram the session
// sends, or the next one addressed to it, and before it answers its next
// ping. When fn refuses, or answers with a time that has passed, the frame
// is dropped and the session ends (clients_expired); otherwise the session
// continues until the new time. A session whose access has ended therefore
// neither sends nor receives another datagram, even before the caller ends
// it with [Server.Disconnect]. fn must be safe for concurrent use and fast:
// it runs on the relay's read loops, once per session and end of access.
func WithAccessExpiry(fn func(ctx context.Context, id key.EndpointID) (time.Time, error)) Option {
	return func(s *Server) { s.accessExpiry = fn }
}

// WithRelayURLs configures the canonical relay URLs accepted for protocol v3
// URL-bound handshake signatures. A server without configured relay URLs does
// not offer protocol v3. If any URL lacks a valid canonical form for signature
// binding, the option leaves the relay URLs unchanged; use [Server.SetRelayURLs]
// to observe validation errors.
func WithRelayURLs(urls ...netaddr.RelayURL) Option {
	return func(s *Server) { _ = s.SetRelayURLs(urls...) }
}

// WithMaxClients bounds the number of connected relay clients. Past it, new
// relay connections are refused with HTTP 503 before the WebSocket upgrade,
// and a handshake that completes while the bound has been reached in the
// meantime is denied. A session that replaces another of the same endpoint
// does not count twice. n <= 0 (the default) means no bound.
func WithMaxClients(n int) Option {
	return func(s *Server) { s.maxClients = n }
}

// WithUnsolicitedLimit sets the unsolicited-traffic limit: until destination D
// has sent at least one datagram to source S, S may send D at most n datagrams
// per window, and further datagrams are dropped. Each datagram of a batch
// counts, and a datagram larger than 1,500 bytes counts once per 1,500 bytes
// or part thereof, so the limit also bounds the bytes a stranger can send:
// 48,000 per window at the default. Windows are fixed, starting at S's first
// unsolicited datagram to D, so up to 2n datagrams can pass in quick
// succession across the end of one window and the start of the next.
//
// The state behind the limit belongs to the endpoints, not to their sessions:
// a reconnect of S does not reset its windows, and D's record of whom it has
// answered survives a reconnect of D and does not depend on the table of
// peers that receive D's departure notice, which is cleared when full. Both
// are kept for a minute, or for one window if that is longer, after an
// endpoint's last session ends.
//
// The default is [DefaultUnsolicitedLimit] per [DefaultUnsolicitedWindow];
// n <= 0 or window <= 0 disables the limit.
func WithUnsolicitedLimit(n int, window time.Duration) Option {
	return func(s *Server) {
		s.unsolicitedLimit = n
		s.unsolicitedWindow = window
	}
}

// WithInboundRate sets the per-destination inbound cap: the bytes per second
// the relay forwards to one client, over all sources together (token bucket,
// burst of one eighth of a second, at least one maximum-size frame). Datagrams
// over the cap are dropped. The default is [DefaultInboundRate]; <= 0
// disables the cap.
func WithInboundRate(bytesPerSecond int64) Option {
	return func(s *Server) { s.inboundRate = bytesPerSecond }
}

// WithMinProtocolVersion sets the minimum relay protocol version the server
// will accept (default [relay.ProtocolOldest]).
func WithMinProtocolVersion(v relay.ProtocolVersion) Option {
	return func(s *Server) { s.minProtocolVersion = v }
}

// SetRelayURLs replaces the server's configured relay URLs for protocol v3
// handshake verification. It is safe for concurrent use. Setting non-empty
// valid URLs enables offering protocol v3 on subsequent connections; setting
// empty URLs disables protocol v3.
func (s *Server) SetRelayURLs(urls ...netaddr.RelayURL) error {
	r, err := relayproto.NewRelayURLs(urls...)
	if err != nil {
		return err
	}
	s.relayURLs.Store(r)
	return nil
}

// HTTPAccessControl returns an access-control function suitable for
// [WithAccessControl] that sends an empty-body HTTP POST to authURL for each
// connecting endpoint. It sets both [HeaderEndpointID] ("X-Iroh-Endpoint-Id")
// and the deprecated [HeaderNodeID] ("X-Iroh-NodeId") to the endpoint's ID, and
// sets an Authorization Bearer header when bearerToken is non-empty. Access is
// granted only on HTTP 200 with response body "true".
func HTTPAccessControl(authURL, bearerToken string, client *http.Client) func(ctx context.Context, id key.EndpointID) error {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return func(ctx context.Context, id key.EndpointID) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, authURL, nil)
		if err != nil {
			return fmt.Errorf("relayserver: build access request: %w", err)
		}
		idStr := id.String()
		req.Header.Set(HeaderEndpointID, idStr)
		req.Header.Set(HeaderNodeID, idStr)
		if bearerToken != "" {
			req.Header.Set("Authorization", "Bearer "+bearerToken)
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("relayserver: access check: %w", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
		if err != nil {
			return fmt.Errorf("relayserver: read access response: %w", err)
		}
		if resp.StatusCode != http.StatusOK || string(body) != "true" {
			return fmt.Errorf("relayserver: access denied (status %d)", resp.StatusCode)
		}
		return nil
	}
}

// New returns a relay server with default settings.
// Use [NewWithOptions] to configure it.
func New() *Server { return NewWithOptions() }

// NewWithOptions returns a relay server configured by opts.
func NewWithOptions(opts ...Option) *Server {
	s := &Server{
		clients:              make(map[key.EndpointID]*session),
		states:               make(map[key.EndpointID]*peerState),
		retained:             make(map[key.EndpointID]*list.Element),
		establishTimeout:     defaultEstablishTimeout,
		captivePortalTimeout: defaultCaptivePortalTimeout,
		writeTimeout:         defaultWriteTimeout,
		clientRate:           defaultClientRate,
		maxQueuedBytes:       defaultMaxQueuedBytes,
		pendingAuth:          make(chan struct{}, defaultMaxPendingAuth),
		minProtocolVersion:   relay.ProtocolOldest,
		unsolicitedLimit:     DefaultUnsolicitedLimit,
		unsolicitedWindow:    DefaultUnsolicitedWindow,
		inboundRate:          DefaultInboundRate,
	}
	for _, o := range opts {
		o(s)
	}
	s.retention = max(stateRetention, s.unsolicitedWindow)
	s.maxRetained = max(minRetained, s.maxClients)
	s.retainedBudget = maxRetainedEntries
	return s
}

// Snapshot returns the server's counter snapshot for [metrics.Registry]:
//
//   - clients_accepted: sessions established.
//   - clients_denied: handshakes refused by the access control.
//   - clients_refused_full: connections refused by [WithMaxClients].
//   - clients_disconnected: sessions ended by [Server.Disconnect], replaced
//     sessions included.
//   - pings: pings answered.
//   - datagrams_forwarded: datagram frames queued for their destination.
//   - datagrams_dropped: datagram frames without a connected destination or
//     dropped by a full destination queue.
//   - datagrams_unsolicited_dropped: datagram frames dropped by the
//     unsolicited-traffic limit.
//   - datagrams_inbound_dropped: datagram frames dropped by the
//     per-destination inbound cap.
func (s *Server) Snapshot() metrics.Snapshot {
	return metrics.Snapshot{
		"clients_accepted":              s.metrics.clientsAccepted.Load(),
		"clients_denied":                s.metrics.clientsDenied.Load(),
		"clients_refused_full":          s.metrics.clientsRefusedFull.Load(),
		"clients_disconnected":          s.metrics.clientsDisconnected.Load(),
		"clients_expired":               s.metrics.clientsExpired.Load(),
		"pings":                         s.metrics.pings.Load(),
		"datagrams_forwarded":           s.metrics.datagramsForwarded.Load(),
		"datagrams_dropped":             s.metrics.datagramsDropped.Load(),
		"datagrams_unsolicited_dropped": s.metrics.unsolicitedDropped.Load(),
		"datagrams_inbound_dropped":     s.metrics.inboundCapDropped.Load(),
	}
}

// Clients returns the number of connected relay clients.
func (s *Server) Clients() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.clients)
}

// Disconnect ends every session of endpoint id at once, and reports whether
// there was one: the current session and any session it replaced that is
// still closing. The client's WebSocket is closed without a close handshake;
// the peers it sent to receive an endpoint-gone notice as on any disconnect.
//
// Disconnect does not refuse the endpoint's next connection: the caller makes
// the access control (see [WithAccessControl]) refuse id first and then calls
// Disconnect. A handshake that passed the access control before that change
// and registers after the call checks access again, so no session of id
// survives the pair of steps.
func (s *Server) Disconnect(id key.EndpointID) bool {
	s.disconnectEpoch.Add(1)
	var live []*session
	s.mu.Lock()
	if st := s.states[id]; st != nil {
		for sess := range st.live {
			live = append(live, sess)
		}
	}
	s.mu.Unlock()
	for _, sess := range live {
		sess.end()
	}
	s.metrics.clientsDisconnected.Add(uint64(len(live)))
	return len(live) > 0
}

// ServeHTTP handles relay WebSocket requests at /relay, net-report latency
// probes at /ping, and captive-portal checks at /generate_204. Rust iroh
// clients require a 200 from /ping before selecting a relay as their home
// relay (iroh-relay/src/http.rs).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch strings.TrimPrefix(r.URL.Path, "/") {
	case relay.RelayRelativePath:
		s.handleRelay(w, r)
	case relay.RelayProbeRelativePath:
		w.WriteHeader(http.StatusOK)
	case captivePortalPath:
		s.handleCaptivePortal(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleCaptivePortal(w http.ResponseWriter, r *http.Request) {
	if s.captivePortalTimeout > 0 {
		rc := http.NewResponseController(w)
		deadline := time.Now().Add(s.captivePortalTimeout)
		_ = rc.SetReadDeadline(deadline)
		_ = rc.SetWriteDeadline(deadline)
	}
	// Close the connection after responding (no HTTP keep-alive), matching
	// upstream n0-computer/iroh#4614.
	w.Header().Set("Connection", "close")
	if challenge := r.Header.Get(captivePortalChallengeHeader); isValidCaptivePortalChallenge(challenge) {
		w.Header().Set(captivePortalResponseHeader, "response "+challenge)
	}
	w.WriteHeader(http.StatusNoContent)
}

func isValidCaptivePortalChallenge(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

type session struct {
	id             key.EndpointID
	version        relayproto.ProtocolVersion
	send           chan *[]byte
	queuedBytes    atomic.Int64
	maxQueuedBytes int64
	replaced       chan []byte
	replaceOnce    sync.Once
	// cancel ends the session (its read and write loops close the
	// WebSocket); conn is closed at once as well. Both are nil for sessions
	// built by tests.
	cancel context.CancelFunc
	conn   *websocket.Conn

	// sentTo holds the peers this session has sent a datagram to, which are
	// exactly the peers that hold a relay route back to it (a client records a
	// route only on receipt, internal/socket/relay_actor.go:888) and so the
	// only ones its departure concerns. It is read and written solely by the
	// session's read goroutine, which also runs the deferred unregister, and
	// needs no lock of its own. The unsolicited-traffic limit does not use it
	// (see peerState.answered).
	sentTo map[key.EndpointID]bool

	// state is the endpoint's traffic-control state, shared with the
	// endpoint's other and later sessions; set by register.
	state *peerState

	// inbound is the per-destination inbound cap, shared by every source that
	// sends to this session; nil when the cap is off.
	inbound *rateLimiter

	// accessUntil is when the session's access ends, in Unix nanoseconds; 0
	// means no end (WithAccessExpiry).
	accessUntil atomic.Int64
}

// peerState is the unsolicited-traffic state of one endpoint ID. It belongs to
// the endpoint, not to a session: every session of the endpoint, including one
// that replaces another and one that starts within stateRetention of the last
// one's end, uses the same peerState. Sessions of different endpoints read
// each other's state, so it has its own lock; no code holds two peerState
// locks at once.
type peerState struct {
	gen uint64 // unique per peerState, never 0

	mu sync.Mutex
	// answered holds the peers this endpoint has sent a datagram to, with
	// the value of answerTick when the answer was last recorded (see
	// answeredRefresh): as a destination, the sources it has answered.
	// Bounded by maxAnswered.
	answered   map[key.EndpointID]uint64
	answerTick uint64
	// out holds, per destination, this endpoint's state as a source under the
	// limit. Bounded by maxUnsolicited.
	out map[key.EndpointID]*unsolicitedState
	// noScanUntil is when out may next be scanned for entries to evict, set
	// by each scan (pruneOutLocked). While out is full before then, a new
	// destination is refused without a scan.
	noScanUntil time.Time

	// live holds the registered sessions using this state: the endpoint's
	// current session and any session it replaced that has not ended yet.
	// Guarded by Server.mu.
	live map[*session]struct{}
}

// unsolicitedState is a source endpoint's state toward one destination.
type unsolicitedState struct {
	// solicitedBy is the gen of the destination's peerState once that state
	// has been seen to hold the source as answered, or 0. While the
	// destination still has that state, the source is not limited and need
	// not look again. A gen rather than a pointer, so that the table does not
	// keep dropped states in memory.
	solicitedBy uint64
	windowStart time.Time
	count       int
}

func (s *Server) handleRelay(w http.ResponseWriter, r *http.Request) {
	if s.maxClients > 0 && s.Clients() >= s.maxClients {
		s.metrics.clientsRefusedFull.Add(1)
		http.Error(w, "relay full", http.StatusServiceUnavailable)
		return
	}
	select {
	case s.pendingAuth <- struct{}{}:
	case <-r.Context().Done():
		return
	default:
		http.Error(w, "too many unauthenticated connections", http.StatusServiceUnavailable)
		return
	}
	pendingAuth := true
	defer func() {
		if pendingAuth {
			<-s.pendingAuth
		}
	}()

	relayURLs := s.relayURLs.Load()
	offeredVersions := s.offeredProtocolVersions(relayURLs)
	offered := offeredWireStrings(offeredVersions)
	if !clientOffersAny(r, offered) {
		w.Header().Set("Upgrade", "websocket")
		if len(offered) > 0 {
			w.Header().Set("Sec-WebSocket-Protocol", strings.Join(offered, ", "))
		}
		w.WriteHeader(http.StatusUpgradeRequired)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols: offered,
	})
	if err != nil {
		return
	}
	conn.SetReadLimit(maxFrameSize)
	ctx := r.Context()
	established := false
	defer func() {
		if established {
			_ = conn.Close(websocket.StatusNormalClosure, "")
		} else {
			_ = conn.CloseNow()
		}
	}()

	version, ok := relayproto.ParseProtocolVersion(conn.Subprotocol())
	if !ok {
		conn.Close(websocket.StatusProtocolError, "bad relay protocol")
		return
	}

	// The session's context ends the session: Disconnect cancels it, and
	// reads and writes on a WebSocket whose context is canceled close the
	// connection.
	ctx, endSession := context.WithCancel(ctx)
	defer endSession()

	authCtx, authCancel := context.WithTimeout(ctx, s.establishTimeout)
	id, err := authenticate(authCtx, conn, version, relayURLs, r.TLS, r.Header.Get(relayproto.ClientAuthHeader))
	if err != nil {
		authCancel()
		return
	}
	epoch := s.disconnectEpoch.Load()
	until, ok := s.allowed(authCtx, conn, id)
	if !ok {
		authCancel()
		return
	}
	<-s.pendingAuth
	pendingAuth = false

	sess := &session{
		id:             id,
		version:        version,
		send:           make(chan *[]byte, relayproto.PerClientSendQueueDepth),
		maxQueuedBytes: s.maxQueuedBytes,
		replaced:       make(chan []byte, 1),
		cancel:         endSession,
		conn:           conn,
	}
	if s.inboundRate > 0 {
		sess.inbound = newRateLimiter(s.inboundRate, max(s.inboundRate/8, maxFrameSize))
	}
	sess.setAccessUntil(until)
	old, ok := s.register(sess)
	if !ok {
		s.metrics.clientsRefusedFull.Add(1)
		deny(authCtx, conn, "relay full")
		authCancel()
		return
	}
	if old != nil {
		old.replace(relayproto.RelayToClientMsg{
			Type:   relayproto.FrameStatus,
			Status: relayproto.StatusSameEndpointIDConnected,
		})
	}
	defer s.unregister(sess)
	// A Disconnect since the access check may have been meant for this
	// endpoint and found no session to end: check again now that the session
	// is registered, where any later Disconnect finds it.
	if s.disconnectEpoch.Load() != epoch {
		until, ok := s.allowed(authCtx, conn, id)
		if !ok {
			authCancel()
			return
		}
		sess.setAccessUntil(until)
	}
	s.metrics.clientsAccepted.Add(1)

	// Confirm the handshake only once the session can be routed to. The client
	// treats the confirmation as permission to send, and peers may already be
	// sending to it; a datagram that arrives before registration is dropped
	// with nothing to tell either side it happened.
	err = confirmAuth(authCtx, conn)
	authCancel()
	if err != nil {
		return
	}
	established = true

	writerCtx, writerCancel := context.WithCancel(ctx)
	defer writerCancel()
	go func() {
		if writeLoop(writerCtx, conn, sess, s.writeTimeout) != nil {
			_ = conn.CloseNow()
		}
	}()
	// The WebSocket read limit also bounds the limiter burst, so every frame
	// passed to wait fits in a full bucket.
	limiter := newByteLimiter(s.clientRate, maxFrameSize)

	var rd relayproto.FrameReader
	for {
		data, err := rd.Read(ctx, conn)
		if err != nil {
			return
		}
		if err := limiter.wait(ctx, len(data)); err != nil {
			return
		}
		msg, err := relayproto.ParseClientToRelayMsgNoCopy(data)
		if err != nil {
			conn.Close(websocket.StatusProtocolError, "bad relay frame")
			return
		}
		s.handleClientMsg(sess, msg)
	}
}

// allowed runs the access control, if any, and denies the handshake when it
// refuses id. until is when the access ends (zero: no end; WithAccessExpiry).
func (s *Server) allowed(ctx context.Context, conn *websocket.Conn, id key.EndpointID) (until time.Time, ok bool) {
	var err error
	switch {
	case s.accessExpiry != nil:
		until, err = s.accessExpiry(ctx, id)
		if err == nil && !until.IsZero() && !time.Now().Before(until) {
			err = errAccessEnded
		}
	case s.accessControl != nil:
		err = s.accessControl(ctx, id)
	}
	if err != nil {
		s.metrics.clientsDenied.Add(1)
		deny(ctx, conn, "not allowed")
		return time.Time{}, false
	}
	return until, true
}

// errAccessEnded is an access decision whose end has already passed.
var errAccessEnded = errors.New("relayserver: access has ended")

// setAccessUntil records when the session's access ends (zero: no end).
func (s *session) setAccessUntil(until time.Time) {
	if until.IsZero() {
		s.accessUntil.Store(0)
		return
	}
	s.accessUntil.Store(max(until.UnixNano(), 1))
}

// accessCurrent reports whether sess may still send and receive at now
// (WithAccessExpiry). Once its access has ended it asks the access decision
// again: a refusal, or an end that has passed, ends the session.
func (s *Server) accessCurrent(sess *session, now time.Time) bool {
	u := sess.accessUntil.Load()
	if u == 0 || now.UnixNano() < u || s.accessExpiry == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.establishTimeout)
	until, err := s.accessExpiry(ctx, sess.id)
	cancel()
	if err == nil && (until.IsZero() || now.Before(until)) {
		sess.setAccessUntil(until)
		return true
	}
	// Only the first caller to see the end counts it; every caller ends the
	// session, which is idempotent.
	if sess.accessUntil.CompareAndSwap(u, -1) {
		s.metrics.clientsExpired.Add(1)
	}
	sess.end()
	return false
}

func (s *Server) offeredProtocolVersions(relayURLs *relayproto.RelayURLs) []relayproto.ProtocolVersion {
	min := s.minProtocolVersion
	if min < relay.ProtocolOldest {
		min = relay.ProtocolOldest
	}
	hasURLs := relayURLs != nil && !relayURLs.IsEmpty()
	all := relayproto.ProtocolVersionsAtLeast(min)
	out := make([]relayproto.ProtocolVersion, 0, len(all))
	for _, v := range all {
		if v.BindsRelayURL() && !hasURLs {
			continue
		}
		out = append(out, v)
	}
	return out
}

func offeredWireStrings(versions []relayproto.ProtocolVersion) []string {
	if len(versions) == 0 {
		return nil
	}
	out := make([]string, len(versions))
	for i, v := range versions {
		out[i] = v.WireString()
	}
	return out
}

func clientOffersAny(r *http.Request, offered []string) bool {
	if len(offered) == 0 {
		return false
	}
	for _, hdr := range r.Header.Values("Sec-WebSocket-Protocol") {
		for tok := range strings.SplitSeq(hdr, ",") {
			if slices.Contains(offered, strings.TrimSpace(tok)) {
				return true
			}
		}
	}
	return false
}

// authenticate verifies the client and returns its endpoint ID. It does not
// confirm the handshake to the client; see confirmAuth.
func authenticate(ctx context.Context, conn *websocket.Conn, version relayproto.ProtocolVersion, relayURLs *relayproto.RelayURLs, state *tls.ConnectionState, clientAuthHeader string) (key.EndpointID, error) {
	if clientAuthHeader != "" {
		auth, err := relayproto.KeyMaterialClientAuthFromHeader(clientAuthHeader)
		if err == nil && auth.Verify(state) == nil {
			return auth.PublicKey.EndpointID(), nil
		}
	}

	var challenge relayproto.ServerChallenge
	if _, err := rand.Read(challenge.Challenge[:]); err != nil {
		return key.EndpointID{}, err
	}
	if err := conn.Write(ctx, websocket.MessageBinary, challenge.AppendTo(nil)); err != nil {
		return key.EndpointID{}, err
	}
	msgType, data, err := conn.Read(ctx)
	if err != nil {
		return key.EndpointID{}, err
	}
	if msgType != websocket.MessageBinary {
		return key.EndpointID{}, fmt.Errorf("%w: got %s", relayproto.ErrNonBinaryMessage, msgType)
	}
	frame, err := relayproto.ParseHandshakeFrame(data)
	if err != nil {
		return key.EndpointID{}, err
	}
	auth, ok := frame.(*relayproto.ClientAuth)
	if !ok {
		deny(ctx, conn, "expected client auth")
		return key.EndpointID{}, errors.New("relayserver: expected client auth")
	}
	if version.BindsRelayURL() {
		if err := relayURLs.Verify(*auth, challenge.Challenge); err != nil {
			deny(ctx, conn, "signature invalid")
			return key.EndpointID{}, err
		}
	} else {
		if err := auth.Verify(challenge); err != nil {
			deny(ctx, conn, "bad auth")
			return key.EndpointID{}, err
		}
	}
	return auth.PublicKey.EndpointID(), nil
}

// confirmAuth tells the client its handshake succeeded. It is separate from
// authenticate so the caller can register the session first.
func confirmAuth(ctx context.Context, conn *websocket.Conn) error {
	return conn.Write(ctx, websocket.MessageBinary, relayproto.ServerConfirmsAuth{}.AppendTo(nil))
}

func deny(ctx context.Context, conn *websocket.Conn, reason string) {
	_ = conn.Write(ctx, websocket.MessageBinary, relayproto.ServerDeniesAuth{Reason: reason}.AppendTo(nil))
}

func writeLoop(ctx context.Context, conn *websocket.Conn, sess *session, timeout time.Duration) error {
	write := func(b []byte) error {
		writeCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return conn.Write(writeCtx, websocket.MessageBinary, b)
	}
	for {
		select {
		case b := <-sess.replaced:
			if err := write(b); err != nil {
				return err
			}
			return errors.New("relayserver: session replaced")
		default:
		}
		select {
		case <-ctx.Done():
			return nil
		case b := <-sess.replaced:
			if err := write(b); err != nil {
				return err
			}
			return errors.New("relayserver: session replaced")
		case b := <-sess.send:
			sess.queuedBytes.Add(-int64(len(*b)))
			err := write(*b)
			relayproto.PutBuf(b)
			if err != nil {
				return err
			}
		}
	}
}

func (s *Server) handleClientMsg(src *session, msg relayproto.ClientToRelayMsg) {
	now := time.Now()
	if !s.accessCurrent(src, now) {
		if msg.Type != relayproto.FramePing {
			s.metrics.datagramsDropped.Add(1)
		}
		return
	}
	switch msg.Type {
	case relayproto.FrameClientToRelayDatagram, relayproto.FrameClientToRelayDatagramBat:
		dst := s.lookup(msg.DstEndpointID)
		if dst == nil || !s.accessCurrent(dst, now) {
			// The destination is not connected here, so there is nowhere to put
			// this datagram. Count it: to the sender an unrouted datagram and a
			// dropped one are indistinguishable, and only the counter separates
			// "nobody was there" from "the queue was full".
			s.metrics.datagramsDropped.Add(1)
			return
		}
		// Drops by the traffic controls look to the sender exactly like a
		// destination that is absent or slow: nothing is sent back.
		if !s.admitUnsolicited(src, dst, unsolicitedCost(msg.Datagrams), time.Now()) {
			s.metrics.unsolicitedDropped.Add(1)
			return
		}
		src.noteSentTo(msg.DstEndpointID)
		if src.state != nil {
			src.state.noteAnswered(dst.id)
		}
		out := relayproto.RelayToClientMsg{
			Type:             relayproto.FrameRelayToClientDatagram,
			RemoteEndpointID: src.id,
			Datagrams:        msg.Datagrams,
		}
		if dst.inbound != nil && !dst.inbound.allow(out.EncodedLen(), time.Now()) {
			s.metrics.inboundCapDropped.Add(1)
			return
		}
		// Dropped datagrams surface downstream as QUIC loss and retransmission;
		// count them so overload is visible without packet captures.
		if !dst.enqueue(out) {
			s.metrics.datagramsDropped.Add(1)
			return
		}
		s.metrics.datagramsForwarded.Add(1)
	case relayproto.FramePing:
		s.metrics.pings.Add(1)
		src.enqueue(relayproto.RelayToClientMsg{Type: relayproto.FramePong, Ping: msg.Ping})
	}
}

// unsolicitedCost is what d counts against the unsolicited-traffic limit: the
// number of datagrams in it (one, or for a batch one per segment), or the
// number of unsolicitedUnit-sized pieces its payload fills, whichever is
// larger.
func unsolicitedCost(d relayproto.Datagrams) int {
	n := 1
	if d.SegmentSize > 0 && len(d.Contents) > 0 {
		n = (len(d.Contents) + int(d.SegmentSize) - 1) / int(d.SegmentSize)
	}
	return max(n, (len(d.Contents)+unsolicitedUnit-1)/unsolicitedUnit)
}

// admitUnsolicited applies the unsolicited-traffic limit to n datagrams from
// src to dst and reports whether they may be forwarded. It runs on src's read
// goroutine.
func (s *Server) admitUnsolicited(src, dst *session, n int, now time.Time) bool {
	if s.unsolicitedLimit <= 0 || s.unsolicitedWindow <= 0 {
		return true
	}
	ss, ds := src.state, dst.state
	if ss == nil || ds == nil {
		return false // only a session that was never registered has no state
	}
	ss.mu.Lock()
	st := ss.out[dst.id]
	solicited := st != nil && st.solicitedBy == ds.gen
	ss.mu.Unlock()
	if solicited {
		return true
	}
	// Ask the destination's state with the source's lock released: no code
	// holds two peerState locks.
	answered := ds.hasAnswered(src.id)

	ss.mu.Lock()
	defer ss.mu.Unlock()
	st = ss.out[dst.id]
	if answered {
		// Remember it, so later datagrams skip dst's lock. While the table
		// is full the entry is not made, which costs the lookup in dst's
		// state again but no scan of the table (noScanUntil).
		if st == nil {
			st = ss.newUnsolicitedLocked(dst.id, now, s.unsolicitedWindow)
		}
		if st != nil {
			st.solicitedBy = ds.gen
		}
		return true
	}
	if st == nil {
		if st = ss.newUnsolicitedLocked(dst.id, now, s.unsolicitedWindow); st == nil {
			return false
		}
	}
	st.solicitedBy = 0
	if now.Sub(st.windowStart) >= s.unsolicitedWindow {
		st.windowStart = now
		st.count = 0
	}
	if st.count+n > s.unsolicitedLimit {
		return false
	}
	st.count += n
	return true
}

// newUnsolicitedLocked returns a new entry for id in p's table of
// destinations, or nil when the table is full and no entry can be evicted now.
// A full table is scanned for entries to evict at most once per
// window/unsolicitedScanDivisor, and not again before its earliest window ends
// if the scan found none, so a source that keeps its table full cannot make
// its datagrams cost a scan each. p.mu is held.
func (p *peerState) newUnsolicitedLocked(id key.EndpointID, now time.Time, window time.Duration) *unsolicitedState {
	if p.out == nil {
		p.out = make(map[key.EndpointID]*unsolicitedState)
	}
	if len(p.out) >= maxUnsolicited {
		if now.Before(p.noScanUntil) {
			return nil
		}
		p.pruneOutLocked(now, window)
		if len(p.out) >= maxUnsolicited {
			return nil
		}
	}
	st := &unsolicitedState{windowStart: now}
	p.out[id] = st
	return st
}

// pruneOutLocked deletes the entries of p.out that cache a solicitation or
// whose window has ended, and sets p.noScanUntil: one scan interval from now,
// or, if the table is still full, the end of its earliest window if that is
// later. p.mu is held.
func (p *peerState) pruneOutLocked(now time.Time, window time.Duration) {
	var earliest time.Time
	for k, st := range p.out {
		if st.solicitedBy != 0 || now.Sub(st.windowStart) >= window {
			delete(p.out, k)
			continue
		}
		if end := st.windowStart.Add(window); earliest.IsZero() || end.Before(earliest) {
			earliest = end
		}
	}
	p.noScanUntil = now.Add(window / unsolicitedScanDivisor)
	if len(p.out) >= maxUnsolicited && earliest.After(p.noScanUntil) {
		p.noScanUntil = earliest
	}
}

// compact prepares the state of an endpoint without a session for
// retention: it keeps only the live windows of out and the answered set, in
// tables allocated for what remains, and returns the number of entries kept.
// A cached solicitation is found again in the destination's state, and a
// window that has ended starts afresh either way, so compacting changes no
// decision.
func (p *peerState) compact(now time.Time, window time.Duration) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneOutLocked(now, window)
	p.out = shrink(p.out)
	p.answered = shrink(p.answered)
	return len(p.out) + len(p.answered)
}

// shrink returns a copy of m in a table sized for its entries, or nil if m is
// empty. Go maps do not release space when entries are deleted.
func shrink[V any](m map[key.EndpointID]V) map[key.EndpointID]V {
	if len(m) == 0 {
		return nil
	}
	out := make(map[key.EndpointID]V, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// hasAnswered reports whether the endpoint has sent a datagram to id.
func (p *peerState) hasAnswered(id key.EndpointID) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.answered[id]
	return ok
}

// noteAnswered records that the endpoint has sent a datagram to id.
func (p *peerState) noteAnswered(id key.EndpointID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	last, ok := p.answered[id]
	if ok && p.answerTick-last < answeredRefresh {
		return
	}
	if p.answered == nil {
		p.answered = make(map[key.EndpointID]uint64)
	} else if !ok && len(p.answered) >= maxAnswered {
		p.evictAnsweredLocked()
	}
	p.answerTick++
	p.answered[id] = p.answerTick
}

// evictAnsweredLocked removes the less recently answered half of the full
// answered set. Every write takes a new tick, so the ticks are distinct and
// the newer half is kept exactly. Sorting once per maxAnswered/2 insertions
// keeps the cost per insertion small. p.mu is held.
func (p *peerState) evictAnsweredLocked() {
	ticks := make([]uint64, 0, len(p.answered))
	for _, t := range p.answered {
		ticks = append(ticks, t)
	}
	slices.Sort(ticks)
	cutoff := ticks[len(ticks)/2]
	for id, t := range p.answered {
		if t < cutoff {
			delete(p.answered, id)
		}
	}
}

// end ends the session: its loops stop and its WebSocket closes.
func (s *session) end() {
	if s.cancel != nil {
		s.cancel()
	}
	if s.conn != nil {
		_ = s.conn.CloseNow()
	}
}

// register makes sess the endpoint's current session and gives it the
// endpoint's state. It returns the session sess replaces, if any. It refuses
// sess (ok false) when it would be a new client beyond WithMaxClients.
func (s *Server) register(sess *session) (old *session, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old = s.clients[sess.id]
	if s.maxClients > 0 && old == nil && len(s.clients) >= s.maxClients {
		return nil, false
	}
	s.sweepLocked(time.Now())
	st := s.states[sess.id]
	if st == nil {
		st = &peerState{gen: s.stateGen.Add(1)}
		s.states[sess.id] = st
	}
	if e := s.retained[sess.id]; e != nil {
		s.retainedAge.Remove(e)
		delete(s.retained, sess.id)
		s.retainedEntries -= e.Value.(*retainedState).entries
	}
	if st.live == nil {
		st.live = make(map[*session]struct{}, 1)
	}
	st.live[sess] = struct{}{}
	sess.state = st
	s.clients[sess.id] = sess
	return old, true
}

func (s *Server) unregister(sess *session) {
	var (
		retain *peerState
		elem   *list.Element
	)
	s.mu.Lock()
	now := time.Now()
	if st := sess.state; st != nil && s.states[sess.id] == st {
		delete(st.live, sess)
		if len(st.live) == 0 {
			elem = s.retainLocked(sess.id, now)
			retain = st
		}
	}
	if s.clients[sess.id] == sess {
		delete(s.clients, sess.id)
		// Tell only the peers this session sent to, as iroh does. Telling
		// every client would publish the endpoint id of everyone who ever
		// disconnects to the whole relay population, and would turn one
		// connect and disconnect into a write to every client.
		for id := range sess.sentTo {
			if peer := s.clients[id]; peer != nil {
				peer.enqueue(relayproto.RelayToClientMsg{Type: relayproto.FrameEndpointGone, EndpointGone: sess.id})
			}
		}
	}
	s.mu.Unlock()
	if retain == nil || elem == nil {
		return
	}
	// Compact outside s.mu, which is held on every datagram's lookup. A
	// session that takes the state over in the meantime is not affected (see
	// compact); it also takes the state out of retained, which the check
	// below notices.
	n := retain.compact(now, s.unsolicitedWindow)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retained[sess.id] != elem {
		return
	}
	elem.Value.(*retainedState).entries = n
	s.retainedEntries += n
	for s.retainedEntries > s.retainedBudget && s.retainedAge.Len() > 0 {
		s.dropRetainedLocked(s.retainedAge.Front())
	}
}

// retainLocked keeps the state of endpoint id, whose last session has just
// ended, for s.retention, and returns its place in s.retainedAge, or nil if
// the state is dropped at once. If s.maxRetained states are retained already,
// the one retained longest is dropped. s.mu is held.
func (s *Server) retainLocked(id key.EndpointID, now time.Time) *list.Element {
	s.sweepLocked(now)
	if s.maxRetained <= 0 {
		delete(s.states, id)
		return nil
	}
	if len(s.retained) >= s.maxRetained {
		s.dropRetainedLocked(s.retainedAge.Front())
	}
	e := s.retainedAge.PushBack(&retainedState{id: id, ended: now})
	s.retained[id] = e
	return e
}

// sweepLocked drops the retained states older than s.retention. The list is
// ordered by age, so the cost is proportional to the states dropped. s.mu is
// held.
func (s *Server) sweepLocked(now time.Time) {
	for e := s.retainedAge.Front(); e != nil; e = s.retainedAge.Front() {
		if now.Sub(e.Value.(*retainedState).ended) < s.retention {
			return
		}
		s.dropRetainedLocked(e)
	}
}

// dropRetainedLocked drops the retained state at e. s.mu is held.
func (s *Server) dropRetainedLocked(e *list.Element) {
	r := e.Value.(*retainedState)
	s.retainedAge.Remove(e)
	delete(s.retained, r.id)
	delete(s.states, r.id)
	s.retainedEntries -= r.entries
}

func (s *Server) lookup(id key.EndpointID) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.clients[id]
}

func (s *session) enqueue(msg relayproto.RelayToClientMsg) bool {
	// If a packet exceeds MaxPacketSize, that is an issue with the sender, not
	// the receiver. Drop the packet rather than sending an unparseable frame
	// that would disconnect the receiver (upstream n0-computer/iroh#4694).
	if msg.PayloadLen() > relayproto.MaxPacketSize {
		return false
	}
	b := relayproto.GetBuf(msg.EncodedLen())
	*b = msg.AppendTo((*b)[:0])
	n := int64(len(*b))
	for {
		queued := s.queuedBytes.Load()
		if n > s.maxQueuedBytes || queued > s.maxQueuedBytes-n {
			relayproto.PutBuf(b)
			return false
		}
		if s.queuedBytes.CompareAndSwap(queued, queued+n) {
			break
		}
	}
	select {
	case s.send <- b:
		return true
	default:
		s.queuedBytes.Add(-n)
		relayproto.PutBuf(b)
		return false
	}
}

// noteSentTo records that s has sent a datagram to id, so that id learns when s
// goes away. See maxSentTo for the table bound.
func (s *session) noteSentTo(id key.EndpointID) {
	if s.sentTo[id] {
		return
	}
	if s.sentTo == nil {
		s.sentTo = make(map[key.EndpointID]bool)
	} else if len(s.sentTo) >= maxSentTo {
		clear(s.sentTo)
	}
	s.sentTo[id] = true
}

func (s *session) replace(msg relayproto.RelayToClientMsg) {
	s.replaceOnce.Do(func() {
		s.replaced <- msg.AppendTo(nil)
	})
}

// rateLimiter is a token bucket that drops instead of waiting, for use from
// several goroutines.
type rateLimiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newRateLimiter(rate, burst int64) *rateLimiter {
	return &rateLimiter{rate: float64(rate), burst: float64(burst), tokens: float64(burst), last: time.Now()}
}

// allow takes n tokens if the bucket holds them and reports whether it did.
func (l *rateLimiter) allow(n int, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.After(l.last) {
		l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
		l.last = now
	}
	if l.tokens < float64(n) {
		return false
	}
	l.tokens -= float64(n)
	return true
}

type byteLimiter struct {
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newByteLimiter(rate int64, burst int) *byteLimiter {
	now := time.Now()
	return &byteLimiter{
		rate:   float64(rate),
		burst:  float64(burst),
		tokens: float64(burst),
		last:   now,
	}
}

func (l *byteLimiter) wait(ctx context.Context, n int) error {
	if l.rate <= 0 {
		return nil
	}
	for {
		now := time.Now()
		l.tokens += now.Sub(l.last).Seconds() * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.last = now
		if l.tokens >= float64(n) {
			l.tokens -= float64(n)
			return nil
		}

		wait := time.Duration((float64(n) - l.tokens) / l.rate * float64(time.Second))
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
