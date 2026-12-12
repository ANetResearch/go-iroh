// Package qad implements the server side of QUIC Address Discovery (QAD) as
// iroh relays serve it next to the relay protocol.
//
// A QAD server is a QUIC listener, by convention on UDP port 7842 of the
// relay host, that accepts connections with the ALPN "/iroh-qad/0" and reports
// to each client the source address and port it observed for the client's
// packets, in an OBSERVED_ADDRESS frame (draft-seemann-quic-address-discovery).
// The client learns its reflexive address, the address its NAT maps it to,
// which iroh endpoints advertise as a NAT-traversal candidate. The server
// presents the relay's ordinary WebPKI certificate; clients verify it against
// the relay's host name.
//
// The behaviour follows the Rust reference, iroh-relay/src/quic.rs (iroh 1.7):
// no streams and no datagrams are accepted, the server never sends application
// data, and it waits for the client to close the connection with code 1 and
// reason "finished". Unlike the reference, this server bounds what a client can
// hold: the number of open connections in total, per client host and per client
// network, the lifetime of a connection, and the number of handshakes in
// progress, above which a client must first prove its address with a QUIC
// Retry. When every connection slot is taken, a new client takes over the slot
// of the oldest connection that has had its report, so that holding
// connections open cannot deny the service to others; only an attempt whose
// address is proven, by a Retry or by a completed handshake, may take over a
// slot. The per-host and per-network bounds work the same way: a proven
// attempt from a host or network at its bound takes over the slot of that
// host's or network's oldest connection that has had its report, so that a
// few addresses of a shared network cannot deny the service to the rest of
// it.
//
// The server logs nothing. It keeps counters only ([Server.Snapshot]) and
// never records a client address beyond the lifetime of its connection.
//
// The Go API is not stable before v1 and may change in any v0 release.
package qad

import (
	"container/list"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	itls "github.com/tmc/go-iroh/internal/itls/tls"
	quic "github.com/tmc/go-iroh/internal/qng"
	"github.com/tmc/go-iroh/metrics"
)

// Wire constants shared with iroh's QAD client and server
// (iroh-relay/src/quic.rs, iroh-relay/src/defaults.rs).
const (
	// ALPN is the application protocol of QUIC Address Discovery.
	ALPN = "/iroh-qad/0"
	// DefaultPort is the conventional UDP port of a relay's QAD service.
	DefaultPort = 7842
	// CloseCode is the QUIC application error code used to end a QAD
	// connection normally.
	CloseCode = 1
	// CloseReason is the reason phrase sent with [CloseCode].
	CloseReason = "finished"
	// BusyCode and BusyReason close a connection whose handshake completed
	// while its host already held MaxConnsPerHost connections, or its
	// network MaxConnsPerNetwork. They are specific to this server; iroh
	// clients treat any close alike.
	BusyCode   = 2
	BusyReason = "busy"
)

// Defaults of [Config]. An open QAD connection costs the server about 100 KiB
// of resident memory (measured with relayserver/internal/relayload: 1,000
// connections held open added 98 MiB), so DefaultMaxConns bounds the memory
// clients can hold at about 400 MiB.
const (
	DefaultMaxConns           = 4096
	DefaultMaxConnsPerHost    = 64
	DefaultMaxConnsPerNetwork = 256
	DefaultMaxLifetime        = time.Minute
	DefaultIdleTimeout        = 30 * time.Second
	DefaultHandshakeTimeout   = 5 * time.Second
	DefaultRetryAbove         = 64
)

// defaultEvictAfter is how long a connection must have been established
// before a new client may take over its slot when MaxConns is reached. The
// server reports the client's address in reply to the client's first 1-RTT
// packet, so after this time the report has been delivered unless the round
// trip takes longer.
const defaultEvictAfter = 2 * time.Second

// maxEvicting bounds the evicted connections that are still closing, during
// which the server holds up to this many connections beyond MaxConns.
const maxEvicting = 64

// Config configures a [Server].
type Config struct {
	// GetCertificate returns the certificate presented in a handshake: the
	// relay's certificate for its host name. It is called for every
	// handshake, so a certificate that the caller reloads takes effect for
	// new connections at once. The ClientHelloInfo carries the client's
	// server name, protocols, versions, cipher suites, signature schemes and
	// curves; its Conn is nil and its Context returns nil. Required.
	GetCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)

	// MaxConns bounds the connections open at once, handshakes included.
	// At the bound, an attempt must first prove its address with a Retry;
	// a proven attempt then takes over the slot of the oldest connection
	// that has been established for at least two seconds, and so has had
	// its report; that connection is closed with [CloseCode]. If no
	// connection qualifies, the attempt is refused. An attempt whose address
	// is not proven never closes another connection, so spoofed Initials
	// cannot evict anyone. 0 means [DefaultMaxConns].
	MaxConns int
	// MaxConnsPerHost bounds the connections open at once from one client
	// host: one IPv4 address or one IPv6 /64. At the bound, a proven attempt
	// from that host takes over the slot of the host's oldest connection
	// that has had its report, as at MaxConns; if none qualifies, it is
	// refused. 0 means [DefaultMaxConnsPerHost]; negative disables the
	// bound.
	MaxConnsPerHost int
	// MaxConnsPerNetwork bounds the connections open at once from one client
	// network: one IPv4 /24 or one IPv6 /48, the smallest block that is
	// commonly assigned to a single customer. At the bound, a proven attempt
	// from that network takes over the slot of the network's oldest
	// connection that has had its report; if none qualifies, it is refused.
	// 0 means [DefaultMaxConnsPerNetwork]; negative disables the bound.
	MaxConnsPerNetwork int
	// MaxLifetime is how long a connection may stay open; the server then
	// closes it with [CloseCode]. go-iroh clients close a QAD connection as
	// soon as they have their report; iroh clients keep it open and open a
	// new one at their next net report. 0 means [DefaultMaxLifetime];
	// negative disables the bound.
	MaxLifetime time.Duration
	// IdleTimeout is the QUIC idle timeout the server offers. 0 means
	// [DefaultIdleTimeout].
	IdleTimeout time.Duration
	// HandshakeTimeout bounds a handshake. 0 means [DefaultHandshakeTimeout].
	HandshakeTimeout time.Duration
	// RetryAbove is the number of handshakes in progress from which a new
	// connection attempt must first validate its source address with a QUIC
	// Retry (RFC 9000 section 8.1.2), so that attempts from spoofed addresses
	// cannot hold handshake state. 0 means [DefaultRetryAbove]; negative
	// demands a Retry from every attempt.
	RetryAbove int
}

func (c Config) withDefaults() Config {
	if c.MaxConns <= 0 {
		c.MaxConns = DefaultMaxConns
	}
	if c.MaxConnsPerHost == 0 {
		c.MaxConnsPerHost = DefaultMaxConnsPerHost
	}
	if c.MaxConnsPerNetwork == 0 {
		c.MaxConnsPerNetwork = DefaultMaxConnsPerNetwork
	}
	if c.MaxLifetime == 0 {
		c.MaxLifetime = DefaultMaxLifetime
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = DefaultIdleTimeout
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if c.RetryAbove == 0 {
		c.RetryAbove = DefaultRetryAbove
	}
	return c
}

// Errors returned when a connection attempt is refused. A refused client
// receives a CONNECTION_CLOSE with CONNECTION_REFUSED; the error text is never
// sent.
var (
	ErrServerClosed = errors.New("qad: server closed")
	errTooManyConns = errors.New("qad: too many connections")
	errTooManyHost  = errors.New("qad: too many connections from one host or network")
)

// Server is a QUIC Address Discovery server. Create one with [Listen] or
// [Serve]; it runs until [Server.Close].
type Server struct {
	cfg      Config
	pc       net.PacketConn
	ownsPC   bool
	tr       *quic.Transport
	ln       *quic.Listener
	acceptWG sync.WaitGroup
	cert     atomic.Pointer[certPair]

	mu         sync.Mutex
	closed     bool
	conns      int                         // open connections, handshakes included
	evicting   int                         // evicted connections not yet ended; counted in conns
	perPrefix  map[netip.Prefix]int        // counted connections per client host and network
	open       map[*quic.Conn]*established // established connections
	byAge      list.List                   // of *established, oldest first
	evictAfter time.Duration               // defaultEvictAfter; tests shorten it
	handshakes atomic.Int64                // handshakes in progress

	// prefixAge holds, per client host and network, the established
	// connections counted toward that prefix (tracker.hostCounted), oldest
	// first; a prefix without one has no entry.
	prefixAge map[netip.Prefix]*list.List

	m serverMetrics
}

// established is an established connection: its tracker, when its
// handshake completed, how to stop its lifetime timer, and its places in
// Server.byAge and in the age lists of its host and network
// (Server.prefixAge), each nil when it is not in that list (evicted, ended,
// or not counted toward its prefixes).
type established struct {
	conn     *quic.Conn
	t        *tracker
	since    time.Time
	stop     func()
	elem     *list.Element
	hostElem *list.Element
	netElem  *list.Element
}

type serverMetrics struct {
	accepted         atomic.Uint64
	refused          atomic.Uint64
	retries          atomic.Uint64
	handshakesFailed atomic.Uint64
	lifetimeClosed   atomic.Uint64
	evicted          atomic.Uint64
}

// certPair caches the conversion of the caller's certificate to the QUIC
// stack's TLS type, keyed by the pointer GetCertificate returned.
type certPair struct {
	src *tls.Certificate
	dst *itls.Certificate
}

// Listen binds a UDP socket on addr (for example ":7842", which on most
// systems accepts IPv4 and IPv6) and serves QAD on it.
func Listen(addr string, cfg Config) (*Server, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	s, err := serve(pc, cfg, true)
	if err != nil {
		pc.Close()
		return nil, err
	}
	return s, nil
}

// Serve serves QAD on pc, which the server uses exclusively from now on. Close
// does not close pc; the caller closes it after [Server.Close].
func Serve(pc net.PacketConn, cfg Config) (*Server, error) {
	return serve(pc, cfg, false)
}

func serve(pc net.PacketConn, cfg Config, ownsPC bool) (*Server, error) {
	if cfg.GetCertificate == nil {
		return nil, errors.New("qad: Config.GetCertificate is required")
	}
	s := &Server{
		cfg:        cfg.withDefaults(),
		pc:         pc,
		ownsPC:     ownsPC,
		perPrefix:  make(map[netip.Prefix]int),
		prefixAge:  make(map[netip.Prefix]*list.List),
		open:       make(map[*quic.Conn]*established),
		evictAfter: defaultEvictAfter,
	}
	s.tr = &quic.Transport{
		Conn:                pc,
		VerifySourceAddress: s.verifySourceAddress,
		ConnContext:         s.connContext,
	}
	tlsConf := &itls.Config{
		MinVersion:             itls.VersionTLS13,
		MaxVersion:             itls.VersionTLS13,
		NextProtos:             []string{ALPN},
		SessionTicketsDisabled: true,
		GetCertificate:         s.getCertificate,
	}
	quicConf := &quic.Config{
		HandshakeIdleTimeout: s.cfg.HandshakeTimeout,
		MaxIdleTimeout:       s.cfg.IdleTimeout,
		// QAD carries no application data: no streams, no datagrams, and
		// minimal flow-control windows (iroh-relay/src/quic.rs:107-113).
		MaxIncomingStreams:             -1,
		MaxIncomingUniStreams:          -1,
		EnableDatagrams:                false,
		InitialStreamReceiveWindow:     1024,
		MaxStreamReceiveWindow:         1024,
		InitialConnectionReceiveWindow: 1024,
		MaxConnectionReceiveWindow:     1024,
		DisablePathMTUDiscovery:        true,
		Allow0RTT:                      false,
		SendObservedAddressReports:     true,
	}
	ln, err := s.tr.Listen(tlsConf, quicConf)
	if err != nil {
		s.tr.Close()
		return nil, fmt.Errorf("qad: listen: %w", err)
	}
	s.ln = ln
	s.acceptWG.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Addr returns the server's UDP address.
func (s *Server) Addr() net.Addr { return s.pc.LocalAddr() }

// Conns returns the number of connections open now, handshakes included.
func (s *Server) Conns() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

// Snapshot returns the server's counters for [metrics.Registry]:
//
//   - connections_accepted: handshakes completed. Each such client is sent
//     one OBSERVED_ADDRESS report per distinct address it uses, provided it
//     negotiated address discovery, as go-iroh and iroh clients do.
//   - initials_refused: Initial packets refused because of MaxConns,
//     MaxConnsPerHost or MaxConnsPerNetwork (a client's first flight can span
//     two Initial packets), plus connections closed with [BusyCode] after
//     their handshake because their host or network was over its bound.
//   - retries_sent: Initial packets answered with a Retry.
//   - handshakes_failed: handshakes that failed or timed out.
//   - lifetime_closed: connections closed because of MaxLifetime.
//   - connections_evicted: connections closed to give their slot to a new
//     client at MaxConns.
func (s *Server) Snapshot() metrics.Snapshot {
	return metrics.Snapshot{
		"connections_accepted": s.m.accepted.Load(),
		"initials_refused":     s.m.refused.Load(),
		"retries_sent":         s.m.retries.Load(),
		"handshakes_failed":    s.m.handshakesFailed.Load(),
		"lifetime_closed":      s.m.lifetimeClosed.Load(),
		"connections_evicted":  s.m.evicted.Load(),
	}
}

// Close stops accepting connections, closes every open connection with
// [CloseCode] and [CloseReason], and releases the socket if [Listen] opened
// it. It is safe to call more than once.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	open := make([]*quic.Conn, 0, len(s.open))
	for c, e := range s.open {
		e.stop()
		open = append(open, c)
	}
	s.mu.Unlock()

	err := s.ln.Close()
	var wg sync.WaitGroup
	for _, c := range open {
		wg.Go(func() { _ = c.CloseWithError(CloseCode, CloseReason) })
	}
	wg.Wait()
	if terr := s.tr.Close(); err == nil {
		err = terr
	}
	s.acceptWG.Wait()
	if s.ownsPC {
		if perr := s.pc.Close(); err == nil && !errors.Is(perr, net.ErrClosed) {
			err = perr
		}
	}
	if errors.Is(err, quic.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		err = nil
	}
	return err
}

// clientKeys returns the per-host bucket of addr (the IPv4 address, or the
// IPv6 /64) and its per-network bucket (the IPv4 /24, or the IPv6 /48).
func clientKeys(addr net.Addr) (host, network netip.Prefix, ok bool) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return netip.Prefix{}, netip.Prefix{}, false
	}
	ip, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.Prefix{}, netip.Prefix{}, false
	}
	ip = ip.Unmap()
	hostBits, netBits := 32, 24
	if ip.Is6() {
		hostBits, netBits = 64, 48
	}
	host, err := ip.Prefix(hostBits)
	if err != nil {
		return netip.Prefix{}, netip.Prefix{}, false
	}
	network, err = ip.Prefix(netBits)
	if err != nil {
		return netip.Prefix{}, netip.Prefix{}, false
	}
	return host, network, true
}

// clientFullLocked reports whether host or network already holds as many
// counted connections as its bound allows. s.mu must be held.
func (s *Server) clientFullLocked(host, network netip.Prefix) bool {
	return (s.cfg.MaxConnsPerHost > 0 && s.perPrefix[host] >= s.cfg.MaxConnsPerHost) ||
		(s.cfg.MaxConnsPerNetwork > 0 && s.perPrefix[network] >= s.cfg.MaxConnsPerNetwork)
}

// countClientLocked adds delta to the counts of host and network. s.mu must
// be held.
func (s *Server) countClientLocked(host, network netip.Prefix, delta int) {
	for _, p := range [2]netip.Prefix{host, network} {
		if n := s.perPrefix[p] + delta; n > 0 {
			s.perPrefix[p] = n
		} else {
			delete(s.perPrefix, p)
		}
	}
}

// perClientBounds reports whether either per-client bound is enabled.
func (s *Server) perClientBounds() bool {
	return s.cfg.MaxConnsPerHost > 0 || s.cfg.MaxConnsPerNetwork > 0
}

// verifySourceAddress asks for a Retry when too many handshakes are in
// progress, when every connection slot is taken, and when the source's host
// or network is already at its bound. It runs before connContext for
// attempts without a valid token. In the last two cases only the attempt
// that returns through the Retry, with a proven address, may take over the
// slot of an older connection in connContext, and if none qualifies it is
// refused there before the server does any TLS work for it.
func (s *Server) verifySourceAddress(addr net.Addr) bool {
	retry := s.cfg.RetryAbove < 0 || s.handshakes.Load() >= int64(s.cfg.RetryAbove)
	if !retry {
		s.mu.Lock()
		retry = s.conns-s.evicting >= s.cfg.MaxConns
		if !retry && s.perClientBounds() {
			if host, network, ok := clientKeys(addr); ok {
				retry = s.clientFullLocked(host, network)
			}
		}
		s.mu.Unlock()
	}
	if retry {
		s.m.retries.Add(1)
	}
	return retry
}

type trackerKey struct{}

// tracker follows one connection from its first Initial to its end.
type tracker struct {
	s           *Server
	host        netip.Prefix
	network     netip.Prefix
	hasHost     bool
	handshaking atomic.Bool
	release     sync.Once
	// hostCounted reports whether the connection counts toward its host's
	// MaxConnsPerHost and its network's MaxConnsPerNetwork; evicted, that
	// it was closed to free its slot; ended, that end has run. All guarded
	// by s.mu.
	hostCounted bool
	evicted     bool
	ended       bool
}

// handshakeDone records that the connection's handshake completed.
func (t *tracker) handshakeDone() {
	if t.handshaking.CompareAndSwap(true, false) {
		t.s.handshakes.Add(-1)
	}
}

// end releases the connection's slots. It runs once, when the connection's
// context ends (close, idle timeout, failed handshake), with the cause.
func (t *tracker) end(cause error) {
	t.release.Do(func() {
		if t.handshaking.CompareAndSwap(true, false) {
			t.s.handshakes.Add(-1)
			if !closedAfterHandshake(cause) {
				t.s.m.handshakesFailed.Add(1)
			}
		}
		s := t.s
		s.mu.Lock()
		s.conns--
		t.ended = true
		if t.evicted {
			s.evicting--
		}
		if t.hostCounted {
			s.countClientLocked(t.host, t.network, -1)
		}
		s.mu.Unlock()
	})
}

// closedAfterHandshake reports whether a connection that ended before
// acceptLoop received it had nevertheless completed its handshake: the client
// closed it with an application error, which QUIC carries only in a 1-RTT
// packet (RFC 9000 section 10.2.3), and the server reads 1-RTT packets only
// after the client's Finished. go-iroh clients close this way as soon as they
// have their report, which can be before acceptLoop runs.
func closedAfterHandshake(cause error) bool {
	var ae *quic.ApplicationError
	return errors.As(cause, &ae) && ae.Remote
}

// connContext admits or refuses a new connection attempt and starts tracking
// it. Unless the attempt came back through a Retry, its client address may be
// spoofed, so it counts only toward MaxConns and the handshakes in progress
// (from RetryAbove on, verifySourceAddress makes attempts pass a Retry); it
// counts toward its host's MaxConnsPerHost and its network's
// MaxConnsPerNetwork once the handshake has completed, which proves the
// address (admitClient). Otherwise a party spoofing a victim's address could
// use up the victim's per-host slots.
//
// Only an attempt with a proven address takes over the slot of an older
// connection: at its host's or network's bound, the slot of that prefix's
// oldest connection that has had its report; at MaxConns, the slot of the
// oldest such connection of all. An unproven attempt at MaxConns is refused
// (verifySourceAddress normally sends it through a Retry first), so that a
// spoofed Initial cannot close a connection.
func (s *Server) connContext(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
	host, network, hasHost := clientKeys(info.RemoteAddr)
	countHost := hasHost && info.AddrVerified && s.perClientBounds()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrServerClosed
	}
	now := time.Now()
	if countHost && s.clientFullLocked(host, network) && !s.evictForClientLocked(host, network, now) {
		s.mu.Unlock()
		s.m.refused.Add(1)
		return nil, errTooManyHost
	}
	if s.conns-s.evicting >= s.cfg.MaxConns && (!info.AddrVerified || !s.evictOldestLocked(now)) {
		s.mu.Unlock()
		s.m.refused.Add(1)
		return nil, errTooManyConns
	}
	s.conns++
	if countHost {
		s.countClientLocked(host, network, 1)
	}
	s.mu.Unlock()

	t := &tracker{s: s, host: host, network: network, hasHost: hasHost, hostCounted: countHost}
	t.handshaking.Store(true)
	s.handshakes.Add(1)
	ctx = context.WithValue(ctx, trackerKey{}, t)
	context.AfterFunc(ctx, func() { t.end(context.Cause(ctx)) })
	return ctx, nil
}

// evictOldestLocked closes the oldest established connection to give its
// slot to a new attempt, provided that connection has been established for at
// least evictAfter and fewer than maxEvicting evicted connections are still
// closing. It reports whether a connection was evicted. s.mu must be held.
func (s *Server) evictOldestLocked(now time.Time) bool {
	return s.evictFromLocked(&s.byAge, now)
}

// evictForClientLocked makes room for one more connection from host and its
// network, both proven: at the host's bound it evicts the host's oldest
// connection that may be evicted, which also leaves room in the network; at
// the network's bound, the network's oldest. It reports whether there is
// room now. s.mu must be held.
func (s *Server) evictForClientLocked(host, network netip.Prefix, now time.Time) bool {
	if s.cfg.MaxConnsPerHost > 0 && s.perPrefix[host] >= s.cfg.MaxConnsPerHost {
		if !s.evictFromLocked(s.prefixAge[host], now) {
			return false
		}
	}
	if s.cfg.MaxConnsPerNetwork > 0 && s.perPrefix[network] >= s.cfg.MaxConnsPerNetwork {
		if !s.evictFromLocked(s.prefixAge[network], now) {
			return false
		}
	}
	return !s.clientFullLocked(host, network)
}

// evictFromLocked closes the oldest connection of the age list l (byAge, or
// a prefix's list) to give its slot to a new attempt, under the conditions
// of evictOldestLocked. Entries of connections that have already ended are
// dropped on the way. The evicted connection keeps counting toward conns
// until it ends, offset by s.evicting; it stops counting toward its host and
// network at once, so that the new attempt can take its place there. s.mu
// must be held.
func (s *Server) evictFromLocked(l *list.List, now time.Time) bool {
	if l == nil || s.evicting >= maxEvicting {
		return false
	}
	front := l.Front()
	for front != nil && front.Value.(*established).t.ended {
		// Ended, and its slot released, but not yet removed by track's
		// clean-up, which runs separately.
		next := front.Next()
		s.unlinkLocked(front.Value.(*established))
		front = next
	}
	if front == nil {
		return false
	}
	e := front.Value.(*established)
	if now.Sub(e.since) < s.evictAfter {
		return false
	}
	s.unlinkLocked(e)
	e.stop()
	e.t.evicted = true
	if e.t.hostCounted {
		s.countClientLocked(e.t.host, e.t.network, -1)
		e.t.hostCounted = false
	}
	s.evicting++
	s.m.evicted.Add(1)
	go e.conn.CloseWithError(CloseCode, CloseReason)
	return true
}

// linkLocked puts an established connection at the end of the age lists it
// belongs to. s.mu must be held.
func (s *Server) linkLocked(e *established) {
	e.elem = s.byAge.PushBack(e)
	if !e.t.hostCounted {
		return
	}
	for _, p := range [2]netip.Prefix{e.t.host, e.t.network} {
		l := s.prefixAge[p]
		if l == nil {
			l = list.New()
			s.prefixAge[p] = l
		}
		if p == e.t.host {
			e.hostElem = l.PushBack(e)
		} else {
			e.netElem = l.PushBack(e)
		}
	}
}

// unlinkLocked removes an established connection from every age list it is
// in, and drops a prefix's list once it is empty. It is idempotent. s.mu must
// be held.
func (s *Server) unlinkLocked(e *established) {
	if e.elem != nil {
		s.byAge.Remove(e.elem)
		e.elem = nil
	}
	for _, x := range [2]struct {
		p    netip.Prefix
		elem **list.Element
	}{{e.t.host, &e.hostElem}, {e.t.network, &e.netElem}} {
		if *x.elem == nil {
			continue
		}
		if l := s.prefixAge[x.p]; l != nil {
			l.Remove(*x.elem)
			if l.Len() == 0 {
				delete(s.prefixAge, x.p)
			}
		}
		*x.elem = nil
	}
}

// admitClient counts a connection whose handshake has completed toward its
// host's MaxConnsPerHost and its network's MaxConnsPerNetwork, and reports
// whether both are within their bounds. The completed handshake proves the
// client's address, so at a bound the connection takes over the slot of its
// host's or network's oldest connection that has had its report, if there is
// one (evictForClientLocked).
func (s *Server) admitClient(t *tracker) bool {
	if !t.hasHost || !s.perClientBounds() {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.hostCounted || t.ended {
		return true
	}
	if s.clientFullLocked(t.host, t.network) && !s.evictForClientLocked(t.host, t.network, time.Now()) {
		return false
	}
	s.countClientLocked(t.host, t.network, 1)
	t.hostCounted = true
	return true
}

func (s *Server) acceptLoop() {
	defer s.acceptWG.Done()
	for {
		c, err := s.ln.Accept(context.Background())
		if err != nil {
			return
		}
		t, ok := c.Context().Value(trackerKey{}).(*tracker)
		if !ok {
			// Every connection passes connContext; this is unreachable.
			go c.CloseWithError(BusyCode, BusyReason)
			continue
		}
		t.handshakeDone()
		if !s.admitClient(t) {
			s.m.refused.Add(1)
			go c.CloseWithError(BusyCode, BusyReason)
			continue
		}
		s.m.accepted.Add(1)
		s.track(c, t)
	}
}

// track keeps an established connection until it ends, closing it when its
// lifetime runs out, and makes it a candidate for eviction.
func (s *Server) track(c *quic.Conn, t *tracker) {
	e := &established{conn: c, t: t, since: time.Now(), stop: func() {}}
	if s.cfg.MaxLifetime > 0 {
		timer := time.AfterFunc(s.cfg.MaxLifetime, func() {
			s.m.lifetimeClosed.Add(1)
			_ = c.CloseWithError(CloseCode, CloseReason)
		})
		e.stop = func() { timer.Stop() }
	}
	s.mu.Lock()
	if s.closed || t.ended {
		s.mu.Unlock()
		e.stop()
		_ = c.CloseWithError(CloseCode, CloseReason)
		return
	}
	s.open[c] = e
	s.linkLocked(e)
	s.mu.Unlock()
	context.AfterFunc(c.Context(), func() {
		e.stop()
		s.mu.Lock()
		delete(s.open, c)
		s.unlinkLocked(e)
		s.mu.Unlock()
	})
}

// getCertificate calls the configured GetCertificate with the client hello
// converted to crypto/tls and converts the certificate it returns. The last
// conversion is cached by pointer, so a caller that returns the same
// *tls.Certificate for every handshake pays for the conversion once.
func (s *Server) getCertificate(hello *itls.ClientHelloInfo) (*itls.Certificate, error) {
	ch := &tls.ClientHelloInfo{
		CipherSuites:      hello.CipherSuites,
		ServerName:        hello.ServerName,
		SupportedPoints:   hello.SupportedPoints,
		SupportedProtos:   hello.SupportedProtos,
		SupportedVersions: hello.SupportedVersions,
		Extensions:        hello.Extensions,
	}
	for _, c := range hello.SupportedCurves {
		ch.SupportedCurves = append(ch.SupportedCurves, tls.CurveID(c))
	}
	for _, sc := range hello.SignatureSchemes {
		ch.SignatureSchemes = append(ch.SignatureSchemes, tls.SignatureScheme(sc))
	}
	cert, err := s.cfg.GetCertificate(ch)
	if err != nil {
		return nil, err
	}
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, errors.New("qad: no certificate")
	}
	if p := s.cert.Load(); p != nil && p.src == cert {
		return p.dst, nil
	}
	dst := &itls.Certificate{
		Certificate:                 cert.Certificate,
		PrivateKey:                  cert.PrivateKey,
		OCSPStaple:                  cert.OCSPStaple,
		SignedCertificateTimestamps: cert.SignedCertificateTimestamps,
		Leaf:                        cert.Leaf,
	}
	for _, sc := range cert.SupportedSignatureAlgorithms {
		dst.SupportedSignatureAlgorithms = append(dst.SupportedSignatureAlgorithms, itls.SignatureScheme(sc))
	}
	s.cert.Store(&certPair{src: cert, dst: dst})
	return dst, nil
}
