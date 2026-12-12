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
// hold: the number of open connections in total and per client host, the
// lifetime of a connection, and the number of handshakes in progress, above
// which a client must first prove its address with a QUIC Retry.
//
// The server logs nothing. It keeps counters only ([Server.Snapshot]) and
// never records a client address beyond the lifetime of its connection.
//
// The Go API is not stable before v1 and may change in any v0 release.
package qad

import (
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
	// while its host already held MaxConnsPerHost connections. They are
	// specific to this server; iroh clients treat any close alike.
	BusyCode   = 2
	BusyReason = "busy"
)

// Defaults of [Config]. An open QAD connection costs the server about 100 KiB
// of resident memory (measured with relayserver/internal/relayload: 1,000
// connections held open added 98 MiB), so DefaultMaxConns bounds the memory
// clients can hold at about 400 MiB.
const (
	DefaultMaxConns         = 4096
	DefaultMaxConnsPerHost  = 64
	DefaultMaxLifetime      = time.Minute
	DefaultIdleTimeout      = 30 * time.Second
	DefaultHandshakeTimeout = 5 * time.Second
	DefaultRetryAbove       = 64
)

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
	// Past it new connection attempts are refused. 0 means
	// [DefaultMaxConns].
	MaxConns int
	// MaxConnsPerHost bounds the connections open at once from one client
	// host: one IPv4 address or one IPv6 /64. 0 means
	// [DefaultMaxConnsPerHost]; negative disables the bound.
	MaxConnsPerHost int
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
	errTooManyHost  = errors.New("qad: too many connections from one host")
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
	conns      int                   // open connections, handshakes included
	perHost    map[netip.Prefix]int  // open connections per client host
	open       map[*quic.Conn]func() // established connections and their lifetime timer stops
	handshakes atomic.Int64          // handshakes in progress

	m serverMetrics
}

type serverMetrics struct {
	accepted         atomic.Uint64
	refused          atomic.Uint64
	retries          atomic.Uint64
	handshakesFailed atomic.Uint64
	lifetimeClosed   atomic.Uint64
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
		cfg:     cfg.withDefaults(),
		pc:      pc,
		ownsPC:  ownsPC,
		perHost: make(map[netip.Prefix]int),
		open:    make(map[*quic.Conn]func()),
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
//   - initials_refused: Initial packets refused because of MaxConns or
//     MaxConnsPerHost (a client's first flight can span two Initial packets),
//     plus connections closed with [BusyCode] after their handshake because
//     their host was over MaxConnsPerHost.
//   - retries_sent: Initial packets answered with a Retry.
//   - handshakes_failed: handshakes that failed or timed out.
//   - lifetime_closed: connections closed because of MaxLifetime.
func (s *Server) Snapshot() metrics.Snapshot {
	return metrics.Snapshot{
		"connections_accepted": s.m.accepted.Load(),
		"initials_refused":     s.m.refused.Load(),
		"retries_sent":         s.m.retries.Load(),
		"handshakes_failed":    s.m.handshakesFailed.Load(),
		"lifetime_closed":      s.m.lifetimeClosed.Load(),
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
	for c, stop := range s.open {
		stop()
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

// hostKey is the per-host bucket of addr: the IPv4 address, or the IPv6 /64.
func hostKey(addr net.Addr) (netip.Prefix, bool) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return netip.Prefix{}, false
	}
	ip, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ip = ip.Unmap()
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return netip.Prefix{}, false
	}
	return p, true
}

// verifySourceAddress asks for a Retry when too many handshakes are in
// progress. It runs before connContext for attempts without a valid token.
func (s *Server) verifySourceAddress(net.Addr) bool {
	if s.cfg.RetryAbove < 0 || s.handshakes.Load() >= int64(s.cfg.RetryAbove) {
		s.m.retries.Add(1)
		return true
	}
	return false
}

type trackerKey struct{}

// tracker follows one connection from its first Initial to its end.
type tracker struct {
	s           *Server
	host        netip.Prefix
	hasHost     bool
	handshaking atomic.Bool
	release     sync.Once
	// hostCounted reports whether the connection counts toward its host's
	// MaxConnsPerHost; ended, that end has run. Both guarded by s.mu.
	hostCounted bool
	ended       bool
}

// handshakeDone records that the connection's handshake completed.
func (t *tracker) handshakeDone() {
	if t.handshaking.CompareAndSwap(true, false) {
		t.s.handshakes.Add(-1)
	}
}

// end releases the connection's slots. It runs once, when the connection's
// context ends (close, idle timeout, failed handshake).
func (t *tracker) end() {
	t.release.Do(func() {
		if t.handshaking.CompareAndSwap(true, false) {
			t.s.handshakes.Add(-1)
			t.s.m.handshakesFailed.Add(1)
		}
		s := t.s
		s.mu.Lock()
		s.conns--
		t.ended = true
		if t.hostCounted {
			if n := s.perHost[t.host] - 1; n > 0 {
				s.perHost[t.host] = n
			} else {
				delete(s.perHost, t.host)
			}
		}
		s.mu.Unlock()
	})
}

// connContext admits or refuses a new connection attempt and starts tracking
// it. Unless the attempt came back through a Retry, its client address may be
// spoofed, so it counts only toward MaxConns and the handshakes in progress
// (from RetryAbove on, verifySourceAddress makes attempts pass a Retry); it
// counts toward its host's MaxConnsPerHost once the handshake has completed,
// which proves the address (admitHost). Otherwise a party spoofing a victim's
// address could use up the victim's per-host slots.
func (s *Server) connContext(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
	host, hasHost := hostKey(info.RemoteAddr)
	countHost := hasHost && info.AddrVerified && s.cfg.MaxConnsPerHost > 0
	s.mu.Lock()
	switch {
	case s.closed:
		s.mu.Unlock()
		return nil, ErrServerClosed
	case s.conns >= s.cfg.MaxConns:
		s.mu.Unlock()
		s.m.refused.Add(1)
		return nil, errTooManyConns
	case countHost && s.perHost[host] >= s.cfg.MaxConnsPerHost:
		s.mu.Unlock()
		s.m.refused.Add(1)
		return nil, errTooManyHost
	}
	s.conns++
	if countHost {
		s.perHost[host]++
	}
	s.mu.Unlock()

	t := &tracker{s: s, host: host, hasHost: hasHost, hostCounted: countHost}
	t.handshaking.Store(true)
	s.handshakes.Add(1)
	ctx = context.WithValue(ctx, trackerKey{}, t)
	context.AfterFunc(ctx, t.end)
	return ctx, nil
}

// admitHost counts a connection whose handshake has completed toward its
// host's MaxConnsPerHost and reports whether the host is within it.
func (s *Server) admitHost(t *tracker) bool {
	if !t.hasHost || s.cfg.MaxConnsPerHost <= 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.hostCounted || t.ended {
		return true
	}
	if s.perHost[t.host] >= s.cfg.MaxConnsPerHost {
		return false
	}
	s.perHost[t.host]++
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
		if ok {
			t.handshakeDone()
			if !s.admitHost(t) {
				s.m.refused.Add(1)
				go c.CloseWithError(BusyCode, BusyReason)
				continue
			}
		}
		s.m.accepted.Add(1)
		s.track(c)
	}
}

// track keeps an established connection until it ends, closing it when its
// lifetime runs out.
func (s *Server) track(c *quic.Conn) {
	stop := func() {}
	if s.cfg.MaxLifetime > 0 {
		timer := time.AfterFunc(s.cfg.MaxLifetime, func() {
			s.m.lifetimeClosed.Add(1)
			_ = c.CloseWithError(CloseCode, CloseReason)
		})
		stop = func() { timer.Stop() }
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		stop()
		_ = c.CloseWithError(CloseCode, CloseReason)
		return
	}
	s.open[c] = stop
	s.mu.Unlock()
	context.AfterFunc(c.Context(), func() {
		stop()
		s.mu.Lock()
		delete(s.open, c)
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
