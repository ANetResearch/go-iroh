package qad

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	itls "github.com/tmc/go-iroh/internal/itls/tls"
	"github.com/tmc/go-iroh/internal/netreport"
	quic "github.com/tmc/go-iroh/internal/qng"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
)

const testHost = "relay.qad.test"

// testCert returns a self-signed certificate for testHost, localhost and the
// loopback addresses, and a pool that trusts it.
func testCert(t testing.TB) (*tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: testHost},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{testHost, "localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}, pool
}

func staticCert(c *tls.Certificate) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return c, nil }
}

// startServer serves QAD on a loopback socket of the given family.
func startServer(t *testing.T, network, ip string, cfg Config) *Server {
	t.Helper()
	pc, err := net.ListenPacket(network, net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skipf("no %s loopback: %v", network, err)
	}
	s, err := Serve(pc, cfg)
	if err != nil {
		pc.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		pc.Close()
	})
	return s
}

// clientQUICConfig is the QUIC configuration of go-iroh's QAD client
// (internal/netreport/qad.go defaultQADConfig).
func clientQUICConfig() *quic.Config {
	return &quic.Config{
		InitialRTT:                    111 * time.Millisecond,
		KeepAlivePeriod:               25 * time.Second,
		MaxIdleTimeout:                35 * time.Second,
		MaxIncomingStreams:            -1,
		MaxIncomingUniStreams:         -1,
		ReceiveObservedAddressReports: true,
	}
}

type qadClient struct {
	conn *quic.Conn
	tr   *quic.Transport
	pc   net.PacketConn
}

func (c *qadClient) close() {
	_ = c.conn.CloseWithError(CloseCode, CloseReason)
	c.tr.Close()
	c.pc.Close()
}

// dial opens a QAD connection to s from a fresh socket of the given family.
func dial(t *testing.T, s *Server, network, ip string, pool *x509.CertPool, alpn string) (*qadClient, error) {
	t.Helper()
	pc, err := net.ListenPacket(network, net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: pc}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, s.Addr(), &itls.Config{
		RootCAs:    pool,
		ServerName: testHost,
		NextProtos: []string{alpn},
		MinVersion: itls.VersionTLS13,
	}, clientQUICConfig())
	if err != nil {
		tr.Close()
		pc.Close()
		return nil, err
	}
	return &qadClient{conn: conn, tr: tr, pc: pc}, nil
}

func observed(t *testing.T, c *qadClient) netip.AddrPort {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addr, ok := c.conn.AwaitObservedAddr(ctx)
	if !ok {
		t.Fatal("no observed address reported")
	}
	return addr
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestWireConstantsMatchIroh(t *testing.T) {
	// iroh-relay/src/quic.rs:10-14 and iroh-relay/src/defaults.rs.
	if ALPN != "/iroh-qad/0" || CloseCode != 1 || CloseReason != "finished" || DefaultPort != 7842 {
		t.Fatalf("constants = %q %d %q %d", ALPN, CloseCode, CloseReason, DefaultPort)
	}
}

func TestReportsReflexiveAddress(t *testing.T) {
	cert, pool := testCert(t)
	for _, fam := range []struct{ name, network, ip string }{
		{"IPv4", "udp4", "127.0.0.1"},
		{"IPv6", "udp6", "::1"},
	} {
		t.Run(fam.name, func(t *testing.T) {
			s := startServer(t, fam.network, fam.ip, Config{GetCertificate: staticCert(cert)})
			c, err := dial(t, s, fam.network, fam.ip, pool, ALPN)
			if err != nil {
				t.Fatal(err)
			}
			defer c.close()
			want := netip.MustParseAddrPort(c.pc.LocalAddr().String())
			if got := observed(t, c); got != want {
				t.Fatalf("observed %v, want the client's address %v", got, want)
			}
			// The report is sent from the connection's own loop, which can
			// run before acceptLoop has counted the connection.
			waitFor(t, "connections_accepted = 1", func() bool {
				return s.Snapshot()["connections_accepted"] == 1
			})
		})
	}
}

// TestDualStackReportsUnmappedIPv4 checks that a server on a dual-stack
// socket reports an IPv4 client as plain IPv4, not IPv4-mapped IPv6.
func TestDualStackReportsUnmappedIPv4(t *testing.T) {
	cert, pool := testCert(t)
	s, err := Listen("[::]:0", Config{GetCertificate: staticCert(cert)})
	if err != nil {
		t.Skipf("no dual-stack socket: %v", err)
	}
	defer s.Close()
	port := s.Addr().(*net.UDPAddr).Port
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	tr := &quic.Transport{Conn: pc}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, &itls.Config{
		RootCAs: pool, ServerName: testHost, NextProtos: []string{ALPN},
	}, clientQUICConfig())
	if err != nil {
		t.Skipf("dual-stack socket does not accept IPv4: %v", err)
	}
	defer conn.CloseWithError(CloseCode, CloseReason)
	got, ok := conn.AwaitObservedAddr(ctx)
	want := netip.MustParseAddrPort(pc.LocalAddr().String())
	if !ok || got != want || !got.Addr().Is4() {
		t.Fatalf("observed %v (ok %v), want %v", got, ok, want)
	}
}

// TestGoIrohNetReport runs go-iroh's own net report client (the code an iroh
// endpoint runs) against the server and checks that it learns its reflexive
// IPv4 and IPv6 addresses.
func TestGoIrohNetReport(t *testing.T) {
	cert, pool := testCert(t)
	s, err := Listen("[::]:0", Config{GetCertificate: staticCert(cert)})
	if err != nil {
		t.Skipf("no dual-stack socket: %v", err)
	}
	defer s.Close()
	port := uint16(s.Addr().(*net.UDPAddr).Port)
	// One relay per family; the relay's HTTPS side is not running, which
	// leaves the QAD probes as the only source of the report.
	relays := relay.NewMap()
	for _, raw := range []string{"https://127.0.0.1:1/", "https://[::1]:1/"} {
		u, err := netaddr.ParseRelayURL(raw)
		if err != nil {
			t.Fatal(err)
		}
		relays.Insert(relay.NewConfig(u, &relay.QUICConfig{Port: port}))
	}
	client := netreport.NewClient(relays).WithQADTLSConfig(&itls.Config{RootCAs: pool})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	report, err := client.GetReport(ctx, netreport.IfStateDetails{HaveV4: true, HaveV6: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !report.UDPv4 || report.GlobalV4.Addr() != netip.MustParseAddr("127.0.0.1") || report.GlobalV4.Port() == 0 {
		t.Errorf("IPv4: UDPv4 %v GlobalV4 %v, want true and 127.0.0.1:<port>", report.UDPv4, report.GlobalV4)
	}
	if !report.UDPv6 || report.GlobalV6.Addr() != netip.IPv6Loopback() || report.GlobalV6.Port() == 0 {
		t.Errorf("IPv6: UDPv6 %v GlobalV6 %v, want true and [::1]:<port>", report.UDPv6, report.GlobalV6)
	}
	// go-iroh closes each QAD connection once it has its report.
	waitFor(t, "client connections to close", func() bool { return s.Conns() == 0 })
}

func TestRefusesWrongALPN(t *testing.T) {
	cert, pool := testCert(t)
	s := startServer(t, "udp4", "127.0.0.1", Config{GetCertificate: staticCert(cert)})
	if c, err := dial(t, s, "udp4", "127.0.0.1", pool, "h3"); err == nil {
		c.close()
		t.Fatal("handshake with ALPN h3 succeeded")
	}
	waitFor(t, "slot release", func() bool { return s.Conns() == 0 })
	if got := s.Snapshot()["handshakes_failed"]; got != 1 {
		t.Fatalf("handshakes_failed = %d, want 1", got)
	}
}

func TestAcceptsNoStreams(t *testing.T) {
	cert, pool := testCert(t)
	s := startServer(t, "udp4", "127.0.0.1", Config{GetCertificate: staticCert(cert)})
	c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	observed(t, c)
	if _, err := c.conn.OpenStream(); err == nil {
		t.Fatal("client could open a bidirectional stream")
	}
	if _, err := c.conn.OpenUniStream(); err == nil {
		t.Fatal("client could open a unidirectional stream")
	}
	if err := c.conn.SendDatagram([]byte("x")); err == nil {
		t.Fatal("client could send a datagram")
	}
}

// TestMaxConnsPerHost checks that a host at its bound is refused at its
// Initial, before the server does TLS work for it: with every attempt
// validated (RetryAbove < 0), and with an unvalidated attempt, which
// verifySourceAddress sends through a Retry because its host is full.
func TestMaxConnsPerHost(t *testing.T) {
	cert, pool := testCert(t)
	for _, tc := range []struct {
		name       string
		retryAbove int
	}{
		{"validated", -1},
		{"unvalidated", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var certCalls atomic.Int32
			s := startServer(t, "udp4", "127.0.0.1", Config{
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
					certCalls.Add(1)
					return cert, nil
				},
				MaxConnsPerHost: 2,
				RetryAbove:      tc.retryAbove,
			})
			var open []*qadClient
			for range 2 {
				c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
				if err != nil {
					t.Fatal(err)
				}
				observed(t, c)
				open = append(open, c)
			}
			retries := s.Snapshot()["retries_sent"]
			c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
			var te *quic.TransportError
			if err == nil || !errors.As(err, &te) || te.ErrorCode != quic.ConnectionRefused {
				if err == nil {
					c.close()
				}
				t.Fatalf("third dial error = %v, want CONNECTION_REFUSED", err)
			}
			if got := certCalls.Load(); got != 2 {
				t.Fatalf("certificate callback ran %d times, want 2 (none for the refused attempt)", got)
			}
			if got := s.Snapshot()["retries_sent"]; got <= retries {
				t.Fatal("refused attempt was not sent through a Retry")
			}
			if got := s.Snapshot()["initials_refused"]; got == 0 {
				t.Fatal("initials_refused = 0, want at least 1")
			}
			open[0].close()
			waitFor(t, "slot release", func() bool { return s.Conns() == 1 })
			c, err = dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
			if err != nil {
				t.Fatalf("dial after a slot was freed: %v", err)
			}
			observed(t, c)
			c.close()
			open[1].close()
			waitFor(t, "all slots released", func() bool { return s.Conns() == 0 })
			checkCountsReleased(t, s)
		})
	}
}

// checkCountsReleased fails if the per-client table still holds entries.
func checkCountsReleased(t *testing.T, s *Server) {
	t.Helper()
	waitFor(t, "per-client counts released", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.perPrefix) == 0 && s.byAge.Len() == 0 && len(s.open) == 0 && s.evicting == 0
	})
}

// TestMaxConnsPerHostConcurrentHandshakes covers the bound for attempts
// whose addresses are not validated and whose handshakes overlap: both pass
// the check at their Initial, and only a completed handshake proves an
// address, so the one that completes second is closed with BusyCode.
func TestMaxConnsPerHostConcurrentHandshakes(t *testing.T) {
	cert, pool := testCert(t)
	var arrived sync.WaitGroup
	arrived.Add(2)
	s := startServer(t, "udp4", "127.0.0.1", Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			arrived.Done()
			arrived.Wait() // both handshakes are in progress
			return cert, nil
		},
		MaxConnsPerHost: 1,
	})
	conns := make(chan *qadClient, 2)
	for range 2 {
		go func() {
			c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
			if err != nil {
				t.Error(err)
			}
			conns <- c
		}()
	}
	var busy int
	for range 2 {
		c := <-conns
		if c == nil {
			continue
		}
		defer c.close()
		select {
		case <-c.conn.Context().Done():
			var ae *quic.ApplicationError
			if err := context.Cause(c.conn.Context()); errors.As(err, &ae) && ae.ErrorCode == BusyCode {
				busy++
			}
		case <-time.After(time.Second):
		}
	}
	if busy != 1 {
		t.Fatalf("%d of 2 overlapping connections from one host were closed busy, want 1", busy)
	}
}

// listenOn reports whether a UDP socket can be bound to ip, so that a test can
// use loopback addresses other than 127.0.0.1.
func listenOn(t *testing.T, ip string) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skipf("cannot bind %s: %v", ip, err)
	}
	pc.Close()
}

// TestMaxConnsPerNetwork checks that the hosts of one IPv4 /24 together hold
// at most MaxConnsPerNetwork connections, and that another network is not
// affected.
func TestMaxConnsPerNetwork(t *testing.T) {
	listenOn(t, "127.0.1.2")
	cert, pool := testCert(t)
	s := startServer(t, "udp4", "127.0.0.1", Config{
		GetCertificate:     staticCert(cert),
		MaxConnsPerHost:    1,
		MaxConnsPerNetwork: 2,
	})
	for _, ip := range []string{"127.0.0.2", "127.0.0.3"} {
		c, err := dial(t, s, "udp4", ip, pool, ALPN)
		if err != nil {
			t.Fatalf("dial from %s: %v", ip, err)
		}
		defer c.close()
		observed(t, c)
	}
	c, err := dial(t, s, "udp4", "127.0.0.4", pool, ALPN)
	var te *quic.TransportError
	if err == nil || !errors.As(err, &te) || te.ErrorCode != quic.ConnectionRefused {
		if err == nil {
			c.close()
		}
		t.Fatalf("third host of a full network: error = %v, want CONNECTION_REFUSED", err)
	}
	c, err = dial(t, s, "udp4", "127.0.1.2", pool, ALPN)
	if err != nil {
		t.Fatalf("dial from another network: %v", err)
	}
	defer c.close()
	if got, want := observed(t, c), netip.MustParseAddrPort(c.pc.LocalAddr().String()); got != want {
		t.Fatalf("observed %v, want %v", got, want)
	}
}

func setEvictAfter(s *Server, d time.Duration) {
	s.mu.Lock()
	s.evictAfter = d
	s.mu.Unlock()
}

func TestMaxConns(t *testing.T) {
	cert, pool := testCert(t)
	s := startServer(t, "udp4", "127.0.0.1", Config{GetCertificate: staticCert(cert), MaxConns: 1, MaxConnsPerHost: -1})
	setEvictAfter(s, time.Hour)
	c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if c2, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN); err == nil {
		c2.close()
		t.Fatal("connection beyond MaxConns accepted while no connection could be evicted")
	}
}

// TestMaxConnsEvictsOldest checks that at MaxConns a new client takes over
// the slot of the oldest connection that has had its report, so that clients
// holding connections open cannot deny the service to others.
func TestMaxConnsEvictsOldest(t *testing.T) {
	cert, pool := testCert(t)
	s := startServer(t, "udp4", "127.0.0.1", Config{
		GetCertificate:     staticCert(cert),
		MaxConns:           2,
		MaxConnsPerHost:    -1,
		MaxConnsPerNetwork: -1,
	})
	setEvictAfter(s, time.Hour)
	var held []*qadClient
	for range 2 {
		c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
		if err != nil {
			t.Fatal(err)
		}
		defer c.close()
		observed(t, c)
		held = append(held, c)
	}
	waitFor(t, "both connections tracked", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.byAge.Len() == 2
	})
	setEvictAfter(s, 0)
	c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
	if err != nil {
		t.Fatalf("dial at MaxConns with an evictable connection: %v", err)
	}
	defer c.close()
	if got, want := observed(t, c), netip.MustParseAddrPort(c.pc.LocalAddr().String()); got != want {
		t.Fatalf("observed %v, want %v", got, want)
	}
	select {
	case <-held[0].conn.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("oldest connection was not closed")
	}
	var ae *quic.ApplicationError
	if err := context.Cause(held[0].conn.Context()); !errors.As(err, &ae) || ae.ErrorCode != CloseCode || !ae.Remote {
		t.Fatalf("evicted connection's close cause = %v, want remote application close %d", err, CloseCode)
	}
	if err := held[1].conn.Context().Err(); err != nil {
		t.Fatalf("second-oldest connection ended: %v", context.Cause(held[1].conn.Context()))
	}
	waitFor(t, "evicted slot released", func() bool { return s.Conns() == 2 })
	if got := s.Snapshot()["connections_evicted"]; got != 1 {
		t.Fatalf("connections_evicted = %d, want 1", got)
	}
}

// TestEvictSkipsEndedConnections checks that an entry of the age list whose
// connection has already ended is dropped instead of being evicted, so that
// s.evicting cannot count a connection that will never end again.
func TestEvictSkipsEndedConnections(t *testing.T) {
	s := &Server{open: make(map[*quic.Conn]*established)}
	e := &established{t: &tracker{s: s, ended: true}, since: time.Now().Add(-time.Hour), stop: func() {}}
	e.elem = s.byAge.PushBack(e)
	s.mu.Lock()
	evicted := s.evictOldestLocked(time.Now())
	s.mu.Unlock()
	if evicted || s.evicting != 0 || s.byAge.Len() != 0 {
		t.Fatalf("evicted = %v, evicting = %d, age list = %d; want false, 0, 0", evicted, s.evicting, s.byAge.Len())
	}
}

// TestHandshakesFailedCountsOnlyFailures checks that a connection whose
// client closed it right after the handshake, before acceptLoop received it,
// is not counted as a failed handshake, while a timed-out handshake is.
func TestHandshakesFailedCountsOnlyFailures(t *testing.T) {
	s := &Server{perPrefix: make(map[netip.Prefix]int)}
	for _, tc := range []struct {
		cause  error
		failed uint64
	}{
		{&quic.ApplicationError{Remote: true, ErrorCode: CloseCode, ErrorMessage: CloseReason}, 0},
		{&quic.HandshakeTimeoutError{}, 1},
		{&quic.TransportError{Remote: true, ErrorCode: quic.ApplicationErrorErrorCode}, 2},
	} {
		s.conns++
		s.handshakes.Add(1)
		tr := &tracker{s: s}
		tr.handshaking.Store(true)
		tr.end(tc.cause)
		if got := s.m.handshakesFailed.Load(); got != tc.failed {
			t.Fatalf("after %v: handshakes_failed = %d, want %d", tc.cause, got, tc.failed)
		}
		if s.handshakes.Load() != 0 || s.conns != 0 {
			t.Fatalf("after %v: handshakes = %d, conns = %d, want 0, 0", tc.cause, s.handshakes.Load(), s.conns)
		}
	}
}

// TestFastClientsAreNotFailedHandshakes is the end-to-end form: go-iroh
// clients close a QAD connection as soon as they have their report, often
// before acceptLoop has received it.
func TestFastClientsAreNotFailedHandshakes(t *testing.T) {
	cert, pool := testCert(t)
	s := startServer(t, "udp4", "127.0.0.1", Config{GetCertificate: staticCert(cert), MaxConnsPerHost: -1, MaxConnsPerNetwork: -1})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 5 {
				c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
				if err != nil {
					t.Error(err)
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_, ok := c.conn.AwaitObservedAddr(ctx)
				cancel()
				c.close()
				if !ok {
					t.Error("no observed address reported")
					return
				}
			}
		})
	}
	wg.Wait()
	waitFor(t, "all slots released", func() bool { return s.Conns() == 0 })
	if got := s.Snapshot()["handshakes_failed"]; got != 0 {
		t.Fatalf("handshakes_failed = %d after 40 completed handshakes, want 0", got)
	}
	if got := s.Snapshot()["connections_accepted"]; got != 40 {
		t.Fatalf("connections_accepted = %d, want 40", got)
	}
	checkCountsReleased(t, s)
}

func TestMaxLifetimeClosesWithFinished(t *testing.T) {
	cert, pool := testCert(t)
	s := startServer(t, "udp4", "127.0.0.1", Config{GetCertificate: staticCert(cert), MaxLifetime: 300 * time.Millisecond})
	c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	observed(t, c)
	select {
	case <-c.conn.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("connection outlived MaxLifetime")
	}
	var ae *quic.ApplicationError
	if err := context.Cause(c.conn.Context()); !errors.As(err, &ae) || ae.ErrorCode != CloseCode || ae.ErrorMessage != CloseReason || !ae.Remote {
		t.Fatalf("close cause = %v, want remote application close %d %q", err, CloseCode, CloseReason)
	}
	waitFor(t, "slot release", func() bool { return s.Conns() == 0 })
	if got := s.Snapshot()["lifetime_closed"]; got != 1 {
		t.Fatalf("lifetime_closed = %d, want 1", got)
	}
}

func TestRetryValidatesAddress(t *testing.T) {
	cert, pool := testCert(t)
	s := startServer(t, "udp4", "127.0.0.1", Config{GetCertificate: staticCert(cert), RetryAbove: -1})
	c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	want := netip.MustParseAddrPort(c.pc.LocalAddr().String())
	if got := observed(t, c); got != want {
		t.Fatalf("observed %v after Retry, want %v", got, want)
	}
	if got := s.Snapshot()["retries_sent"]; got == 0 {
		t.Fatal("retries_sent = 0, want at least 1")
	}
}

func TestRetryOnlyUnderLoad(t *testing.T) {
	cert, pool := testCert(t)
	s := startServer(t, "udp4", "127.0.0.1", Config{GetCertificate: staticCert(cert), RetryAbove: 1})
	c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
	if err != nil {
		t.Fatal(err)
	}
	c.close()
	if got := s.Snapshot()["retries_sent"]; got != 0 {
		t.Fatalf("retries_sent = %d with no handshake in progress, want 0", got)
	}
	// A handshake in progress (held open by a certificate callback that
	// blocks) makes the next attempt validate its address first.
	release := make(chan struct{})
	var calls atomic.Int32
	s2 := startServer(t, "udp4", "127.0.0.1", Config{
		RetryAbove: 1,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if calls.Add(1) == 1 {
				<-release
			}
			return cert, nil
		},
	})
	first := make(chan error, 1)
	go func() {
		c, err := dial(t, s2, "udp4", "127.0.0.1", pool, ALPN)
		if err == nil {
			c.close()
		}
		first <- err
	}()
	waitFor(t, "first handshake to start", func() bool { return calls.Load() == 1 })
	c2, err := dial(t, s2, "udp4", "127.0.0.1", pool, ALPN)
	if err != nil {
		t.Fatal(err)
	}
	c2.close()
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first dial: %v", err)
	}
	if got := s2.Snapshot()["retries_sent"]; got == 0 {
		t.Fatal("retries_sent = 0 with one handshake in progress, want at least 1")
	}
}

// TestCertificateReload checks that a certificate the caller swaps is used for
// the next handshake.
func TestCertificateReload(t *testing.T) {
	certA, poolA := testCert(t)
	certB, poolB := testCert(t)
	var current atomic.Pointer[tls.Certificate]
	current.Store(certA)
	s := startServer(t, "udp4", "127.0.0.1", Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != testHost || len(hello.SupportedProtos) != 1 || hello.SupportedProtos[0] != ALPN {
				return nil, errors.New("unexpected client hello")
			}
			return current.Load(), nil
		},
	})
	c, err := dial(t, s, "udp4", "127.0.0.1", poolA, ALPN)
	if err != nil {
		t.Fatal(err)
	}
	c.close()
	current.Store(certB)
	if c, err := dial(t, s, "udp4", "127.0.0.1", poolA, ALPN); err == nil {
		c.close()
		t.Fatal("old trust anchor accepted the reloaded certificate")
	}
	c, err = dial(t, s, "udp4", "127.0.0.1", poolB, ALPN)
	if err != nil {
		t.Fatalf("dial after reload: %v", err)
	}
	c.close()
}

func TestCloseEndsConnections(t *testing.T) {
	cert, pool := testCert(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	s, err := Serve(pc, Config{GetCertificate: staticCert(cert)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	observed(t, c)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	select {
	case <-c.conn.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("connection survived Close")
	}
	var ae *quic.ApplicationError
	if err := context.Cause(c.conn.Context()); !errors.As(err, &ae) || ae.ErrorCode != CloseCode {
		t.Fatalf("close cause = %v, want application close %d", err, CloseCode)
	}
}

func TestRequiresCertificate(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if _, err := Serve(pc, Config{}); err == nil {
		t.Fatal("Serve without GetCertificate succeeded")
	}
}

func TestClientKeys(t *testing.T) {
	for _, tc := range []struct {
		addr          string
		host, network string
	}{
		{"192.0.2.7:1", "192.0.2.7/32", "192.0.2.0/24"},
		{"[::ffff:192.0.2.7]:1", "192.0.2.7/32", "192.0.2.0/24"},
		{"[2001:db8:1:2:3:4:5:6]:1", "2001:db8:1:2::/64", "2001:db8:1::/48"},
	} {
		ua, err := net.ResolveUDPAddr("udp", tc.addr)
		if err != nil {
			t.Fatal(err)
		}
		host, network, ok := clientKeys(ua)
		if !ok || host.String() != tc.host || network.String() != tc.network {
			t.Errorf("clientKeys(%s) = %v %v %v, want %s %s", tc.addr, host, network, ok, tc.host, tc.network)
		}
	}
}
