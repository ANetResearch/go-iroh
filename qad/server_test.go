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
			if got := s.Snapshot()["connections_accepted"]; got != 1 {
				t.Fatalf("connections_accepted = %d, want 1", got)
			}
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

// TestMaxConnsPerHost covers both ways a host's excess connection ends:
// refused at its Initial when its address is validated (after a Retry), and
// closed with BusyCode after the handshake when it is not, because only a
// completed handshake proves an unvalidated address.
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
			s := startServer(t, "udp4", "127.0.0.1", Config{GetCertificate: staticCert(cert), MaxConnsPerHost: 2, RetryAbove: tc.retryAbove})
			var open []*qadClient
			for range 2 {
				c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
				if err != nil {
					t.Fatal(err)
				}
				observed(t, c)
				open = append(open, c)
			}
			c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
			if tc.retryAbove < 0 {
				var te *quic.TransportError
				if err == nil || !errors.As(err, &te) || te.ErrorCode != quic.ConnectionRefused {
					if err == nil {
						c.close()
					}
					t.Fatalf("third dial error = %v, want CONNECTION_REFUSED", err)
				}
			} else {
				if err != nil {
					t.Fatalf("third dial: %v (want a completed handshake, then a close)", err)
				}
				select {
				case <-c.conn.Context().Done():
				case <-time.After(5 * time.Second):
					t.Fatal("third connection from one host stayed open")
				}
				var ae *quic.ApplicationError
				if err := context.Cause(c.conn.Context()); !errors.As(err, &ae) || ae.ErrorCode != BusyCode {
					t.Fatalf("close cause = %v, want application close %d", err, BusyCode)
				}
				c.close()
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
			s.mu.Lock()
			left := len(s.perHost)
			s.mu.Unlock()
			if left != 0 {
				t.Fatalf("per-host table holds %d hosts after every connection ended", left)
			}
		})
	}
}

func TestMaxConns(t *testing.T) {
	cert, pool := testCert(t)
	s := startServer(t, "udp4", "127.0.0.1", Config{GetCertificate: staticCert(cert), MaxConns: 1, MaxConnsPerHost: -1})
	c, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if c2, err := dial(t, s, "udp4", "127.0.0.1", pool, ALPN); err == nil {
		c2.close()
		t.Fatal("connection beyond MaxConns accepted")
	}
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

func TestHostKey(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want string
	}{
		{"192.0.2.7:1", "192.0.2.7/32"},
		{"[::ffff:192.0.2.7]:1", "192.0.2.7/32"},
		{"[2001:db8:1:2:3:4:5:6]:1", "2001:db8:1:2::/64"},
	} {
		ua, err := net.ResolveUDPAddr("udp", tc.addr)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := hostKey(ua)
		if !ok || got.String() != tc.want {
			t.Errorf("hostKey(%s) = %v %v, want %s", tc.addr, got, ok, tc.want)
		}
	}
}
