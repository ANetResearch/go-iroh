package qad

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	quic "github.com/tmc/go-iroh/internal/qng"
)

// The tests of this file cover the eviction rules of the review of the QAD
// server (WP-G2 review residuals R-1 and R-2): only an attempt with a proven
// address takes over another connection's slot, and the per-host and
// per-network bounds evict the prefix's oldest reported connection instead
// of refusing the rest of a shared network.

// holdConns opens one connection from each of ips to s, each with its
// report, and waits until the server tracks them.
func holdConns(t *testing.T, s *Server, pool *x509.CertPool, ips ...string) []*qadClient {
	t.Helper()
	var held []*qadClient
	for _, ip := range ips {
		c, err := dial(t, s, "udp4", ip, pool, ALPN)
		if err != nil {
			t.Fatalf("dial from %s: %v", ip, err)
		}
		t.Cleanup(c.close)
		observed(t, c)
		held = append(held, c)
	}
	waitFor(t, "connections tracked", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.byAge.Len() == len(ips)
	})
	return held
}

// closedByServer waits for c to be closed by the server with CloseCode.
func closedByServer(t *testing.T, c *qadClient) {
	t.Helper()
	select {
	case <-c.conn.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("connection was not closed")
	}
	var ae *quic.ApplicationError
	if err := context.Cause(c.conn.Context()); !errors.As(err, &ae) || ae.ErrorCode != CloseCode || !ae.Remote {
		t.Fatalf("close cause = %v, want remote application close %d", err, CloseCode)
	}
}

func stillOpen(t *testing.T, c *qadClient) {
	t.Helper()
	if err := c.conn.Context().Err(); err != nil {
		t.Fatalf("connection ended: %v", context.Cause(c.conn.Context()))
	}
}

func refused(t *testing.T, c *qadClient, err error, what string) {
	t.Helper()
	var te *quic.TransportError
	if err == nil || !errors.As(err, &te) || te.ErrorCode != quic.ConnectionRefused {
		if err == nil {
			c.close()
		}
		t.Fatalf("%s: error = %v, want CONNECTION_REFUSED", what, err)
	}
}

// TestUnprovenAttemptDoesNotEvict (R-1): at MaxConns an attempt whose
// address is not proven is sent through a Retry, and an Initial that arrives
// unproven in connContext is refused without closing anyone, so a spoofed
// Initial cannot evict a reported connection.
func TestUnprovenAttemptDoesNotEvict(t *testing.T) {
	cert, pool := testCert(t)
	s := startServer(t, "udp4", "127.0.0.1", Config{
		GetCertificate:     staticCert(cert),
		MaxConns:           1,
		MaxConnsPerHost:    -1,
		MaxConnsPerNetwork: -1,
		RetryAbove:         1000, // no Retry because of handshakes in progress
	})
	held := holdConns(t, s, pool, "127.0.0.1")
	setEvictAfter(s, 0)

	spoofed := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 9), Port: 4242}
	if !s.verifySourceAddress(spoofed) {
		t.Fatal("an attempt at MaxConns was not asked for a Retry")
	}
	if _, err := s.connContext(context.Background(), &quic.ClientInfo{RemoteAddr: spoofed, AddrVerified: false}); !errors.Is(err, errTooManyConns) {
		t.Fatalf("unproven attempt at MaxConns: error = %v, want %v", err, errTooManyConns)
	}
	if got := s.Snapshot()["connections_evicted"]; got != 0 {
		t.Fatalf("connections_evicted = %d after an unproven attempt, want 0", got)
	}
	time.Sleep(50 * time.Millisecond)
	stillOpen(t, held[0])

	// A real client proves its address through the Retry and then takes the
	// slot of the reported connection.
	retries := s.Snapshot()["retries_sent"]
	c, err := dial(t, s, "udp4", "127.0.0.2", pool, ALPN)
	if err != nil {
		t.Fatalf("proven attempt at MaxConns: %v", err)
	}
	defer c.close()
	if got, want := observed(t, c), netip.MustParseAddrPort(c.pc.LocalAddr().String()); got != want {
		t.Fatalf("observed %v, want %v", got, want)
	}
	if s.Snapshot()["retries_sent"] <= retries {
		t.Fatal("the attempt at MaxConns did not pass a Retry")
	}
	closedByServer(t, held[0])
	if got := s.Snapshot()["connections_evicted"]; got != 1 {
		t.Fatalf("connections_evicted = %d, want 1", got)
	}
}

// TestNetworkBoundEvictsOldest (R-2): a proven attempt from a network at its
// bound takes over the slot of that network's oldest reported connection;
// connections of other networks are not touched.
func TestNetworkBoundEvictsOldest(t *testing.T) {
	listenOn(t, "127.0.1.2")
	cert, pool := testCert(t)
	s := startServer(t, "udp4", "127.0.0.1", Config{
		GetCertificate:     staticCert(cert),
		MaxConnsPerHost:    1,
		MaxConnsPerNetwork: 2,
	})
	held := holdConns(t, s, pool, "127.0.0.2", "127.0.0.3", "127.0.1.2")

	// Within evictAfter nothing qualifies: still refused.
	setEvictAfter(s, time.Hour)
	c, err := dial(t, s, "udp4", "127.0.0.4", pool, ALPN)
	refused(t, c, err, "full network, no connection old enough")

	setEvictAfter(s, 0)
	c, err = dial(t, s, "udp4", "127.0.0.4", pool, ALPN)
	if err != nil {
		t.Fatalf("proven attempt from a full network: %v", err)
	}
	defer c.close()
	observed(t, c)
	closedByServer(t, held[0])
	stillOpen(t, held[1])
	stillOpen(t, held[2])
	s.mu.Lock()
	n := s.perPrefix[netip.MustParsePrefix("127.0.0.0/24")]
	s.mu.Unlock()
	if n != 2 {
		t.Fatalf("network count = %d after the eviction, want 2", n)
	}
}

// TestHostBoundEvictsOldest (R-2): the same at the per-host bound, for
// attempts proven by a Retry and for attempts proven by their completed
// handshake (admitClient).
func TestHostBoundEvictsOldest(t *testing.T) {
	cert, pool := testCert(t)
	for _, tc := range []struct {
		name       string
		retryAbove int
	}{
		{"retry", -1},
		{"handshake", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startServer(t, "udp4", "127.0.0.1", Config{
				GetCertificate:     staticCert(cert),
				MaxConnsPerHost:    2,
				MaxConnsPerNetwork: -1,
				RetryAbove:         tc.retryAbove,
			})
			held := holdConns(t, s, pool, "127.0.0.5", "127.0.0.5")
			setEvictAfter(s, 0)
			c, err := dial(t, s, "udp4", "127.0.0.5", pool, ALPN)
			if err != nil {
				t.Fatalf("proven attempt from a full host: %v", err)
			}
			defer c.close()
			observed(t, c)
			closedByServer(t, held[0])
			stillOpen(t, held[1])
			waitFor(t, "evicted slot released", func() bool { return s.Conns() == 2 })
			c.close()
			held[1].close()
			waitFor(t, "all slots released", func() bool { return s.Conns() == 0 })
			checkCountsReleased(t, s)
			s.mu.Lock()
			lists := len(s.prefixAge)
			s.mu.Unlock()
			if lists != 0 {
				t.Fatalf("%d prefix age lists left, want 0", lists)
			}
		})
	}
}

// TestHandshakeProvenAttemptEvictsWithinHost covers admitClient directly: a
// connection whose handshake completed while its host was full takes the
// slot of the host's oldest reported connection instead of being closed
// busy, and is closed busy only when none qualifies.
func TestHandshakeProvenAttemptEvictsWithinHost(t *testing.T) {
	cert, pool := testCert(t)
	s := startServer(t, "udp4", "127.0.0.1", Config{
		GetCertificate:     staticCert(cert),
		MaxConnsPerHost:    1,
		MaxConnsPerNetwork: -1,
	})
	held := holdConns(t, s, pool, "127.0.0.6")
	host, network, _ := clientKeys(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 6), Port: 1})
	setEvictAfter(s, time.Hour)
	tr := &tracker{s: s, host: host, network: network, hasHost: true}
	if s.admitClient(tr) {
		t.Fatal("admitted with the host full and no connection old enough")
	}
	setEvictAfter(s, 0)
	if !s.admitClient(tr) {
		t.Fatal("refused with an evictable connection of the same host")
	}
	closedByServer(t, held[0])
	s.mu.Lock()
	n := s.perPrefix[host]
	s.mu.Unlock()
	if n != 1 {
		t.Fatalf("host count = %d, want 1 (the new connection)", n)
	}
}
