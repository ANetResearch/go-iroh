package qad_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/qad"
	"github.com/tmc/go-iroh/relay"
	"github.com/tmc/go-iroh/relayserver"
)

// go-iroh endpoints verify a relay's QAD certificate against the system roots
// and offer no option for other roots, so TestMain points the system roots at
// a test certificate before anything loads them (Go reads SSL_CERT_FILE once,
// at first use).
var testRelayCert *tls.Certificate

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "qad-roots-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cert, pemBytes, err := loopbackCert()
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "roots.pem"), pemBytes, 0o600)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	testRelayCert = cert
	os.Setenv("SSL_CERT_FILE", filepath.Join(dir, "roots.pem"))
	os.Setenv("SSL_CERT_DIR", dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func loopbackCert() (*tls.Certificate, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "qad endpoint test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// TestGoIrohEndpointLearnsReflexiveAddresses runs a go-iroh endpoint against a
// relay and a QAD server on loopback, one relay per address family, as a hub
// serves them: the endpoint's own net report, which dials QAD from the
// endpoint's socket, must learn the endpoint's address in both families.
func TestGoIrohEndpointLearnsReflexiveAddresses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	relays := relay.NewMap()
	for _, ip := range []string{"127.0.0.1", "::1"} {
		ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
		if err != nil {
			t.Skipf("no %s loopback: %v", ip, err)
		}
		ts := httptest.NewUnstartedServer(nil)
		ts.Listener.Close()
		ts.Listener = ln
		ts.TLS = &tls.Config{Certificates: []tls.Certificate{*testRelayCert}}
		u, err := netaddr.ParseRelayURL("https://" + ln.Addr().String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		ts.Config.Handler = relayserver.NewWithOptions(relayserver.WithRelayURLs(u))
		ts.Config.ErrorLog = log.New(io.Discard, "", 0) // the captive-portal probe speaks plain HTTP
		ts.StartTLS()
		t.Cleanup(ts.Close)
		qs, err := qad.Listen(net.JoinHostPort(ip, "0"), qad.Config{
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return testRelayCert, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { qs.Close() })
		relays.Insert(relay.NewConfig(u, &relay.QUICConfig{Port: uint16(qs.Addr().(*net.UDPAddr).Port)}))
	}

	ep, err := iroh.Bind(ctx, iroh.WithRelayMode(relay.ModeCustom(relays)))
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Shutdown(ctx)
	port := ep.LocalAddr().Port()

	var report iroh.NetReport
	for {
		r, ok := ep.NetReport()
		if ok && r.UDPv4 && r.UDPv6 {
			report = r
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no report with both families: %+v (ok %v)", r, ok)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port); report.GlobalV4 != want {
		t.Errorf("GlobalV4 = %v, want the endpoint's socket %v", report.GlobalV4, want)
	}
	if want := netip.AddrPortFrom(netip.IPv6Loopback(), port); report.GlobalV6 != want {
		t.Errorf("GlobalV6 = %v, want the endpoint's socket %v", report.GlobalV6, want)
	}
}
