package tls

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"
)

// TestServerNameFromKeyShares checks the go-iroh fork hooks: the client's
// server name comes from ServerNameFromKeyShares, called with the key_share
// extension_data the ClientHello carries, and the server sees those exact
// bytes in ClientHelloInfo.KeyShareData.
func TestServerNameFromKeyShares(t *testing.T) {
	for _, curves := range [][]CurveID{{X25519MLKEM768}, {X25519}, nil} {
		serverPub, serverPriv, _ := ed25519.GenerateKey(rand.Reader)
		serverCert, err := MarshalRawPublicKeyCertificate(serverPub, serverPriv)
		if err != nil {
			t.Fatal(err)
		}
		var clientData, serverData []byte
		var serverName string
		serverConf := &Config{
			Certificates:     []Certificate{serverCert},
			RawPublicKeys:    true,
			MinVersion:       VersionTLS13,
			CurvePreferences: curves,
			GetConfigForClient: func(chi *ClientHelloInfo) (*Config, error) {
				serverData = bytes.Clone(chi.KeyShareData)
				serverName = chi.ServerName
				return nil, nil
			},
		}
		clientConf := &Config{
			RawPublicKeys:      true,
			MinVersion:         VersionTLS13,
			CurvePreferences:   curves,
			ServerName:         "cache-key.invalid",
			InsecureSkipVerify: true,
			ServerNameFromKeyShares: func(data []byte) (string, error) {
				clientData = bytes.Clone(data)
				return "derived.example.invalid", nil
			},
		}
		c, s := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		errc := make(chan error, 1)
		go func() { errc <- Server(s, serverConf).HandshakeContext(ctx) }()
		if err := Client(c, clientConf).HandshakeContext(ctx); err != nil {
			t.Fatalf("curves %v: client handshake: %v", curves, err)
		}
		if err := <-errc; err != nil {
			t.Fatalf("curves %v: server handshake: %v", curves, err)
		}
		cancel()
		c.Close()
		s.Close()
		if serverName != "derived.example.invalid" {
			t.Fatalf("curves %v: server saw name %q", curves, serverName)
		}
		if len(clientData) < 6 || !bytes.Equal(clientData, serverData) {
			t.Fatalf("curves %v: key share data differs:\nclient %x\nserver %x", curves, clientData, serverData)
		}
		if n := int(clientData[0])<<8 | int(clientData[1]); n != len(clientData)-2 {
			t.Fatalf("curves %v: client_shares length %d, data %d bytes", curves, n, len(clientData)-2)
		}
	}
}
