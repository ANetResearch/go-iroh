package qad_test

import (
	"crypto/tls"
	"log"

	"github.com/tmc/go-iroh/qad"
)

// A relay serves QAD next to its relay protocol, with the same certificate.
// Clients find it through the relay's QUIC port (relay.QUICConfig).
func ExampleListen() {
	cert, err := tls.LoadX509KeyPair("fullchain.pem", "privkey.pem")
	if err != nil {
		log.Print(err)
		return
	}
	srv, err := qad.Listen(":7842", qad.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil },
	})
	if err != nil {
		log.Print(err)
		return
	}
	defer srv.Close()
}
