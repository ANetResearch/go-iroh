package iroh

import (
	"context"
	"net"
)

// WithRelayDialContext makes the endpoint open every TCP connection to a
// relay server with dial: the relay connection itself (ws or wss; TLS runs on
// top of the returned connection) and the HTTP net report probes (the HTTPS
// latency probe and the captive portal check). addr is the relay URL's
// host:port, unresolved, so dial can resolve the host once and check the
// address it actually connects to.
//
// Connections that [WithProxy] routes through a proxy dial the proxy
// directly and do not call dial. QAD probes, which use QUIC over the
// endpoint's UDP socket, do not call dial either.
func WithRelayDialContext(dial func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(c *config) error {
		c.relayDial = dial
		return nil
	}
}
