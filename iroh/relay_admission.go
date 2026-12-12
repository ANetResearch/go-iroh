package iroh

import (
	"sync"
	"sync/atomic"

	"github.com/tmc/go-iroh/key"
)

// WithRelayAdmission decides which endpoints may reach this one through a
// relay. A datagram arriving from a relay whose source endpoint ID admit
// refuses is dropped before the QUIC stack sees it, and nothing is ever sent
// back to that source: it receives no handshake reply, learns nothing of this
// endpoint's addresses, and, because the relay tells only an endpoint's
// correspondents that it left, no notice when this endpoint goes offline.
//
// Endpoints this endpoint is dialing, or has an open dialed connection to, are
// always admitted, so admit need not list them. Drops are counted in
// [SocketMetrics.RecvRelayRefused].
//
// The source ID is the one the relay asserts. A relay that lies about it can
// still pass a stranger's datagrams; the TLS-authenticated identity is checked
// by an [EndpointHooks.AfterHandshake] hook, and NAT traversal waits for the
// hooks to accept the connection. admit is called on the relay read path for
// every frame and must be fast, must not block and may be called
// concurrently. Direct (non-relay) Initials are judged by [WithSNIKnock] and
// the hooks instead.
func WithRelayAdmission(admit func(key.EndpointID) bool) Option {
	return func(c *config) error {
		c.relayAdmission = admit
		return nil
	}
}

// relayAdmitter combines the caller's admission predicate with the endpoint's
// own outbound dials. It exists before the Endpoint does, because the relay
// actor is created first; until ep is set every source is refused.
type relayAdmitter struct {
	admit func(key.EndpointID) bool
	ep    atomic.Pointer[Endpoint]
}

func (r *relayAdmitter) allow(src key.EndpointID) bool {
	ep := r.ep.Load()
	if ep == nil {
		return false
	}
	if ep.outbound.has(src) {
		return true
	}
	return r.admit(src)
}

// outboundSet counts this endpoint's dials and dialed connections per remote.
type outboundSet struct {
	mu sync.Mutex
	n  map[key.EndpointID]int
}

// add records one dial to id and returns the func that ends it. The func may
// be called more than once.
func (s *outboundSet) add(id key.EndpointID) func() {
	s.mu.Lock()
	if s.n == nil {
		s.n = make(map[key.EndpointID]int)
	}
	s.n[id]++
	s.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			if s.n[id]--; s.n[id] <= 0 {
				delete(s.n, id)
			}
			s.mu.Unlock()
		})
	}
}

func (s *outboundSet) has(id key.EndpointID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n[id] > 0
}
