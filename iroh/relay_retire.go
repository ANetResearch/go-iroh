package iroh

import (
	"net/netip"
	"time"
)

// RelayFailoverAckTimeout is how long a packet sent on a connection's direct
// route may go unacknowledged before [WithRetireRelayPathAfter] declares the
// route failed and returns the connection to its relay path (ANet
// connectivity v2 F10, rev 3). Three consecutive PTOs also fail the route,
// whichever comes first.
const RelayFailoverAckTimeout = 3 * time.Second

// WithRetireRelayPathAfter retires a connection's relay path once its traffic
// has run over a validated direct route continuously for d, and returns to
// the relay at once if that route fails.
//
// A go-iroh connection starts on the relay and moves onto a direct route
// when NAT traversal validates one; from then on the relay carries none of
// its packets and only remains the fallback. With this option:
//
//   - the direct route is declared failed when a packet sent on it has gone
//     unacknowledged for [RelayFailoverAckTimeout] or after three
//     consecutive PTOs, whichever comes first, and the connection sends over
//     the relay again immediately; the accepting side fails over the same way
//     and the dialing side follows it;
//   - if nothing arrives over the relay within [RelayFailoverAckTimeout]
//     either, the connection closes with an idle timeout error, so that the
//     next use dials again;
//   - after d on the direct route, the relay path counts as retired:
//     [Conn.RelayPathRetired] reports it and [Metrics] counts it
//     (RelayPathsRetired), as well as each reopening after retirement
//     (RelayPathsReopened).
//
// There is no PATH_ABANDON frame: the relay is not a separate multipath path
// in go-iroh but the earlier address of the connection's only path, so
// nothing is sent to it while the direct route works. A d of zero or less
// turns the option off.
func WithRetireRelayPathAfter(d time.Duration) Option {
	return func(c *config) error {
		c.retireRelayAfter = d
		return nil
	}
}

// RelayPathRetired reports whether the connection's relay path is retired:
// the connection has sent over a validated direct route for at least the
// duration given to [WithRetireRelayPathAfter]. It is false without that
// option.
func (c *Conn) RelayPathRetired() bool {
	if c == nil || c.qc == nil {
		return false
	}
	d := time.Duration(c.retireAfter.Load())
	if d <= 0 {
		return false
	}
	st := c.qc.RouteState()
	return st.Route.IsValid() && time.Since(st.Since) >= d
}

// DirectRoute returns the validated direct route the connection currently
// sends over, and false while it sends over its relay path or its original
// address. Unlike [Conn.Paths], which reports the endpoint's path selection
// for the peer, it reflects where this connection's packets go.
func (c *Conn) DirectRoute() (netip.AddrPort, bool) {
	if c == nil || c.qc == nil {
		return netip.AddrPort{}, false
	}
	st := c.qc.RouteState()
	return st.Route, st.Route.IsValid()
}

// watchRelayRetirement counts the connection's relay path retirements and
// reopenings until it closes.
func (e *Endpoint) watchRelayRetirement(conn *Conn) {
	d := time.Duration(conn.retireAfter.Load())
	if d <= 0 {
		return
	}
	go func() {
		retired := false
		tick := time.NewTicker(min(time.Second, d/4+time.Millisecond))
		defer tick.Stop()
		for {
			select {
			case <-conn.qc.Context().Done():
				return
			case <-e.closedCh:
				return
			case <-tick.C:
			}
			now := conn.RelayPathRetired()
			switch {
			case now && !retired:
				e.metrics.relayPathsRetired.Add(1)
			case !now && retired:
				if _, direct := conn.DirectRoute(); !direct {
					e.metrics.relayPathsReopened.Add(1)
				}
			}
			retired = now
		}
	}()
}
