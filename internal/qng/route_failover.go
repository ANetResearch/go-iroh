package quic

import (
	"net"
	"net/netip"
	"time"

	"github.com/tmc/go-iroh/internal/qng/internal/monotime"
	"github.com/tmc/go-iroh/internal/qng/internal/protocol"
)

// Route failover (go-iroh fork, ANet connectivity v2 F10).
//
// A QNT connection starts on its original remote address (in iroh, the
// relay) and moves path 0 onto a validated direct route: the client actively
// (migrateOrdinarySendToQNTRoute), the server passively when the client's
// packets arrive from the route. From then on the original address carries
// nothing. With Config.MigrationAckTimeout set, this file adds:
//
//   - failure detection on the route: an ack-eliciting packet unacknowledged
//     for MigrationAckTimeout, besides the existing three-PTO and silence
//     rules;
//   - the same failover for a server that knows a fallback address;
//   - a client follows a peer that has gone back to the fallback: a
//     non-probing packet from the fallback newer than every packet seen on
//     the route means the peer reverted;
//   - after a failure revert, the connection closes if nothing arrives from
//     the fallback within MigrationAckTimeout either.
//
// RouteState publishes where path 0 sends, for observability.

// RouteState describes where a connection's path 0 currently sends.
type RouteState struct {
	// Route is the validated direct route path 0 has moved onto, or the zero
	// value while it sends to its original or fallback address.
	Route netip.AddrPort
	// Since is when path 0 moved onto Route; zero when Route is zero.
	Since time.Time
	// Failovers counts the moves back to the fallback address after the
	// route failed or the peer left it.
	Failovers uint64
}

// RouteState returns the connection's current route state. It is safe for
// concurrent use.
func (c *Conn) RouteState() RouteState {
	if st := c.routeState.Load(); st != nil {
		return *st
	}
	return RouteState{}
}

// publishRouteState copies the run-goroutine state into routeState.
func (c *Conn) publishRouteState() {
	m := c.multipathOut
	if m == nil {
		return
	}
	st := RouteState{}
	if old := c.routeState.Load(); old != nil {
		st.Failovers = old.Failovers
	}
	if m.migratedRemote.IsValid() {
		st.Route = m.migratedRemote
		st.Since = m.migratedAt.ToTime()
	}
	c.routeState.Store(&st)
}

// noteRouteMigrated records that path 0 now sends to route.
func (c *Conn) noteRouteMigrated(route netip.AddrPort, now monotime.Time) {
	m := c.multipathOut
	if m == nil {
		return
	}
	m.migratedAt = now
	m.peerOnRoute = false
	m.largestPNOnRoute = protocol.InvalidPacketNumber
	m.failoverAt = 0
	c.publishRouteState()
}

// noteRouteFailed records a revert caused by a route failure: the fallback
// must answer within MigrationAckTimeout.
func (c *Conn) noteRouteFailed(now monotime.Time) {
	m := c.multipathOut
	if m == nil || m.migratedRemote.IsValid() {
		return
	}
	if c.config.MigrationAckTimeout > 0 {
		m.failoverAt = now
	}
	st := c.RouteState()
	st.Failovers++
	c.routeState.Store(&st)
}

// noteRouteReceive inspects the source of every received 1-RTT packet on
// multipath path pid.
func (c *Conn) noteRouteReceive(from net.Addr, pid protocol.PathID, pn protocol.PacketNumber, nonProbing bool, now monotime.Time) {
	m := c.multipathOut
	if m == nil || m.premigrationRemote == nil || c.config.MigrationAckTimeout <= 0 {
		return
	}
	if !m.migratedRemote.IsValid() {
		if !m.failoverAt.IsZero() && addrsEqual(from, m.premigrationRemote) {
			m.failoverAt = 0
		}
		return
	}
	// Only path 0 moves between the fallback and the route, and only its
	// non-probing packets show where the peer sends: a server answers a path
	// challenge on the new address before it switches to it.
	if pid != protocol.PathIDZero || !nonProbing {
		return
	}
	if packetSourceAddrPort(from) == m.migratedRemote {
		if !m.peerOnRoute || pn > m.largestPNOnRoute {
			m.largestPNOnRoute = pn
			m.peerOnRoute = true
		}
		return
	}
	// A server sends every non-probing packet to its current remote, so a
	// newer one from the fallback means it left the route. Older ones are
	// the slower fallback delivering what was sent before the move.
	if c.perspective == protocol.PerspectiveClient && m.peerOnRoute &&
		pn > m.largestPNOnRoute && addrsEqual(from, m.premigrationRemote) {
		c.revertQNTMigration(now)
		st := c.RouteState()
		st.Failovers++
		c.routeState.Store(&st)
	}
}

// notePassiveRouteSwitch records a server's passive switch of path 0 to
// addr: onto a route when it knows a fallback, or back to the fallback.
func (c *Conn) notePassiveRouteSwitch(addr net.Addr, now monotime.Time) {
	m := c.multipathOut
	if m == nil || m.premigrationRemote == nil || c.config.MigrationAckTimeout <= 0 {
		return
	}
	if addrsEqual(addr, m.premigrationRemote) {
		if m.migratedRemote.IsValid() {
			m.migratedRemote = netip.AddrPort{}
			c.publishRouteState()
		}
		m.failoverAt = 0
		return
	}
	route := packetSourceAddrPort(addr)
	if !route.IsValid() {
		return
	}
	m.migratedRemote = route
	c.noteRouteMigrated(route, now)
}

// routeSwitchRefused reports whether a server must not passively switch to
// addr: a route it failed over from, within the re-migration cooldown.
func (c *Conn) routeSwitchRefused(addr net.Addr, now monotime.Time) bool {
	m := c.multipathOut
	if m == nil || c.config.MigrationAckTimeout <= 0 || !m.revertedRoute.IsValid() {
		return false
	}
	return packetSourceAddrPort(addr) == m.revertedRoute && now.Before(m.revertedRouteUntil)
}

// routeFailureMinAge is how old the oldest unacknowledged packet on the route
// must be before three consecutive PTOs fail it. On a route with a
// sub-millisecond RTT three PTOs take about 200 ms, which a scheduling or
// power-save stall can exceed on a working route.
const routeFailureMinAge = time.Second

// qntAckTimeoutDeadline is when the oldest unacknowledged ack-eliciting
// packet sent on the route makes it fail, or zero: MigrationAckTimeout after
// it was sent, or routeFailureMinAge after once three consecutive PTOs have
// fired.
func (c *Conn) qntAckTimeoutDeadline() monotime.Time {
	if c.config.MigrationAckTimeout <= 0 {
		return 0
	}
	m := c.multipathOut
	if m == nil || !m.migratedRemote.IsValid() || m.premigrationRemote == nil {
		return 0
	}
	sent := c.sentPacketHandler.OldestUnackedSendTime()
	if sent.IsZero() {
		return 0
	}
	if sent.Before(m.migratedAt) {
		sent = m.migratedAt
	}
	deadline := sent.Add(c.config.MigrationAckTimeout)
	if c.sentPacketHandler.PTOCount() >= 3 {
		if early := sent.Add(min(routeFailureMinAge, c.config.MigrationAckTimeout)); early.Before(deadline) {
			deadline = early
		}
	}
	return deadline
}

func (c *Conn) maybeRevertQNTMigrationOnAckTimeout(now monotime.Time) {
	deadline := c.qntAckTimeoutDeadline()
	if deadline.IsZero() || now.Before(deadline) {
		return
	}
	c.revertQNTMigration(now)
	c.noteRouteFailed(now)
}

// routeFailoverDeadline is when a failover without an answer from the
// fallback closes the connection, or zero.
func (c *Conn) routeFailoverDeadline() monotime.Time {
	m := c.multipathOut
	if m == nil || m.failoverAt.IsZero() || c.config.MigrationAckTimeout <= 0 {
		return 0
	}
	return m.failoverAt.Add(c.config.MigrationAckTimeout)
}

func (c *Conn) routeFailoverExpired(now monotime.Time) bool {
	d := c.routeFailoverDeadline()
	return !d.IsZero() && !now.Before(d)
}

// nextRouteDeadline is the earlier of the ack-timeout and failover deadlines,
// for the connection timer.
func (c *Conn) nextRouteDeadline() monotime.Time {
	a, b := c.qntAckTimeoutDeadline(), c.routeFailoverDeadline()
	switch {
	case a.IsZero():
		return b
	case b.IsZero():
		return a
	case a.Before(b):
		return a
	}
	return b
}
