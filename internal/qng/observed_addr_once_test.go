package quic

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/qng/internal/protocol"
	"github.com/tmc/go-iroh/internal/qng/internal/wire"
)

// newReportingConn returns a Conn that may send OBSERVED_ADDRESS reports.
func newReportingConn() *Conn {
	c := &Conn{
		config: &Config{SendObservedAddressReports: true},
		framer: newFramer(nil),
	}
	c.peerParams.Store(&wire.TransportParameters{
		AddressDiscoveryRole: wire.AddressDiscoveryReceiveOnly,
	})
	return c
}

// queuedReports returns the OBSERVED_ADDRESS frames c has queued, in order.
func queuedReports(t *testing.T, c *Conn) []*wire.ObservedAddrFrame {
	t.Helper()
	c.framer.controlFrameMutex.Lock()
	defer c.framer.controlFrameMutex.Unlock()
	out := make([]*wire.ObservedAddrFrame, 0, len(c.framer.controlFrames))
	for i, f := range c.framer.controlFrames {
		of, ok := f.(*wire.ObservedAddrFrame)
		if !ok {
			t.Fatalf("frame %d = %T, want *wire.ObservedAddrFrame", i, f)
		}
		out = append(out, of)
	}
	return out
}

// checkReports fails unless frames name want in order, with sequence numbers
// 0, 1, 2, ...
func checkReports(t *testing.T, frames []*wire.ObservedAddrFrame, want ...string) {
	t.Helper()
	if len(frames) != len(want) {
		t.Fatalf("queued reports = %d, want %d", len(frames), len(want))
	}
	for i, of := range frames {
		w := netip.MustParseAddrPort(want[i])
		if got := netip.AddrPortFrom(of.Addr, of.Port); got != w || of.SeqNo != uint64(i) {
			t.Fatalf("report %d = seq %d %v, want seq %d %v", i, of.SeqNo, got, i, w)
		}
	}
}

func observedUDP(s string) *net.UDPAddr {
	return net.UDPAddrFromAddrPort(netip.MustParseAddrPort(s))
}

// TestObservedAddrReportedOncePerAddress checks that a reporting endpoint
// queues one OBSERVED_ADDRESS frame per change of the peer's source address,
// not one per received packet.
func TestObservedAddrReportedOncePerAddress(t *testing.T) {
	c := newReportingConn()
	first := observedUDP("192.0.2.10:1234")
	mapped := observedUDP("[::ffff:192.0.2.10]:1234") // the same address, IPv4-mapped
	rebound := observedUDP("192.0.2.10:4321")
	for range 5 {
		c.maybeQueueObservedAddr(protocol.PathIDZero, first)
		c.maybeQueueObservedAddr(protocol.PathIDZero, mapped)
	}
	c.maybeQueueObservedAddr(protocol.PathIDZero, rebound)
	c.maybeQueueObservedAddr(protocol.PathIDZero, rebound)
	checkReports(t, queuedReports(t, c), "192.0.2.10:1234", "192.0.2.10:4321")
}

// TestObservedAddrReportedAgainAfterFlipBack checks that an address that
// returns after a change (A, B, A) is reported again, so that the peer's
// highest-sequence report names its current address and not the stale B.
func TestObservedAddrReportedAgainAfterFlipBack(t *testing.T) {
	c := newReportingConn()
	a, b := observedUDP("192.0.2.10:1234"), observedUDP("192.0.2.10:4321")
	for _, addr := range []*net.UDPAddr{a, a, b, b, a, a} {
		c.maybeQueueObservedAddr(protocol.PathIDZero, addr)
	}
	frames := queuedReports(t, c)
	checkReports(t, frames, "192.0.2.10:1234", "192.0.2.10:4321", "192.0.2.10:1234")
}

// TestObservedAddrPathsDoNotAlternate checks that two multipath paths with
// different source addresses are each reported once, however their packets
// interleave, so that they cannot start the report and acknowledgement loop
// between themselves.
func TestObservedAddrPathsDoNotAlternate(t *testing.T) {
	c := newReportingConn()
	a, b := observedUDP("192.0.2.10:1234"), observedUDP("198.51.100.7:5555")
	for range 10 {
		c.maybeQueueObservedAddr(protocol.PathIDZero, a)
		c.maybeQueueObservedAddr(protocol.PathID(1), b)
	}
	checkReports(t, queuedReports(t, c), "192.0.2.10:1234", "198.51.100.7:5555")
}

// TestObservedAddrSetIsBounded checks that a connection that keeps opening
// paths cannot grow the per-path map without bound.
func TestObservedAddrSetIsBounded(t *testing.T) {
	c := newReportingConn()
	for i := range 3 * maxObservedAddrsReported {
		c.maybeQueueObservedAddr(protocol.PathID(i), observedUDP("192.0.2.10:1000"))
		if n := len(c.observedAddrsReported); n > maxObservedAddrsReported {
			t.Fatalf("reported-address map = %d entries, want at most %d", n, maxObservedAddrsReported)
		}
	}
}

// TestObservedAddrIdleConnectionIsQuiet is the end-to-end form: once the
// first report has been delivered and acknowledged, an idle connection with
// address discovery negotiated sends nothing until its keep-alive. Before the
// fix every acknowledgement of a report elicited the next report, about 40
// packets per second in each direction.
func TestObservedAddrIdleConnectionIsQuiet(t *testing.T) {
	serverCfg := &Config{
		SendObservedAddressReports: true,
		MaxIdleTimeout:             30 * time.Second,
	}
	clientCfg := &Config{
		ReceiveObservedAddressReports: true,
		KeepAlivePeriod:               25 * time.Second,
		MaxIdleTimeout:                35 * time.Second,
	}
	clientConn, serverConn, cleanup := twoEndpoints(t, serverCfg, clientCfg)
	defer cleanup()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := clientConn.ObservedAddr(); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client never received an observed address")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // let the report's acknowledgement settle
	before := serverConn.ConnectionStats().PacketsSent
	time.Sleep(time.Second)
	if sent := serverConn.ConnectionStats().PacketsSent - before; sent > 2 {
		t.Fatalf("server sent %d packets on an idle connection in 1 s, want at most 2", sent)
	}
}
