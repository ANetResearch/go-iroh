package quic

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/qng/internal/wire"
)

// TestObservedAddrReportedOncePerAddress checks that a reporting endpoint
// queues one OBSERVED_ADDRESS frame per distinct peer source address, not one
// per received packet, and reports again when the address changes.
func TestObservedAddrReportedOncePerAddress(t *testing.T) {
	c := &Conn{
		config: &Config{SendObservedAddressReports: true},
		framer: newFramer(nil),
	}
	c.peerParams.Store(&wire.TransportParameters{
		AddressDiscoveryRole: wire.AddressDiscoveryReceiveOnly,
	})
	first := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 1234}
	mapped := &net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.10"), Port: 1234}
	rebound := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 4321}
	for range 5 {
		c.maybeQueueObservedAddr(first)
		c.maybeQueueObservedAddr(mapped) // the same address, IPv4-mapped
	}
	c.maybeQueueObservedAddr(rebound)
	c.maybeQueueObservedAddr(rebound)

	c.framer.controlFrameMutex.Lock()
	frames := append([]wire.Frame(nil), c.framer.controlFrames...)
	c.framer.controlFrameMutex.Unlock()
	if len(frames) != 2 {
		t.Fatalf("queued frames = %d, want 2 (one per distinct address)", len(frames))
	}
	want := []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.10:1234"),
		netip.MustParseAddrPort("192.0.2.10:4321"),
	}
	for i, f := range frames {
		of, ok := f.(*wire.ObservedAddrFrame)
		if !ok {
			t.Fatalf("frame %d = %T, want *wire.ObservedAddrFrame", i, f)
		}
		if got := netip.AddrPortFrom(of.Addr, of.Port); got != want[i] || of.SeqNo != uint64(i) {
			t.Fatalf("frame %d = seq %d %v, want seq %d %v", i, of.SeqNo, got, i, want[i])
		}
	}
}

// TestObservedAddrSetIsBounded checks that a peer that keeps changing its
// source address cannot grow the reported-address set without bound.
func TestObservedAddrSetIsBounded(t *testing.T) {
	c := &Conn{
		config: &Config{SendObservedAddressReports: true},
		framer: newFramer(nil),
	}
	c.peerParams.Store(&wire.TransportParameters{
		AddressDiscoveryRole: wire.AddressDiscoveryReceiveOnly,
	})
	for i := range 3 * maxObservedAddrsReported {
		c.maybeQueueObservedAddr(&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 1000 + i})
	}
	if n := len(c.observedAddrsReported); n > maxObservedAddrsReported {
		t.Fatalf("reported-address set = %d entries, want at most %d", n, maxObservedAddrsReported)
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
