package quic

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/tmc/go-iroh/internal/qng/internal/protocol"
	"github.com/tmc/go-iroh/internal/qng/internal/wire"
)

func newHeldQNTConn(p protocol.Perspective) *Conn {
	c := newNegotiatedQNTConn(8, 16)
	c.config.HoldNATTraversal = true
	c.perspective = p
	c.framer = newFramer(nil)
	c.sendingScheduled = make(chan struct{}, 1)
	return c
}

// TestQNTHoldServer checks that a held server queues no ADD_ADDRESS or
// REMOVE_ADDRESS and no probe for a received REACH_OUT, and that release
// advertises the current candidates and acts on the held REACH_OUT.
func TestQNTHoldServer(t *testing.T) {
	c := newHeldQNTConn(protocol.PerspectiveServer)
	a1 := netip.MustParseAddrPort("192.0.2.1:1234")
	a2 := netip.MustParseAddrPort("192.0.2.2:1234")
	peer := netip.MustParseAddrPort("198.51.100.1:1001")
	for _, a := range []netip.AddrPort{a1, a2} {
		if err := c.AddNATTraversalAddress(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.RemoveNATTraversalAddress(a2); err != nil {
		t.Fatal(err)
	}
	if err := c.handleReachOutFrame(&wire.ReachOutFrame{Round: 1, Addr: peer.Addr(), Port: peer.Port()}); err != nil {
		t.Fatal(err)
	}
	if n := len(queuedAddAddressFrames(c)) + len(queuedRemoveAddressFrames(c)); n != 0 {
		t.Fatalf("held server queued %d address frames", n)
	}
	if got := c.qntPendingProbeAddresses(); len(got) != 0 {
		t.Fatalf("held server queued probes %v", got)
	}

	c.ReleaseNATTraversal()
	frames := queuedAddAddressFrames(c)
	if len(frames) != 1 || netip.AddrPortFrom(frames[0].Addr, frames[0].Port) != a1 {
		t.Fatalf("ADD_ADDRESS after release = %v, want one for %v", frames, a1)
	}
	if n := len(queuedRemoveAddressFrames(c)); n != 0 {
		t.Fatalf("REMOVE_ADDRESS for a never advertised address: %d", n)
	}
	if got := c.qntPendingProbeAddresses(); len(got) != 1 || got[0] != peer {
		t.Fatalf("probes after release = %v, want [%v]", got, peer)
	}
	c.ReleaseNATTraversal() // idempotent
	if n := len(queuedAddAddressFrames(c)); n != 1 {
		t.Fatalf("second release queued again: %d ADD_ADDRESS", n)
	}
	// After release, changes are advertised at once.
	if err := c.AddNATTraversalAddress(a2); err != nil {
		t.Fatal(err)
	}
	if n := len(queuedAddAddressFrames(c)); n != 2 {
		t.Fatalf("ADD_ADDRESS after release and add: %d, want 2", n)
	}
}

// TestQNTHoldClient checks that a held client refuses to start a round, and
// starts one after release.
func TestQNTHoldClient(t *testing.T) {
	c := newHeldQNTConn(protocol.PerspectiveClient)
	if err := c.AddNATTraversalAddress(netip.MustParseAddrPort("192.0.2.1:1234")); err != nil {
		t.Fatal(err)
	}
	if err := c.AddRemoteNATTraversalAddress(netip.MustParseAddrPort("198.51.100.2:5678")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.InitiateNATTraversalRound(context.Background()); !errors.Is(err, ErrNATTraversalHeld) {
		t.Fatalf("held round err = %v, want ErrNATTraversalHeld", err)
	}
	if got := len(c.qntPendingReachOutFrames()) + len(queuedReachOutFrames(c)); got != 0 {
		t.Fatalf("held client queued %d REACH_OUT", got)
	}
	c.ReleaseNATTraversal()
	if _, err := c.InitiateNATTraversalRound(context.Background()); err != nil {
		t.Fatalf("round after release: %v", err)
	}
	if got := len(queuedReachOutFrames(c)); got != 1 {
		t.Fatalf("%d REACH_OUT after release, want 1", got)
	}
}

// TestQNTNoHoldByDefault keeps upstream behaviour without the option.
func TestQNTNoHoldByDefault(t *testing.T) {
	c := newHeldQNTConn(protocol.PerspectiveServer)
	c.config.HoldNATTraversal = false
	if err := c.AddNATTraversalAddress(netip.MustParseAddrPort("192.0.2.1:1234")); err != nil {
		t.Fatal(err)
	}
	if n := len(queuedAddAddressFrames(c)); n != 1 {
		t.Fatalf("queued %d ADD_ADDRESS, want 1", n)
	}
}
