package quic

import (
	"context"
	"net/netip"
	"testing"

	"github.com/tmc/go-iroh/internal/qng/internal/protocol"
	"github.com/tmc/go-iroh/internal/qng/internal/wire"
)

// A client in a round probes the address from which the peer's probe came when that address is no
// candidate (a peer behind a symmetric NAT advertises another mapping), and the probe's
// PATH_RESPONSE from that address validates it.
func TestQNTClientProbesPeerReflexiveSource(t *testing.T) {
	c := newNegotiatedQNTConn(8, 16)
	c.perspective = protocol.PerspectiveClient
	local := netip.MustParseAddrPort("192.0.2.1:1234")
	advertised := netip.MustParseAddrPort("198.51.100.2:2645") // the mapping the peer's NAT chose for another destination
	reflexive := netip.MustParseAddrPort("198.51.100.2:40001") // the mapping its probe to us came from

	if c.qntNotePeerReflexive(reflexive) {
		t.Fatal("a probe queued outside a round")
	}
	if err := c.AddNATTraversalAddress(local); err != nil {
		t.Fatal(err)
	}
	if err := c.addRemoteNATTraversalAddressFrame(&wire.AddAddressFrame{SeqNo: 1, Addr: advertised.Addr(), Port: advertised.Port()}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.InitiateNATTraversalRound(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.qntKnownCandidate(reflexive) {
		t.Fatal("the reflexive source is a candidate before its probe arrived")
	}
	if c.qntNotePeerReflexive(advertised) {
		t.Fatal("a second probe queued for an advertised candidate")
	}
	if !c.qntNotePeerReflexive(reflexive) {
		t.Fatal("no probe queued for the peer-reflexive source")
	}
	if c.qntNotePeerReflexive(reflexive) {
		t.Fatal("the same source queued twice")
	}
	if !c.qntKnownCandidate(reflexive) {
		t.Fatal("the probed source is not a known candidate")
	}
	// The probes go out in order; the PATH_RESPONSE from the reflexive source validates it.
	var challenge [8]byte
	for range 2 {
		got, frame, ok, err := c.qntNextProbeFrame()
		if err != nil || !ok {
			t.Fatalf("qntNextProbeFrame: %v %v", ok, err)
		}
		if got == reflexive {
			challenge = frame.Frame.(*wire.PathChallengeFrame).Data
		}
	}
	if route, ok := c.qntConsumePathResponse(&wire.PathResponseFrame{Data: challenge}, reflexive); !ok || route != reflexive {
		t.Fatalf("the reflexive probe's answer: %v %v", route, ok)
	}
}

// Only a client probes a peer-reflexive source, never while NAT traversal is held, and within the
// remote address limit.
func TestQNTPeerReflexiveBounds(t *testing.T) {
	setup := func(limit uint8) *Conn {
		c := newNegotiatedQNTConn(limit, 16)
		c.perspective = protocol.PerspectiveClient
		if err := c.AddNATTraversalAddress(netip.MustParseAddrPort("192.0.2.1:1234")); err != nil {
			t.Fatal(err)
		}
		a := netip.MustParseAddrPort("198.51.100.2:2645")
		if err := c.addRemoteNATTraversalAddressFrame(&wire.AddAddressFrame{SeqNo: 1, Addr: a.Addr(), Port: a.Port()}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.InitiateNATTraversalRound(context.Background()); err != nil {
			t.Fatal(err)
		}
		return c
	}
	src := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(netip.MustParseAddr("198.51.100.2"), port) }

	server := setup(8)
	server.perspective = protocol.PerspectiveServer
	if server.qntNotePeerReflexive(src(40001)) {
		t.Fatal("a server queued a peer-reflexive probe")
	}
	limited := setup(2) // one advertised candidate already probed: room for one more
	if !limited.qntNotePeerReflexive(src(40001)) || limited.qntNotePeerReflexive(src(40002)) {
		t.Fatal("the remote address limit does not bound peer-reflexive probes")
	}
	if c := setup(8); c.qntNotePeerReflexive(netip.AddrPortFrom(netip.MustParseAddr("198.51.100.2"), 0)) {
		t.Fatal("a probe queued for port 0")
	}
}

// A peer-reflexive source shares its address with a candidate the peer advertised: the relay route
// (a mapped address the peer validates when our packets arrive that way) and any other address are
// never probed, so a challenge over the relay cannot move a client off its direct path onto the
// relay (TestRelayToDirectSurvivesIdle in package iroh).
func TestQNTPeerReflexiveOnlyFromTheAdvertisedHost(t *testing.T) {
	c := newNegotiatedQNTConn(8, 16)
	c.perspective = protocol.PerspectiveClient
	if err := c.AddNATTraversalAddress(netip.MustParseAddrPort("192.0.2.1:1234")); err != nil {
		t.Fatal(err)
	}
	advertised := netip.MustParseAddrPort("198.51.100.2:2645")
	if err := c.addRemoteNATTraversalAddressFrame(&wire.AddAddressFrame{SeqNo: 1, Addr: advertised.Addr(), Port: advertised.Port()}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.InitiateNATTraversalRound(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{
		"[fd15:70a:510b:1::3]:12345", // the relay route as the endpoint maps it
		"[fd15:70a:510b:3::1]:12345", // a custom transport's route
		"203.0.113.9:40001",          // another host
	} {
		if c.qntNotePeerReflexive(netip.MustParseAddrPort(src)) {
			t.Fatalf("a probe queued for %s", src)
		}
	}
	if !c.qntNotePeerReflexive(netip.MustParseAddrPort("[::ffff:198.51.100.2]:40001")) {
		t.Fatal("no probe queued for the advertised host under another port")
	}
}
