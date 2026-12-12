package iroh

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/qng/qngtest"
	"github.com/tmc/go-iroh/key"
)

// knock1KeyShare is the key_share extension_data of vector KNOCK-1: one
// X25519MLKEM768 entry (group 0x11ec) whose 1216-byte key_exchange holds the
// bytes 0, 1, 2, ... modulo 256.
func knock1KeyShare() []byte {
	b := []byte{0x04, 0xc4, 0x11, 0xec, 0x04, 0xc0}
	for i := range 1216 {
		b = append(b, byte(i))
	}
	return b
}

// TestKnockVector pins vector KNOCK-1 of Appendix A of the ANet
// connectivity v2 specification: the PEERCRED endpoint key as responder,
// hour 490896 (unix 1767225600) and knock1KeyShare. Every intermediate
// value is the one published there.
func TestKnockVector(t *testing.T) {
	idBytes, _ := hex.DecodeString("44dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad504")
	responder, err := key.EndpointIDFromSlice(idBytes)
	if err != nil {
		t.Fatal(err)
	}
	hour := knockHour(time.UnixMilli(1767225600000))
	if hour != 490896 {
		t.Fatalf("hour = %d", hour)
	}
	ks := knock1KeyShare()
	if len(ks) != 1222 {
		t.Fatalf("key share is %d bytes", len(ks))
	}
	ksHash := sha256.Sum256(ks)
	if got := hex.EncodeToString(ksHash[:]); got != "808bfabe26f7e357847a05e37de4dd2d9e62ee38ee5dd448eabf3b726ee4527d" {
		t.Fatalf("key share hash = %s", got)
	}
	msg := append([]byte(knockLabel+"\x00490896\x00"), ksHash[:]...)
	if got := hex.EncodeToString(msg); got != "616e65742f3120736e690034393038393600808bfabe26f7e357847a05e37de4dd2d9e62ee38ee5dd448eabf3b726ee4527d" {
		t.Fatalf("HMAC message = %s", got)
	}
	id := responder.Bytes()
	mac := hmac.New(sha256.New, id[:])
	mac.Write(msg)
	sum := mac.Sum(nil)
	if got := hex.EncodeToString(sum); got != "5d0b39be03c442a1d945337582ef2cb1eace4a466621032a303fa9d74ee4b07d" {
		t.Fatalf("HMAC = %s", got)
	}
	if got := base32DNSSEC.EncodeToString(sum); got != "bk5jjfg3oh1a3ma56dqo5rpcm7lcsii6cogg6ahg7uktejn4m1ug" {
		t.Fatalf("base32hex = %s", got)
	}
	if got, want := KnockServerName(responder, hour, ks), "bk5jjfg3oh1a3ma56dqo5rpcm7.anet.invalid"; got != want {
		t.Fatalf("knock = %s, want %s", got, want)
	}
}

func TestKnockValid(t *testing.T) {
	sk, _ := key.GenerateSecretKey()
	self := sk.Public().EndpointID()
	ks := knock1KeyShare()
	now := time.Unix(490896*3600+1800, 0)
	h := knockHour(now)
	for d, want := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		if got := knockValid(self, KnockServerName(self, h+d, ks), ks, now); got != want {
			t.Errorf("hour offset %d: valid = %v, want %v", d, got, want)
		}
	}
	other, _ := key.GenerateSecretKey()
	if knockValid(self, KnockServerName(other.Public().EndpointID(), h, ks), ks, now) {
		t.Error("knock for another endpoint accepted")
	}
	// The same name with any other key share: a copied knock.
	ks2 := bytes.Clone(ks)
	ks2[len(ks2)-1] ^= 1
	if knockValid(self, KnockServerName(self, h, ks), ks2, now) {
		t.Error("knock accepted with another key share")
	}
	// A key share list without X25519MLKEM768 would need a HelloRetryRequest.
	x25519 := append([]byte{0x00, 0x24, 0x00, 0x1d, 0x00, 0x20}, make([]byte, 32)...)
	if knockValid(self, KnockServerName(self, h, x25519), x25519, now) {
		t.Error("knock accepted for a ClientHello that needs a HelloRetryRequest")
	}
	for _, bad := range [][]byte{nil, {0x00}, {0x00, 0x05, 0x11, 0xec, 0x00}, {0x00, 0x04, 0x11, 0xec, 0x00, 0x00}} {
		if knockValid(self, KnockServerName(self, h, bad), bad, now) {
			t.Errorf("knock accepted with malformed key share %x", bad)
		}
	}
	if knockValid(self, ServerName(self), ks, now) {
		t.Error("plain iroh server name accepted")
	}
}

func TestSNIKnockRequiresPQOnly(t *testing.T) {
	ctx := context.Background()
	if _, err := Bind(ctx, WithSNIKnock(), WithKeyExchangePolicy(KeyExchangeClassical)); err == nil {
		t.Fatal("Bind accepted WithSNIKnock with classical key exchange")
	}
	ep, err := Bind(ctx, WithSNIKnock())
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Shutdown(ctx)
	if ep.keyExchange != KeyExchangePQOnly {
		t.Fatalf("key exchange policy %d, want PQ only", ep.keyExchange)
	}
}

// idEncodings returns the encodings in which an endpoint ID could appear.
func idEncodings(id key.EndpointID) [][]byte {
	raw := id.Bytes()
	std32 := base32.StdEncoding.WithPadding(base32.NoPadding)
	encs := [][]byte{
		raw[:],
		[]byte(hex.EncodeToString(raw[:])),
		[]byte(strings.ToUpper(hex.EncodeToString(raw[:]))),
		[]byte(base32DNSSEC.EncodeToString(raw[:])),
		[]byte(strings.ToLower(std32.EncodeToString(raw[:]))),
		[]byte(std32.EncodeToString(raw[:])),
		[]byte(id.Z32()),
		[]byte(base64.RawStdEncoding.EncodeToString(raw[:])),
		[]byte(base64.RawURLEncoding.EncodeToString(raw[:])),
	}
	// A prefix is enough to identify a key: look for the first 12 bytes too.
	encs = append(encs, raw[:12])
	return encs
}

// initialConn holds the opened Initial packets of one connection attempt.
type initialConn struct {
	client, server []qngtest.Opened
}

// clientHello reassembles the attempt's ClientHello.
func (c initialConn) clientHello() []byte { return qngtest.CryptoStream(c.client...) }

// openedInitials opens every Initial packet of the captured datagrams, grouped
// by connection attempt. A client Initial that no known key opens starts a new
// attempt, whose first destination connection ID derives the keys.
func openedInitials(t *testing.T, dgs []capturedDatagram) (conns []initialConn, serverTypes map[string]int) {
	t.Helper()
	var odcids [][]byte
	serverTypes = make(map[string]int)
	open := func(p qngtest.Packet, fromServer bool) (qngtest.Opened, int) {
		for i, odcid := range odcids {
			if o, err := qngtest.OpenInitial(p, odcid, fromServer); err == nil {
				return o, i
			}
		}
		return qngtest.Opened{}, -1
	}
	for _, d := range dgs {
		for _, p := range qngtest.Packets(d.data) {
			if !d.fromClient {
				serverTypes[p.Type]++
			}
			if p.Type != qngtest.TypeInitial {
				continue
			}
			o, i := open(p, !d.fromClient)
			if i < 0 && d.fromClient {
				odcids = append(odcids, p.DCID)
				conns = append(conns, initialConn{})
				o, i = open(p, false)
			}
			if i < 0 {
				t.Fatalf("cannot open an Initial (from client %v)", d.fromClient)
			}
			if d.fromClient {
				conns[i].client = append(conns[i].client, o)
			} else {
				conns[i].server = append(conns[i].server, o)
			}
		}
	}
	return conns, serverTypes
}

func knockPair(t *testing.T, ctx context.Context, clientOpts []Option) *proxiedPair {
	t.Helper()
	server := []Option{WithSNIKnock(), WithoutSessionResumption()}
	return newProxiedPair(t, ctx, server, clientOpts)
}

// TestSNIKnockHidesEndpointID checks F7 on the wire: a dial with the knock
// succeeds, and no Initial in either direction, opened as any observer can
// open it, carries either endpoint ID in any common encoding.
func TestSNIKnockHidesEndpointID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p := knockPair(t, ctx, []Option{WithSNIKnock(), WithoutSessionResumption()})
	for range 2 {
		p.echo(ctx, t).CloseWithError(0, "")
	}
	conns, _ := openedInitials(t, p.proxy.datagrams())
	if len(conns) != 2 {
		t.Fatalf("captured %d connection attempts, want 2", len(conns))
	}
	var names []string
	for _, c := range conns {
		if len(c.client) == 0 || len(c.server) == 0 {
			t.Fatalf("captured %d client and %d server Initials", len(c.client), len(c.server))
		}
		hello := c.clientHello()
		name, ok := qngtest.ServerName(hello)
		if !ok {
			t.Fatal("ClientHello carries no server name")
		}
		ks, ok := qngtest.KeyShareExtension(hello)
		if !ok {
			t.Fatal("ClientHello carries no key share")
		}
		if !knockValid(p.server.ID(), name, ks, time.Now()) {
			t.Fatalf("server name %q is not the knock for the ClientHello's key share", name)
		}
		names = append(names, name)
		for _, id := range []key.EndpointID{p.server.ID(), p.client.ID()} {
			for _, enc := range idEncodings(id) {
				for _, o := range append(c.client, c.server...) {
					for _, data := range o.Crypto {
						if bytes.Contains(data, enc) {
							t.Fatalf("an Initial carries endpoint ID %s as %q", id, enc)
						}
					}
				}
			}
		}
	}
	// Each dial sends its own name: the knock changes with the key share.
	if names[0] == names[1] {
		t.Fatalf("two dials sent the same knock %q", names[0])
	}
}

// TestSNIKnockRefusesWithoutKnock checks that a ClientHello without the knock
// gets no server flight: the server answers only with Initial packets, those
// carry a CONNECTION_CLOSE and no CRYPTO data, and no Handshake packet (which
// would carry the certificate, the endpoint ID) is sent.
func TestSNIKnockRefusesWithoutKnock(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []Option
	}{
		{"plain-iroh-pq", []Option{WithKeyExchangePolicy(KeyExchangePQOnly)}},
		{"plain-iroh-default", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			p := knockPair(t, ctx, tc.opts)
			dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
			defer dcancel()
			if conn, err := p.client.Connect(dctx, p.addr(), p.alpn); err == nil {
				conn.CloseWithError(0, "")
				t.Fatal("dial without the knock succeeded")
			}
			assertNoServerFlight(t, p)
		})
	}
}

func assertNoServerFlight(t *testing.T, p *proxiedPair) {
	t.Helper()
	conns, serverTypes := openedInitials(t, p.proxy.datagrams())
	var server []qngtest.Opened
	for _, c := range conns {
		server = append(server, c.server...)
	}
	for typ, n := range serverTypes {
		if typ != qngtest.TypeInitial {
			t.Fatalf("server sent %d %s packets", n, typ)
		}
	}
	if len(server) == 0 {
		t.Fatal("server sent nothing; expected a CONNECTION_CLOSE")
	}
	closed := false
	for _, o := range server {
		if len(o.Crypto) != 0 {
			t.Fatalf("server Initial carries CRYPTO data (a ServerHello): frames %v", o.FrameTypes)
		}
		if o.HasClose {
			closed = true
			if o.CloseCode < 0x100 || o.CloseCode > 0x1ff {
				t.Fatalf("close code %#x is not a crypto error", o.CloseCode)
			}
		}
	}
	if !closed {
		t.Fatal("server Initials carry no CONNECTION_CLOSE")
	}
	if p.server.Metrics().KnockRefused == 0 {
		t.Fatal("refusal not counted")
	}
}

// TestSNIKnockRefusesCopiedKnock replays a knock seen on the wire in a new
// ClientHello, which has its own key share: the server refuses it before any
// flight.
func TestSNIKnockRefusesCopiedKnock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p := knockPair(t, ctx, []Option{WithSNIKnock(), WithoutSessionResumption()})
	p.echo(ctx, t).CloseWithError(0, "")
	conns, _ := openedInitials(t, p.proxy.datagrams())
	if len(conns) == 0 {
		t.Fatal("no connection captured")
	}
	seen, ok := qngtest.ServerName(conns[0].clientHello())
	if !ok {
		t.Fatal("no server name captured")
	}
	p.client.knockName = func(key.EndpointID, []byte) string { return seen }
	time.Sleep(200 * time.Millisecond) // let the first connection's close drain
	p.proxy.datagrams()
	dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
	defer dcancel()
	if conn, err := p.client.Connect(dctx, p.addr(), p.alpn); err == nil {
		conn.CloseWithError(0, "")
		t.Fatal("dial with a copied knock succeeded")
	}
	assertNoServerFlight(t, p)
}

// TestSNIKnockClockSkew accepts a client one hour ahead and refuses one two
// hours ahead.
func TestSNIKnockClockSkew(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p := knockPair(t, ctx, []Option{WithSNIKnock(), WithoutSessionResumption()})
	p.client.knockClock = func() time.Time { return time.Now().Add(time.Hour) }
	p.echo(ctx, t).CloseWithError(0, "")
	p.client.knockClock = func() time.Time { return time.Now().Add(2*time.Hour + time.Minute) }
	dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
	defer dcancel()
	if conn, err := p.client.Connect(dctx, p.addr(), p.alpn); err == nil {
		conn.CloseWithError(0, "")
		t.Fatal("dial two hours ahead succeeded")
	}
}

// TestKnockReplayCache checks the replay cache: a key share is refused while
// its knock is valid, accepted again once that knock expired, and the oldest
// entry gives way when the cache is full.
func TestKnockReplayCache(t *testing.T) {
	const hour = 490896
	start := time.Unix(hour*3600+10, 0)
	c := newKnockReplayCache(3)
	ks := func(i byte) []byte { return append(knock1KeyShare(), i) }
	if !c.admit(ks(0), hour, start) {
		t.Fatal("first use refused")
	}
	if c.admit(ks(0), hour, start.Add(time.Minute)) {
		t.Fatal("replay within the hour accepted")
	}
	// Valid until the end of hour+1, so refused until then.
	if c.admit(ks(0), hour, time.Unix((hour+2)*3600-1, 0)) {
		t.Fatal("replay in the last second of the validity window accepted")
	}
	if !c.admit(ks(0), hour+1, time.Unix((hour+2)*3600, 0)) {
		t.Fatal("key share refused after its knock expired")
	}
	if c.len() != 1 {
		t.Fatalf("%d entries after expiry, want 1", c.len())
	}
	// Capacity: the oldest entry gives way.
	now := time.Unix((hour+2)*3600+5, 0)
	for i := byte(1); i <= 3; i++ {
		if !c.admit(ks(i), hour+2, now) {
			t.Fatalf("key share %d refused", i)
		}
	}
	if c.len() != 3 {
		t.Fatalf("%d entries, want the capacity 3", c.len())
	}
	if !c.admit(ks(0), hour+2, now) {
		t.Fatal("evicted key share still refused")
	}
	if c.admit(ks(3), hour+2, now) {
		t.Fatal("recent key share forgotten")
	}
}

// TestSNIKnockRefusesReplayedClientHello replays a captured ClientHello, key
// share and knock included, in new Initial packets under a new destination
// connection ID, as an on-path observer can (Initial keys are public). The
// endpoint that accepted it once answers only with an Initial
// CONNECTION_CLOSE. As a control, another endpoint with the same key and a
// fresh cache answers the same packets with its server flight.
func TestSNIKnockRefusesReplayedClientHello(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sk, _ := key.GenerateSecretKey()
	p := newProxiedPair(t, ctx,
		[]Option{WithSecretKey(sk), WithSNIKnock(), WithoutSessionResumption()},
		[]Option{WithSNIKnock(), WithoutSessionResumption()})
	p.echo(ctx, t).CloseWithError(0, "")
	captured := p.proxy.datagrams() // drains the capture
	conns, _ := openedInitials(t, captured)
	if len(conns) != 1 {
		t.Fatalf("captured %d connections", len(conns))
	}
	hello := conns[0].clientHello()
	var scid []byte
	for _, d := range captured {
		if pk := qngtest.Packets(d.data); d.fromClient && len(pk) > 0 && pk[0].Type == qngtest.TypeInitial {
			scid = pk[0].SCID
			break
		}
	}

	twin, err := Bind(ctx, WithSecretKey(sk), WithSNIKnock(), WithoutSessionResumption(),
		WithALPNs(p.alpn), WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer twin.Shutdown(context.Background())

	replay := func(target netip.AddrPort) (types map[string]int, crypto, closed bool) {
		dcid := make([]byte, 8)
		rand.Read(dcid)
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for _, pkt := range qngtest.ClientInitials(dcid, scid, hello) {
			if _, err := c.WriteToUDPAddrPort(pkt, target); err != nil {
				t.Fatal(err)
			}
		}
		types = make(map[string]int)
		buf := make([]byte, 65536)
		c.SetReadDeadline(time.Now().Add(time.Second))
		for {
			n, _, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return types, crypto, closed
			}
			for _, pk := range qngtest.Packets(buf[:n]) {
				types[pk.Type]++
				if pk.Type != qngtest.TypeInitial {
					continue
				}
				o, err := qngtest.OpenInitial(pk, dcid, true)
				if err != nil {
					t.Fatalf("open the answer: %v", err)
				}
				crypto = crypto || len(o.Crypto) > 0
				closed = closed || o.HasClose
			}
		}
	}

	types, crypto, _ := replay(twin.LocalAddr())
	if !crypto || types[qngtest.TypeHandshake] == 0 {
		t.Fatalf("control: the replay drew no server flight from a fresh endpoint (%v); the test replays nothing", types)
	}
	before := p.server.Metrics().KnockReplayed
	types, crypto, closed := replay(p.server.LocalAddr())
	if crypto || types[qngtest.TypeHandshake] != 0 || !closed {
		t.Fatalf("replay answered with %v, CRYPTO %v, close %v; want only an Initial close", types, crypto, closed)
	}
	if p.server.Metrics().KnockReplayed != before+1 {
		t.Fatal("replay not counted")
	}
}
