package iroh

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	tls "github.com/tmc/go-iroh/internal/itls/tls"
	"github.com/tmc/go-iroh/key"
)

// The SNI knock (ANet F7). A client of an endpoint bound with [WithSNIKnock]
// does not name the endpoint it dials in the TLS server name. It sends
//
//	b32(HMAC-SHA256(key = responder endpoint ID,
//	    "anet/1 sni" || 0x00 || decimal(hour) || 0x00 || SHA-256(key_share)))[:26]
//	+ ".anet.invalid"
//
// where hour is floor(unix seconds / 3600), key_share is the key_share
// extension_data of the same ClientHello (RFC 8446, Section 4.2.8) and b32 is
// RFC 4648 base32hex, lowercase, unpadded. The server recomputes it for the
// current and the two adjacent hours before it sends anything; a ClientHello
// without the knock is refused with a TLS alert, so the server flight, which
// carries the endpoint's key, is never sent. A knock copied into another
// ClientHello does not match that ClientHello's key share. A whole
// ClientHello replayed, key share included, is refused too while its knock
// is valid (knockReplayCache); were it not, the server flight would still be
// unreadable to the replaying party, which lacks the key share's private
// part.
const (
	knockLabel  = "anet/1 sni"
	knockSuffix = ".anet.invalid"
	knockChars  = 26
)

// errKnockRefused is the reason a server refuses a ClientHello without a valid
// knock. It is never sent; the client sees a generic TLS alert.
var errKnockRefused = errors.New("iroh: client hello carries no valid knock")

// KnockServerName returns the TLS server name a client sends to dial
// responder in hour (floor(unix seconds / 3600)) with a ClientHello whose
// key_share extension_data is keyShareData. See [WithSNIKnock].
func KnockServerName(responder key.EndpointID, hour int64, keyShareData []byte) string {
	id := responder.Bytes()
	mac := hmac.New(sha256.New, id[:])
	mac.Write([]byte(knockLabel))
	mac.Write([]byte{0})
	mac.Write([]byte(strconv.FormatInt(hour, 10)))
	mac.Write([]byte{0})
	ks := sha256.Sum256(keyShareData)
	mac.Write(ks[:])
	return base32DNSSEC.EncodeToString(mac.Sum(nil))[:knockChars] + knockSuffix
}

// knockHour returns floor(unix seconds / 3600) of t.
func knockHour(t time.Time) int64 {
	s := t.Unix()
	if s < 0 {
		return (s - 3599) / 3600
	}
	return s / 3600
}

// knockValid reports whether name is self's knock for keyShareData in the
// hour of now or an adjacent hour, and whether the key shares let the
// handshake proceed without a HelloRetryRequest.
func knockValid(self key.EndpointID, name string, keyShareData []byte, now time.Time) bool {
	_, ok := knockMatch(self, name, keyShareData, now)
	return ok
}

// knockMatch is knockValid that also returns the hour the knock was made
// for.
func knockMatch(self key.EndpointID, name string, keyShareData []byte, now time.Time) (int64, bool) {
	if len(name) != knockChars+len(knockSuffix) || !strings.HasSuffix(name, knockSuffix) {
		return 0, false
	}
	// A HelloRetryRequest would let the client send a second ClientHello with
	// a key share of its choice under the same, already accepted name. The
	// knock policy offers one group, so the first ClientHello must carry its
	// share.
	if !keySharesInclude(keyShareData, tls.X25519MLKEM768) {
		return 0, false
	}
	h := knockHour(now)
	matched, ok := int64(0), false
	for _, hour := range []int64{h - 1, h, h + 1} {
		if hmac.Equal([]byte(name), []byte(KnockServerName(self, hour, keyShareData))) {
			matched, ok = hour, true
		}
	}
	return matched, ok
}

// knockReplayCapacity bounds the key shares a knock replay cache remembers:
// 16,384 entries, about 1.5 MiB at most.
const knockReplayCapacity = 16384

// knockReplayCache remembers SHA-256 of the key share of every ClientHello
// whose knock was accepted, until that knock expires, and refuses a second
// ClientHello with the same key share. An honest client draws a fresh key
// share for every ClientHello, so only a replay of a captured ClientHello
// repeats one: without the cache it would earn a ServerHello, confirming the
// responder behind another address, and an ML-KEM encapsulation and a
// signature per replay.
//
// When full, the oldest entry gives way. Filling the cache takes valid
// knocks, which only a party holding the endpoint ID can make; such a party
// can complete a handshake anyway. The cache lives in memory, so a restart
// forgets it.
type knockReplayCache struct {
	mu    sync.Mutex
	max   int
	seen  map[[32]byte]int64 // key-share hash -> unix second the knock expires
	queue []knockReplayEntry // insertion order, from head
	head  int
}

type knockReplayEntry struct {
	hash    [32]byte
	expires int64
}

func newKnockReplayCache(max int) *knockReplayCache {
	return &knockReplayCache{max: max, seen: make(map[[32]byte]int64)}
}

// admit records the key share whose knock for hour was accepted at now, and
// reports false if an unexpired entry for it exists: a replay. A knock for
// hour is accepted until the end of hour+1.
func (c *knockReplayCache) admit(keyShareData []byte, hour int64, now time.Time) bool {
	h := sha256.Sum256(keyShareData)
	expires := (hour + 2) * 3600
	t := now.Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire(t)
	if exp, ok := c.seen[h]; ok && exp > t {
		return false
	}
	for len(c.seen) >= c.max && c.head < len(c.queue) {
		c.popHead()
	}
	c.seen[h] = expires
	c.queue = append(c.queue, knockReplayEntry{hash: h, expires: expires})
	return true
}

// expire drops expired entries from the head of the queue.
func (c *knockReplayCache) expire(now int64) {
	for c.head < len(c.queue) && c.queue[c.head].expires <= now {
		c.popHead()
	}
	if c.head > 0 && c.head >= len(c.queue)/2 {
		n := copy(c.queue, c.queue[c.head:])
		clear(c.queue[n:])
		c.queue = c.queue[:n]
		c.head = 0
	}
}

func (c *knockReplayCache) popHead() {
	e := c.queue[c.head]
	c.head++
	// A key share seen again after its entry expired has a newer entry
	// further back; leave that one.
	if exp, ok := c.seen[e.hash]; ok && exp == e.expires {
		delete(c.seen, e.hash)
	}
}

func (c *knockReplayCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

// keySharesInclude reports whether key_share extension_data holds a
// well-formed list with an entry for group.
func keySharesInclude(data []byte, group tls.CurveID) bool {
	if len(data) < 2 {
		return false
	}
	n := int(data[0])<<8 | int(data[1])
	b := data[2:]
	if len(b) != n {
		return false
	}
	found := false
	for len(b) > 0 {
		if len(b) < 4 {
			return false
		}
		g := tls.CurveID(uint16(b[0])<<8 | uint16(b[1]))
		l := int(b[2])<<8 | int(b[3])
		if l == 0 || len(b) < 4+l {
			return false
		}
		if g == group {
			found = true
		}
		b = b[4+l:]
	}
	return found
}

// WithSNIKnock replaces the endpoint ID in the TLS server name by the knock
// described above, on both sides: dials send it, and incoming ClientHellos
// without a valid knock are refused before any server flight. Both peers must
// use it; an endpoint with it refuses every other iroh client, including Rust
// iroh.
//
// The knock requires X25519MLKEM768 key exchange only, so that no
// HelloRetryRequest can occur; WithSNIKnock selects [KeyExchangePQOnly] and
// [Bind] fails if [WithKeyExchangePolicy] chose another policy.
//
// The knock hides the endpoint ID from an on-path observer who does not know
// it. A party holding a list of endpoint IDs can still test a captured knock
// against each of them, one HMAC per candidate.
func WithSNIKnock() Option {
	return func(c *config) error {
		c.sniKnock = true
		return nil
	}
}

// knockServerConfig installs the knock check on a server TLS config.
func (e *Endpoint) knockServerConfig(conf *tls.Config) {
	self := e.ID()
	conf.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		now := e.knockNow()
		hour, ok := knockMatch(self, chi.ServerName, chi.KeyShareData, now)
		if !ok {
			e.metrics.knockRefused.Add(1)
			return nil, errKnockRefused
		}
		if !e.knockSeen.admit(chi.KeyShareData, hour, now) {
			e.metrics.knockReplayed.Add(1)
			return nil, errKnockRefused
		}
		return nil, nil
	}
}

// knockClientConfig makes a client TLS config send the knock for want.
func (e *Endpoint) knockClientConfig(conf *tls.Config, want key.EndpointID) {
	conf.ServerNameFromKeyShares = func(keyShareData []byte) (string, error) {
		if e.knockName != nil {
			return e.knockName(want, keyShareData), nil
		}
		return KnockServerName(want, knockHour(e.knockNow()), keyShareData), nil
	}
}

func (e *Endpoint) knockNow() time.Time {
	if e.knockClock != nil {
		return e.knockClock()
	}
	return time.Now()
}
