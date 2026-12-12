package iroh

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"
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
// ClientHello does not match that ClientHello's key share; replaying the key
// share as well leaves the copier without its private part, so the server
// flight stays unreadable to it.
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
	if len(name) != knockChars+len(knockSuffix) || !strings.HasSuffix(name, knockSuffix) {
		return false
	}
	// A HelloRetryRequest would let the client send a second ClientHello with
	// a key share of its choice under the same, already accepted name. The
	// knock policy offers one group, so the first ClientHello must carry its
	// share.
	if !keySharesInclude(keyShareData, tls.X25519MLKEM768) {
		return false
	}
	h := knockHour(now)
	ok := false
	for _, hour := range []int64{h - 1, h, h + 1} {
		if hmac.Equal([]byte(name), []byte(KnockServerName(self, hour, keyShareData))) {
			ok = true
		}
	}
	return ok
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
		if !knockValid(self, chi.ServerName, chi.KeyShareData, e.knockNow()) {
			e.metrics.knockRefused.Add(1)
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
