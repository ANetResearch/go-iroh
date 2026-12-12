// Package qngtest reads QUIC packets the way an on-path observer can: it
// classifies the packets of a captured UDP datagram by their header and opens
// Initial packets, whose keys derive from the client's first destination
// connection ID (RFC 9001, section 5.2). It is test support for the iroh
// package; production code does not import it.
package qngtest

import (
	"errors"
	"fmt"
	"sort"

	"github.com/tmc/go-iroh/internal/qng/internal/handshake"
	"github.com/tmc/go-iroh/internal/qng/internal/protocol"
	"github.com/tmc/go-iroh/internal/qng/internal/wire"
	"github.com/tmc/go-iroh/internal/qng/quicvarint"
)

// Packet types reported by [Packets].
const (
	TypeInitial   = "initial"
	Type0RTT      = "0rtt"
	TypeHandshake = "handshake"
	TypeRetry     = "retry"
	Type1RTT      = "1rtt"
	TypeOther     = "other"
)

// Packet is one QUIC packet of a datagram.
type Packet struct {
	// Type is one of the Type constants.
	Type string
	// DCID is the destination connection ID of a long-header packet.
	DCID []byte
	// SCID is the source connection ID of a long-header packet.
	SCID []byte
	// Raw holds the packet's bytes, header protection still applied.
	Raw []byte
}

// Packets splits a UDP datagram into its coalesced QUIC packets. A
// short-header packet extends to the end of the datagram.
func Packets(datagram []byte) []Packet {
	var out []Packet
	for rest := datagram; len(rest) > 0; {
		if !wire.IsLongHeaderPacket(rest[0]) {
			out = append(out, Packet{Type: Type1RTT, Raw: rest})
			break
		}
		hdr, packet, next, err := wire.ParsePacket(rest)
		if err != nil {
			out = append(out, Packet{Type: TypeOther, Raw: rest})
			break
		}
		p := Packet{DCID: hdr.DestConnectionID.Bytes(), SCID: hdr.SrcConnectionID.Bytes(), Raw: packet}
		switch hdr.Type {
		case protocol.PacketTypeInitial:
			p.Type = TypeInitial
		case protocol.PacketType0RTT:
			p.Type = Type0RTT
		case protocol.PacketTypeHandshake:
			p.Type = TypeHandshake
		case protocol.PacketTypeRetry:
			p.Type = TypeRetry
		default:
			p.Type = TypeOther
		}
		out = append(out, p)
		rest = next
	}
	return out
}

// ClientInitials packs clientHello into the client Initial packets a QUIC
// version 1 client sends to open a connection with destination connection ID
// dcid from source connection ID scid: CRYPTO frames of at most 1000 bytes,
// one packet per 1200-byte datagram, packet numbers from 0, sealed and
// header-protected with the Initial keys of dcid. Anyone who saw a
// ClientHello can do this, since Initial keys are public.
func ClientInitials(dcid, scid, clientHello []byte) [][]byte {
	sealer, _ := handshake.NewInitialAEAD(protocol.ParseConnectionID(dcid), protocol.PerspectiveClient, protocol.Version1)
	const datagram, chunk, tag, pnLen = 1200, 1000, 16, 4
	var out [][]byte
	for off, pn := 0, 0; off < len(clientHello); pn++ {
		end := min(off+chunk, len(clientHello))
		frames := []byte{0x06} // CRYPTO
		frames = quicvarint.Append(frames, uint64(off))
		frames = quicvarint.Append(frames, uint64(end-off))
		frames = append(frames, clientHello[off:end]...)
		hdr := []byte{0xc0 | (pnLen - 1), 0, 0, 0, 1, byte(len(dcid))}
		hdr = append(hdr, dcid...)
		hdr = append(hdr, byte(len(scid)))
		hdr = append(hdr, scid...)
		hdr = append(hdr, 0) // no token
		if pad := datagram - (len(hdr) + 2 + pnLen) - len(frames) - tag; pad > 0 {
			frames = append(frames, make([]byte, pad)...) // PADDING
		}
		length := pnLen + len(frames) + tag
		hdr = append(hdr, byte(0x40|length>>8), byte(length))
		pnOffset := len(hdr)
		hdr = append(hdr, byte(pn>>24), byte(pn>>16), byte(pn>>8), byte(pn))
		ad := append([]byte(nil), hdr...)
		pkt := sealer.Seal(append([]byte(nil), hdr...), frames, protocol.PathIDZero, protocol.PacketNumber(pn), ad)
		sample := append([]byte(nil), pkt[pnOffset+pnLen:pnOffset+pnLen+16]...)
		sealer.EncryptHeader(sample, &pkt[0], pkt[pnOffset:pnOffset+pnLen])
		out = append(out, pkt)
		off = end
	}
	return out
}

// Opened is the content of an opened Initial packet.
type Opened struct {
	// FrameTypes lists the frame types in packet order, as Go type names
	// without the package ("CryptoFrame", "AckFrame", "ConnectionCloseFrame").
	FrameTypes []string
	// Crypto holds the CRYPTO frames' data keyed by stream offset.
	Crypto map[uint64][]byte
	// CloseCode is the error code of a CONNECTION_CLOSE frame, if HasClose.
	CloseCode uint64
	// HasClose reports whether the packet carried a CONNECTION_CLOSE frame.
	HasClose bool
}

// OpenInitial decrypts an Initial packet. odcid is the destination connection
// ID of the client's first Initial; fromServer selects the server's keys.
func OpenInitial(p Packet, odcid []byte, fromServer bool) (Opened, error) {
	if p.Type != TypeInitial {
		return Opened{}, fmt.Errorf("qngtest: not an Initial packet: %s", p.Type)
	}
	pers := protocol.PerspectiveServer // opens what the client sent
	if fromServer {
		pers = protocol.PerspectiveClient
	}
	_, opener := handshake.NewInitialAEAD(protocol.ParseConnectionID(odcid), pers, protocol.Version1)

	raw := append([]byte(nil), p.Raw...)
	hdr, _, _, err := wire.ParsePacket(raw)
	if err != nil {
		return Opened{}, err
	}
	pnOffset := int(hdr.ParsedLen())
	if len(raw) < pnOffset+4+16 {
		return Opened{}, errors.New("qngtest: packet too short for a header-protection sample")
	}
	sample := append([]byte(nil), raw[pnOffset+4:pnOffset+4+16]...)
	opener.DecryptHeader(sample, &raw[0], raw[pnOffset:pnOffset+4])
	pnLen := int(raw[0]&0x03) + 1
	// The mask covered four bytes, but only pnLen of them are the packet
	// number; the rest are ciphertext and keep their original value.
	copy(raw[pnOffset+pnLen:pnOffset+4], p.Raw[pnOffset+pnLen:pnOffset+4])
	var pn protocol.PacketNumber
	for _, b := range raw[pnOffset : pnOffset+pnLen] {
		pn = pn<<8 | protocol.PacketNumber(b)
	}
	payload, err := opener.Open(nil, raw[pnOffset+pnLen:], protocol.PathIDZero, pn, raw[:pnOffset+pnLen])
	if err != nil {
		return Opened{}, fmt.Errorf("qngtest: open Initial: %w", err)
	}
	return parseFrames(payload)
}

func parseFrames(b []byte) (Opened, error) {
	out := Opened{Crypto: make(map[uint64][]byte)}
	parser := wire.NewFrameParser(false, false, false, false)
	for len(b) > 0 {
		if b[0] == 0 { // PADDING
			b = b[1:]
			continue
		}
		ft, n, err := parser.ParseType(b, protocol.EncryptionInitial)
		if err != nil {
			return out, err
		}
		b = b[n:]
		var frame wire.Frame
		switch {
		case ft.IsAckFrameType():
			frame, n, err = parser.ParseAckFrame(ft, b, protocol.EncryptionInitial, protocol.Version1)
		default:
			frame, n, err = parser.ParseLessCommonFrame(ft, b, protocol.Version1)
		}
		if err != nil {
			return out, err
		}
		b = b[n:]
		name := fmt.Sprintf("%T", frame)
		if i := lastDot(name); i >= 0 {
			name = name[i+1:]
		}
		out.FrameTypes = append(out.FrameTypes, name)
		switch f := frame.(type) {
		case *wire.CryptoFrame:
			out.Crypto[uint64(f.Offset)] = append([]byte(nil), f.Data...)
		case *wire.ConnectionCloseFrame:
			out.HasClose = true
			out.CloseCode = f.ErrorCode
		}
	}
	return out, nil
}

func lastDot(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '.' {
			return i
		}
	}
	return -1
}

// CryptoStream reassembles CRYPTO frame data from several opened packets into
// the contiguous stream starting at offset 0.
func CryptoStream(opened ...Opened) []byte {
	chunks := make(map[uint64][]byte)
	for _, o := range opened {
		for off, data := range o.Crypto {
			chunks[off] = data
		}
	}
	offsets := make([]uint64, 0, len(chunks))
	for off := range chunks {
		offsets = append(offsets, off)
	}
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })
	var stream []byte
	for _, off := range offsets {
		data := chunks[off]
		end := off + uint64(len(data))
		if off > uint64(len(stream)) || end <= uint64(len(stream)) {
			continue
		}
		stream = append(stream, data[uint64(len(stream))-off:]...)
	}
	return stream
}

// ServerName returns the server_name extension of a TLS ClientHello message
// (handshake header included), and whether one was present.
func ServerName(clientHello []byte) (string, bool) {
	ext, ok := clientHelloExtension(clientHello, 0)
	if !ok || len(ext) < 5 {
		return "", false
	}
	// server_name_list: u16 length, then {u8 type, u16 length, name}.
	n := int(ext[3])<<8 | int(ext[4])
	if ext[2] != 0 || len(ext) < 5+n {
		return "", false
	}
	return string(ext[5 : 5+n]), true
}

// KeyShareExtension returns the extension_data of the key_share extension of a
// TLS ClientHello message, and whether one was present.
func KeyShareExtension(clientHello []byte) ([]byte, bool) {
	return clientHelloExtension(clientHello, 51)
}

func clientHelloExtension(m []byte, want uint16) ([]byte, bool) {
	if len(m) < 4 || m[0] != 1 {
		return nil, false
	}
	b := m[4:]
	skip := func(n int) bool {
		if len(b) < n {
			return false
		}
		b = b[n:]
		return true
	}
	vec := func(lenBytes int) bool {
		if len(b) < lenBytes {
			return false
		}
		n := 0
		for i := range lenBytes {
			n = n<<8 | int(b[i])
		}
		return skip(lenBytes + n)
	}
	if !skip(2+32) || !vec(1) || !vec(2) || !vec(1) || len(b) < 2 {
		return nil, false
	}
	exts := b[2:]
	for len(exts) >= 4 {
		typ := uint16(exts[0])<<8 | uint16(exts[1])
		n := int(exts[2])<<8 | int(exts[3])
		if len(exts) < 4+n {
			return nil, false
		}
		if typ == want {
			return exts[4 : 4+n], true
		}
		exts = exts[4+n:]
	}
	return nil, false
}
