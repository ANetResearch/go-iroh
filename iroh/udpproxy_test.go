package iroh

import (
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"testing"
)

// udpProxy relays UDP datagrams between one client and a target, records them,
// and drops them on request. Tests dial the proxy's address so every packet
// of a direct path passes through it, as through an on-path observer.
type udpProxy struct {
	conn   *net.UDPConn
	target netip.AddrPort

	mu        sync.Mutex
	client    netip.AddrPort
	captured  []capturedDatagram
	lossRate  float64
	dropFn    func(fromClient bool, b []byte) bool
	blackhole bool
	rng       *rand.Rand
}

type capturedDatagram struct {
	fromClient bool
	data       []byte
}

func newUDPProxy(t testing.TB, target netip.AddrPort) *udpProxy {
	t.Helper()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	p := &udpProxy{conn: conn, target: target, rng: rand.New(rand.NewPCG(1, 2))}
	t.Cleanup(func() { conn.Close() })
	go p.run()
	return p
}

// Addr is the address clients dial.
func (p *udpProxy) Addr() netip.AddrPort {
	return p.conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (p *udpProxy) run() {
	buf := make([]byte, 65536)
	for {
		n, from, err := p.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		data := append([]byte(nil), buf[:n]...)
		p.mu.Lock()
		fromClient := from != p.target
		if fromClient && !p.client.IsValid() {
			p.client = from
		}
		dst := p.target
		if !fromClient {
			dst = p.client
		}
		drop := p.blackhole || (p.lossRate > 0 && p.rng.Float64() < p.lossRate) ||
			(p.dropFn != nil && p.dropFn(fromClient, data))
		if !drop {
			p.captured = append(p.captured, capturedDatagram{fromClient: fromClient, data: data})
		}
		p.mu.Unlock()
		if drop || !dst.IsValid() {
			continue
		}
		_, _ = p.conn.WriteToUDPAddrPort(data, dst)
	}
}

// setLoss drops each datagram, in either direction, with probability rate.
func (p *udpProxy) setLoss(rate float64) {
	p.mu.Lock()
	p.lossRate = rate
	p.mu.Unlock()
}

// setBlackhole drops every datagram while on.
func (p *udpProxy) setBlackhole(on bool) {
	p.mu.Lock()
	p.blackhole = on
	p.mu.Unlock()
}

// setDrop installs a drop decision consulted for every datagram.
func (p *udpProxy) setDrop(fn func(fromClient bool, b []byte) bool) {
	p.mu.Lock()
	p.dropFn = fn
	p.mu.Unlock()
}

// datagrams returns the forwarded datagrams so far and forgets them.
func (p *udpProxy) datagrams() []capturedDatagram {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.captured
	p.captured = nil
	return out
}
