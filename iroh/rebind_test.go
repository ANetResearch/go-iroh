package iroh

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// rebindProxy stands for a NAT in front of the client: the client sends to
// front, and the proxy forwards to the server from an upstream socket whose
// port changes on rebind, as a NAT rebinding or a change of uplink changes
// the client's address as the server sees it.
type rebindProxy struct {
	front  *net.UDPConn
	target netip.AddrPort

	mu     sync.Mutex
	client netip.AddrPort
	up     *net.UDPConn
	all    []*net.UDPConn
}

func newRebindProxy(t *testing.T, target netip.AddrPort) *rebindProxy {
	t.Helper()
	front, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	p := &rebindProxy{front: front, target: target}
	t.Cleanup(func() {
		front.Close()
		p.mu.Lock()
		for _, c := range p.all {
			c.Close()
		}
		p.mu.Unlock()
	})
	p.rebind(t)
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			p.mu.Lock()
			p.client = from
			up := p.up
			p.mu.Unlock()
			up.WriteToUDPAddrPort(buf[:n], p.target)
		}
	}()
	return p
}

// rebind moves upstream traffic to a fresh source port. The old port keeps
// delivering the server's packets for a moment, as a NAT does until its
// mapping expires.
func (p *rebindProxy) rebind(t *testing.T) {
	up, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	old := p.up
	p.up = up
	p.all = append(p.all, up)
	p.mu.Unlock()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := up.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			p.mu.Lock()
			client := p.client
			p.mu.Unlock()
			p.front.WriteToUDPAddrPort(buf[:n], client)
		}
	}()
	if old != nil {
		time.AfterFunc(200*time.Millisecond, func() { old.Close() })
	}
}

// TestNetworkChangeRebinding checks R10 for a direct connection: when the
// client's address as the server sees it changes in the middle of a
// transfer, the connection survives and the transfer resumes well within
// 5 s.
func TestNetworkChangeRebinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const alpn = "rebind-test/0"
	loopback := WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0"))
	server, err := Bind(ctx, WithALPNs(alpn), loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	proxy := newRebindProxy(t, server.LocalAddr())
	front := proxy.front.LocalAddr().(*net.UDPAddr).AddrPort()
	onlyProxy := WithPathFilter(func(_ key.EndpointID, addr netaddr.TransportAddr) bool {
		ip, ok := addr.(netaddr.IPAddr)
		return ok && ip.Addr == front
	})
	client, err := Bind(ctx, loopback, onlyProxy)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Shutdown(context.Background())

	var received atomic.Int64
	go func() {
		conn, err := server.Accept(ctx)
		if err != nil {
			return
		}
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		buf := make([]byte, 64<<10)
		for {
			n, err := s.Read(buf)
			received.Add(int64(n))
			if err != nil {
				s.Write([]byte("done"))
				s.Close()
				return
			}
		}
	}()

	conn, err := client.Connect(ctx, netaddr.NewEndpointAddr(server.ID()).WithIP(front), alpn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// A paced stream of 16 KiB every 5 ms (about 26 Mbit/s) for 6 s.
	writeErr := make(chan error, 1)
	go func() {
		chunk := make([]byte, 16<<10)
		for end := time.Now().Add(6 * time.Second); time.Now().Before(end); {
			if _, err := s.Write(chunk); err != nil {
				writeErr <- err
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		writeErr <- s.Close()
	}()
	waitUntil(t, 5*time.Second, "transfer under way", func() bool { return received.Load() > 1<<20 })
	proxy.rebind(t)
	rebound := time.Now()
	at := received.Load()
	waitUntil(t, 5*time.Second, "progress after the rebinding", func() bool { return received.Load() > at+(1<<20) })
	resumed := time.Since(rebound)
	if err := <-writeErr; err != nil {
		t.Fatalf("write: %v", err)
	}
	b, err := io.ReadAll(s)
	if err != nil || string(b) != "done" {
		t.Fatalf("final reply %q, %v", b, err)
	}
	t.Logf("1 MiB more received %v after the rebinding", resumed.Round(time.Millisecond))
}
