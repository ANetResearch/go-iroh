package quic

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/qng/internal/protocol"
	"github.com/tmc/go-iroh/internal/qng/internal/wire"
)

// drop0RTTPacketConn wraps a client's PacketConn and removes the next toDrop
// 0-RTT packets it writes, also when they are coalesced with an Initial.
type drop0RTTPacketConn struct {
	net.PacketConn
	mu      sync.Mutex
	toDrop  int
	dropped int
}

func (c *drop0RTTPacketConn) dropNext(n int) {
	c.mu.Lock()
	c.toDrop = n
	c.mu.Unlock()
}

func (c *drop0RTTPacketConn) numDropped() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dropped
}

func (c *drop0RTTPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	if c.toDrop == 0 {
		c.mu.Unlock()
		return c.PacketConn.WriteTo(p, addr)
	}
	out := make([]byte, 0, len(p))
	for rest := p; len(rest) > 0; {
		if !wire.IsLongHeaderPacket(rest[0]) {
			out = append(out, rest...)
			break
		}
		hdr, packet, next, err := wire.ParsePacket(rest)
		if err != nil {
			out = append(out, rest...)
			break
		}
		if hdr.Type == protocol.PacketType0RTT && c.toDrop > 0 {
			c.toDrop--
			c.dropped++
		} else {
			out = append(out, packet...)
		}
		rest = next
	}
	c.mu.Unlock()
	if len(out) > 0 {
		if _, err := c.PacketConn.WriteTo(out, addr); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// TestZeroRTTLostPacketIsRetransmitted resumes a session, sends a stream in the
// first 0-RTT packet and loses that packet. The packet must be declared lost
// and its STREAM frame retransmitted, so the server reads the stream within a
// few round trips. Before the fix, a 0-RTT packet carrying a single STREAM
// frame was registered without it: not ack-eliciting, never declared lost, and
// the stream stalled until the idle timeout.
func TestZeroRTTLostPacketIsRetransmitted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	serverTLS, clientTLS := zerorttTLSConfigs(t)

	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { serverUDP.Close() })
	serverTr := &Transport{Conn: serverUDP}
	t.Cleanup(func() { serverTr.Close() })
	ln, err := serverTr.ListenEarly(serverTLS, &Config{Allow0RTT: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan []byte, 8)
	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				for {
					s, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func() {
						b, _ := io.ReadAll(s)
						got <- b
					}()
				}
			}()
		}
	}()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clientUDP.Close() })
	dropper := &drop0RTTPacketConn{PacketConn: clientUDP}
	clientTr := &Transport{Conn: dropper}
	t.Cleanup(func() { clientTr.Close() })

	prime, err := clientTr.DialEarly(ctx, ln.Addr(), clientTLS, &Config{})
	if err != nil {
		t.Fatalf("priming dial: %v", err)
	}
	s, err := prime.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.Write([]byte("prime"))
	s.Close()
	<-got
	for {
		if _, ok := clientTLS.ClientSessionCache.Get(clientTLS.ServerName); ok {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("no session ticket cached")
		case <-time.After(5 * time.Millisecond):
		}
	}
	prime.CloseWithError(0, "")

	for round := range 5 {
		before := dropper.numDropped()
		dropper.dropNext(1)
		conn, err := clientTr.DialEarly(ctx, ln.Addr(), clientTLS, &Config{})
		if err != nil {
			t.Fatalf("round %d: 0-RTT dial: %v", round, err)
		}
		s, err := conn.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		s.Write([]byte("early"))
		s.Close()
		select {
		case b := <-got:
			if string(b) != "early" {
				t.Fatalf("round %d: got %q", round, b)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: stream stalled after its 0-RTT packet was lost", round)
		}
		<-conn.HandshakeComplete()
		if !conn.ConnectionState().Used0RTT {
			t.Fatalf("round %d: 0-RTT not used; the test did not exercise the early window", round)
		}
		if dropper.numDropped() != before+1 {
			t.Fatalf("round %d: dropped %d 0-RTT packets, want 1", round, dropper.numDropped()-before)
		}
		conn.CloseWithError(0, "")
	}
}
