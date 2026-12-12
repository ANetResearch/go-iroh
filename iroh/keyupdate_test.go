package iroh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"math/rand/v2"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tmc/go-iroh/netaddr"
)

// keyUpdateCounter is a WithQLOG sink that counts 1-RTT key updates without
// keeping the trace.
type keyUpdateCounter struct {
	n    atomic.Int64
	mu   sync.Mutex
	tail []byte
}

var keyUpdatedName = []byte(`"security:key_updated"`)

func (k *keyUpdateCounter) sink(context.Context, QLOGConnection) io.WriteCloser { return k }

func (k *keyUpdateCounter) Write(p []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	buf := append(k.tail, p...)
	k.n.Add(int64(bytes.Count(buf, keyUpdatedName)))
	// Keep a tail shorter than the name, so a name split across writes is
	// counted once.
	keep := min(len(buf), len(keyUpdatedName)-1)
	k.tail = append(k.tail[:0], buf[len(buf)-keep:]...)
	return len(p), nil
}

func (k *keyUpdateCounter) Close() error { return nil }

// TestKeyUpdateOneGiB checks R8: 1 GiB on one stream between two go-iroh
// endpoints arrives intact across the QUIC key updates it causes (one every
// 100,000 packets in each direction).
func TestKeyUpdateOneGiB(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("1 GiB transfer; run without -short and -race")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	const alpn = "keyupdate-test/0"
	const size = 1 << 30
	loopback := WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0"))
	// Counting key updates in the qlog trace halves the throughput, so it is
	// opt-in; the packet count below proves the updates by construction.
	var keys keyUpdateCounter
	clientOpts := []Option{loopback}
	traced := os.Getenv("IROH_KEYUPDATE_QLOG") != ""
	if traced {
		clientOpts = append(clientOpts, WithQLOG(keys.sink))
	}
	server, err := Bind(ctx, WithALPNs(alpn), loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	client, err := Bind(ctx, clientOpts...)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Shutdown(context.Background())

	go func() {
		conn, err := server.Accept(ctx)
		if err != nil {
			return
		}
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		h := sha256.New()
		n, _ := io.Copy(h, s)
		if n != size {
			s.CancelWrite(1)
			return
		}
		s.Write(h.Sum(nil))
		s.Close()
	}()

	conn, err := client.Connect(ctx, netaddr.NewEndpointAddr(server.ID()).WithIP(server.LocalAddr()), alpn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	h := sha256.New()
	rng := rand.NewChaCha8([32]byte{1})
	chunk := make([]byte, 1<<20)
	for sent := 0; sent < size; sent += len(chunk) {
		rng.Read(chunk)
		h.Write(chunk)
		if _, err := s.Write(chunk); err != nil {
			t.Fatalf("write after %d MiB: %v", sent>>20, err)
		}
	}
	s.Close()
	got, err := io.ReadAll(s)
	if err != nil {
		t.Fatalf("read digest: %v", err)
	}
	took := time.Since(start)
	if !bytes.Equal(got, h.Sum(nil)) {
		t.Fatal("digest differs: the transfer was corrupted or cut short")
	}
	// qng initiates a key update after every keyUpdateInterval (100,000)
	// packets it sends or receives, so a client that sent more than twice
	// that crossed at least two key updates of its own.
	sentPackets := conn.Stats().PacketsSent
	t.Logf("1 GiB in %v (%.0f Mbit/s), %d packets sent", took.Round(time.Millisecond), float64(size)*8/took.Seconds()/1e6, sentPackets)
	if sentPackets < 2*100_000 {
		t.Fatalf("only %d packets sent; the transfer crossed fewer than two key updates", sentPackets)
	}
	if traced {
		updates := keys.n.Load()
		t.Logf("%d key updates in the client's qlog trace", updates)
		if updates < 2 {
			t.Fatalf("%d key updates in the trace; expected several", updates)
		}
	}
}
