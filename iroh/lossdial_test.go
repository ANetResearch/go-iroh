package iroh

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"
)

// TestLossDial repeats dials to a known peer through a lossy path (R11 of the
// ANet connectivity design): with session resumption on (0-RTT, the go-iroh
// default) and off (WithoutSessionResumption). Each dial must finish its
// handshake and one stream round trip; a lost 0-RTT packet used to stall the
// stream until the dial timed out.
func TestLossDial(t *testing.T) {
	if testing.Short() {
		t.Skip("dials 120 times through a lossy proxy")
	}
	const dials = 20
	for _, cfg := range []struct {
		name string
		opts []Option
	}{
		{"resumption", nil},
		{"no-resumption", []Option{WithoutSessionResumption()}},
	} {
		for _, loss := range []float64{0.01, 0.05, 0.20} {
			t.Run(fmt.Sprintf("%s/loss%.0f", cfg.name, loss*100), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				defer cancel()
				p := newProxiedPair(t, ctx, cfg.opts, cfg.opts)
				p.echo(ctx, t).CloseWithError(0, "") // meet the peer first
				p.proxy.setLoss(loss)
				var took []time.Duration
				zeroRTT := 0
				for i := range dials {
					dctx, dcancel := context.WithTimeout(ctx, 12*time.Second)
					start := time.Now()
					conn, err := p.client.Connect(dctx, p.addr(), p.alpn)
					if err != nil {
						dcancel()
						t.Fatalf("dial %d: %v", i, err)
					}
					if err := echoStream(dctx, conn); err != nil {
						dcancel()
						t.Fatalf("dial %d stalled or failed after %v: %v", i, time.Since(start), err)
					}
					took = append(took, time.Since(start))
					if conn.Used0RTT() {
						zeroRTT++
					}
					conn.CloseWithError(0, "")
					dcancel()
				}
				slices.Sort(took)
				t.Logf("%d dials, %d with 0-RTT: P50 %v, max %v", dials, zeroRTT,
					took[len(took)/2].Round(time.Millisecond), took[len(took)-1].Round(time.Millisecond))
			})
		}
	}
}
