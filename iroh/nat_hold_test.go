package iroh

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tmc/go-iroh/netaddr"
)

// natFrames are the frames that reveal an endpoint's addresses to its peer or
// probe the peer's: QNT advertisements and traversal probes.
var natFrames = []string{"add_address", "reach_out", "path_challenge"}

// TestNATTraversalHeldUntilHooksAccept checks F3's second half: neither side
// sends ADD_ADDRESS, REACH_OUT or a probe before its AfterHandshake hooks
// accept the peer, and a side whose hook refuses the peer never does. The
// hooks wait a second, long enough for traversal to have finished if it were
// not held.
func TestNATTraversalHeldUntilHooksAccept(t *testing.T) {
	for _, tc := range []struct {
		name   string
		accept bool
	}{
		{"refused", false},
		{"accepted", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			var sq, cq qlogCollector
			var early atomic.Int64
			hook := func(q *qlogCollector) EndpointHooks {
				return afterHandshakeFunc(func(ctx context.Context, conn *Conn) error {
					time.Sleep(time.Second)
					early.Add(int64(len(q.sentFrames(natFrames...))))
					if !tc.accept {
						return RejectHandshake(0x10, "refused")
					}
					return nil
				})
			}
			p := newRelayPair(t, ctx,
				[]Option{WithQLOG(sq.sink), WithHooks(hook(&sq))},
				[]Option{WithQLOG(cq.sink), WithHooks(hook(&cq))})
			conn, err := p.client.Connect(ctx, netaddr.NewEndpointAddr(p.server.ID()).WithRelayURL(p.relayURL), p.alpn)
			if tc.accept {
				if err != nil {
					t.Fatal(err)
				}
				defer conn.CloseWithError(0, "")
				waitDirect(ctx, t, conn)
			} else {
				if err == nil {
					conn.CloseWithError(0, "")
					t.Fatal("client hook refused the server, yet Connect succeeded")
				}
				time.Sleep(time.Second)
			}
			if n := early.Load(); n != 0 {
				t.Fatalf("%d traversal frames sent before the hooks returned", n)
			}
			s, c := sq.sentFrames(natFrames...), cq.sentFrames(natFrames...)
			if tc.accept {
				if len(s) == 0 || len(c) == 0 {
					t.Fatalf("accepted: server sent %d, client %d traversal frames; expected some", len(s), len(c))
				}
				return
			}
			if len(s) != 0 || len(c) != 0 {
				t.Fatalf("refused: server sent %v, client %v", s, c)
			}
		})
	}
}

// afterHandshakeFunc is an EndpointHooks with only an AfterHandshake hook.
type afterHandshakeFunc func(ctx context.Context, conn *Conn) error

func (afterHandshakeFunc) BeforeConnect(context.Context, netaddr.EndpointAddr, string) error {
	return nil
}

func (f afterHandshakeFunc) AfterHandshake(ctx context.Context, conn *Conn) error {
	return f(ctx, conn)
}
