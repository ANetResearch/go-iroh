package iroh

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
)

// qlogCollector is a WithQLOG sink that keeps every trace in memory, so tests
// can list the frames an endpoint sent.
type qlogCollector struct {
	mu   sync.Mutex
	bufs []*bytes.Buffer
}

type qlogBuf struct {
	c *qlogCollector
	b *bytes.Buffer
}

func (w qlogBuf) Write(p []byte) (int, error) {
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	return w.b.Write(p)
}

func (qlogBuf) Close() error { return nil }

func (c *qlogCollector) sink(context.Context, QLOGConnection) io.WriteCloser {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := &bytes.Buffer{}
	c.bufs = append(c.bufs, b)
	return qlogBuf{c: c, b: b}
}

// sentFrame is one frame of a packet_sent event.
type sentFrame struct {
	Type string
	IP   string
	Port uint16
}

// sentFrames returns the frames of every packet_sent event recorded so far
// whose frame_type is one of types.
func (c *qlogCollector) sentFrames(types ...string) []sentFrame {
	c.mu.Lock()
	var data [][]byte
	for _, b := range c.bufs {
		data = append(data, bytes.Clone(b.Bytes()))
	}
	c.mu.Unlock()
	want := make(map[string]bool)
	for _, t := range types {
		want[t] = true
	}
	var out []sentFrame
	for _, d := range data {
		for _, rec := range bytes.Split(d, []byte{0x1e}) {
			rec = bytes.TrimSpace(rec)
			if len(rec) == 0 {
				continue
			}
			var ev struct {
				Name string `json:"name"`
				Data struct {
					Frames []struct {
						FrameType string `json:"frame_type"`
						IP        string `json:"ip"`
						Port      uint16 `json:"port"`
					} `json:"frames"`
				} `json:"data"`
			}
			if json.Unmarshal(rec, &ev) != nil || !strings.HasSuffix(ev.Name, "packet_sent") {
				continue
			}
			for _, f := range ev.Data.Frames {
				if want[f.FrameType] {
					out = append(out, sentFrame{Type: f.FrameType, IP: f.IP, Port: f.Port})
				}
			}
		}
	}
	return out
}
