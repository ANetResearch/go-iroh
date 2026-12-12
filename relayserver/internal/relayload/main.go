// Command relayload measures the memory and CPU of the relay server (package
// relayserver) and the QAD server (package qad) under many idle clients.
//
// It runs the servers in a child process, so that the child's resident memory
// is the servers' alone, and drives them from this process over loopback:
//
//	go run ./relayserver/internal/relayload -clients 10000 -idle 60s
//
// The relay is served as a hub embeds it: HTTP/1.1 over TLS (a self-signed
// ECDSA P-256 certificate), protocol v3 bound to the relay URL, the default
// traffic controls. Each client authenticates with TLS keying material, as
// go-iroh clients do, and pings the relay every -ping (go-iroh: 15 s) with
// staggered start times; otherwise it is idle. The tool then has -pairs pairs
// of clients exchange datagrams, holds -qad QAD connections open, closes
// everything, and prints one JSON object with every sample.
//
// A guard stops connecting more clients when the resident memory of both
// processes together would exceed -max-rss, so that a run cannot exceed a
// shared host's budget; the result then says how many clients were reached.
//
// # Results
//
// Research host (Linux 6.8, 8 cores, shared and loaded), Go 1.26.1, final
// code of the fork patches F1 and F8, 2026-12-12:
//
//	relayload -clients 10000 -idle 120s -qad 1000 -pairs 200
//
//	clients connected                10,000 of 10,000 in 19.8 s, no failure
//	server RSS per idle client       72.1 KiB (RSS at the end of the idle
//	                                 period, GC headroom included)
//	live memory per idle client      56.6 KiB (heap 35.8 KiB and goroutine
//	                                 stacks 20.1 KiB, right after a collection)
//	server CPU while idle            0.11 core-seconds per second (667 relay
//	                                 pings per second)
//	pair datagrams                   40,000 of 40,000 delivered, no drop by
//	                                 the traffic controls
//	QAD connections held open        1,000 in 0.9 s, 1,000 correct reports,
//	                                 about 100-120 KiB each
//	after closing                    7 goroutines, 35 MiB heap
//	peak RSS, both processes         1.25 GiB (server 743 MiB, driver 539 MiB)
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	itls "github.com/tmc/go-iroh/internal/itls/tls"
	quic "github.com/tmc/go-iroh/internal/qng"
	"github.com/tmc/go-iroh/internal/relayclient"
	"github.com/tmc/go-iroh/internal/relayproto"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/qad"
	"github.com/tmc/go-iroh/relayserver"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("relayload: ")
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		if err := serve(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := drive(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

// ---- server side (child process) ----

// stats is what the child reports about itself.
type stats struct {
	RSSKiB     int64  `json:"rss_kib"`
	HeapInuse  uint64 `json:"heap_inuse"`
	HeapSys    uint64 `json:"heap_sys"`
	StackInuse uint64 `json:"stack_inuse"`
	Sys        uint64 `json:"sys"`
	Goroutines int    `json:"goroutines"`
	NumGC      uint32 `json:"num_gc"`
	CPUms      int64  `json:"cpu_ms"`
	Clients    int    `json:"relay_clients"`
	QADConns   int    `json:"qad_conns"`

	Relay map[string]uint64 `json:"relay"`
	QAD   map[string]uint64 `json:"qad"`
}

func serve(in io.Reader, out io.Writer) error {
	cert, der, err := selfSigned()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	u, err := netaddr.ParseRelayURL("https://" + ln.Addr().String() + "/")
	if err != nil {
		return err
	}
	rs := relayserver.NewWithOptions(relayserver.WithRelayURLs(u))
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{*cert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}
	hs := &http.Server{
		Handler:           rs,
		TLSConfig:         tlsConf,
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go hs.Serve(tls.NewListener(ln, tlsConf))
	qs, err := qad.Listen("127.0.0.1:0", qad.Config{
		GetCertificate:  func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil },
		MaxConns:        100000,
		MaxConnsPerHost: -1,
		MaxLifetime:     -1,
		RetryAbove:      100000,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "ready %s %d %s\n", u, qs.Addr().(*net.UDPAddr).Port, hex.EncodeToString(der))
	sc := bufio.NewScanner(in)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		cmd, arg, _ := strings.Cut(sc.Text(), " ")
		switch cmd {
		case "heap":
			f, err := os.Create(arg)
			if err == nil {
				err = pprof.Lookup("heap").WriteTo(f, 0)
				f.Close()
			}
			fmt.Fprintf(out, "{\"err\": %q}\n", fmt.Sprint(err))
		case "gc":
			runtime.GC()
			fmt.Fprintln(out, "{}")
		case "stats":
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			st := stats{
				RSSKiB: rssKiB(os.Getpid()), HeapInuse: ms.HeapInuse, HeapSys: ms.HeapSys,
				StackInuse: ms.StackInuse, Sys: ms.Sys, Goroutines: runtime.NumGoroutine(),
				NumGC: ms.NumGC, CPUms: cpuMS(os.Getpid()), Clients: rs.Clients(), QADConns: qs.Conns(),
				Relay: rs.Snapshot(), QAD: qs.Snapshot(),
			}
			if err := enc.Encode(st); err != nil {
				return err
			}
		}
	}
	qs.Close()
	return hs.Close()
}

func selfSigned() (*tls.Certificate, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "relayload"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}, der, nil
}

// rssKiB reads VmRSS of pid from /proc (Linux).
func rssKiB(pid int) int64 {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return -1
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "VmRSS:"); ok {
			f := strings.Fields(rest)
			if len(f) > 0 {
				n, _ := strconv.ParseInt(f[0], 10, 64)
				return n
			}
		}
	}
	return -1
}

// cpuMS reads the user plus system CPU time of pid in milliseconds (Linux,
// USER_HZ 100).
func cpuMS(pid int) int64 {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return -1
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return -1
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 13 {
		return -1
	}
	ut, _ := strconv.ParseInt(f[11], 10, 64)
	st, _ := strconv.ParseInt(f[12], 10, 64)
	return (ut + st) * 10
}

// ---- driver (parent process) ----

type child struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
	mu  sync.Mutex
}

func (c *child) call(cmd string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := io.WriteString(c.in, cmd+"\n"); err != nil {
		return "", err
	}
	line, err := c.out.ReadString('\n')
	return strings.TrimSpace(line), err
}

func (c *child) stats() (stats, error) {
	line, err := c.call("stats")
	if err != nil {
		return stats{}, err
	}
	var st stats
	err = json.Unmarshal([]byte(line), &st)
	return st, err
}

type sample struct {
	Phase      string  `json:"phase"`
	At         float64 `json:"at_s"`
	Clients    int     `json:"clients"`
	Server     stats   `json:"server"`
	DriverRSS  int64   `json:"driver_rss_kib"`
	CPUPerSec  float64 `json:"server_cpu_core_s_per_s,omitempty"`
	PerClientK float64 `json:"server_rss_kib_per_client,omitempty"`
	LivePerCK  float64 `json:"server_live_kib_per_client,omitempty"`
}

type result struct {
	Target       int      `json:"clients_target"`
	Reached      int      `json:"clients_reached"`
	Failed       int64    `json:"connect_failures"`
	StoppedBy    string   `json:"stopped_by,omitempty"`
	ConnectSecs  float64  `json:"connect_seconds"`
	PingInterval string   `json:"ping_interval"`
	Pongs        int64    `json:"pongs_received"`
	Pairs        int      `json:"pairs"`
	PairSent     int64    `json:"pair_datagrams_sent"`
	PairRecv     int64    `json:"pair_datagrams_received"`
	QADTarget    int      `json:"qad_target"`
	QADReached   int      `json:"qad_reached"`
	QADSecs      float64  `json:"qad_connect_seconds"`
	QADObserved  int      `json:"qad_observed_ok"`
	Samples      []sample `json:"samples"`
	BaselineRSS  int64    `json:"baseline_rss_kib"`
	IdleRSS      int64    `json:"idle_rss_kib"`
	PerClientKiB float64  `json:"idle_rss_kib_per_client"`
	LiveKiB      float64  `json:"idle_live_kib_per_client"`
	IdleCPU      float64  `json:"idle_cpu_core_s_per_s"`
	AfterRSS     int64    `json:"after_close_rss_kib"`
	AfterGor     int      `json:"after_close_goroutines"`
}

type relayClient struct {
	c    *relayclient.Client
	id   key.EndpointID
	recv atomic.Int64 // datagrams received
}

// waitRecv waits until rc has received at least n datagrams.
func (rc *relayClient) waitRecv(n int64, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for rc.recv.Load() < n {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
	return true
}

func drive(args []string) error {
	fs := flag.NewFlagSet("relayload", flag.ContinueOnError)
	n := fs.Int("clients", 1000, "relay clients to connect")
	conc := fs.Int("concurrency", 100, "connections opened at once")
	idle := fs.Duration("idle", 60*time.Second, "idle period with all clients connected")
	pingEvery := fs.Duration("ping", 15*time.Second, "relay ping interval per client (go-iroh: 15s)")
	pairs := fs.Int("pairs", 100, "client pairs exchanging datagrams after the idle period")
	perPair := fs.Int("pair-datagrams", 100, "datagrams each side of a pair sends")
	qadN := fs.Int("qad", 1000, "QAD connections held open at once")
	maxRSS := fs.Int64("max-rss", 3584*1024, "stop connecting when both processes together exceed this many KiB")
	outPath := fs.String("out", "", "write the JSON result here as well")
	heapPath := fs.String("heap", "", "write the server's heap profile at the end of the idle period here")
	if err := fs.Parse(args); err != nil {
		return err
	}

	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "serve")
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	ch := &child{cmd: cmd, in: in, out: bufio.NewReader(outPipe)}
	defer func() {
		in.Close()
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill() // the child we started, by its PID
			<-done
		}
	}()
	ready, err := ch.out.ReadString('\n')
	if err != nil {
		return fmt.Errorf("child: %w", err)
	}
	f := strings.Fields(ready)
	if len(f) != 4 || f[0] != "ready" {
		return fmt.Errorf("child said %q", ready)
	}
	u, err := netaddr.ParseRelayURL(f[1])
	if err != nil {
		return err
	}
	qadPort, _ := strconv.Atoi(f[2])
	der, _ := hex.DecodeString(f[3])
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	log.Printf("child pid %d, relay %s, qad port %d", cmd.Process.Pid, u, qadPort)

	start := time.Now()
	res := &result{Target: *n, PingInterval: pingEvery.String(), Pairs: *pairs, QADTarget: *qadN}
	var lastCPU int64
	var lastAt time.Time
	take := func(phase string, clients int) sample {
		st, err := ch.stats()
		if err != nil {
			log.Printf("stats: %v", err)
		}
		sm := sample{Phase: phase, At: time.Since(start).Seconds(), Clients: clients, Server: st, DriverRSS: rssKiB(os.Getpid())}
		now := time.Now()
		if !lastAt.IsZero() && st.CPUms >= 0 {
			sm.CPUPerSec = float64(st.CPUms-lastCPU) / 1000 / now.Sub(lastAt).Seconds()
		}
		lastCPU, lastAt = st.CPUms, now
		if clients > 0 && res.BaselineRSS > 0 {
			sm.PerClientK = float64(st.RSSKiB-res.BaselineRSS) / float64(clients)
			base := res.Samples[0].Server
			sm.LivePerCK = (float64(st.HeapInuse+st.StackInuse) - float64(base.HeapInuse+base.StackInuse)) / 1024 / float64(clients)
		}
		res.Samples = append(res.Samples, sm)
		log.Printf("%-10s clients %5d  server rss %7d KiB  live %6.1f MiB  goroutines %6d  cpu %.3f  driver rss %7d KiB",
			phase, clients, st.RSSKiB, float64(st.HeapInuse+st.StackInuse)/(1<<20), st.Goroutines, sm.CPUPerSec, sm.DriverRSS)
		return sm
	}
	if _, err := ch.call("gc"); err != nil {
		return err
	}
	base := take("baseline", 0)
	res.BaselineRSS = base.Server.RSSKiB

	// Connect.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tlsConf := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}
	clients := make([]*relayClient, 0, *n)
	var cmu sync.Mutex
	var failed atomic.Int64
	var pongs atomic.Int64
	var pairRecv atomic.Int64
	sem := make(chan struct{}, *conc)
	var wg sync.WaitGroup
	connectStart := time.Now()
	lastCheck := time.Now()
	for i := 0; i < *n; i++ {
		if time.Since(lastCheck) > 500*time.Millisecond || i%1000 == 999 {
			lastCheck = time.Now()
			if tot := rssKiB(os.Getpid()) + rssKiB(cmd.Process.Pid); tot > *maxRSS {
				res.StoppedBy = fmt.Sprintf("memory guard: %d KiB in both processes at %d clients", tot, i)
				log.Print(res.StoppedBy)
				break
			}
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			sk, _ := key.GenerateSecretKey()
			cctx, ccancel := context.WithTimeout(ctx, 30*time.Second)
			c, err := relayclient.Connect(cctx, u, relayclient.Options{SecretKey: sk, TLSConfig: tlsConf})
			ccancel()
			if err != nil {
				if failed.Add(1) <= 5 {
					log.Printf("connect: %v", err)
				}
				return
			}
			rc := &relayClient{c: c, id: sk.Public().EndpointID()}
			cmu.Lock()
			clients = append(clients, rc)
			cmu.Unlock()
			go func() {
				for {
					msg, err := c.Recv(ctx)
					if err != nil {
						return
					}
					switch msg.Type {
					case relayproto.FramePong:
						pongs.Add(1)
					case relayproto.FrameRelayToClientDatagram:
						pairRecv.Add(1)
						rc.recv.Add(1)
						msg.Datagrams.Release()
					}
				}
			}()
		})
	}
	wg.Wait()
	res.ConnectSecs = time.Since(connectStart).Seconds()
	res.Reached = len(clients)
	res.Failed = failed.Load()
	log.Printf("connected %d clients in %.1f s (%d failures)", res.Reached, res.ConnectSecs, res.Failed)

	// Pings: one scheduler sends each client's ping once per interval, at a
	// per-client offset, as independent go-iroh clients would.
	pingCtx, stopPings := context.WithCancel(ctx)
	defer stopPings()
	go func() {
		const tick = 100 * time.Millisecond
		perTick := max(1, len(clients)*int(tick)/int(*pingEvery))
		order := mrand.Perm(len(clients))
		t := time.NewTicker(tick)
		defer t.Stop()
		next := 0
		var p [8]byte
		for {
			select {
			case <-pingCtx.Done():
				return
			case <-t.C:
			}
			for range perTick {
				rc := clients[order[next]]
				next = (next + 1) % len(order)
				_ = rc.c.Send(pingCtx, relayproto.ClientToRelayMsg{Type: relayproto.FramePing, Ping: p})
			}
		}
	}()

	// Idle.
	take("connected", res.Reached)
	idleStart := time.Now()
	var idleSamples []sample
	for time.Since(idleStart) < *idle {
		time.Sleep(min(10*time.Second, *idle-time.Since(idleStart)))
		idleSamples = append(idleSamples, take("idle", res.Reached))
	}
	if len(idleSamples) > 0 {
		last := idleSamples[len(idleSamples)-1]
		res.IdleRSS = last.Server.RSSKiB
		res.PerClientKiB = last.PerClientK
		// Live memory: heap and stacks right after a collection, without the
		// garbage that accumulates between collections.
		if _, err := ch.call("gc"); err != nil {
			return err
		}
		res.LiveKiB = take("idle-gc", res.Reached).LivePerCK
		var cpu float64
		for _, s := range idleSamples {
			cpu += s.CPUPerSec
		}
		res.IdleCPU = cpu / float64(len(idleSamples))
	}
	res.Pongs = pongs.Load()
	if *heapPath != "" {
		if _, err := ch.call("heap " + *heapPath); err != nil {
			return err
		}
	}

	// Pairs exchange datagrams as a relayed QUIC connection starts: a sends
	// first, b answers once a's datagram has arrived, then both send.
	np := min(*pairs, len(clients)/2)
	var sent atomic.Int64
	payload := make([]byte, 1200)
	var pw sync.WaitGroup
	for i := range np {
		a, b := clients[2*i], clients[2*i+1]
		send := func(from, to *relayClient) {
			if from.c.Send(ctx, relayproto.ClientToRelayMsg{
				Type:          relayproto.FrameClientToRelayDatagram,
				DstEndpointID: to.id,
				Datagrams:     relayproto.Datagrams{Contents: payload},
			}) == nil {
				sent.Add(1)
			}
		}
		pw.Go(func() {
			send(a, b)
			if !b.waitRecv(1, 10*time.Second) {
				return
			}
			send(b, a)
			if !a.waitRecv(1, 10*time.Second) {
				return
			}
			for range *perPair - 1 {
				send(a, b)
				send(b, a)
			}
		})
	}
	pw.Wait()
	time.Sleep(time.Second)
	res.PairSent, res.PairRecv = sent.Load(), pairRecv.Load()
	take("pairs", res.Reached)

	// QAD connections held open at once.
	if *qadN > 0 {
		res.QADReached, res.QADObserved, res.QADSecs = holdQAD(*qadN, qadPort, pool, func() { take("qad", res.Reached) })
	}

	// Close everything and look for leftovers.
	stopPings()
	cancel()
	for _, rc := range clients {
		rc.c.Close()
	}
	time.Sleep(3 * time.Second)
	if _, err := ch.call("gc"); err != nil {
		return err
	}
	after := take("closed", 0)
	res.AfterRSS = after.Server.RSSKiB
	res.AfterGor = after.Server.Goroutines

	b, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(b))
	if *outPath != "" {
		if err := os.WriteFile(*outPath, append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	if res.Reached < res.Target && res.StoppedBy == "" {
		return errors.New("not every client connected")
	}
	return nil
}

// holdQAD opens n QAD connections at once, checks each receives an observed
// address, samples, and closes them. It returns the number connected, the
// number with a correct report, and the time to open them.
func holdQAD(n, port int, pool *x509.CertPool, sampleFn func()) (int, int, float64) {
	type conn struct {
		c  *quic.Conn
		tr *quic.Transport
		pc net.PacketConn
	}
	conns := make([]conn, 0, n)
	var mu sync.Mutex
	var okCount atomic.Int64
	sem := make(chan struct{}, 100)
	var wg sync.WaitGroup
	t0 := time.Now()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	for range n {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				return
			}
			tr := &quic.Transport{Conn: pc}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c, err := tr.Dial(ctx, dst, &itls.Config{RootCAs: pool, ServerName: "127.0.0.1", NextProtos: []string{qad.ALPN}}, &quic.Config{
				InitialRTT: 111 * time.Millisecond, KeepAlivePeriod: 25 * time.Second, MaxIdleTimeout: 35 * time.Second,
				MaxIncomingStreams: -1, MaxIncomingUniStreams: -1, ReceiveObservedAddressReports: true,
			})
			if err != nil {
				tr.Close()
				pc.Close()
				return
			}
			if a, ok := c.AwaitObservedAddr(ctx); ok && a == netip.MustParseAddrPort(pc.LocalAddr().String()) {
				okCount.Add(1)
			}
			mu.Lock()
			conns = append(conns, conn{c, tr, pc})
			mu.Unlock()
		})
	}
	wg.Wait()
	secs := time.Since(t0).Seconds()
	log.Printf("qad: %d connections in %.1f s, %d correct reports", len(conns), secs, okCount.Load())
	time.Sleep(2 * time.Second)
	sampleFn()
	for _, c := range conns {
		_ = c.c.CloseWithError(qad.CloseCode, qad.CloseReason)
		c.tr.Close()
		c.pc.Close()
	}
	return len(conns), int(okCount.Load()), secs
}
