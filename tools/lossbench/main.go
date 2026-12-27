// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command lossbench drives tsubasa's whole stack — client, server, echo — over
// a virtual wire with a Gilbert-Elliott burst loss model, and measures what
// the application gets back. The wire sits between the client's socket and
// the server's: every datagram in either direction is dropped by a two-state
// Markov chain of the kind netem's loss models are calibrated against, one
// chain per direction. It is the real-path check the FEC burst sizing's
// simulation stands in for: the same crypto, link, FEC and calm sizing run,
// over real sockets, with the loss the sizing was built for.
//
// (loss, run) mean: a stationary loss fraction `loss` in percent, and runs of
// lost datagrams averaging `run` long. The chain drops with probability
// pEnter = loss·(1−1/run)/(1−loss) out of the good state (entering a run),
// and with probability 1−1/run inside one.
//
// Both arms — FEC off and on — run back to back, and the delivered fraction
// of each is reported.
//
// (lossbench -n 4000 -rate 1000 -size 1200 -loss 21 -run 8)
package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	mrand "math/rand/v2"
	"net"
	"os"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

const (
	magic  = 0x4C424E48 // "LBNH"
	hdrLen = 12         // magic(4) + seq(8)
)

func main() {
	n := flag.Int("n", 4000, "datagrams to send in one arm")
	rate := flag.Float64("rate", 1000, "datagrams per second to send them at")
	size := flag.Int("size", 1200, "datagram size in bytes")
	loss := flag.Float64("loss", 21, "stationary loss fraction, percent")
	run := flag.Float64("run", 8, "mean length of a run of lost datagrams")
	drain := flag.Duration("drain", 3*time.Second, "how long to keep counting echoes after the last send")
	verbose := flag.Bool("v", false, "print the ends' FEC adaptation log")
	harq := flag.Bool("harq", false, "run the third arm with FEC and HARQ")
	wireMode := flag.Bool("wire", false, "run as a lossy forwarder instead of the bench: listen on -wlisten, forward to -wtarget, drop per direction with the GE chain; the two ends of a tunnel run through it")
	wlisten := flag.String("wlisten", "127.0.0.1:15301", "the -wire forwarder's listen address; the tunnel client dials this")
	wtarget := flag.String("wtarget", "127.0.0.1:15300", "the -wire forwarder's target; the tunnel server listens here")
	flag.Parse()
	if *size < hdrLen || *rate <= 0 || *run < 1 {
		fmt.Fprintln(os.Stderr, "lossbench: -size >= 12, -rate > 0, -run >= 1")
		os.Exit(2)
	}
	if *wireMode {
		runWire(*wlisten, *wtarget, *loss, *run)
		return
	}

	fmt.Printf("lossbench: %d datagrams of %d B at %.0f pps over a %.4g%%/%.4g-run burst-loss wire\n",
		*n, *size, *rate, *loss, *run)
	off := runArm(*n, *rate, *size, *loss, *run, *drain, false, *verbose)
	on := runArm(*n, *rate, *size, *loss, *run, *drain, true, *verbose)
	var both result
	if *harq {
		both = runArm(*n, *rate, *size, *loss, *run, *drain, true, *verbose, true)
	}
	fmt.Printf("\n%-10s %8s %10s %12s\n", "arm", "sent", "delivered", "loss")
	fmt.Printf("%-10s %8d %10d %11.3f%%\n", "FEC off", off.sent, off.got, off.lossPct())
	fmt.Printf("%-10s %8d %10d %11.3f%%\n", "FEC on", on.sent, on.got, on.lossPct())
	if *harq {
		fmt.Printf("%-10s %8d %10d %11.3f%%\n", "FEC+HARQ", both.sent, both.got, both.lossPct())
	}
	if off.got > 0 && on.lossPct() > 0 {
		fmt.Printf("FEC on delivers %.1fx of FEC off's (%.4g%% of its loss)\n",
			float64(on.got)/float64(off.got), 100*on.lossPct()/off.lossPct())
	}
}

type result struct {
	sent, got uint64
}

func (r result) lossPct() float64 {
	if r.sent == 0 {
		return 0
	}
	return 100 * float64(r.sent-r.got) / float64(r.sent)
}

// geDrop is one direction's chain: good, or in a run of losses.
type geDrop struct {
	pEnter float64 // drop probability out of the good state
	c      float64 // drop probability inside a run
	bad    bool
	rng    *mrand.Rand
}

func newGEDrop(lossPct, run float64) geDrop {
	L := lossPct / 100
	c := 1 - 1/run
	return geDrop{pEnter: L * (1 - c) / (1 - L), c: c, rng: mrand.New(mrand.NewPCG(7, 11))}
}

func (g *geDrop) drop() bool {
	p := g.c
	if !g.bad {
		p = g.pEnter
	}
	if g.rng.Float64() < p {
		g.bad = true
		return true
	}
	g.bad = false
	return false
}

func runArm(n int, rate float64, size int, lossPct, run float64, drain time.Duration, fec, verbose bool, harq ...bool) result {
	useHarq := len(harq) > 0 && harq[0]
	logger := io.Discard
	if verbose {
		logger = os.Stderr
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// The echo the server forwards to, and the server's own socket.
	echo, err := net.ListenUDP("udp", mustAddr("127.0.0.1:0"))
	if err != nil {
		log.Fatalf("lossbench: echo: %v", err)
	}
	defer echo.Close()
	_ = echo.SetReadBuffer(8 << 20)
	_ = echo.SetWriteBuffer(8 << 20)
	go func() {
		buf := make([]byte, 65535)
		for {
			m, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:m], from)
		}
	}()

	srv, err := net.ListenUDP("udp", mustAddr("127.0.0.1:0"))
	if err != nil {
		log.Fatalf("lossbench: server socket: %v", err)
	}
	srvAddr := srv.LocalAddr().(*net.UDPAddr)
	_ = srv.SetReadBuffer(8 << 20)
	_ = srv.SetWriteBuffer(8 << 20)
	cfg := relay.Config{
		PSK:        crypto.DerivePSK("lossbench scratch psk — not for production use"),
		Win:        sizing.Window{Lo: 312, Hi: 532},
		MaxWire:    1452,
		Policy:     sizing.Auto,
		Obfs:       true,
		ObfsPrefix: "tls",
		FEC:        relay.FECConfig{Enabled: fec, AdaptInterval: 500 * time.Millisecond, HARQ: useHarq},
		Logger:     log.New(logger, "", 0),
	}
	server := relay.NewServer(srv, srvAddr2(echo), cfg)
	go func() { _ = server.Run(ctx) }()

	// The wire: one socket the client dials and the server answers. The
	// client's datagrams arrive here and go on to the server; the server's
	// answers arrive here too (its peer is this socket) and go back to the
	// client. Each direction has its own chain of drops.
	wire, err := net.ListenUDP("udp", mustAddr("127.0.0.1:0"))
	if err != nil {
		log.Fatalf("lossbench: wire: %v", err)
	}
	defer wire.Close()
	_ = wire.SetReadBuffer(8 << 20)
	_ = wire.SetWriteBuffer(8 << 20)
	wireAddr := wire.LocalAddr().(*net.UDPAddr)
	chains := [2]geDrop{newGEDrop(lossPct, run), newGEDrop(lossPct, run)}
	var mu sync.Mutex
	var clientAddr *net.UDPAddr
	go func() {
		buf := make([]byte, 65535)
		for {
			m, from, err := wire.ReadFromUDP(buf)
			if err != nil {
				return
			}
			mu.Lock()
			dir := 1 // the server's answers come back to this socket
			if clientAddr == nil {
				clientAddr = from // the first thing to arrive is the client's
				dir = 0
			} else if from.Port == clientAddr.Port {
				dir = 0
			}
			ca := clientAddr
			mu.Unlock()
			if chains[dir].drop() {
				continue
			}
			dst := ca
			if dir == 0 {
				dst = srvAddr
			}
			_, _ = wire.WriteToUDP(buf[:m], dst)
		}
	}()

	// The client, and the application socket it serves.
	local, err := net.ListenUDP("udp", mustAddr("127.0.0.1:0"))
	if err != nil {
		log.Fatalf("lossbench: client local: %v", err)
	}
	defer local.Close()
	_ = local.SetReadBuffer(8 << 20)
	_ = local.SetWriteBuffer(8 << 20)
	client := relay.NewClient(local, wireAddr, cfg, 15*time.Second)
	if err := client.Start(ctx); err != nil {
		log.Fatalf("lossbench: client start: %v", err)
	}
	app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		log.Fatalf("lossbench: app dial: %v", err)
	}
	defer app.Close()

	// Count the echoes by sequence number, as lossprobe does.
	seen := make([]uint64, n/64+2)
	var got uint64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			m, err := app.Read(buf)
			if err != nil {
				return
			}
			if m < hdrLen || binary.BigEndian.Uint32(buf[0:4]) != magic {
				continue
			}
			seq := binary.BigEndian.Uint64(buf[4:12])
			w := seq / 64
			for uint64(len(seen)) <= w {
				seen = append(seen, 0)
			}
			bit := uint64(1) << (seq % 64)
			if seen[w]&bit == 0 {
				seen[w] |= bit
				got++
			}
		}
	}()

	// Send, paced.
	pkt := make([]byte, size)
	start := time.Now()
	var sent uint64
	for {
		el := time.Since(start)
		if el >= time.Duration(float64(time.Second)*float64(n)/rate) {
			break
		}
		due := uint64(el.Seconds() * rate)
		for sent < due {
			binary.BigEndian.PutUint32(pkt[0:4], magic)
			binary.BigEndian.PutUint64(pkt[4:12], sent)
			if _, err := app.Write(pkt); err != nil {
				// the local socket refused it: not the wire's fault
			}
			sent++
		}
		time.Sleep(500 * time.Microsecond)
	}
	time.Sleep(drain)
	_ = app.SetReadDeadline(time.Now())
	<-done
	cancel()
	if st := client.Stats(); verbose {
		name := "FEC off"
		switch {
		case fec && useHarq:
			name = "FEC+HARQ"
		case fec:
			name = "FEC on"
		}
		fmt.Printf("  [%s] client stats: FEC-measured inbound loss %.2f%%, delivered %d, FEC-recovered %d\n",
			name, 100*st.Loss, st.Delivered, st.Recovered)
	}
	return result{sent: sent, got: got}
}

func mustAddr(s string) *net.UDPAddr {
	a, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		log.Fatal(err)
	}
	return a
}

func srvAddr2(echo *net.UDPConn) *net.UDPAddr { return echo.LocalAddr().(*net.UDPAddr) }
