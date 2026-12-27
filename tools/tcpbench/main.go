// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command tcpbench measures TCP over a path — through tsubasa's tunnel when
// pointed at a TUN address. One connection reports three things: how long the
// handshake took, the round trips of a ping-pong phase (the latency the path,
// loss and retransmits included, adds to a byte-and-answer exchange), and the
// rate of a bulk download. Run it against a tsubasa-tun client in packet mode
// and in stacked (-streams) mode, with the wire under it lossy or not, to see
// what the stream layer buys.
//
//	tcpbench -mode serve -addr 0.0.0.0:8080                  # the far end
//	tcpbench -mode bench -server 10.9.0.1:8080 -bytes 67108864 -pp 100
//
// The wire protocol is a 16-byte header — "TCPB", big-endian uint64 total
// bytes, kind byte — then, for kind 0, probes echoed one round trip at a
// time; for kind 1, the server pushes the bytes as fast as the path takes
// them and closes.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"sort"
	"sync"
	"time"
)

const magic = "TCPB"

func main() {
	mode := flag.String("mode", "bench", "serve: accept and serve; bench: measure against -server")
	addr := flag.String("addr", "0.0.0.0:8080", "serve: the listen address")
	server := flag.String("server", "10.9.0.1:8080", "bench: the target address")
	bytes := flag.Int64("bytes", 64<<20, "bench: bulk download per connection, bytes (0 skips)")
	probes := flag.Int("pp", 100, "bench: ping-pong probes per connection (0 skips)")
	probe := flag.Int("probe", 64, "bench: ping-pong probe size in bytes")
	conns := flag.Int("conns", 1, "bench: parallel connections")
	timeout := flag.Duration("timeout", 120*time.Second, "bench: dial deadline and per-read deadline")
	verbose := flag.Bool("v", false, "bench: print each probe's round trip")
	flag.Parse()

	switch *mode {
	case "serve":
		serve(*addr)
	case "bench":
		bench(*server, *bytes, *probes, *probe, *conns, *timeout, *verbose)
	default:
		fmt.Fprintln(os.Stderr, "tcpbench: -mode serve or bench")
		os.Exit(2)
	}
}

func serve(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("tcpbench serve: %v", err)
	}
	fmt.Fprintf(os.Stderr, "tcpbench: serving %s\n", addr)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("tcpbench serve: accept: %v", err)
			return
		}
		go handle(c)
	}
}

func handle(c net.Conn) {
	defer c.Close()
	for { // one connection may carry a ping-pong phase and then a sink phase
		var h [16]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return
		}
		if string(h[:4]) != magic {
			return
		}
		n := int64(binary.BigEndian.Uint64(h[4:12]))
		switch h[12] {
		case 0: // ping-pong: echo until n bytes have gone both ways
			remaining := n
			buf := make([]byte, 1<<16)
			for remaining > 0 {
				want := remaining
				if want > int64(len(buf)) {
					want = int64(len(buf))
				}
				m, err := c.Read(buf[:want])
				if err != nil {
					return
				}
				if _, err := c.Write(buf[:m]); err != nil {
					return
				}
				remaining -= int64(m)
			}
		case 1: // sink: push n bytes as fast as the path takes them
			chunk := make([]byte, 256<<10)
			for i := range chunk {
				chunk[i] = byte(i * 7)
			}
			var sent int64
			for sent < n {
				m := n - sent
				if m > int64(len(chunk)) {
					m = int64(len(chunk))
				}
				if _, err := c.Write(chunk[:m]); err != nil {
					return
				}
				sent += m
			}
		}
	}
}

type row struct {
	connect    time.Duration
	rtts       []time.Duration
	ttfb       time.Duration
	got        int64
	elapsed    time.Duration
	dialFailed bool
}

func bench(server string, bytes int64, probes, probe, conns int, timeout time.Duration, verbose bool) {
	fmt.Printf("tcpbench: bench against %s — %d conn(s), %d MiB each, %d×%d B probes, timeout %s\n",
		server, conns, bytes>>20, probes, probe, timeout)
	results := make([]row, conns)
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = oneConn(server, bytes, probes, probe, timeout, verbose)
		}(i)
	}
	wg.Wait()
	wall := time.Since(start)

	var total int64
	var maxElapsed time.Duration
	for i, r := range results {
		if r.dialFailed {
			fmt.Printf("conn %d: dial failed\n", i)
			continue
		}
		total += r.got
		if r.elapsed > maxElapsed {
			maxElapsed = r.elapsed
		}
		line := fmt.Sprintf("conn %d: connect %s", i, r.connect.Round(time.Microsecond))
		if len(r.rtts) > 0 {
			line += fmt.Sprintf(" | rtt %s", rttStats(r.rtts))
		}
		if r.got > 0 {
			line += fmt.Sprintf(" | sink %.2f MiB/s (TTFB %s, %d B in %s)",
				float64(r.got)/(1<<20)/r.elapsed.Seconds(), r.ttfb.Round(time.Microsecond), r.got, r.elapsed.Round(time.Millisecond))
		} else if r.elapsed > 0 {
			line += " | sink: no bytes"
		}
		fmt.Println(line)
	}
	if maxElapsed > 0 {
		fmt.Printf("total: %.2f MiB/s (%d conns, %s wall)\n",
			float64(total)/(1<<20)/maxElapsed.Seconds(), conns, wall.Round(time.Millisecond))
	}
}

func oneConn(server string, bytes int64, probes, probe int, timeout time.Duration, verbose bool) row {
	var r row
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", server, timeout)
	if err != nil {
		r.dialFailed = true
		return r
	}
	defer c.Close()
	r.connect = time.Since(t0)

	if probes > 0 {
		if _, err := c.Write(header(0, int64(probes)*int64(probe))); err != nil {
			return r
		}
		p := make([]byte, probe)
		for i := range p {
			p[i] = byte(i)
		}
		c.SetReadDeadline(time.Now().Add(timeout))
		for j := 0; j < probes; j++ {
			t := time.Now()
			if _, err := c.Write(p); err != nil {
				break
			}
			if _, err := io.ReadFull(c, p); err != nil {
				break
			}
			r.rtts = append(r.rtts, time.Since(t))
			if verbose {
				fmt.Printf("  probe %d: %s\n", j, time.Since(t).Round(time.Microsecond))
			}
		}
	}

	if bytes > 0 {
		if _, err := c.Write(header(1, bytes)); err != nil {
			return r
		}
		sinkStart := time.Now()
		c.SetReadDeadline(time.Now().Add(timeout))
		buf := make([]byte, 256<<10)
		for r.got < bytes {
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			if r.got == 0 {
				r.ttfb = time.Since(sinkStart)
			}
			r.got += int64(n)
			c.SetReadDeadline(time.Now().Add(timeout)) // sliding: a stalled path still gets its due
		}
		r.elapsed = time.Since(sinkStart)
	}
	return r
}

func header(kind byte, n int64) []byte {
	h := make([]byte, 16)
	copy(h, magic)
	binary.BigEndian.PutUint64(h[4:12], uint64(n))
	h[12] = kind
	return h
}

func rttStats(rtts []time.Duration) string {
	s := append([]time.Duration(nil), rtts...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	q := func(p float64) time.Duration {
		i := int(math.Ceil(p*float64(len(s)))) - 1
		if i < 0 {
			i = 0
		}
		if i >= len(s) {
			i = len(s) - 1
		}
		return s[i]
	}
	return fmt.Sprintf("min %s / med %s / p90 %s / max %s",
		s[0].Round(time.Microsecond), q(0.5).Round(time.Microsecond),
		q(0.9).Round(time.Microsecond), s[len(s)-1].Round(time.Microsecond))
}
