// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

// The -wire mode turns lossbench into a standalone lossy UDP forwarder: the
// tunnel client dials -wlisten, the forwarder passes datagrams on to -wtarget
// (the tunnel server), and the server's answers come back through the same
// socket. Each direction drops with its own Gilbert-Elliott chain, the same
// model the bench arms use, so a pair of tsubasa-tun ends can run over a
// bursty wire of the kind a real long path is: -loss percent stationary loss,
// -run mean run length. The first datagram to arrive marks the client's side;
// everything from the target's port is the server's answer.
//
//(lossbench -wire -wlisten 127.0.0.1:15301 -wtarget 127.0.0.1:15300 -loss 21 -run 8)

import (
	"fmt"
	"log"
	mrand "math/rand/v2"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

func runWire(listenAddr, targetAddr string, lossPct, run float64) {
	laddr := mustAddr(listenAddr)
	taddr, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		log.Fatalf("lossbench -wire: target: %v", err)
	}
	wire, err := net.ListenUDP("udp", laddr)
	if err != nil {
		log.Fatalf("lossbench -wire: listen %s: %v", listenAddr, err)
	}
	defer wire.Close()
	_ = wire.SetReadBuffer(8 << 20)
	_ = wire.SetWriteBuffer(8 << 20)

	chains := [2]geDrop{newGEDrop(lossPct, run), newGEDrop(lossPct, run)}
	// Seed the two chains apart from the bench's fixed seed so a wire run and
	// a bench run over the same numbers do not share a pattern.
	chains[0].rng = mrand.New(mrand.NewPCG(13, 17))
	chains[1].rng = mrand.New(mrand.NewPCG(19, 23))

	var mu sync.Mutex
	// The server always answers from the target's port; everything else is the
	// client's, whose socket may change — tsubasa's client retries a handshake
	// from a fresh UDP socket — so the last client address seen is where the
	// server's answers go. (The bench's own client keeps one socket, so this
	// too is the bench's behaviour, only written for a client that moves.)
	var lastClient *net.UDPAddr
	targetPort := taddr.Port
	var stats [2][2]uint64 // per direction: forwarded, dropped
	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				mu.Lock()
				s := stats
				mu.Unlock()
				fmt.Fprintf(os.Stderr, "lossbench -wire: client→server %d fwd / %d dropped (%.2f%%), server→client %d fwd / %d dropped (%.2f%%)\n",
					s[0][0], s[0][1], pct(s[0][0], s[0][1]), s[1][0], s[1][1], pct(s[1][0], s[1][1]))
			}
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
		mu.Lock()
		s := stats
		mu.Unlock()
		fmt.Fprintf(os.Stderr, "lossbench -wire: stopping — client→server %d fwd / %d dropped, server→client %d fwd / %d dropped\n",
			s[0][0], s[0][1], s[1][0], s[1][1])
		_ = wire.Close()
	}()

	fmt.Printf("lossbench -wire: %s → %s over a %.4g%%/%.4g-run burst-loss wire (each direction its own chain)\n",
		listenAddr, targetAddr, lossPct, run)
	buf := make([]byte, 65535)
	for {
		m, from, err := wire.ReadFromUDP(buf)
		if err != nil {
			return // the listener is closed on shutdown
		}
		mu.Lock()
		dir := 0 // the client's side, unless it came from the target's port
		if from.Port == targetPort {
			dir = 1 // the server answers from the port it listens on
		} else {
			lastClient = from // remember where the server's answers go
		}
		ca := lastClient
		mu.Unlock()
		if dir == 1 && ca == nil {
			continue // the server's answer with no client seen yet: drop it
		}
		if chains[dir].drop() {
			mu.Lock()
			stats[dir][1]++
			mu.Unlock()
			continue
		}
		dst := ca
		if dir == 0 {
			dst = taddr
		}
		if _, err := wire.WriteToUDP(buf[:m], dst); err != nil {
			// the far end refused it; not the chain's fault
		}
		mu.Lock()
		stats[dir][0]++
		mu.Unlock()
	}
}

func pct(fwd, dropped uint64) float64 {
	if fwd+dropped == 0 {
		return 0
	}
	return 100 * float64(dropped) / float64(fwd+dropped)
}
