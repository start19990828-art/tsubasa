// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// ipv4Checksum is the standard one's-complement checksum of an IPv4 header.
func ipv4Checksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

// TestJunkDatagram checks the shape of what paddingLoop puts on the wire: a
// random payload of padMinLen..padMaxLen bytes framed as an IPv4 packet whose
// header checksum is deliberately wrong, so the far end's IP layer discards it.
func TestJunkDatagram(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 500; i++ {
		p := junkDatagram(rng)
		n := len(p)
		if n < padMinLen || n > padMaxLen {
			t.Fatalf("junk length %d outside [%d,%d]", n, padMinLen, padMaxLen)
		}
		if p[0] != 0x45 {
			t.Fatalf("junk[0] = %#x, want 0x45 (IPv4, 5-word header)", p[0])
		}
		if got := binary.BigEndian.Uint16(p[2:4]); int(got) != n {
			t.Fatalf("IPv4 total length %d != packet length %d", got, n)
		}
		if p[8] != 64 {
			t.Fatalf("TTL = %d, want 64", p[8])
		}
		if p[9] != 253 {
			t.Fatalf("protocol = %d, want 253", p[9])
		}
		if cs := binary.BigEndian.Uint16(p[10:12]); cs != 0xbeef {
			t.Fatalf("checksum = %#x, want 0xbeef", cs)
		}
		// The checksum must actually be wrong, not merely fixed: a correct one
		// would let the far end's IP layer accept the packet.
		hdr := make([]byte, 20)
		copy(hdr, p[:20])
		binary.BigEndian.PutUint16(hdr[10:12], 0)
		if correct := ipv4Checksum(hdr); correct == 0xbeef {
			t.Fatalf("0xbeef happens to be the correct checksum this round")
		}
	}
}

// TestPaddingLoopHoldsFloor runs a real client against a real server over
// loopback with PadRate set and the application silent, and checks that junk
// datagrams keep the session on the wire at about that rate: the echoed junk
// comes back to the application socket at the floor's rate, in junk-sized
// datagrams, for as long as the session runs.
func TestPaddingLoopHoldsFloor(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const padRate = 200000 // bits a second -> 25000 bytes a second
	cfg := Config{
		PSK:     crypto.DerivePSK("padding floor test pre-shared key, long"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
		PadRate: padRate,
	}

	upstream := startEcho(ctx, t)

	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	go NewServer(srvConn, upstream, cfg).Run(ctx)

	localConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer localConn.Close()
	cli := NewClient(localConn, srvConn.LocalAddr().(*net.UDPAddr), cfg, 0) // no keepalives: only the padding is on the wire
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}

	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	// One small datagram from the application: it tells the client where the
	// application is (udpApp.WritePacket drops what it has not heard from), and
	// is below padMinLen, so its own echo cannot be confused with junk. After
	// that the application stays silent and the floor runs.
	marker := make([]byte, 50)
	if _, err := app.Write(marker); err != nil {
		t.Fatal(err)
	}

	time.Sleep(time.Second)
	_ = app.SetReadDeadline(time.Now().Add(300 * time.Millisecond))

	const want = padRate / 8 // bytes a second the floor holds
	total := 0
	for {
		buf := make([]byte, maxDatagram)
		n, err := app.Read(buf)
		if err != nil {
			break
		}
		if n < padMinLen { // the marker's own echo, not junk
			continue
		}
		if n > padMaxLen {
			t.Fatalf("echoed datagram of %d bytes is not junk-sized [%d,%d]", n, padMinLen, padMaxLen)
		}
		total += n
	}
	// A second of floor is want bytes; the drain window is 300 ms, so about
	// 0.3*want is expected. Windows timers and the loopback path are loose:
	// accept a wide band around it, but not silence (no padding) and not a
	// burst far beyond the floor.
	lo, hi := want*3/10/2, want*3*3/10
	if total < lo || total > hi {
		t.Fatalf("received %d bytes of echoed junk in 300 ms, want about %d (floor %d bits/s)", total, want*3/10, padRate)
	}
}
