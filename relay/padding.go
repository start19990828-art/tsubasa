// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

// Constant-rate padding (Config.PadRate): a floor of bits a second the session
// keeps on the wire whatever the application does. When what the application
// sends in a turn falls under the floor, junk datagrams make it up, so that an
// observer of the path sees a flow that is always there at a steady rate -- no
// silence to mark an idle tunnel, no burst to mark a transfer, no on/off pattern
// to correlate with someone else's. THREAT-MODEL.md lists this as the answer to
// traffic-analysis correlation of packet timing and volume.
//
// The junk goes through the same encoding as application data -- the same FEC,
// the same path choice, the same obfuscation and look -- so on the wire it is
// another datagram of the session, not a distinguishable filler. The far end
// drops it: on a VPN a bad-checksum IPv4 packet is discarded at the IP layer,
// and on a UDP proxy it is a garbage datagram the application ignores. It counts
// as application traffic for the rate (c.up), so heavy application traffic needs
// no junk on top of it: the floor is a minimum, not a ceiling.

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"time"
)

const (
	padTick   = 100 * time.Millisecond // how often the floor is made up
	padMinLen = 96                     // the smallest junk datagram's payload
	padMaxLen = 640                    // and the largest, drawn between for a spread of sizes
)

// paddingLoop holds the session at about Config.PadRate bits a second.
func (c *Client) paddingLoop(ctx context.Context) {
	target := c.cfg.PadRate / 8 // bits a second given, bytes a second wanted
	perTick := target * int64(padTick) / int64(time.Second)
	if perTick < 1 {
		perTick = 1
	}
	rng := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0))
	t := time.NewTimer(padTick)
	defer t.Stop()
	var was uint64 // c.up at the last turn
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c.mu.Lock()
		tun, l := c.tun, c.link
		c.mu.Unlock()
		now := c.up.Load()
		sent := now - was // what the application sent this turn
		was = now
		need := perTick - int64(sent)
		for need > 0 && tun != nil && l != nil && ctx.Err() == nil {
			pkt := junkDatagram(rng)
			wires, err := l.Encode(pkt)
			if err != nil {
				c.cfg.logf("pad: encode: %v", err)
				break
			}
			for _, w := range wires {
				tellTo(tun, w)
			}
			// The payload is what counts toward the floor, as it does for
			// application data; the wire's own framing is over it.
			need -= int64(len(pkt))
			c.up.Add(uint64(len(pkt)))
		}
		t.Reset(padTick)
	}
}

// junkDatagram is a random datagram of padMinLen to padMaxLen bytes. Framed as an
// IPv4 packet whose header checksum is wrong, so a VPN's far end discards it at
// the IP layer; on a UDP proxy it is just the random bytes, which the application
// at the far end ignores. The version and length are right enough that nothing
// between here and there rejects it by shape alone.
func junkDatagram(rng *rand.Rand) []byte {
	n := padMinLen + int(rng.Uint64()%uint64(padMaxLen-padMinLen+1))
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(rng.Uint64())
	}
	if n >= 20 {
		p[0] = 0x45                                   // IPv4, header of 5 words
		p[1] = 0                                      // TOS
		binary.BigEndian.PutUint16(p[2:4], uint16(n)) // total length
		p[8] = 64                                     // TTL
		p[9] = 253                                    // an experimental protocol, dropped by most stacks
		// A checksum that is wrong: the far end's IP layer discards the packet
		// before it reaches any protocol. 0xbeef is never the right one for the
		// random bytes around it.
		binary.BigEndian.PutUint16(p[10:12], 0xbeef)
	}
	return p
}
