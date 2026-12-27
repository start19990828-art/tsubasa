// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/tun"
)

// synPacket is a whole IPv4 TCP packet with a SYN, checksums and all: src to dst,
// as the kernel's would come off a TUN device.
func synPacket(src, dst net.IP, sport, dport uint16) []byte {
	const ihl, thl = 20, 20
	total := ihl + thl
	p := make([]byte, total)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(total))
	p[8] = 64 // TTL
	p[9] = 6  // TCP
	copy(p[12:16], src.To4())
	copy(p[16:20], dst.To4())
	t := p[ihl:]
	binary.BigEndian.PutUint16(t[0:2], sport)
	binary.BigEndian.PutUint16(t[2:4], dport)
	binary.BigEndian.PutUint32(t[4:8], 1000) // seq
	t[12] = 0x50                             // data offset: 20 words
	t[13] = 0x02                             // SYN
	binary.BigEndian.PutUint16(t[14:16], 64240)
	binary.BigEndian.PutUint16(t[16:18], tcpChecksum(p[12:20], t))
	binary.BigEndian.PutUint16(p[10:12], ipChecksum(p[:ihl]))
	return p
}

func ipChecksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

func tcpChecksum(ip []byte, seg []byte) uint16 {
	// The pseudo-header, then the segment with its checksum field zero.
	body := make([]byte, 12+len(seg))
	copy(body[:8], ip[:])
	body[8] = 0
	body[9] = 6
	binary.BigEndian.PutUint16(body[10:12], uint16(len(seg)))
	copy(body[12:], seg)
	zero := make([]byte, len(body))
	copy(zero, body)
	binary.BigEndian.PutUint16(zero[12+16:12+18], 0)
	var sum uint32
	for i := 0; i+1 < len(zero); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(zero[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

// newTestStack is a tunStack with the device replaced by channels: what is read
// of it comes from ins, what the stack puts on the wire goes to outs.
func newTestStack(t *testing.T, streams bool) (*tunStack, chan []byte, chan []byte) {
	t.Helper()
	ts := newTunStack(nil, Config{})
	ins := make(chan []byte, 8)
	outs := make(chan []byte, 16)
	ts.read = func(p []byte) (int, error) {
		pkt, ok := <-ins
		if !ok {
			return 0, errTestClosed
		}
		return copy(p, pkt), nil
	}
	ts.write = func(p []byte) error {
		outs <- append([]byte(nil), p...)
		return nil
	}
	ts.wake = func() {}
	var closeOnce sync.Once
	ts.closeDev = func() error { closeOnce.Do(func() { close(ins) }); return nil }
	ts.available = func() bool { return streams }
	t.Cleanup(func() { ts.Close() })
	return ts, ins, outs
}

var errTestClosed = &net.OpError{Op: "read", Err: errClosedTest}

type closedTest struct{}

func (closedTest) Error() string { return "test closed" }

var errClosedTest error = closedTest{}

// TestTunStackEndsTCPHere says a SYN with streams available ends at the client:
// a stream is opened to where the kernel was going, and the stack answers the
// kernel with a SYN-ACK of its own.
func TestTunStackEndsTCPHere(t *testing.T) {
	ts, _, outs := newTestStack(t, true)
	opened := make(chan string, 4)
	streamEnds := make(chan net.Conn, 4)
	ts.open = func(addr string) (net.Conn, error) {
		opened <- addr
		a, b := net.Pipe()
		streamEnds <- a
		return b, nil
	}
	src, dst := net.IPv4(10, 9, 0, 2), net.IPv4(93, 184, 216, 34)
	ts.inject(synPacket(src, dst, 40000, 443))

	// The stack answers the kernel: a SYN-ACK from where it was going to.
	var synAck []byte
	var synAckSeq uint32
	deadline := time.After(5 * time.Second)
	for synAck == nil {
		select {
		case p := <-outs:
			if len(p) > 20 && p[9] == 6 {
				tcp := p[20:]
				if tcp[13]&0x12 == 0x12 { // SYN and ACK
					synAck = p
					synAckSeq = binary.BigEndian.Uint32(tcp[4:8])
				}
			}
		case <-deadline:
			t.Fatal("no SYN-ACK came back to the kernel")
		}
	}
	if net.IP(synAck[12:16]).String() != "93.184.216.34" {
		t.Fatalf("SYN-ACK from %v, want 93.184.216.34", net.IP(synAck[12:16]))
	}
	if net.IP(synAck[16:20]).String() != "10.9.0.2" {
		t.Fatalf("SYN-ACK to %v, want 10.9.0.2", net.IP(synAck[16:20]))
	}
	if sport := binary.BigEndian.Uint16(synAck[20:22]); sport != 443 {
		t.Fatalf("SYN-ACK from port %d, want 443", sport)
	}
	if dport := binary.BigEndian.Uint16(synAck[22:24]); dport != 40000 {
		t.Fatalf("SYN-ACK to port %d, want 40000", dport)
	}

	// The kernel completes the handshake; only then does the stack's endpoint
	// finish and a stream open to the destination (performHandshake waits for
	// this ACK, as it must: a stream is opened for a connection that is up).
	// The ACK goes from the kernel (10.9.0.2:40000) back to the destination.
	ack := synPacket(src, net.IPv4(93, 184, 216, 34), 40000, 443)
	tcp2 := ack[20:]
	tcp2[13] = 0x10                                     // ACK
	binary.BigEndian.PutUint32(tcp2[4:8], 1001)         // the kernel's seq, past its SYN
	binary.BigEndian.PutUint32(tcp2[8:12], synAckSeq+1) // ack the stack's SYN-ACK
	binary.BigEndian.PutUint16(tcp2[16:18], tcpChecksum(ack[12:20], tcp2))
	ts.inject(ack)

	select {
	case addr := <-opened:
		if addr != "93.184.216.34:443" {
			t.Fatalf("stream opened to %q, want 93.184.216.34:443", addr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no stream opened for the kernel's SYN")
	}

	// Bytes the destination sends cross the stream and go out to the kernel.
	end := <-streamEnds
	if _, err := end.Write([]byte("hello")); err != nil {
		t.Fatalf("stream write: %v", err)
	}
	var data []byte
	deadline = time.After(5 * time.Second)
	for data == nil {
		select {
		case p := <-outs:
			if len(p) > 20+20 {
				tcp := p[20:]
				off := int(tcp[12]>>4) * 4 // the TCP header's own length, options and all
				if tcp[13]&0x18 != 0 && binary.BigEndian.Uint16(tcp[2:4]) == 40000 &&
					len(p) > 20+off && bytes.Contains(tcp[off:], []byte("hello")) {
					data = p
				}
			}
		case <-deadline:
			t.Fatal("the stream's bytes never reached the kernel")
		}
	}
	if data == nil {
		t.Fatal("no data reached the kernel")
	}
}

// TestTunStackRawWithoutStreams says without streams every packet goes on as a
// packet: the SYN comes back out of ReadPacket untouched, and no stream opens.
func TestTunStackRawWithoutStreams(t *testing.T) {
	ts, ins, _ := newTestStack(t, false)
	opened := make(chan string, 4)
	ts.open = func(addr string) (net.Conn, error) {
		opened <- addr
		a, b := net.Pipe()
		go func() { time.Sleep(time.Second); a.Close() }()
		return b, nil
	}
	syn := synPacket(net.IPv4(10, 9, 0, 2), net.IPv4(93, 184, 216, 34), 40000, 443)
	ins <- syn
	got, err := ts.ReadPacket()
	if err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}
	if len(got) != len(syn) {
		t.Fatalf("ReadPacket gave %d bytes, want the whole %d-byte packet", len(got), len(syn))
	}
	select {
	case addr := <-opened:
		t.Fatalf("a stream opened to %q without streams", addr)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestTunStackRefusesIPv6 says IPv6 is refused here, as in tunApp, and not ended
// at the client even with streams.
func TestTunStackRefusesIPv6(t *testing.T) {
	ts, ins, outs := newTestStack(t, true)
	ts.v6 = new(tun.Refuser6)
	opened := make(chan string, 4)
	ts.open = func(addr string) (net.Conn, error) {
		opened <- addr
		a, b := net.Pipe()
		go func() { time.Sleep(time.Second); a.Close() }()
		return b, nil
	}
	// An IPv6 TCP packet: version 6, next header 6 (TCP), hop limit 64.
	v6 := make([]byte, 60)
	v6[0] = 0x60
	binary.BigEndian.PutUint16(v6[4:6], 20) // payload length
	v6[6] = 6                               // next header: TCP
	v6[7] = 64                              // hop limit
	copy(v6[8:24], net.IPv6loopback.To16())
	copy(v6[24:40], net.IPv4(93, 184, 216, 34).To16())
	tcp := v6[40:]
	binary.BigEndian.PutUint16(tcp[0:2], 40000)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	tcp[12] = 0x50
	tcp[13] = 0x02
	ins <- v6
	// The refusal goes back to the kernel, and ReadPacket waits for the next.
	go func() {
		time.Sleep(100 * time.Millisecond)
		ts.closeDev()
	}()
	_, err := ts.ReadPacket()
	if err == nil {
		t.Fatal("ReadPacket should end when the device closes")
	}
	var refused bool
	select {
	case p := <-outs:
		// A TCP segment is refused with a reset: an IPv6 packet whose next
		// header (byte 6) is TCP and whose RST flag is set.
		if len(p) > 40+14 && p[0]>>4 == 6 && p[6] == 6 && p[40+13]&0x04 != 0 {
			refused = true
		}
	default:
	}
	if !refused {
		t.Fatal("no IPv6 refusal went back to the kernel")
	}
	select {
	case addr := <-opened:
		t.Fatalf("a stream opened to %q for IPv6", addr)
	case <-time.After(200 * time.Millisecond):
	}
}
