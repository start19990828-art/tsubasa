// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// chanIO is a PacketIO of a test: packets given on reads come back from
// ReadPacket, and what WritePacket is given lands on wrote.
type chanIO struct {
	reads chan []byte
	wrote chan []byte
}

func (c *chanIO) ReadPacket() ([]byte, error) {
	p, ok := <-c.reads
	if !ok {
		return nil, io.EOF
	}
	return p, nil
}
func (c *chanIO) WritePacket(p []byte) error { c.wrote <- append([]byte(nil), p...); return nil }
func (c *chanIO) WakeRead()                  {}
func (c *chanIO) Close() error               { close(c.reads); return nil }

// dnsQueryPacket is an IPv4 UDP packet carrying a DNS query of one question,
// from src:sport to dst:53.
func dnsQueryPacket(id uint16, src, dst string, sport uint16, qname string) []byte {
	var q []byte
	for _, part := range splitDots(qname) {
		q = append(q, byte(len(part)))
		q = append(q, part...)
	}
	q = append(q, 0)
	q = binary.BigEndian.AppendUint16(q, 1) // QTYPE A
	q = binary.BigEndian.AppendUint16(q, 1) // QCLASS IN
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 1) // QDCOUNT
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(q)))
	total := 20 + 8 + len(hdr) + len(q)
	p := make([]byte, total)
	p[0] = 0x45
	p[2], p[3] = byte(total>>8), byte(total)
	p[8] = 64 // TTL
	p[9] = 17 // UDP
	copy(p[12:16], net.ParseIP(src).To4())
	copy(p[16:20], net.ParseIP(dst).To4())
	copy(p[20:], udp)
	copy(p[28:], hdr)
	copy(p[40:], q)
	setIPChecksum(p[:20])
	return p
}

// dnsQueryMsg is the DNS message of one question: header and question, no IP
// or UDP around it -- what DNS-over-TCP carries behind its length prefix.
func dnsQueryMsg(id uint16, qname string) []byte {
	var q []byte
	for _, part := range splitDots(qname) {
		q = append(q, byte(len(part)))
		q = append(q, part...)
	}
	q = append(q, 0)
	q = binary.BigEndian.AppendUint16(q, 1) // QTYPE A
	q = binary.BigEndian.AppendUint16(q, 1) // QCLASS IN
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 1) // QDCOUNT
	return append(hdr, q...)
}

// dnsQueryPacket6 is an IPv6 UDP packet carrying a DNS query of one question,
// from src:sport to dst:53.
func dnsQueryPacket6(id uint16, src, dst string, sport uint16, qname string) []byte {
	msg := dnsQueryMsg(id, qname)
	p := make([]byte, 40+8+len(msg))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(8+len(msg)))
	p[6] = 17 // UDP
	p[7] = 64
	copy(p[8:24], net.ParseIP(src).To16())
	copy(p[24:40], net.ParseIP(dst).To16())
	udp := p[40:]
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(msg)))
	copy(p[48:], msg)
	return p
}

// dnsTcpPacket is a TCP packet, IPv4 or IPv6, from src:sport to dst:dport with
// the given sequence, acknowledgment, flags and payload.
func dnsTcpPacket(v6 bool, src, dst string, sport, dport uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	th := make([]byte, 20)
	binary.BigEndian.PutUint16(th[0:2], sport)
	binary.BigEndian.PutUint16(th[2:4], dport)
	binary.BigEndian.PutUint32(th[4:8], seq)
	binary.BigEndian.PutUint32(th[8:12], ack)
	th[12] = 5 << 4
	th[13] = flags
	binary.BigEndian.PutUint16(th[14:16], 8192)
	if v6 {
		p := make([]byte, 40+20+len(payload))
		p[0] = 0x60
		binary.BigEndian.PutUint16(p[4:6], uint16(20+len(payload)))
		p[6] = 6
		p[7] = 64
		copy(p[8:24], net.ParseIP(src).To16())
		copy(p[24:40], net.ParseIP(dst).To16())
		copy(p[40:], th)
		copy(p[60:], payload)
		return p
	}
	p := make([]byte, 20+20+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(40+len(payload)))
	p[8] = 64
	p[9] = 6
	copy(p[12:16], net.ParseIP(src).To4())
	copy(p[16:20], net.ParseIP(dst).To4())
	copy(p[20:], th)
	copy(p[40:], payload)
	setIPChecksum(p[:20])
	return p
}

// v6CsumOK says whether an IPv6 packet's checksum at csumOff (over the segment
// from segOff, under the given next header) verifies: pseudo-header and segment
// together, the checksum included, sum to all ones.
func v6CsumOK(p []byte, segOff, csumOff int, nexthdr byte) bool {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(p[8:24])
	add(p[24:40])
	var l [8]byte
	binary.BigEndian.PutUint32(l[0:4], uint32(len(p)-segOff))
	l[7] = nexthdr
	add(l[:])
	for i := segOff; i+1 < len(p); i += 2 {
		sum += uint32(p[i])<<8 | uint32(p[i+1])
	}
	if len(p)%2 == 1 {
		sum += uint32(p[len(p)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return sum&0xffff == 0xffff
}

func splitDots(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return out
}

// A query read from the TUN is forwarded to the tunnel's resolver, and the
// answer comes back to the application as if the resolver it asked had answered.
func TestDNSHijackForwardsAndAnswers(t *testing.T) {
	// The resolver inside the tunnel: answers whatever it is asked.
	resolver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := resolver.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			binary.BigEndian.PutUint16(resp[2:4], binary.BigEndian.Uint16(buf[2:4])) // QDCOUNT stays
			if _, err := resolver.WriteTo(resp[:n], from); err != nil {
				return
			}
		}
	}()

	io := &chanIO{reads: make(chan []byte, 4), wrote: make(chan []byte, 4)}
	d := newDNSApp(io, netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", resolver.LocalAddr().(*net.UDPAddr).Port)), nil)

	query := dnsQueryPacket(0x1234, "10.9.0.2", "8.8.8.8", 51000, "example.com")
	if !d.divert(query) {
		t.Fatal("the query was not taken off the packet path")
	}
	select {
	case reply := <-io.wrote:
		if len(reply) < 40 {
			t.Fatalf("the reply is %d bytes", len(reply))
		}
		if src, dst, ok := innerIPs(reply); !ok || src != netip.MustParseAddr("8.8.8.8") || dst != netip.MustParseAddr("10.9.0.2") {
			t.Errorf("the reply comes from %v to %v, want 8.8.8.8 to 10.9.0.2", src, dst)
		}
		udp := reply[20:]
		if p := binary.BigEndian.Uint16(udp[0:2]); p != 53 {
			t.Errorf("the reply comes from port %d, want 53", p)
		}
		if p := binary.BigEndian.Uint16(udp[2:4]); p != 51000 {
			t.Errorf("the reply goes to port %d, want 51000", p)
		}
		if id := binary.BigEndian.Uint16(reply[28:30]); id != 0x1234 {
			t.Errorf("the reply's DNS id is %#04x, want 0x1234", id)
		}
		// The reply is built over the query's own header, whose IP checksum the
		// kernel filled in: it must not ride along in the new checksum's sum, or
		// the kernel drops the reply as corrupt and the application never sees it.
		var sum uint32
		for i := 0; i+1 < 20; i += 2 {
			sum += uint32(reply[i])<<8 | uint32(reply[i+1])
		}
		for sum>>16 != 0 {
			sum = sum&0xffff + sum>>16
		}
		if sum&0xffff != 0xffff {
			t.Errorf("the reply's IP header with its checksum sums to %#04x, want 0xffff", sum&0xffff)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no answer was given back to the application")
	}
	d.Close()
}

// What is not a DNS query to a resolver of its own goes on as a packet.
func TestDNSHijackPassesTheRest(t *testing.T) {
	io := &chanIO{reads: make(chan []byte, 4), wrote: make(chan []byte, 4)}
	d := newDNSApp(io, netip.MustParseAddrPort("10.9.0.1:53"), nil)
	defer d.Close()

	otherPort := dnsQueryPacket(1, "10.9.0.2", "8.8.8.8", 51000, "example.com")
	binary.BigEndian.PutUint16(otherPort[22:24], 5353) // not port 53
	tcpDNS := dnsQueryPacket(2, "10.9.0.2", "8.8.8.8", 51000, "example.com")
	tcpDNS[9] = 6
	for name, pkt := range map[string][]byte{
		"udp to another port":    otherPort,
		"tcp dns":                tcpDNS,
		"query for the resolver": dnsQueryPacket(3, "10.9.0.2", "10.9.0.1", 51000, "example.com"),
	} {
		if d.divert(pkt) {
			t.Errorf("%s was taken off the packet path", name)
		}
	}
	// A real query to a resolver other than the tunnel's is taken.
	if !d.divert(dnsQueryPacket(4, "10.9.0.2", "1.1.1.1", 51001, "example.com")) {
		t.Error("a query to 1.1.1.1 was not taken off the packet path")
	}
}

// The same query asked again within the dedup window -- the loop coming round,
// or an application retrying at once -- is not forwarded twice, and the
// application is answered once.
func TestDNSHijackDedupsTheSameQuery(t *testing.T) {
	resolver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	asked := make(chan []byte, 4)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := resolver.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			asked <- q
			resp := append([]byte(nil), q...) // the echo: same id, answer in place
			resolver.WriteTo(resp, from)
		}
	}()
	io := &chanIO{reads: make(chan []byte, 4), wrote: make(chan []byte, 4)}
	d := newDNSApp(io, netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", resolver.LocalAddr().(*net.UDPAddr).Port)), nil)
	defer d.Close()

	query := dnsQueryPacket(0x7777, "10.9.0.2", "8.8.8.8", 51000, "example.com")
	if !d.divert(query) {
		t.Fatal("the first query was not taken off the packet path")
	}
	if !d.divert(query) {
		t.Fatal("the looping query was not taken off the packet path")
	}
	select {
	case <-asked:
	case <-time.After(2 * time.Second):
		t.Fatal("the resolver never saw the query")
	}
	select {
	case <-asked:
		t.Fatal("the resolver was asked the same query twice")
	case <-time.After(300 * time.Millisecond):
	}
	select {
	case <-io.wrote:
	case <-time.After(2 * time.Second):
		t.Fatal("no answer was given back to the application")
	}
	select {
	case <-io.wrote:
		t.Fatal("the application was answered twice")
	case <-time.After(300 * time.Millisecond):
	}
}

// The server's forwarder answers a client's query from the first upstream that
// answers.
func TestDNSForwarderAnswersFromUpstream(t *testing.T) {
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := upstream.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := append([]byte(nil), buf[:n]...)
			if _, err := upstream.WriteTo(resp, from); err != nil {
				return
			}
		}
	}()
	stop, err := RunDNSForwarder(netip.MustParseAddr("127.0.0.1"),
		[]netip.AddrPort{netip.MustParseAddrPort(upstream.LocalAddr().String())}, nil)
	if err != nil {
		t.Skipf("the forwarder could not bind 127.0.0.1:53: %v", err)
	}
	defer stop()

	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	query := dnsQueryPacket(0x4321, "10.9.0.2", "10.9.0.1", 51002, "example.org")
	if _, err := client.WriteTo(query[28:], &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2048)
	if _, err := client.Read(buf); err != nil {
		t.Fatalf("the forwarder did not answer: %v", err)
	}
	if id := binary.BigEndian.Uint16(buf[0:2]); id != 0x4321 {
		t.Errorf("the answer's DNS id is %#04x, want 0x4321", id)
	}
}

// A header carrying a stale checksum -- as the reply built over a query's own
// header does, the kernel having filled the query's in -- gets a correct new
// one: the field is zeroed before the sum, not summed as it lies.
func TestIPChecksumOverStaleValue(t *testing.T) {
	h := make([]byte, 20)
	h[0] = 0x45
	h[8] = 64
	h[9] = 17
	copy(h[12:16], net.ParseIP("10.9.0.2").To4())
	copy(h[16:20], net.ParseIP("8.8.8.8").To4())
	binary.BigEndian.PutUint16(h[10:12], 0x9caf) // another packet's checksum, as a query's would be
	setIPChecksum(h)
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		sum += uint32(h[i])<<8 | uint32(h[i+1])
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	if sum&0xffff != 0xffff {
		t.Errorf("the header with its checksum sums to %#04x, want 0xffff", sum&0xffff)
	}
}

// DNS-over-TCP to a resolver of its own ends here: the SYN is answered for
// that resolver, the query behind the ACK goes to the resolver inside the
// tunnel, and the answer comes back as the stream the kernel expects -- data
// with its length prefix, then a FIN.
func TestDNSHijackTcpAnswers(t *testing.T) {
	resolver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := resolver.ReadFrom(buf)
			if err != nil {
				return
			}
			resolver.WriteTo(buf[:n], from) // the echo: same id, answer in place
		}
	}()

	io := &chanIO{reads: make(chan []byte, 8), wrote: make(chan []byte, 8)}
	d := newDNSApp(io, netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", resolver.LocalAddr().(*net.UDPAddr).Port)), nil)
	defer d.Close()

	const seq0 uint32 = 1000
	syn := dnsTcpPacket(false, "10.9.0.2", "8.8.8.8", 51000, 53, seq0, 0, 0x02, nil)
	if !d.divert(syn) {
		t.Fatal("the SYN was not taken off the packet path")
	}
	var synAck []byte
	select {
	case synAck = <-io.wrote:
	case <-time.After(2 * time.Second):
		t.Fatal("no SYN-ACK was answered")
	}
	if synAck[9] != 6 {
		t.Errorf("the SYN-ACK's protocol is %d, want 6", synAck[9])
	}
	if src, dst, ok := innerIPs(synAck); !ok || src != netip.MustParseAddr("8.8.8.8") || dst != netip.MustParseAddr("10.9.0.2") {
		t.Errorf("the SYN-ACK comes from %v to %v, want 8.8.8.8 to 10.9.0.2", src, dst)
	}
	th := synAck[20:]
	if binary.BigEndian.Uint16(th[0:2]) != 53 || binary.BigEndian.Uint16(th[2:4]) != 51000 {
		t.Errorf("the SYN-ACK is from %d:%d to %d:%d, want 53:8.8.8.8 to 51000:10.9.0.2", binary.BigEndian.Uint16(th[2:4]), binary.BigEndian.Uint16(th[0:2]), 51000, 53)
	}
	if f := th[13]; f&0x12 != 0x12 {
		t.Errorf("the SYN-ACK's flags are %#02x, want SYN+ACK", f)
	}
	isn := binary.BigEndian.Uint32(th[4:8])
	if ack := binary.BigEndian.Uint32(th[8:12]); ack != seq0+1 {
		t.Errorf("the SYN-ACK acknowledges %d, want %d", ack, seq0+1)
	}

	msg := dnsQueryMsg(0x5678, "example.com")
	body := binary.BigEndian.AppendUint16(nil, uint16(len(msg)))
	body = append(body, msg...)
	ack := dnsTcpPacket(false, "10.9.0.2", "8.8.8.8", 51000, 53, seq0+1, isn+1, 0x10, body)
	if !d.divert(ack) {
		t.Fatal("the query was not taken off the packet path")
	}
	// The query is acknowledged at once, as any TCP receiver does.
	var plainAck []byte
	select {
	case plainAck = <-io.wrote:
	case <-time.After(2 * time.Second):
		t.Fatal("the query was not acknowledged")
	}
	th = plainAck[20:]
	if f := th[13]; f != 0x10 {
		t.Errorf("the acknowledgment's flags are %#02x, want ACK", f)
	}
	if got := binary.BigEndian.Uint32(th[8:12]); got != seq0+1+uint32(len(body)) {
		t.Errorf("the acknowledgment covers up to %d, want %d", got, seq0+1+uint32(len(body)))
	}
	var data []byte
	select {
	case data = <-io.wrote:
	case <-time.After(3 * time.Second):
		t.Fatal("no answer was given back over TCP")
	}
	th = data[20:]
	if f := th[13]; f&0x18 != 0x18 {
		t.Errorf("the answer's flags are %#02x, want PSH+ACK", f)
	}
	if got := binary.BigEndian.Uint32(th[8:12]); got != seq0+1+uint32(len(body)) {
		t.Errorf("the answer acknowledges %d, want %d", got, seq0+1+uint32(len(body)))
	}
	if got := binary.BigEndian.Uint32(th[4:8]); got != isn+1 {
		t.Errorf("the answer starts at sequence %d, want %d", got, isn+1)
	}
	got := data[40:]
	if l := int(binary.BigEndian.Uint16(got[0:2])); l != len(msg) || !bytes.Equal(got[2:2+l], msg) {
		t.Errorf("the answer carries %d bytes of DNS where the echo of the query was wanted", len(got)-2)
	}
	var fin []byte
	select {
	case fin = <-io.wrote:
	case <-time.After(2 * time.Second):
		t.Fatal("no FIN followed the answer")
	}
	th = fin[20:]
	if f := th[13]; f&0x11 != 0x11 {
		t.Errorf("the close's flags are %#02x, want FIN+ACK", f)
	}
	if got := binary.BigEndian.Uint32(th[4:8]); got != isn+1+uint32(len(body)) {
		t.Errorf("the FIN starts at sequence %d, want %d", got, isn+1+uint32(len(body)))
	}
}

// The same over IPv6: the connection ends here and is answered as the IPv6
// resolver the application asked, with the checksum the family demands.
func TestDNSHijackTcpV6(t *testing.T) {
	resolver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := resolver.ReadFrom(buf)
			if err != nil {
				return
			}
			resolver.WriteTo(buf[:n], from)
		}
	}()

	io := &chanIO{reads: make(chan []byte, 8), wrote: make(chan []byte, 8)}
	d := newDNSApp(io, netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", resolver.LocalAddr().(*net.UDPAddr).Port)), nil)
	defer d.Close()

	const seq0 uint32 = 2000
	syn := dnsTcpPacket(true, "fd00::2", "2001:4860:4860::8888", 51000, 53, seq0, 0, 0x02, nil)
	if !d.divert(syn) {
		t.Fatal("the IPv6 SYN was not taken off the packet path")
	}
	var synAck []byte
	select {
	case synAck = <-io.wrote:
	case <-time.After(2 * time.Second):
		t.Fatal("no SYN-ACK was answered")
	}
	if synAck[0]>>4 != 6 {
		t.Fatalf("the SYN-ACK is not IPv6: %#02x", synAck[0])
	}
	if src := netip.AddrFrom16([16]byte(synAck[8:24])); src != netip.MustParseAddr("2001:4860:4860::8888") {
		t.Errorf("the SYN-ACK comes from %v, want 2001:4860:4860::8888", src)
	}
	if dst := netip.AddrFrom16([16]byte(synAck[24:40])); dst != netip.MustParseAddr("fd00::2") {
		t.Errorf("the SYN-ACK goes to %v, want fd00::2", dst)
	}
	if !v6CsumOK(synAck, 40, 56, 6) {
		t.Error("the SYN-ACK's TCP checksum does not verify")
	}
	isn := binary.BigEndian.Uint32(synAck[44:48])

	msg := dnsQueryMsg(0x9999, "example.com")
	body := binary.BigEndian.AppendUint16(nil, uint16(len(msg)))
	body = append(body, msg...)
	ack := dnsTcpPacket(true, "fd00::2", "2001:4860:4860::8888", 51000, 53, seq0+1, isn+1, 0x10, body)
	if !d.divert(ack) {
		t.Fatal("the IPv6 query was not taken off the packet path")
	}
	select {
	case <-io.wrote: // the answer
	case <-time.After(3 * time.Second):
		t.Fatal("no answer was given back over TCP")
	}
	select {
	case <-io.wrote: // the FIN
	case <-time.After(2 * time.Second):
		t.Fatal("no FIN followed the answer")
	}
}

// UDP DNS over IPv6 is hijacked like the IPv4 one, and the answer comes back
// over IPv6 -- from the address the application asked -- with the UDP checksum
// the family demands.
func TestDNSHijackUdpV6(t *testing.T) {
	resolver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := resolver.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := append([]byte(nil), buf[:n]...)
			binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR, no error
			resolver.WriteTo(resp, from)
		}
	}()

	io := &chanIO{reads: make(chan []byte, 4), wrote: make(chan []byte, 4)}
	d := newDNSApp(io, netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", resolver.LocalAddr().(*net.UDPAddr).Port)), nil)
	defer d.Close()

	query := dnsQueryPacket6(0x4321, "fd00::2", "2001:4860:4860::8888", 51000, "example.com")
	if !d.divert(query) {
		t.Fatal("the IPv6 query was not taken off the packet path")
	}
	var reply []byte
	select {
	case reply = <-io.wrote:
	case <-time.After(3 * time.Second):
		t.Fatal("no answer was given back over IPv6")
	}
	if reply[0]>>4 != 6 {
		t.Fatalf("the answer is not IPv6: %#02x", reply[0])
	}
	if src := netip.AddrFrom16([16]byte(reply[8:24])); src != netip.MustParseAddr("2001:4860:4860::8888") {
		t.Errorf("the answer comes from %v, want 2001:4860:4860::8888", src)
	}
	if dst := netip.AddrFrom16([16]byte(reply[24:40])); dst != netip.MustParseAddr("fd00::2") {
		t.Errorf("the answer goes to %v, want fd00::2", dst)
	}
	if p := binary.BigEndian.Uint16(reply[40:42]); p != 53 {
		t.Errorf("the answer comes from port %d, want 53", p)
	}
	if p := binary.BigEndian.Uint16(reply[42:44]); p != 51000 {
		t.Errorf("the answer goes to port %d, want 51000", p)
	}
	if id := binary.BigEndian.Uint16(reply[48:50]); id != 0x4321 {
		t.Errorf("the answer's DNS id is %#04x, want 0x4321", id)
	}
	if !v6CsumOK(reply, 40, 46, 17) {
		t.Error("the answer's UDP checksum does not verify")
	}
}

// The server's forwarder serves DNS-over-TCP the way it serves UDP: the query
// of one connection goes to the first upstream that answers, over TCP, and the
// answer comes back the same way.
func TestDNSForwarderTcpAnswers(t *testing.T) {
	upstream, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			c, err := upstream.AcceptTCP()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var pre [2]byte
				if _, err := io.ReadFull(c, pre[:]); err != nil {
					return
				}
				msg := make([]byte, int(binary.BigEndian.Uint16(pre[:])))
				if _, err := io.ReadFull(c, msg); err != nil {
					return
				}
				resp := append([]byte(nil), msg...)
				binary.BigEndian.PutUint16(resp[2:4], 0x8180)
				out := binary.BigEndian.AppendUint16(nil, uint16(len(resp)))
				out = append(out, resp...)
				c.Write(out)
			}()
		}
	}()
	stop, err := RunDNSForwarder(netip.MustParseAddr("127.0.0.1"),
		[]netip.AddrPort{netip.MustParseAddrPort("127.0.0.2:53")}, nil)
	if err != nil {
		t.Skipf("the forwarder could not bind 127.0.0.1:53: %v", err)
	}
	defer stop()

	c, err := net.DialTimeout("tcp4", "127.0.0.1:53", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	msg := dnsQueryMsg(0x4321, "example.org")
	out := binary.BigEndian.AppendUint16(nil, uint16(len(msg)))
	out = append(out, msg...)
	if _, err := c.Write(out); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var pre [2]byte
	if _, err := io.ReadFull(c, pre[:]); err != nil {
		t.Fatalf("the forwarder did not answer: %v", err)
	}
	resp := make([]byte, int(binary.BigEndian.Uint16(pre[:])))
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatalf("the forwarder answered half: %v", err)
	}
	if id := binary.BigEndian.Uint16(resp[0:2]); id != 0x4321 {
		t.Errorf("the answer's DNS id is %#04x, want 0x4321", id)
	}
}

func TestIPChecksumVerifies(t *testing.T) {
	h := make([]byte, 20)
	h[0] = 0x45
	h[8] = 64
	h[9] = 17
	copy(h[12:16], net.ParseIP("10.9.0.2").To4())
	copy(h[16:20], net.ParseIP("8.8.8.8").To4())
	setIPChecksum(h)
	// With the checksum in, the whole header sums to zero.
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		sum += uint32(h[i])<<8 | uint32(h[i+1])
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	if sum&0xffff != 0xffff {
		t.Errorf("the header with its checksum sums to %#04x, want 0xffff", sum&0xffff)
	}
}
