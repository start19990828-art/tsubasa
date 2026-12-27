// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

// Built-in DNS for tsubasa-tun. A client hijacks every DNS query read from
// its TUN -- whatever resolver it was addressed to -- and forwards it to one
// resolver inside the tunnel (Config.DNS, by default the server's own TUN
// address); the answer is given back to the application as if the resolver it
// asked had answered it. The server's end of that resolver is RunDNSForwarder,
// bound to the server's TUN address, which forwards queries to the server's own
// way out to resolution. DNS then follows the routes like everything else: in a
// full tunnel it never leaves by the physical interface, and the resolver the
// application sees is the one in the tunnel.
//
// Both families and both transports are taken:
//   - UDP/IPv4 and UDP/IPv6 queries to port 53, answered as packets from the
//     address the application asked (the IPv6 answer carries the IPv6 addresses
//     the query had, with the UDP checksum the family demands);
//   - TCP/IPv4 and TCP/IPv6 to port 53, ended here as a TCP connection of its
//     own: the handshake is answered for the resolver the application asked,
//     the query (the two-byte length prefix and the message) is given to the
//     resolver inside the tunnel all the same, and the answer is turned back
//     into the stream the kernel expects, closed with a FIN.
//
// TCP DNS goes to the resolver inside the tunnel in both client modes. Where
// the client ends TCP itself (a stack of its own, tunstack.go), the stream is
// steered there by onFlow instead, and the server's forwarder takes it over TCP
// (RunDNSForwarder listens on TCP :53 as well as UDP); where the client carries
// TCP as a packet, dnsApp ends it here. Either way the application asked one
// resolver and is answered as that resolver.

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// dnsHijackAge is how long a hijacked query waits for its answer before
	// being forgotten: the application's own resolver timeout comes first.
	dnsHijackAge = 30 * time.Second
	// dnsMaxPending is how many queries may wait at once; past that the oldest
	// are forgiven to make room.
	dnsMaxPending = 4096
	// dnsForwardTimeout is what one upstream of the server's forwarder is given
	// to answer a query before the next is tried.
	dnsForwardTimeout = 4 * time.Second
	// dnsDedupWindow is how long an identical query is remembered, and dnsDedupSize
	// how many are: the same query asked again within the window is not forwarded
	// again. On one host the server's forwarder and a client's hijacker can fall
	// into a loop -- the forwarder's query to an upstream resolver is routed back
	// through the tunnel (a route of its own, or the whole tunnel), hijacked, and
	// asked of the forwarder again, which asks it upstream again -- and an
	// unreachable upstream only keeps the loop turning. The second time round the
	// query is the one just forwarded, and it is dropped here.
	dnsDedupWindow = time.Second
	dnsDedupSize   = 256
	// dnsTcpIdle is how long a DNS-over-TCP connection ended here may stand
	// without movement before it is forgotten: the application's own timeouts
	// come first, and what is left of it is answered with a reset.
	dnsTcpIdle = 60 * time.Second
	// dnsTcpWin is the window advertised to the application: no window scale
	// option goes in the SYN-ACK, so it is the whole 16 bits, which is more than
	// any DNS answer needs.
	dnsTcpWin = 65535
)

// dnsApp is a client's PacketIO with DNS hijacking (see the package note above
// and Config.DNS). Queries already addressed to the tunnel's resolver go on as
// packets -- that is how the proxy reaches it -- and so does everything that is
// not a DNS query.
type dnsApp struct {
	inner    PacketIO
	resolver netip.AddrPort
	logf     func(string, ...any)

	mu     sync.Mutex
	conn   *net.UDPConn // to the resolver inside the tunnel, made at the first query
	pend   map[uint16]dnsPending
	tcp    map[tcpKey]*dnsTcpConn // DNS-over-TCP connections ended here
	seen   [dnsDedupSize]dnsSeen  // the queries forwarded lately, against the loop above
	seenI  int
	closed bool
}

// dnsSeen is one query forwarded: what was asked and when.
type dnsSeen struct {
	id  uint16
	at  time.Time
	sum uint64 // the query's bytes, hashed
}

// dnsPending is a query given to the resolver, kept until its answer comes.
type dnsPending struct {
	dst netip.Addr     // the resolver the application asked, to answer as
	app netip.AddrPort // the application's socket, to answer to
	pkt []byte         // the query packet as it came from the TUN (UDP), nil for TCP
	tcp *dnsTcpConn    // the connection to answer into (TCP), nil for UDP
	at  time.Time
}

// tcpKey tells one DNS-over-TCP connection from another: the application's
// socket, and the resolver it asked.
type tcpKey struct {
	app netip.AddrPort
	dst netip.Addr
}

// dnsTcpConn is one DNS-over-TCP connection ended here: the kernel's socket
// asked a resolver on port 53, and dnsApp answers for it -- the handshake, the
// query given to the resolver inside the tunnel, and the answer turned back
// into the TCP stream the kernel expects.
type dnsTcpConn struct {
	mu      sync.Mutex
	app     netip.AddrPort // the application's socket
	dst     netip.AddrPort // the resolver the application asked (port 53)
	v6      bool
	isn     uint32 // our initial sequence number, the SYN-ACK's
	rcvNxt  uint32 // the next byte we expect from the application
	sndNxt  uint32 // the next byte we will send
	est     bool   // the handshake is done
	done    bool   // the answer has been sent; the connection is closing
	finSeen bool   // the application's FIN has come
	finAck  bool   // our FIN-ACK has gone
	at      time.Time
}

func newDNSApp(inner PacketIO, resolver netip.AddrPort, logf func(string, ...any)) *dnsApp {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &dnsApp{inner: inner, resolver: resolver, logf: logf, pend: make(map[uint16]dnsPending), tcp: make(map[tcpKey]*dnsTcpConn)}
}

func (d *dnsApp) ReadPacket() ([]byte, error) {
	for {
		pkt, err := d.inner.ReadPacket()
		if err != nil {
			return nil, err
		}
		if d.divert(pkt) {
			continue // answered through the resolver, not by the packet path
		}
		return pkt, nil
	}
}

func (d *dnsApp) WritePacket(pkt []byte) error { return d.inner.WritePacket(pkt) }

// WakeRead ends the wait of a ReadPacket under way, where the packet path
// inside can be woken.
func (d *dnsApp) WakeRead() {
	if w, ok := d.inner.(ReadWaker); ok {
		w.WakeRead()
	}
}

func (d *dnsApp) Close() error {
	d.mu.Lock()
	c := d.conn
	d.conn, d.closed = nil, true
	d.tcp = nil
	d.mu.Unlock()
	if c != nil {
		c.Close() // ends the answer reader with it
	}
	return d.inner.Close()
}

// divert says whether this packet is DNS to take off the packet path: UDP or
// TCP to port 53, to a resolver other than the tunnel's own, with a DNS query
// to forward.
func (d *dnsApp) divert(pkt []byte) bool {
	switch pkt[0] >> 4 {
	case 4:
		return d.divertV4(pkt)
	case 6:
		return d.divertV6(pkt)
	}
	return false
}

// divertV4 takes the IPv4 packet's DNS off the packet path.
func (d *dnsApp) divertV4(pkt []byte) bool {
	if len(pkt) < 28 {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || ihl+8 > len(pkt) {
		return false
	}
	dst, ok := addrOf(pkt[16:20])
	if !ok {
		return false
	}
	src, _ := addrOf(pkt[12:16])
	tp := pkt[ihl:]
	if binary.BigEndian.Uint16(tp[2:4]) != 53 {
		return false
	}
	switch pkt[9] {
	case 17:
		return d.divertUDP(pkt, tp, src, dst)
	case 6:
		return d.divertTCP(pkt, ihl, src, dst)
	}
	return false
}

// divertV6 takes the IPv6 packet's DNS off the packet path. Extension headers
// are not followed: a DNS query carries none, and one that does goes on as a
// packet.
func (d *dnsApp) divertV6(pkt []byte) bool {
	if len(pkt) < 48 || (pkt[6] != 17 && pkt[6] != 6) {
		return false
	}
	dst, ok := addrOf16(pkt[24:40])
	if !ok {
		return false
	}
	src, _ := addrOf16(pkt[8:24])
	tp := pkt[40:]
	if binary.BigEndian.Uint16(tp[2:4]) != 53 {
		return false
	}
	switch pkt[6] {
	case 17:
		return d.divertUDP(pkt, tp, src, dst)
	case 6:
		return d.divertTCP(pkt, 40, src, dst)
	}
	return false
}

// divertUDP takes one UDP DNS query: the query is given to the resolver inside
// the tunnel, and the answer is given back as if the resolver the application
// asked had answered (dnsReply). tp is the UDP header, at the start of the
// packet's payload.
func (d *dnsApp) divertUDP(pkt, tp []byte, src, dst netip.Addr) bool {
	if dst == d.resolver.Addr() {
		return false // already bound for the tunnel's resolver
	}
	query := tp[8:]
	if len(query) < 12 || binary.BigEndian.Uint16(query[2:4]) == 0 {
		return false // no questions asked: nothing to forward
	}
	app := netip.AddrPortFrom(src, binary.BigEndian.Uint16(tp[0:2]))

	// The same query just forwarded: this is the loop coming round again, or an
	// application retrying at once. Neither is forwarded twice (dnsDedupWindow).
	d.mu.Lock()
	seen := d.recentlySeen(binary.BigEndian.Uint16(query[0:2]), query)
	d.mu.Unlock()
	if seen {
		return true
	}
	d.takeQuery(query, dnsPending{dst: dst, app: app, pkt: append([]byte(nil), pkt...), at: time.Now()})
	return true
}

// divertTCP takes one DNS-over-TCP packet. The SYN of a connection to a
// resolver of its own ends here: the handshake is answered for that resolver,
// and the query that follows is given to the resolver inside the tunnel like
// any other. What comes after the SYN is fed to the connection it belongs to.
func (d *dnsApp) divertTCP(pkt []byte, l3 int, src, dst netip.Addr) bool {
	if dst == d.resolver.Addr() {
		return false // bound for the tunnel's own resolver: it answers as itself
	}
	tp := pkt[l3:]
	thl := int(tp[12]>>4) * 4
	if thl < 20 || l3+thl > len(pkt) {
		return false
	}
	flags := tp[13]
	syn, ack := flags&0x02 != 0, flags&0x10 != 0
	seq := binary.BigEndian.Uint32(tp[4:8])
	ackNum := binary.BigEndian.Uint32(tp[8:12])
	payload := pkt[l3+thl:]
	app := netip.AddrPortFrom(src, binary.BigEndian.Uint16(tp[0:2]))

	if syn && !ack {
		c := &dnsTcpConn{
			app: app, dst: netip.AddrPortFrom(dst, 53), v6: pkt[0]>>4 == 6,
			isn: dnsIsn(), rcvNxt: seq + 1, at: time.Now(),
		}
		c.sndNxt = c.isn + 1 // the SYN-ACK's sequence number is consumed by the SYN itself
		d.mu.Lock()
		if d.tcp == nil {
			d.tcp = make(map[tcpKey]*dnsTcpConn)
		}
		d.tcp[tcpKey{app: app, dst: dst}] = c
		d.mu.Unlock()
		sa := c.synAck()
		d.logf("dns hijack: TCP DNS from %v to %v ended here", app, c.dst)
		d.writeTCP(c, sa)
		return true
	}
	c := d.findTCP(app, dst)
	if c == nil {
		return true // DNS to port 53 with no connection of ours: ours to answer, nothing to do
	}
	d.feedTCP(c, syn, ack, seq, ackNum, flags&0x01 != 0, payload)
	return true
}

// takeQuery gives one DNS query to the resolver inside the tunnel, kept until
// its answer comes: p says whose it is -- a packet to answer as over UDP, or a
// TCP connection ended here to answer into.
func (d *dnsApp) takeQuery(query []byte, p dnsPending) {
	id := binary.BigEndian.Uint16(query[0:2])
	d.mu.Lock()
	d.noteSeen(id, query)
	d.pend[id] = p
	d.makeRoom()
	d.mu.Unlock()
	d.logf("dns hijack: query from %v to %v (id %#04x) goes to the tunnel's resolver", p.app, p.dst, id)
	conn, err := d.forward(query)
	if err != nil {
		d.logf("dns hijack: %s", err)
		return
	}
	if _, err := conn.WriteTo(query, udpAddrOf(d.resolver)); err != nil {
		d.logf("dns hijack: forward: %s", err)
	}
}

// feedTCP feeds one packet of an established DNS-over-TCP connection: the
// handshake's ack completes it, the bytes after it are queries to forward, and
// the application's FIN is answered with a FIN-ACK.
func (d *dnsApp) feedTCP(c *dnsTcpConn, syn, ack bool, seq, ackNum uint32, fin bool, payload []byte) {
	c.mu.Lock()
	if time.Since(c.at) > dnsTcpIdle {
		c.mu.Unlock()
		d.logf("dns hijack: TCP DNS connection %v idle too long, forgotten", c.app)
		return
	}
	c.at = time.Now()
	if syn && !ack {
		// The SYN-ACK was lost, or never reached the application: answer again,
		// the same one (the kernel takes a duplicate).
		seg := c.synAck()
		c.mu.Unlock()
		d.writeTCP(c, seg)
		return
	}
	if !c.est {
		if ackNum != c.isn+1 {
			c.mu.Unlock()
			return // not this handshake's ack: nothing of ours to answer
		}
		c.est = true
	}
	if n := seq + uint32(len(payload)); n > c.rcvNxt {
		c.rcvNxt = n
	}
	var segs [][]byte
	if fin {
		c.rcvNxt++
		if !c.finAck {
			c.finAck = true
			segs = append(segs, tcpSeg(c, 0x11, c.sndNxt, c.rcvNxt, nil)) // FIN+ACK: our side of the close
		}
	} else if len(payload) > 0 {
		// Acknowledge the query at once, as any TCP receiver does: the answer
		// may take seconds, and a receiver that stays silent has its data
		// retransmitted until the application gives up.
		segs = append(segs, tcpSeg(c, 0x10, c.sndNxt, c.rcvNxt, nil))
	}
	// The queries the packet carries, each with its two-byte length prefix.
	for len(payload) >= 2 {
		l := int(binary.BigEndian.Uint16(payload[0:2]))
		if l < 12 || len(payload) < 2+l {
			break
		}
		d.mu.Lock()
		seen := d.recentlySeen(binary.BigEndian.Uint16(payload[2:4]), payload[2:2+l])
		d.mu.Unlock()
		if !seen {
			d.takeQuery(payload[2:2+l], dnsPending{dst: c.dst.Addr(), app: c.app, tcp: c, at: time.Now()})
		}
		payload = payload[2+l:]
	}
	c.mu.Unlock()
	for _, s := range segs {
		d.writeTCP(c, s)
	}
}

// answerTCP turns one answer from the resolver into the stream the kernel
// expects on this connection: the answer with its two-byte length prefix, then
// a FIN -- a DNS-over-TCP server answers and closes.
func (d *dnsApp) answerTCP(c *dnsTcpConn, resp []byte) {
	c.mu.Lock()
	if !c.est || c.done {
		c.mu.Unlock()
		return
	}
	c.done = true
	body := binary.BigEndian.AppendUint16(nil, uint16(len(resp)))
	body = append(body, resp...)
	dataSeq, ackNum := c.sndNxt, c.rcvNxt
	c.sndNxt += uint32(len(body))
	finSeq := c.sndNxt
	c.sndNxt++
	c.mu.Unlock()
	d.writeTCP(c, tcpSeg(c, 0x18, dataSeq, ackNum, body)) // PSH+ACK: the answer
	d.writeTCP(c, tcpSeg(c, 0x11, finSeq, ackNum, nil))   // FIN+ACK: closed
	d.logf("dns hijack: answering %v for %v over TCP with %d bytes", c.app, c.dst, len(resp))
}

// findTCP gives the connection this packet belongs to, if there is one. Called
// from the read loop; the map is under d.mu, the connection's own state under
// its own mutex.
func (d *dnsApp) findTCP(app netip.AddrPort, dst netip.Addr) *dnsTcpConn {
	d.mu.Lock()
	c := d.tcp[tcpKey{app: app, dst: dst}]
	if c != nil && time.Since(c.at) > dnsTcpIdle {
		delete(d.tcp, tcpKey{app: app, dst: dst})
		c = nil
	}
	d.mu.Unlock()
	return c
}

func (d *dnsApp) writeTCP(c *dnsTcpConn, pkt []byte) {
	if err := d.inner.WritePacket(pkt); err != nil {
		d.logf("dns hijack: write to tunnel failed: %s", err)
	}
}

// synAck is the SYN-ACK for a connection ended here: from the resolver the
// application asked, answering its SYN.
func (c *dnsTcpConn) synAck() []byte {
	return tcpSeg(c, 0x12, c.isn, c.rcvNxt, nil) // SYN+ACK
}

// tcpSeg makes one packet carrying a TCP segment of this connection's to the
// application: from the resolver it asked, port 53, to its own socket.
func tcpSeg(c *dnsTcpConn, flags byte, seq, ack uint32, payload []byte) []byte {
	th := make([]byte, 20)
	binary.BigEndian.PutUint16(th[0:2], 53)
	binary.BigEndian.PutUint16(th[2:4], uint16(c.app.Port()))
	binary.BigEndian.PutUint32(th[4:8], seq)
	binary.BigEndian.PutUint32(th[8:12], ack)
	th[12] = 5 << 4 // no options
	th[13] = flags
	binary.BigEndian.PutUint16(th[14:16], dnsTcpWin)
	if c.v6 {
		p := make([]byte, 40+20+len(payload))
		p[0] = 0x60
		binary.BigEndian.PutUint16(p[4:6], uint16(20+len(payload)))
		p[6] = 6
		p[7] = 64
		copy(p[8:24], c.dst.Addr().AsSlice())
		copy(p[24:40], c.app.Addr().AsSlice())
		copy(p[40:], th)
		copy(p[60:], payload)
		setTCPv6Checksum(p)
		return p
	}
	p := make([]byte, 20+20+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(40+len(payload)))
	p[8] = 64
	p[9] = 6
	copy(p[12:16], c.dst.Addr().AsSlice())
	copy(p[16:20], c.app.Addr().AsSlice())
	copy(p[20:], th)
	copy(p[40:], payload)
	setIPChecksum(p[:20])
	setTCPv4Checksum(p)
	return p
}

// setTCPv4Checksum fills the TCP checksum of an IPv4 packet, over the
// pseudo-header the family asks for. The TCP header starts at p[20].
func setTCPv4Checksum(p []byte) {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(p[12:16]) // source
	add(p[16:20]) // destination
	var l [4]byte // zero, the protocol, the segment's length
	l[1] = 6
	binary.BigEndian.PutUint16(l[2:4], uint16(len(p)-20))
	add(l[:])
	for i := 20; i+1 < len(p); i += 2 {
		sum += uint32(p[i])<<8 | uint32(p[i+1])
	}
	if len(p)%2 == 1 {
		sum += uint32(p[len(p)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(p[36:38], ^uint16(sum))
}

// dnsIsn is a connection's initial sequence number: varied enough that two
// connections of one application do not share one.
func dnsIsn() uint32 {
	n := uint32(time.Now().UnixNano())
	return n ^ (n >> 16)
}

// recentlySeen says whether this query was forwarded within dnsDedupWindow.
// Called under d.mu.
func (d *dnsApp) recentlySeen(id uint16, query []byte) bool {
	sum := fnv(query)
	now := time.Now()
	for i := range d.seen {
		if s := &d.seen[i]; s.id == id && s.sum == sum && now.Sub(s.at) < dnsDedupWindow {
			return true
		}
	}
	return false
}

// noteSeen remembers this query as forwarded. Called under d.mu.
func (d *dnsApp) noteSeen(id uint16, query []byte) {
	d.seen[d.seenI] = dnsSeen{id: id, at: time.Now(), sum: fnv(query)}
	d.seenI = (d.seenI + 1) % dnsDedupSize
}

// fnv is the query's bytes as one number: what the dedup remembers it by.
func fnv(b []byte) uint64 {
	const off = 14695981039346656037
	h := uint64(off)
	for _, c := range b {
		h ^= uint64(c)
		h *= 1099511628211
	}
	return h
}

// forward gives the conn to the resolver, making it at the first query.
func (d *dnsApp) forward(query []byte) (*net.UDPConn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, net.ErrClosed
	}
	if d.conn == nil {
		c, err := net.ListenUDP("udp4", nil)
		if err != nil {
			return nil, err
		}
		d.conn = c
		go d.answer(c)
	}
	return d.conn, nil
}

// answer reads the resolver's answers and gives each back to the application,
// as if the resolver it asked had answered: a UDP answer is a packet from the
// address the application sent its query to, port 53, to the application's own
// socket; a TCP answer is the stream of a connection ended here (answerTCP).
func (d *dnsApp) answer(c *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			return // closed with the app
		}
		if n < 12 {
			continue
		}
		id := binary.BigEndian.Uint16(buf[0:2])
		d.mu.Lock()
		p, ok := d.pend[id]
		if ok {
			delete(d.pend, id)
			if time.Since(p.at) > dnsHijackAge {
				ok = false // the application gave up on it long ago
			}
		}
		d.mu.Unlock()
		if !ok {
			continue
		}
		if p.tcp != nil {
			d.answerTCP(p.tcp, buf[:n])
			continue
		}
		if reply := dnsReply(p, buf[:n]); reply != nil {
			d.logf("dns hijack: answering %v for %v with %d bytes", p.app, p.dst, len(reply))
			if err := d.inner.WritePacket(reply); err != nil {
				d.logf("dns hijack: write to tunnel failed: %s", err)
			}
		} else {
			d.logf("dns hijack: no reply built for %v", p.app)
		}
	}
}

// makeRoom forgives the oldest pending queries past dnsMaxPending. Called
// under d.mu.
func (d *dnsApp) makeRoom() {
	for len(d.pend) >= dnsMaxPending {
		var oldest uint16
		var at time.Time
		for id, p := range d.pend {
			if oldest == 0 || p.at.Before(at) {
				oldest, at = id, p.at
			}
		}
		delete(d.pend, oldest)
	}
}

// dnsReply makes the answer packet for a hijacked UDP query: the query's own
// packet with the addresses and ports turned around and the resolver's answer
// in place of the question's room. The UDP checksum is left zero over IPv4,
// which the family allows; over IPv6 it is computed (dnsReply6).
func dnsReply(p dnsPending, resp []byte) []byte {
	if p.pkt[0]>>4 == 6 {
		return dnsReply6(p, resp)
	}
	q := p.pkt
	ihl := int(q[0]&0x0f) * 4
	total := ihl + 8 + len(resp)
	out := make([]byte, total)
	copy(out, q[:ihl])
	copy(out[ihl:], q[ihl:ihl+8])
	copy(out[ihl+8:], resp)
	out[2], out[3] = byte(total>>8), byte(total) // IP total length
	copy(out[12:16], p.dst.AsSlice())            // from the resolver asked
	copy(out[16:20], p.app.Addr().AsSlice())     // to the application
	udp := out[ihl:]
	binary.BigEndian.PutUint16(udp[0:2], 53)
	binary.BigEndian.PutUint16(udp[2:4], p.app.Port())
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(resp)))
	binary.BigEndian.PutUint16(udp[6:8], 0)
	setIPChecksum(out[:ihl])
	return out
}

// dnsReply6 makes the answer packet for a hijacked UDP over IPv6 query: the
// query's own IPv6 header turned around -- from the address the application
// asked, to its own -- with the resolver's answer, and the UDP checksum the
// family demands computed over the pseudo-header.
func dnsReply6(p dnsPending, resp []byte) []byte {
	total := 40 + 8 + len(resp)
	out := make([]byte, total)
	out[0] = 0x60
	binary.BigEndian.PutUint16(out[4:6], uint16(8+len(resp))) // payload length
	out[6] = 17                                               // UDP
	out[7] = 64                                               // hop limit
	copy(out[8:24], p.dst.AsSlice())                          // from the resolver asked
	copy(out[24:40], p.app.Addr().AsSlice())                  // to the application
	udp := out[40:]
	binary.BigEndian.PutUint16(udp[0:2], 53)
	binary.BigEndian.PutUint16(udp[2:4], p.app.Port())
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(resp)))
	copy(out[48:], resp)
	setUDPV6Checksum(out)
	return out
}

// setUDPV6Checksum fills the UDP checksum of an IPv6 packet, over the
// pseudo-header the family demands. The UDP header starts at p[40].
func setUDPV6Checksum(p []byte) {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(p[8:24])  // source
	add(p[24:40]) // destination
	var l [8]byte
	binary.BigEndian.PutUint32(l[0:4], uint32(len(p)-40))
	l[7] = 17 // UDP
	add(l[:])
	for i := 40; i+1 < len(p); i += 2 {
		sum += uint32(p[i])<<8 | uint32(p[i+1])
	}
	if len(p)%2 == 1 {
		sum += uint32(p[len(p)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	csum := ^uint16(sum)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(p[46:48], csum)
}

// setTCPv6Checksum fills the TCP checksum of an IPv6 packet, over the
// pseudo-header the family demands. The TCP header starts at p[40].
func setTCPv6Checksum(p []byte) {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(p[8:24])  // source
	add(p[24:40]) // destination
	var l [8]byte
	binary.BigEndian.PutUint32(l[0:4], uint32(len(p)-40))
	l[7] = 6 // TCP
	add(l[:])
	for i := 40; i+1 < len(p); i += 2 {
		sum += uint32(p[i])<<8 | uint32(p[i+1])
	}
	if len(p)%2 == 1 {
		sum += uint32(p[len(p)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	csum := ^uint16(sum)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(p[56:58], csum)
}

// addrOf reads an IPv4 address out of four packet bytes.
func addrOf(b []byte) (netip.Addr, bool) {
	if len(b) != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]}), true
}

// addrOf16 reads an IPv6 address out of sixteen packet bytes.
func addrOf16(b []byte) (netip.Addr, bool) {
	if len(b) != 16 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom16([16]byte(b)), true
}

// udpAddrOf is an AddrPort as the address net's UDP takes.
func udpAddrOf(ap netip.AddrPort) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IP(ap.Addr().AsSlice()), Port: int(ap.Port())}
}

// setIPChecksum fills the IPv4 header checksum. The field is zeroed before the
// sum: the header may be carrying the checksum of another packet -- a reply is
// built over the query's own header, whose checksum the kernel filled in -- and
// a stale value left in the sum throws the new checksum off by exactly that.
func setIPChecksum(h []byte) {
	binary.BigEndian.PutUint16(h[10:12], 0)
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		sum += uint32(h[i])<<8 | uint32(h[i+1])
	}
	if len(h)%2 == 1 {
		sum += uint32(h[len(h)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(h[10:12], ^uint16(sum))
}

// listenDNS binds the forwarder to the server's own tunnel address, retried:
// on Windows the address a TUN adapter was given may not be valid for binding
// yet when the server starts, and it becomes so a moment later.
func listenDNS(bind netip.Addr) (*net.UDPConn, error) {
	addr := &net.UDPAddr{IP: net.IP(bind.AsSlice()), Port: 53}
	var lc *net.UDPConn
	var err error
	for i := 0; i < 20; i++ {
		if lc, err = net.ListenUDP("udp4", addr); err == nil {
			return lc, nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return nil, err
}

// listenDNSTCP binds the forwarder's TCP end to the server's own tunnel
// address, retried as listenDNS is: the address may not be bindable yet when
// the server starts.
func listenDNSTCP(bind netip.Addr) (net.Listener, error) {
	addr := &net.TCPAddr{IP: net.IP(bind.AsSlice()), Port: 53}
	var lc net.Listener
	var err error
	for i := 0; i < 20; i++ {
		if lc, err = net.ListenTCP("tcp4", addr); err == nil {
			return lc, nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return nil, err
}

// RunDNSForwarder serves DNS for the clients of a TUN server on the server's
// own address: every UDP query that arrives there -- a client's hijacker sent
// it, or anything else that asked the server's tunnel address -- is forwarded
// to the first upstream that answers within dnsForwardTimeout, and the answer
// given back to the asker. TCP :53 is served the same way, one query per
// connection as DNS-over-TCP carries it (the two-byte length prefix and the
// message): that is where the clients whose TCP ends in a stack of their own
// (tunstack.go's onFlow) send their DNS. The upstreams are the server's own way
// out to resolution, not the clients': with none given, 9.9.9.9 and 223.5.5.5 --
// resolvers reached from behind the firewalls this tunnel is most often run
// behind, where 8.8.8.8's UDP is lost and a resolver that cannot be reached
// only keeps the tunnel's own loop of queries turning. A server with a weaker
// path out wants ones of its own (-dns-upstream). Returns what stops it.
func RunDNSForwarder(bind netip.Addr, upstreams []netip.AddrPort, logf func(string, ...any)) (func(), error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if len(upstreams) == 0 {
		upstreams = []netip.AddrPort{
			netip.MustParseAddrPort("9.9.9.9:53"),
			netip.MustParseAddrPort("223.5.5.5:53"),
		}
	}
	lc, err := listenDNS(bind)
	if err != nil {
		return nil, err
	}
	tc, err := listenDNSTCP(bind)
	if err != nil {
		lc.Close()
		return nil, err
	}
	var (
		stopped atomic.Bool
		done    = make(chan struct{})
		slots   = make(chan struct{}, 1024) // queries answered at once; more are dropped
	)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, peer, err := lc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			select {
			case slots <- struct{}{}:
			default:
				logf("dns forwarder: too many queries at once, dropping one from %v", peer)
				continue
			}
			query := append([]byte(nil), buf[:n]...)
			go func() {
				defer func() { <-slots }()
				for _, u := range upstreams {
					// One conn per query, not one per upstream: with a shared conn
					// the deadlines of concurrent queries overwrite each other and
					// their answers cross, and after a burst the conn is left in a
					// state where even a single query times out. A fresh conn per
					// query cannot cross: the answer comes to its own source port.
					// The conn is bound to no particular address: the source the
					// route to the upstream picks is the one that gets the answers.
					up, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 0})
					if err != nil {
						logf("dns forwarder: upstream %v: %s", u, err)
						continue
					}
					_ = up.SetReadDeadline(time.Now().Add(dnsForwardTimeout))
					if _, err := up.WriteTo(query, udpAddrOf(u)); err != nil {
						up.Close()
						logf("dns forwarder: send to upstream %v failed: %s", u, err)
						continue
					}
					rb := make([]byte, 2048)
					rn, err := up.Read(rb)
					up.Close()
					if err != nil {
						logf("dns forwarder: upstream %v did not answer: %s", u, err)
						continue // this one did not answer; try the next
					}
					if _, err := lc.WriteTo(rb[:rn], peer); err != nil {
						logf("dns forwarder: answer to %v failed: %s", peer, err)
						return // the asker is gone
					}
					logf("dns forwarder: answered %v from %v", peer, u)
					return
				}
			}()
		}
	}()
	go func() {
		for {
			c, err := tc.Accept()
			if err != nil {
				return
			}
			go forwarderTCPConn(c, upstreams, logf)
		}
	}()
	return func() {
		if stopped.CompareAndSwap(false, true) {
			close(done)
			lc.Close()
			tc.Close()
		}
	}, nil
}

// forwarderTCPConn serves one DNS-over-TCP connection of the forwarder's: the
// query it carries (the two-byte length prefix and the message) goes to the
// first upstream that answers within dnsForwardTimeout, over TCP, and the
// answer given back the same way. One query per connection, as the protocol
// carries it; the connection closes after.
func forwarderTCPConn(c net.Conn, upstreams []netip.AddrPort, logf func(string, ...any)) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(dnsForwardTimeout * time.Duration(len(upstreams)+1)))
	var pre [2]byte
	if _, err := io.ReadFull(c, pre[:]); err != nil {
		return
	}
	l := int(binary.BigEndian.Uint16(pre[:]))
	if l < 12 || l > 65535 {
		return
	}
	query := make([]byte, 2+l)
	copy(query, pre[:])
	if _, err := io.ReadFull(c, query[2:]); err != nil {
		return
	}
	for _, u := range upstreams {
		up, err := net.DialTimeout("tcp4", u.String(), dnsForwardTimeout)
		if err != nil {
			logf("dns forwarder(tcp): upstream %v: %s", u, err)
			continue
		}
		_ = up.SetDeadline(time.Now().Add(dnsForwardTimeout))
		if _, err := up.Write(query); err != nil {
			up.Close()
			logf("dns forwarder(tcp): send to upstream %v failed: %s", u, err)
			continue
		}
		var rp [2]byte
		if _, err := io.ReadFull(up, rp[:]); err != nil {
			up.Close()
			logf("dns forwarder(tcp): upstream %v did not answer: %s", u, err)
			continue
		}
		l := int(binary.BigEndian.Uint16(rp[:]))
		resp := make([]byte, 2+l)
		copy(resp, rp[:])
		if _, err := io.ReadFull(up, resp[2:]); err != nil {
			up.Close()
			logf("dns forwarder(tcp): upstream %v answered half: %s", u, err)
			continue
		}
		if _, err := c.Write(resp); err != nil {
			up.Close()
			return // the asker is gone
		}
		up.Close()
		logf("dns forwarder(tcp): answered from %v", u)
		return
	}
}
