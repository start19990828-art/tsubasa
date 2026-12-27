// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

// A VPN client's application side with a TCP/IP stack of its own (gVisor's, as
// internal/sitestack uses it): TCP the kernel begins ends here, crosses the
// tunnel as a stream the server opens to the destination (relay/streams.go),
// and what is not TCP -- UDP, ICMP, and IPv6 while Config.BlockIPv6 stands --
// goes on as packets, as before. The stream layer makes the bytes arrive whole
// and measures the path, so the inner TCP's own loss finding and congestion
// control no longer set the speed across a lossy path.
//
// Whether a connection ends here is decided per SYN, by whether the session in
// hand carries streams (crypto.CapStream): a server without -streams, or the
// moments between sessions, leaves everything to the packet path, and streams
// that were open go on across a re-handshake to the same server (streamsAfterHandshake).

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/ferry"
	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/netstack"
	"github.com/AFK-in-RL/tsubasa/tun"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/waiter"
)

const (
	tunStackNIC   = 1
	tunStackMTU   = 1500
	tunStackFlows = 2048 // connections ended here at once; more are refused with a reset
	// A Linux server's default largest receive buffer (tcp_rmem), as sitestack's.
	tunStackRecvBuffer = 6 << 20
	// The send buffer a connection's writes may fill: the stack takes what the
	// application writes into it and tells of room as the peer's window and the
	// path take it away again. Left unset it is the stack's own small default,
	// and a writer that fills it (a ferry carrying a download into the stack)
	// stands until the far end's window renews -- which a stalled delivery
	// never does. Kept near what the kernel's side of a local connection holds
	// in its socket buffer: a stack given many megabytes to queue bursts far
	// more than the kernel's receive buffer absorbs, and the burst overflows
	// it -- the inner TCP's own congestion control then collapses on the drops
	// and the connection settles to a trickle of probes.
	tunStackSendBuffer = 256 << 10
)

// tunStack is a PacketIO of a TUN device behind a gVisor stack: ReadPacket
// takes what the kernel sent, ends TCP of it here when the session carries
// streams, and gives back what is not ended here to go on as a packet;
// WritePacket puts on the device what the tunnel brought (packets of the paths
// that are not streams). The stack's own packets -- SYN-ACKs, data, resets --
// go to the device from pump.
type tunStack struct {
	dev      *tun.Device // the device, for woken's deadliner; nil in tests
	read     func([]byte) (int, error)
	write    func([]byte) error
	wake     func()
	closeDev func() error
	st       *stack.Stack
	ep       *channel.Endpoint
	v6       *tun.Refuser6 // non-nil: IPv6 is refused here, as in tunApp (Config.BlockIPv6)
	buf      []byte        // ReadPacket's
	flows    chan struct{} // one token for each connection ended here; more are refused
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	once     sync.Once
	outDone  chan struct{} // closed once pump has stopped

	open      func(addr string) (net.Conn, error) // Client.OpenStream, once bound
	available func() bool                         // Client.StreamsAvailable, once bound
	dns       netip.AddrPort                      // the resolver inside the tunnel DNS is hijacked to (Config.DNS); TCP DNS to any other resolver is steered there
	logf      func(string, ...any)

	pumpBytes  atomic.Uint64 // bytes the stack has put on the device (pump)
	pumpPkts   atomic.Uint64 // and how many packets that was
	injectPkts atomic.Uint64 // packets the kernel sent that were given to the stack
}

// tunStackDbg turns on the slow look at where the stack's packets go: what
// pump has put on the device, and what each flow's own TCP stands -- window,
// congestion window, retransmission timeout. TSUBASA_STREAM_DEBUG=1.
var tunStackDbg = os.Getenv("TSUBASA_STREAM_DEBUG") != ""

// newTunStack is the stack-backed application side for cfg. bind gives it the
// client whose streams it opens; before that, or with a client whose session
// carries no streams, everything goes on as a packet.
func newTunStack(dev *tun.Device, cfg Config) *tunStack {
	logf := cfg.logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	t := &tunStack{
		dev: dev, flows: make(chan struct{}, tunStackFlows), outDone: make(chan struct{}), logf: logf,
		read:     func(p []byte) (int, error) { return dev.Read(p) },
		write:    func(p []byte) error { _, err := dev.Write(p); return err },
		wake:     func() { _ = dev.SetReadDeadline(time.Now()) },
		closeDev: func() error { return dev.Close() },
	}
	t.dns = cfg.DNS
	if cfg.BlockIPv6 {
		t.v6 = &tun.Refuser6{}
	}
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	ep := channel.New(512, tunStackMTU, "")
	ep.LinkEPCapabilities = stack.CapabilityRXChecksumOffload // the kernel's packets have been checked; a joined one has none that is right
	if err := st.CreateNIC(tunStackNIC, ep); err != nil {
		t.fail("create NIC", err)
		return t
	}
	// Answer for whatever address the kernel came to: its own on the tunnel.
	if err := st.SetPromiscuousMode(tunStackNIC, true); err != nil {
		t.fail("promiscuous", err)
		return t
	}
	if err := st.SetSpoofing(tunStackNIC, true); err != nil {
		t.fail("spoofing", err)
		return t
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: tunStackNIC}})
	// As a Linux server's TCP does by default: SACK, a receive buffer that
	// grows, and that buffer's window scale. The congestion control is New
	// Reno rather than the Linux default CUBIC: this TCP bridges the stack and
	// the kernel over a lossless local leg, where CUBIC's window is cut to 0
	// when a burst overflows the kernel's small socket buffer and the round
	// trip truncates it -- and a window of 0 with nothing on its way sends
	// nothing, hears no acknowledgement to grow by, and stands for the life of
	// the connection while the application's bytes wait behind it. Reno's
	// window falls to 1 and no further, so one segment still goes, the
	// acknowledgement that returns grows it again, and the connection climbs
	// out of a collapse instead of settling to a trickle of probes.
	sack := tcpip.TCPSACKEnabled(true)
	cc := tcpip.CongestionControlOption("reno")
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: tunStackRecvBuffer, Max: tunStackRecvBuffer}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: tunStackSendBuffer, Max: tunStackSendBuffer}
	for _, o := range []tcpip.SettableTransportProtocolOption{&sack, &cc, &moderate, &rcv, &snd} {
		if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			t.fail("TCP option", err)
			return t
		}
	}
	fwd := tcp.NewForwarder(st, 0, tunStackFlows, t.onFlow)
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)
	t.st, t.ep = st, ep
	ctx, cancel := context.WithCancel(context.Background())
	t.ctx, t.cancel = ctx, cancel
	t.wg.Add(1)
	go t.pump()
	return t
}

// bind says which client's streams are opened here.
func (t *tunStack) bind(c *Client) {
	t.open = c.OpenStream
	t.available = c.StreamsAvailable
}

// fail marks the stack unusable, so everything goes on as a packet (the paths
// before streams). The client keeps working as it did without this file.
func (t *tunStack) fail(what string, err tcpip.Error) {
	t.cancel = func() {}
	t.st = nil
	if t.ep != nil {
		t.ep.Close()
		t.ep = nil
	}
	t.logf("tsubasa-tun: TCP stack %s: %s, carrying packets as before", what, err.String())
}

// ReadPacket takes what the kernel sent. TCP of it ends here when the session
// carries streams; the rest is given back to go on as a packet.
func (t *tunStack) ReadPacket() ([]byte, error) {
	if t.ep == nil { // the stack failed to make: all packets, as before
		return t.readDev()
	}
	if t.buf == nil {
		t.buf = make([]byte, maxDatagram)
	}
	for {
		n, err := t.read(t.buf)
		if err != nil {
			return nil, t.wokenErr(err)
		}
		if t.v6 != nil && n > 0 && t.buf[0]>>4 == 6 {
			if reply := t.v6.Refuse(t.buf[:n], time.Now()); reply != nil {
				_ = t.write(reply)
			}
			continue
		}
		if !linkTalk(t.buf[:n]) {
			if n > 0 && t.buf[0]>>4 == 4 && t.buf[9] == 6 && t.takesIt(t.buf[:n]) {
				t.inject(t.buf[:n])
				continue
			}
			return t.buf[:n], nil
		}
	}
}

// takesIt says whether this TCP packet ends here: the session in hand carries
// streams. Without that it goes on as a packet, and the server's kernel answers
// it as it always did.
func (t *tunStack) takesIt(pkt []byte) bool {
	if t.available == nil {
		return false
	}
	return t.available()
}

// inject gives a packet of the kernel's to the stack.
func (t *tunStack) inject(pkt []byte) {
	t.injectPkts.Add(1)
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
	t.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
	pkb.DecRef()
}

// WritePacket puts on the device what the tunnel brought. Streams' bytes do not
// come here -- they were given to the connections that ended here -- so what
// arrives is a packet of a path that is not streams, for the kernel as it was.
func (t *tunStack) WritePacket(pkt []byte) error { return t.write(pkt) }

// WakeRead ends the wait of a ReadPacket under way.
func (t *tunStack) WakeRead() { t.wake() }

// Close ends the stack and every connection ended here, and the device with it.
func (t *tunStack) Close() error {
	err := t.closeDev()
	t.once.Do(func() {
		if t.cancel != nil {
			t.cancel()
		}
		if t.ep != nil {
			t.ep.Close()
		}
		if t.st != nil {
			t.st.Close()
		}
		t.wg.Wait()
	})
	return err
}

// wokenErr is woken for this stack's device, or just err where there is none
// (the tests, which read from a channel).
func (t *tunStack) wokenErr(err error) error {
	if t.dev == nil {
		return err
	}
	return woken(t.dev, err)
}

// pump puts on the device what the stack sends: SYN-ACKs, data, resets, of the
// connections that ended here.
func (t *tunStack) pump() {
	defer t.wg.Done()
	defer close(t.outDone)
	var lastAt time.Time
	for {
		pkb := t.ep.ReadContext(t.ctx)
		if pkb == nil {
			return
		}
		buf := pkb.ToBuffer()
		flat := buf.Flatten()
		_ = t.write(flat)
		t.pumpBytes.Add(uint64(len(flat)))
		t.pumpPkts.Add(1)
		if tunStackDbg && time.Since(lastAt) >= 500*time.Millisecond {
			lastAt = time.Now()
			t.logf("tunstack pump: device so far %d B in %d packets", t.pumpBytes.Load(), t.pumpPkts.Load())
		}
		buf.Release()
		pkb.DecRef()
	}
}

// onFlow is the kernel's SYN: answered here, and carried to the destination
// over a stream the server opens there.
func (t *tunStack) onFlow(r *tcp.ForwarderRequest) {
	select {
	case t.flows <- struct{}{}:
	default:
		r.Complete(true) // as a host with its backlog full: reset
		return
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		<-t.flows
		r.Complete(true)
		return
	}
	// The destination the kernel was going to: the SYN's local address and port
	// (the stack answers as that destination), which is where the stream goes.
	rem := r.ID()
	target := fmt.Sprintf("%s:%d", rem.LocalAddress.String(), rem.LocalPort)
	// DNS to a resolver of its own goes to the one inside the tunnel instead,
	// where the server's forwarder answers it as the resolver asked (dns.go):
	// the application asked one resolver and is answered as that one, and the
	// query follows the server's own way out to resolution.
	if t.dns.IsValid() && rem.LocalPort == 53 && rem.LocalAddress.String() != t.dns.Addr().String() {
		target = fmt.Sprintf("%s:53", t.dns.Addr())
	}
	r.Complete(false)
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		defer func() { <-t.flows }()
		var str net.Conn
		if t.open != nil {
			var err error
			str, err = t.open(target)
			if err != nil {
				t.logf("tsubasa-tun: stream to %s failed: %s, the kernel's connection ends here", target, err)
				ep.Close() // the kernel's connection ends here: it hears the reset
				return
			}
		} else {
			ep.Close()
			return
		}
		stop := make(chan struct{})
		if tunStackDbg {
			go t.watchFlow(ep, target, stop)
		}
		// The stream's write failing ends the ferry's write end with it: the
		// stream is reset, and the kernel's connection hears that instead of
		// waiting on a send buffer that stands full.
		var far io.ReadWriteCloser = str
		if rs, ok := str.(*rstream.Stream); ok {
			far = resetOnWriteErr{str, rs}
		}
		ferry.Join(netstack.StackTCP(&wq, ep), far)
		close(stop)
	}()
}

// watchFlow tells, every half second while a flow lives, what its endpoint's
// TCP stands: state, congestion window, slow-start threshold, retransmission
// timeout and round trip, the congestion control's state, and the send buffer
// a writer fills. A flow whose window stops growing, or whose timeout keeps
// backing off, shows itself here.
func (t *tunStack) watchFlow(ep tcpip.Endpoint, target string, stop <-chan struct{}) {
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			var info tcpip.TCPInfoOption
			if err := ep.GetSockOpt(&info); err != nil {
				return
			}
			t.logf("tunstack flow %s: state=%v cwnd=%d ssthresh=%d rto=%v rtt=%v/%v cc=%v sndbuf=%d injected=%d",
				target, info.State, info.SndCwnd, info.SndSsthresh, info.RTO, info.RTT, info.RTTVar, info.CcState,
				ep.SocketOptions().GetSendBufferSize(), t.injectPkts.Load())
		}
	}
}

// readDev is the bare device read, for when the stack is not there.
func (t *tunStack) readDev() ([]byte, error) {
	if t.buf == nil {
		t.buf = make([]byte, maxDatagram)
	}
	for {
		n, err := t.read(t.buf)
		if err != nil {
			return nil, t.wokenErr(err)
		}
		if !linkTalk(t.buf[:n]) {
			return t.buf[:n], nil
		}
	}
}
