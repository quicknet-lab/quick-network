package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/quicknet-lab/quick-network/internal/route"
	"github.com/quicknet-lab/quick-network/internal/transport"
	"github.com/quicknet-lab/quick-network/internal/wire"
)

// ipv4 builds a minimal IPv4 packet of total length n.
func ipv4(src, dst string, n int) []byte {
	p := make([]byte, n)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(n))
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	for i := 20; i < n; i++ {
		p[i] = byte(i)
	}
	return p
}

type fakeDev struct {
	in      chan []byte
	mu      sync.Mutex
	written [][]byte
}

func (f *fakeDev) Read(b []byte) (int, error) {
	p, ok := <-f.in
	if !ok {
		return 0, errors.New("closed")
	}
	return copy(b, p), nil
}

func (f *fakeDev) Write(b []byte) (int, error) {
	f.mu.Lock()
	f.written = append(f.written, append([]byte(nil), b...))
	f.mu.Unlock()
	return len(b), nil
}

func (f *fakeDev) got() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.written
}

type fakeSender struct {
	mu        sync.Mutex
	limit     int
	connected bool
	down      map[transport.Key]bool // these keys have no connection
	addrs     map[transport.Key]netip.AddrPort
	rtts      map[transport.Key]time.Duration
	sent      [][]byte
	to        []transport.Key // the peer of each datagram in sent
	block     chan struct{}   // when set, Send signals entered and waits for it
	entered   chan struct{}
	unblock   sync.Once
}

// hold makes Send wait until release; the test's cleanup releases it.
func (f *fakeSender) hold(t *testing.T) {
	f.block = make(chan struct{})
	f.entered = make(chan struct{}, 1<<12)
	t.Cleanup(f.release)
}

func (f *fakeSender) release() { f.unblock.Do(func() { close(f.block) }) }

func (f *fakeSender) Send(k transport.Key, b []byte) error {
	if f.block != nil {
		f.entered <- struct{}{}
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(b) > f.limit {
		return errors.New("too large")
	}
	f.sent = append(f.sent, append([]byte(nil), b...))
	f.to = append(f.to, k)
	return nil
}
func (f *fakeSender) MaxDatagramSize(transport.Key) int { return f.limit }
func (f *fakeSender) Connected(k transport.Key) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connected && !f.down[k]
}

func (f *fakeSender) RemoteAddrPort(k transport.Key) netip.AddrPort {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.connected || f.down[k] {
		return netip.AddrPort{}
	}
	return f.addrs[k]
}

func (f *fakeSender) RTT(k transport.Key) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rtts[k]
}

// setRTT sets the round-trip time of k's connection.
func (f *fakeSender) setRTT(k transport.Key, d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rtts == nil {
		f.rtts = map[transport.Key]time.Duration{}
	}
	f.rtts[k] = d
}

// setAddr sets the outer address of k's connection.
func (f *fakeSender) setAddr(k transport.Key, a string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.addrs == nil {
		f.addrs = map[transport.Key]netip.AddrPort{}
	}
	f.addrs[k] = netip.MustParseAddrPort(a)
}

// setDown marks keys as having no connection.
func (f *fakeSender) setDown(keys ...transport.Key) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = map[transport.Key]bool{}
	for _, k := range keys {
		f.down[k] = true
	}
}

// sentTo returns the datagrams sent to k.
func (f *fakeSender) sentTo(k transport.Key) [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]byte
	for i, to := range f.to {
		if to == k {
			out = append(out, f.sent[i])
		}
	}
	return out
}

func (f *fakeSender) datagrams() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sent
}

var (
	keyB = transport.Key{2}
	keyC = transport.Key{3}
)

// plane: self 10.77.0.1, peer 0 = B (10.77.0.2), peer 1 = C (10.77.0.16/28).
func plane(t *testing.T) (*dataPlane, *fakeDev, *fakeSender) {
	t.Helper()
	table, err := route.New([][]netip.Prefix{
		{netip.MustParsePrefix("10.77.0.2/32")},
		{netip.MustParsePrefix("10.77.0.16/28")},
	})
	if err != nil {
		t.Fatal(err)
	}
	dev := &fakeDev{in: make(chan []byte, 16)}
	tr := &fakeSender{limit: 1200, connected: true}
	d := newDataPlane(dev, tr, table, route.U32(netip.MustParseAddr("10.77.0.1")), 1420, []transport.Key{keyB, keyC})
	return d, dev, tr
}

func wait(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 500 {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

func run(t *testing.T, d *dataPlane, dev *fakeDev) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, p := range d.peers {
		wg.Go(func() { d.sendLoop(ctx, p) })
	}
	wg.Go(func() { d.readLoop() })
	t.Cleanup(func() {
		if f, ok := d.tr.(*fakeSender); ok && f.block != nil {
			f.release()
		}
		cancel()
		close(dev.in)
		wg.Wait()
	})
}

func packetsIn(t *testing.T, datagram []byte) [][]byte {
	t.Helper()
	typ, body, err := wire.Parse(datagram)
	if err != nil || typ != wire.TypeBatch {
		t.Fatalf("Parse = %v, %v", typ, err)
	}
	var out [][]byte
	wire.Packets(body, func(p []byte) { out = append(out, p) })
	return out
}

func TestOutbound(t *testing.T) {
	d, dev, tr := plane(t)
	// Hold the first Send so the next packets queue up and share a datagram.
	tr.hold(t)
	run(t, d, dev)

	dev.in <- ipv4("10.77.0.1", "10.77.0.2", 100)
	<-tr.entered
	for range 3 {
		dev.in <- ipv4("10.77.0.1", "10.77.0.2", 300)
	}
	wait(t, "queued", func() bool { return len(d.peers[0].queue) == 3 })
	tr.release()
	wait(t, "2 datagrams", func() bool { return len(tr.datagrams()) == 2 })
	if n := len(packetsIn(t, tr.datagrams()[0])); n != 1 {
		t.Fatalf("first datagram: %d packets", n)
	}
	if n := len(packetsIn(t, tr.datagrams()[1])); n != 3 {
		t.Fatalf("second datagram: %d packets, want the 3 queued ones batched", n)
	}
	wait(t, "tx counters", func() bool { return d.peers[0].c.TxPackets.Load() == 4 })
	if d.peers[0].c.TxBytes.Load() != 1000 {
		t.Fatalf("tx bytes %d", d.peers[0].c.TxBytes.Load())
	}
}

func TestOutboundDrops(t *testing.T) {
	d, dev, tr := plane(t)
	run(t, d, dev)
	dev.in <- ipv4("10.77.0.1", "10.77.0.99", 60)  // no route
	dev.in <- ipv4("10.77.0.1", "192.168.1.1", 60) // outside the network
	dev.in <- []byte{0x60, 0, 0, 0}                // IPv6
	dev.in <- []byte{0x45}                         // too short
	wait(t, "drops", func() bool {
		return d.global.Drops[DropNoRoute].Load() == 2 && d.global.Drops[DropNotIPv4].Load() == 2
	})
	tr.mu.Lock()
	tr.connected = false
	tr.mu.Unlock()
	dev.in <- ipv4("10.77.0.1", "10.77.0.2", 60)
	wait(t, "not connected", func() bool { return d.peers[0].c.Drops[DropNotConnected].Load() == 1 })
	if len(tr.datagrams()) != 0 {
		t.Fatal("something was sent")
	}
}

// A packet for the own address (macOS sends these into the utun) goes back
// to the device, not to a peer.
func TestOwnAddressLoopsBack(t *testing.T) {
	d, dev, tr := plane(t)
	run(t, d, dev)
	pkt := ipv4("10.77.0.1", "10.77.0.1", 60)
	dev.in <- pkt
	wait(t, "written back", func() bool { return len(dev.got()) == 1 })
	if !bytes.Equal(dev.got()[0], pkt) {
		t.Fatal("packet changed")
	}
	if len(tr.datagrams()) != 0 || d.global.Drops[DropNoRoute].Load() != 0 {
		t.Fatal("sent to a peer or dropped")
	}
}

func TestOutboundFragments(t *testing.T) {
	d, dev, tr := plane(t)
	tr.limit = 1000
	run(t, d, dev)
	big := ipv4("10.77.0.1", "10.77.0.20", 1400)
	dev.in <- big
	wait(t, "2 fragments", func() bool { return len(tr.datagrams()) == 2 })
	if d.peers[1].c.Fragmented.Load() != 1 {
		t.Fatal("fragmented counter")
	}
	// The receiving side puts it together and delivers it.
	r, rdev, _ := plane(t)
	r.self = route.U32(netip.MustParseAddr("10.77.0.20"))
	// On the receiver, the sender (self 10.77.0.1) must be a peer: reuse
	// peer index 0 with a table that owns 10.77.0.1.
	r.table, _ = route.New([][]netip.Prefix{{netip.MustParsePrefix("10.77.0.1/32")}, {netip.MustParsePrefix("10.77.0.16/28")}})
	for _, dg := range tr.datagrams() {
		r.receive(keyB, dg)
	}
	if got := rdev.got(); len(got) != 1 || string(got[0]) != string(big) {
		t.Fatalf("reassembled %d packets", len(got))
	}
}

func batchOf(t *testing.T, pkts ...[]byte) []byte {
	t.Helper()
	var b wire.Batch
	b.Reset(make([]byte, 0, 4096), 4096)
	for _, p := range pkts {
		if !b.Add(p) {
			t.Fatal("does not fit")
		}
	}
	return b.Bytes()
}

func TestInbound(t *testing.T) {
	d, dev, _ := plane(t)
	good := ipv4("10.77.0.2", "10.77.0.1", 84)
	d.receive(keyB, batchOf(t, good, ipv4("10.77.0.20", "10.77.0.1", 60), ipv4("10.77.0.2", "10.77.0.5", 60)))
	if got := dev.got(); len(got) != 1 || string(got[0]) != string(good) {
		t.Fatalf("delivered %d packets", len(got))
	}
	c := &d.peers[0].c
	if c.Drops[DropSpoofed].Load() != 1 || c.Drops[DropNotForUs].Load() != 1 || c.RxPackets.Load() != 1 || c.RxBytes.Load() != 84 {
		t.Fatalf("counters: spoofed %d not-for-us %d rx %d", c.Drops[DropSpoofed].Load(), c.Drops[DropNotForUs].Load(), c.RxPackets.Load())
	}

	// C may send from its whole /28, B may not.
	d.receive(keyC, batchOf(t, ipv4("10.77.0.31", "10.77.0.1", 40)))
	if len(dev.got()) != 2 {
		t.Fatal("C's packet from its prefix not delivered")
	}

	badLen := ipv4("10.77.0.2", "10.77.0.1", 60)
	binary.BigEndian.PutUint16(badLen[2:4], 61)
	badIHL := ipv4("10.77.0.2", "10.77.0.1", 60)
	badIHL[0] = 0x44
	d.receive(keyB, batchOf(t, badLen, badIHL, append([]byte{0x45}, make([]byte, 9)...), []byte{0x60, 1}))
	if c.Drops[DropBadPacket].Load() != 3 || c.Drops[DropNotIPv4].Load() != 1 {
		t.Fatalf("bad %d notipv4 %d", c.Drops[DropBadPacket].Load(), c.Drops[DropNotIPv4].Load())
	}

	for _, dg := range [][]byte{nil, {0x21, 0}, {0x1f}, {0x11, 0, 9, 1}} {
		d.receive(keyB, dg)
	}
	if c.Drops[DropMalformed].Load() != 4 {
		t.Fatalf("malformed %d", c.Drops[DropMalformed].Load())
	}
	d.receive(keyB, []byte{0x13, 1, 2, 3}) // PAD: discarded, not counted
	d.receive(keyB, []byte{0x12, 0, 0, 0, 1, 5, 2, 'x'})
	if c.Drops[DropFragment].Load() != 1 || c.Drops[DropMalformed].Load() != 4 {
		t.Fatal("fragment counter")
	}
	d.receive(transport.Key{7}, batchOf(t, good)) // not a configured key
	if len(dev.got()) != 2 {
		t.Fatal("datagram from an unknown key delivered")
	}
}

// relayPlane: self 10.77.0.1; peer 0 = R (10.77.0.2), a relay peer;
// peer 1 = B (10.77.0.3); peer 2 = C (10.77.0.16/28).
var keyR = transport.Key{4}

func relayPlane(t *testing.T, relayPeer, forwarding bool) (*dataPlane, *fakeDev, *fakeSender) {
	t.Helper()
	table, err := route.New([][]netip.Prefix{
		{netip.MustParsePrefix("10.77.0.2/32")},
		{netip.MustParsePrefix("10.77.0.3/32")},
		{netip.MustParsePrefix("10.77.0.16/28")},
	})
	if err != nil {
		t.Fatal(err)
	}
	dev := &fakeDev{in: make(chan []byte, 16)}
	tr := &fakeSender{limit: 1200, connected: true}
	d := newDataPlane(dev, tr, table, route.U32(netip.MustParseAddr("10.77.0.1")), 1420, []transport.Key{keyR, keyB, keyC})
	var relays []int
	if relayPeer {
		relays = []int{0}
	}
	d.setRelays(relays, forwarding, false)
	return d, dev, tr
}

func TestOutboundThroughRelay(t *testing.T) {
	d, dev, tr := relayPlane(t, true, false)
	tr.setDown(keyB)
	run(t, d, dev)

	// B has no connection: its packet goes to the relay peer R.
	pkt := ipv4("10.77.0.1", "10.77.0.3", 100)
	dev.in <- pkt
	wait(t, "sent to R", func() bool { return len(tr.sentTo(keyR)) == 1 })
	if got := packetsIn(t, tr.sentTo(keyR)[0]); len(got) != 1 || !bytes.Equal(got[0], pkt) {
		t.Fatal("relayed packet changed")
	}
	// Counted as B's traffic, and as traffic R carried for others.
	r, b := &d.peers[0].c, &d.peers[1].c
	wait(t, "counters", func() bool { return b.TxPackets.Load() == 1 })
	if b.TxBytes.Load() != 100 || r.TxPackets.Load() != 0 || r.RelayTxPackets.Load() != 1 || r.RelayTxBytes.Load() != 100 ||
		b.Drops[DropNotConnected].Load() != 0 {
		t.Fatalf("B tx %d/%d B, R tx %d, R relay tx %d/%d B", b.TxPackets.Load(), b.TxBytes.Load(), r.TxPackets.Load(),
			r.RelayTxPackets.Load(), r.RelayTxBytes.Load())
	}

	// A direct connection wins over the relay.
	tr.setDown()
	dev.in <- ipv4("10.77.0.1", "10.77.0.3", 100)
	wait(t, "sent to B", func() bool { return len(tr.sentTo(keyB)) == 1 })
	wait(t, "B tx", func() bool { return b.TxPackets.Load() == 2 })
	if len(tr.sentTo(keyR)) != 1 || r.RelayTxPackets.Load() != 1 {
		t.Fatal("went through the relay although B is connected")
	}

	// Neither B nor the relay: dropped as not-connected.
	tr.setDown(keyB, keyR)
	dev.in <- ipv4("10.77.0.1", "10.77.0.3", 100)
	wait(t, "not connected", func() bool { return d.peers[1].c.Drops[DropNotConnected].Load() == 1 })

	// The relay peer itself is never reached through itself.
	dev.in <- ipv4("10.77.0.1", "10.77.0.2", 100)
	wait(t, "R not connected", func() bool { return d.peers[0].c.Drops[DropNotConnected].Load() == 1 })
	if len(tr.sentTo(keyR)) != 1 {
		t.Fatal("sent to a relay that is down")
	}
}

func TestOutboundNoRelayPeer(t *testing.T) {
	d, dev, tr := relayPlane(t, false, false)
	tr.setDown(keyB)
	run(t, d, dev)
	dev.in <- ipv4("10.77.0.1", "10.77.0.3", 100)
	wait(t, "not connected", func() bool { return d.peers[1].c.Drops[DropNotConnected].Load() == 1 })
	if len(tr.datagrams()) != 0 {
		t.Fatal("sent without a relay peer")
	}
}

func TestInboundFromRelay(t *testing.T) {
	d, dev, _ := relayPlane(t, true, false)
	// From R: R's own packet, a relayed one from B and one from C's range are
	// delivered; a source outside every peer is spoofed; a relayed packet
	// for someone else is not for us.
	d.receive(keyR, batchOf(t,
		ipv4("10.77.0.2", "10.77.0.1", 60),
		ipv4("10.77.0.3", "10.77.0.1", 60),
		ipv4("10.77.0.20", "10.77.0.1", 60),
		ipv4("10.77.0.99", "10.77.0.1", 60),
		ipv4("10.77.0.3", "10.77.0.20", 60)))
	c := &d.peers[0].c
	if len(dev.got()) != 3 || c.Drops[DropSpoofed].Load() != 1 || c.Drops[DropNotForUs].Load() != 1 {
		t.Fatalf("delivered %d, spoofed %d, not-for-us %d", len(dev.got()), c.Drops[DropSpoofed].Load(), c.Drops[DropNotForUs].Load())
	}
	// R's own packet is R's; the relayed ones are B's and C's, and R
	// carried them for others.
	if c.RxPackets.Load() != 1 || c.RelayRxPackets.Load() != 2 || c.RelayRxBytes.Load() != 120 ||
		d.peers[1].c.RxPackets.Load() != 1 || d.peers[2].c.RxPackets.Load() != 1 || d.peers[2].c.RxBytes.Load() != 60 {
		t.Fatalf("R rx %d, R relay rx %d, B rx %d, C rx %d", c.RxPackets.Load(), c.RelayRxPackets.Load(),
			d.peers[1].c.RxPackets.Load(), d.peers[2].c.RxPackets.Load())
	}
	// From B (not a relay peer): another peer's source is spoofed.
	d.receive(keyB, batchOf(t, ipv4("10.77.0.20", "10.77.0.1", 60)))
	if len(dev.got()) != 3 || d.peers[1].c.Drops[DropSpoofed].Load() != 1 {
		t.Fatal("a non-relay peer passed another peer's source")
	}
}

func TestForwarding(t *testing.T) {
	// This member is a relay member (no relay peers of its own).
	d, dev, tr := relayPlane(t, false, true)
	run(t, d, dev)

	// B -> C is forwarded into C's queue, unchanged.
	pkt := ipv4("10.77.0.3", "10.77.0.20", 200)
	d.receive(keyB, batchOf(t, pkt))
	wait(t, "forwarded to C", func() bool { return len(tr.sentTo(keyC)) == 1 })
	if got := packetsIn(t, tr.sentTo(keyC)[0]); len(got) != 1 || !bytes.Equal(got[0], pkt) {
		t.Fatal("forwarded packet changed")
	}
	if d.global.Forwarded.Load() != 1 || len(dev.got()) != 0 {
		t.Fatalf("forwarded %d, delivered %d", d.global.Forwarded.Load(), len(dev.got()))
	}
	// Forwarded traffic is no one's own here: counted as relayed on both
	// connections.
	b, c := &d.peers[1].c, &d.peers[2].c
	wait(t, "C relay tx", func() bool { return c.RelayTxPackets.Load() == 1 })
	if b.RelayRxPackets.Load() != 1 || b.RelayRxBytes.Load() != 200 || c.RelayTxBytes.Load() != 200 ||
		b.RxPackets.Load() != 0 || c.TxPackets.Load() != 0 {
		t.Fatalf("B relay rx %d, C relay tx %d, B rx %d, C tx %d", b.RelayRxPackets.Load(), c.RelayTxPackets.Load(),
			b.RxPackets.Load(), c.TxPackets.Load())
	}

	// Not forwarded: a spoofed source, back to the sender, outside every
	// peer, outside the network.
	d.receive(keyB, batchOf(t,
		ipv4("10.77.0.20", "10.77.0.2", 60),
		ipv4("10.77.0.3", "10.77.0.3", 60),
		ipv4("10.77.0.3", "10.77.0.99", 60),
		ipv4("10.77.0.3", "8.8.8.8", 60)))
	if b.Drops[DropSpoofed].Load() != 1 || b.Drops[DropNotForUs].Load() != 3 || d.global.Forwarded.Load() != 1 {
		t.Fatalf("spoofed %d, not-for-us %d, forwarded %d", b.Drops[DropSpoofed].Load(), b.Drops[DropNotForUs].Load(), d.global.Forwarded.Load())
	}

	// The destination has no connection: dropped, never sent on through
	// another peer.
	tr.setDown(keyC)
	d.receive(keyB, batchOf(t, ipv4("10.77.0.3", "10.77.0.20", 60)))
	if d.peers[2].c.Drops[DropNotConnected].Load() != 1 || d.global.Forwarded.Load() != 1 {
		t.Fatal("forwarded to a peer without a connection")
	}

	// A packet for the relay member itself is delivered, and is B's own.
	d.receive(keyB, batchOf(t, ipv4("10.77.0.3", "10.77.0.1", 60)))
	if len(dev.got()) != 1 || b.RxPackets.Load() != 1 {
		t.Fatal("packet for the relay itself not delivered or not counted as B's")
	}
	if n := len(tr.datagrams()); n != 1 {
		t.Fatalf("%d datagrams sent, want 1", n)
	}
}

// intros returns the introductions among datagrams.
func intros(t *testing.T, ds [][]byte) []wire.Intro {
	t.Helper()
	var out []wire.Intro
	for _, d := range ds {
		typ, body, err := wire.Parse(d)
		if err != nil || typ != wire.TypeIntro {
			continue
		}
		in, err := wire.ParseIntro(body)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, in)
	}
	return out
}

func TestIntroductions(t *testing.T) {
	d, dev, tr := relayPlane(t, false, true)
	d.punch = true
	tr.setAddr(keyB, "198.51.100.7:40001")
	tr.setAddr(keyC, "203.0.113.5:51000")
	run(t, d, dev)

	// The first packet forwarded between B and C introduces them.
	d.receive(keyB, batchOf(t, ipv4("10.77.0.3", "10.77.0.20", 60)))
	wait(t, "introductions", func() bool {
		return len(intros(t, tr.sentTo(keyB))) == 1 && len(intros(t, tr.sentTo(keyC))) == 1
	})
	toB, toC := intros(t, tr.sentTo(keyB))[0], intros(t, tr.sentTo(keyC))[0]
	if toB.Key != keyC || toB.Addr.String() != "203.0.113.5:51000" || toC.Key != keyB || toC.Addr.String() != "198.51.100.7:40001" {
		t.Fatalf("to B %x %v, to C %x %v", toB.Key[:1], toB.Addr, toC.Key[:1], toC.Addr)
	}
	if d.global.Introductions.Load() != 1 {
		t.Fatalf("introductions %d", d.global.Introductions.Load())
	}

	// More packets, either way, within 20 s: no new introduction.
	d.receive(keyC, batchOf(t, ipv4("10.77.0.20", "10.77.0.3", 60)))
	d.receive(keyB, batchOf(t, ipv4("10.77.0.3", "10.77.0.20", 60)))
	wait(t, "forwarded", func() bool { return d.global.Forwarded.Load() == 3 })
	if d.global.Introductions.Load() != 1 {
		t.Fatal("introduced twice within 20 s")
	}

	// C's connection is gone and comes back over IPv6: B and C are seen over
	// different families and never introduced.
	d.peerDown(keyC)
	tr.setAddr(keyC, "[2001:db8::5]:51000")
	d.receive(keyB, batchOf(t, ipv4("10.77.0.3", "10.77.0.20", 60)))
	wait(t, "forwarded", func() bool { return d.global.Forwarded.Load() == 4 })
	// Back over IPv4: introduced at once.
	tr.setAddr(keyC, "203.0.113.5:51002")
	d.receive(keyB, batchOf(t, ipv4("10.77.0.3", "10.77.0.20", 60)))
	wait(t, "introduced again", func() bool { return len(intros(t, tr.sentTo(keyB))) == 2 })
	if d.global.Introductions.Load() != 2 || intros(t, tr.sentTo(keyB))[1].Addr.String() != "203.0.113.5:51002" {
		t.Fatal("second introduction wrong")
	}

	// A packet for the relay member itself introduces no one.
	d.receive(keyB, batchOf(t, ipv4("10.77.0.3", "10.77.0.1", 60)))
	if d.global.Introductions.Load() != 2 {
		t.Fatal("introduced on traffic that was not forwarded")
	}
}

func TestIntroductionsAligned(t *testing.T) {
	// B is 800 ms further from the relay than C: C's introduction waits
	// 400 ms, so both arrive at about the same time.
	d, dev, tr := relayPlane(t, false, true)
	d.punch = true
	tr.setAddr(keyB, "198.51.100.7:40001")
	tr.setAddr(keyC, "203.0.113.5:51000")
	tr.setRTT(keyB, time.Second)
	tr.setRTT(keyC, 200*time.Millisecond)
	run(t, d, dev)
	start := time.Now()
	d.receive(keyB, batchOf(t, ipv4("10.77.0.3", "10.77.0.20", 60)))
	wait(t, "introduction to B", func() bool { return len(intros(t, tr.sentTo(keyB))) == 1 })
	if len(intros(t, tr.sentTo(keyC))) != 0 {
		t.Fatal("introduction to the nearer member not held back")
	}
	wait(t, "introduction to C", func() bool { return len(intros(t, tr.sentTo(keyC))) == 1 })
	if el := time.Since(start); el < 400*time.Millisecond {
		t.Fatalf("introduction to C after %v, want at least 400ms", el)
	}
}

func TestReceiveIntroduction(t *testing.T) {
	// This member: R is a relay peer, B and C are not.
	d, _, _ := relayPlane(t, true, false)
	type got struct {
		k transport.Key
		a netip.AddrPort
	}
	var calls []got
	d.introduced = func(k transport.Key, a netip.AddrPort) { calls = append(calls, got{k, a}) }
	addr := netip.MustParseAddrPort("203.0.113.5:51000")
	intro := func(k transport.Key) []byte { return wire.AppendIntro(nil, wire.Intro{Key: k, Addr: addr}) }

	d.receive(keyR, intro(keyB))
	if len(calls) != 1 || calls[0] != (got{keyB, addr}) {
		t.Fatalf("calls %v", calls)
	}
	// Not from a relay peer, about an unknown key, about the relay itself.
	d.receive(keyB, intro(keyC))
	d.receive(keyR, intro(transport.Key{99}))
	d.receive(keyR, intro(keyR))
	// A bad address.
	d.receive(keyR, wire.AppendIntro(nil, wire.Intro{Key: keyB, Addr: netip.MustParseAddrPort("127.0.0.1:443")}))
	if len(calls) != 1 {
		t.Fatalf("%d calls, want 1", len(calls))
	}
	r, b := &d.peers[0].c, &d.peers[1].c
	if r.Drops[DropBadIntro].Load() != 2 || b.Drops[DropBadIntro].Load() != 1 || r.Drops[DropMalformed].Load() != 1 {
		t.Fatalf("bad-intro R %d B %d, malformed R %d", r.Drops[DropBadIntro].Load(), b.Drops[DropBadIntro].Load(), r.Drops[DropMalformed].Load())
	}
}

func TestNoIntroductionsWithoutPunch(t *testing.T) {
	d, dev, tr := relayPlane(t, false, true)
	tr.setAddr(keyB, "198.51.100.7:40001")
	tr.setAddr(keyC, "203.0.113.5:51000")
	run(t, d, dev)
	d.receive(keyB, batchOf(t, ipv4("10.77.0.3", "10.77.0.20", 60)))
	wait(t, "forwarded", func() bool { return len(tr.sentTo(keyC)) == 1 })
	if d.global.Introductions.Load() != 0 || len(intros(t, tr.datagrams())) != 0 {
		t.Fatal("introduced without Punch = true")
	}
}

func TestNoForwardingWithoutRelay(t *testing.T) {
	d, dev, tr := relayPlane(t, false, false)
	run(t, d, dev)
	d.receive(keyB, batchOf(t, ipv4("10.77.0.3", "10.77.0.20", 60)))
	if d.peers[1].c.Drops[DropNotForUs].Load() != 1 || d.global.Forwarded.Load() != 0 {
		t.Fatal("forwarded without Relay = true")
	}
	time.Sleep(20 * time.Millisecond)
	if len(tr.datagrams()) != 0 {
		t.Fatal("something was sent")
	}
}

func TestQueueBounded(t *testing.T) {
	d, dev, tr := plane(t)
	tr.hold(t) // the sender never gets through
	run(t, d, dev)
	// The sender takes one batch (about 28 small packets) before it blocks;
	// the queue then holds queueLen and the rest is dropped.
	for range queueLen + 200 {
		dev.in <- ipv4("10.77.0.1", "10.77.0.2", 40)
	}
	wait(t, "queue full drops", func() bool { return d.peers[0].c.Drops[DropQueueFull].Load() >= 100 })
	if len(d.peers[0].queue) != queueLen {
		t.Fatalf("queue %d", len(d.peers[0].queue))
	}
}

// countingSender counts datagrams without keeping them, so it allocates
// nothing itself.
type countingSender struct{ sent chan struct{} }

func (c *countingSender) Send(transport.Key, []byte) error {
	c.sent <- struct{}{}
	return nil
}
func (c *countingSender) MaxDatagramSize(transport.Key) int { return 1200 }
func (c *countingSender) Connected(transport.Key) bool      { return true }
func (c *countingSender) RemoteAddrPort(transport.Key) netip.AddrPort {
	return netip.AddrPort{}
}
func (c *countingSender) RTT(transport.Key) time.Duration { return 0 }

func TestOutboundAllocations(t *testing.T) {
	// A packet from TUN to the transport reuses pooled buffers: no
	// allocation per packet.
	table, err := route.New([][]netip.Prefix{{netip.MustParsePrefix("10.77.0.2/32")}})
	if err != nil {
		t.Fatal(err)
	}
	dev := &fakeDev{in: make(chan []byte)}
	tr := &countingSender{sent: make(chan struct{})}
	d := newDataPlane(dev, tr, table, route.U32(netip.MustParseAddr("10.77.0.1")), 1420, []transport.Key{keyB})
	run(t, d, dev)
	pkt := ipv4("10.77.0.1", "10.77.0.2", 100)
	send := func() {
		dev.in <- pkt
		<-tr.sent
	}
	for range 100 {
		send() // fill the pool
	}
	if n := testing.AllocsPerRun(1000, send); n >= 0.1 {
		t.Fatalf("%.2f allocations per packet", n)
	}
}
