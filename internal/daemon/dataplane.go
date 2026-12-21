package daemon

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quicknet-lab/quick-network/internal/route"
	"github.com/quicknet-lab/quick-network/internal/transport"
	"github.com/quicknet-lab/quick-network/internal/wire"
)

// Reason is why a packet or datagram was dropped.
type Reason uint8

const (
	DropNoRoute      Reason = iota // outbound: destination in no peer's AllowedIPs
	DropNotIPv4                    // not an IPv4 packet (qnet carries IPv4 only)
	DropNotConnected               // outbound: the peer has no live connection
	DropQueueFull                  // outbound: the peer's queue is full
	DropCongestion                 // outbound: CoDel dropped a packet that waited too long
	DropTooLarge                   // outbound: does not fit MaxFragments datagrams
	DropSendError                  // outbound: the transport refused the datagram
	DropMalformed                  // inbound: bad datagram (version, type, batch)
	DropFragment                   // inbound: bad, duplicate or incomplete fragments
	DropBadPacket                  // inbound: malformed IPv4 header
	DropSpoofed                    // inbound: source outside the peer's AllowedIPs
	DropNotForUs                   // inbound: destination is not this member and not forwarded
	DropBadIntro                   // inbound: an introduction not from a relay peer, or about no configured peer
	numReasons
)

var reasonNames = [numReasons]string{
	"no-route", "not-ipv4", "not-connected", "queue-full", "congestion", "too-large", "send-error",
	"malformed", "fragment", "bad-packet", "spoofed-source", "not-for-us", "bad-intro",
}

func (r Reason) String() string { return reasonNames[r] }

// Counters are per peer, plus one set for drops that belong to no peer.
type Counters struct {
	RxBytes, RxPackets atomic.Uint64
	TxBytes, TxPackets atomic.Uint64
	Fragmented         atomic.Uint64 // outbound packets sent as fragments
	ECNMarked          atomic.Uint64 // outbound packets CoDel marked Congestion Experienced
	// Traffic this peer's connection carried for other peers: on a member,
	// what went through it as a relay peer; on a relay member, what it
	// forwarded from or to this peer. Rx/Tx above count only the traffic
	// with the peer itself, direct or through a relay.
	RelayRxBytes, RelayRxPackets atomic.Uint64
	RelayTxBytes, RelayTxPackets atomic.Uint64
	Forwarded                    atomic.Uint64 // interface only: packets a relay member passed between peers
	Introductions                atomic.Uint64 // interface only: pairs a relay member introduced to each other
	Drops                        [numReasons]atomic.Uint64
}

// queueLen is the per-peer send queue (bounded memory).
const queueLen = 1024

// ctrlLen bounds the control datagrams waiting for one peer; more are
// dropped (an introduction is repeated later anyway).
const ctrlLen = 16

// device is the TUN interface.
type device interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
}

// sender is the part of the transport the data plane uses.
type sender interface {
	Send(peer transport.Key, payload []byte) error
	MaxDatagramSize(peer transport.Key) int
	Connected(peer transport.Key) bool
	RemoteAddrPort(peer transport.Key) netip.AddrPort
	RTT(peer transport.Key) time.Duration
}

type dataPlane struct {
	dev    device
	tr     sender
	table  *route.Table
	self   uint32
	mtu    int
	peers  []*peerPlane
	byKey  map[transport.Key]*peerPlane
	global Counters
	bufs   sync.Pool

	// Set before the loops start, read-only afterwards.
	forwarding bool         // this member is a relay member
	punch      bool         // and introduces the peers it forwards between
	relays     []*peerPlane // relay peers, in config order
	// introduced is called for a valid introduction from a relay peer:
	// peer reached that relay from addr. It must not block.
	introduced func(peer transport.Key, addr netip.AddrPort)

	intro introducer
}

type peerPlane struct {
	idx    int
	key    transport.Key
	relay  bool        // a relay peer: reaches peers that have no connection
	queue  chan item   // pooled buffers, each holding one packet
	ctrl   chan []byte // control datagrams (introductions), sent apart from the queue
	aqm    codel       // used by the peer's sender goroutine only
	c      Counters
	fragID atomic.Uint32

	mu    sync.Mutex // the transport may deliver from two connections at once
	reasm wire.Reassembler
}

func newDataPlane(dev device, tr sender, table *route.Table, self uint32, mtu int, keys []transport.Key) *dataPlane {
	d := &dataPlane{dev: dev, tr: tr, table: table, self: self, mtu: mtu, byKey: make(map[transport.Key]*peerPlane, len(keys))}
	d.bufs.New = func() any { b := make([]byte, mtu); return &b }
	for i, k := range keys {
		p := &peerPlane{idx: i, key: k, queue: make(chan item, queueLen), ctrl: make(chan []byte, ctrlLen)}
		p.fragID.Store(rand.Uint32())
		d.peers = append(d.peers, p)
		d.byKey[k] = p
	}
	return d
}

// setRelays marks the relay peers (by index), whether this member forwards
// and whether it introduces the peers it forwards between; call it before
// the loops start.
func (d *dataPlane) setRelays(relayPeers []int, forwarding, punch bool) {
	d.forwarding = forwarding
	d.punch = forwarding && punch
	for _, i := range relayPeers {
		d.peers[i].relay = true
		d.relays = append(d.relays, d.peers[i])
	}
}

// relayFor returns the first connected relay peer to reach p through, or nil.
func (d *dataPlane) relayFor(p *peerPlane) *peerPlane {
	for _, r := range d.relays {
		if r != p && d.tr.Connected(r.key) {
			return r
		}
	}
	return nil
}

// enqueue puts a packet for end into q's send queue (end is nil for a
// forwarded packet); a full queue counts the drop on drops.
func (d *dataPlane) enqueue(q, end, drops *peerPlane, b *[]byte) bool {
	select {
	case q.queue <- item{b: b, t: monotime(), end: end}:
		return true
	default:
		drops.c.Drops[DropQueueFull].Add(1)
		d.putBuf(b)
		return false
	}
}

// sent counts a packet of n bytes for end that left through q's connection.
func (q *peerPlane) sent(end *peerPlane, n int) {
	if end == q {
		q.c.TxPackets.Add(1)
		q.c.TxBytes.Add(uint64(n))
		return
	}
	q.c.RelayTxPackets.Add(1)
	q.c.RelayTxBytes.Add(uint64(n))
	if end != nil {
		end.c.TxPackets.Add(1)
		end.c.TxBytes.Add(uint64(n))
	}
}

// received counts a packet of n bytes from end that arrived through q's
// connection (end is nil for a packet a relay member forwards).
func (q *peerPlane) received(end *peerPlane, n int) {
	if end == q {
		q.c.RxPackets.Add(1)
		q.c.RxBytes.Add(uint64(n))
		return
	}
	q.c.RelayRxPackets.Add(1)
	q.c.RelayRxBytes.Add(uint64(n))
	if end != nil {
		end.c.RxPackets.Add(1)
		end.c.RxBytes.Add(uint64(n))
	}
}

func (d *dataPlane) getBuf() *[]byte  { return d.bufs.Get().(*[]byte) }
func (d *dataPlane) putBuf(b *[]byte) { *b = (*b)[:cap(*b)]; d.bufs.Put(b) }

// readLoop reads packets from TUN and queues each for its peer until the
// device fails or is closed.
func (d *dataPlane) readLoop() error {
	for {
		b := d.getBuf()
		n, err := d.dev.Read(*b)
		if err != nil {
			return err
		}
		pkt := (*b)[:n]
		if n < 20 || pkt[0]>>4 != 4 {
			d.global.Drops[DropNotIPv4].Add(1)
			d.putBuf(b)
			continue
		}
		dst := binary.BigEndian.Uint32(pkt[16:20])
		if dst == d.self {
			// macOS sends packets for the own address into the utun instead
			// of looping them back; hand them back to the kernel. Linux never
			// does this.
			d.dev.Write(pkt)
			d.putBuf(b)
			continue
		}
		idx, ok := d.table.Lookup(dst)
		if !ok {
			d.global.Drops[DropNoRoute].Add(1)
			d.putBuf(b)
			continue
		}
		p := d.peers[idx]
		*b = pkt
		if d.tr.Connected(p.key) {
			d.enqueue(p, p, p, b)
			continue
		}
		// No direct connection: through a relay peer, if one is up.
		r := d.relayFor(p)
		if r == nil {
			p.c.Drops[DropNotConnected].Add(1)
			d.putBuf(b)
			continue
		}
		d.enqueue(r, p, p, b)
	}
}

// sendLoop batches the peer's queue into datagrams: it takes what is queued,
// packs as much as fits, and sends as soon as the queue is empty.
// Every packet taken passes CoDel first.
func (d *dataPlane) sendLoop(ctx context.Context, p *peerPlane) {
	buf := make([]byte, 0, 1<<16)
	var b wire.Batch
	// The packets in the batch, counted once it is sent.
	type packet struct {
		end *peerPlane
		n   int
	}
	var inBatch []packet
	limit := 0

	flush := func() {
		if b.Count() == 0 {
			return
		}
		if err := d.tr.Send(p.key, b.Bytes()); err != nil {
			p.c.Drops[DropSendError].Add(uint64(len(inBatch)))
		} else {
			for _, s := range inBatch {
				p.sent(s.end, s.n)
			}
		}
		b.Reset(buf, limit)
		inBatch = inBatch[:0]
	}
	add := func(pkt []byte, end *peerPlane) {
		if !wire.FitsBatch(len(pkt), limit) {
			flush()
			d.sendFragments(p, end, pkt, limit)
			return
		}
		if !b.Add(pkt) {
			flush()
			b.Add(pkt)
		}
		inBatch = append(inBatch, packet{end, len(pkt)})
	}

	next := func() (item, bool) {
		select {
		case it := <-p.queue:
			return it, len(p.queue) == 0
		default:
			return item{}, true
		}
	}
	drop := func(b *[]byte) {
		p.c.Drops[DropCongestion].Add(1)
		d.putBuf(b)
	}

	for {
		var it item
		select {
		case it = <-p.queue:
		case c := <-p.ctrl:
			if d.tr.Send(p.key, c) != nil {
				p.c.Drops[DropSendError].Add(1)
			}
			continue
		case <-ctx.Done():
			return
		}
		limit = d.tr.MaxDatagramSize(p.key)
		if limit <= wire.FragmentHeaderLen {
			p.c.Drops[DropNotConnected].Add(1)
			d.putBuf(it.b)
			continue
		}
		b.Reset(buf, limit)
		it = p.aqm.dequeue(it, len(p.queue) == 0, monotime(), next, p.markCE, drop)
		for it.b != nil {
			add(*it.b, it.end)
			d.putBuf(it.b)
			var last bool
			if it, last = next(); it.b != nil {
				it = p.aqm.dequeue(it, last, monotime(), next, p.markCE, drop)
			}
		}
		flush()
	}
}

// markCE is CoDel's mark for the peer's queue. ECNMarked counts only the
// packets qnet marks, not ones that arrive already carrying CE.
func (p *peerPlane) markCE(b *[]byte) bool {
	wasCE := len(*b) >= 2 && (*b)[1]&0x03 == 0x03
	if !setCE(*b) {
		return false
	}
	if !wasCE {
		p.c.ECNMarked.Add(1)
	}
	return true
}

func (d *dataPlane) sendFragments(p, end *peerPlane, pkt []byte, limit int) {
	frags, err := wire.Fragments(p.fragID.Add(1), pkt, limit)
	if err != nil {
		p.c.Drops[DropTooLarge].Add(1)
		return
	}
	for _, f := range frags {
		if err := d.tr.Send(p.key, f); err != nil {
			p.c.Drops[DropSendError].Add(1)
			return
		}
	}
	p.c.Fragmented.Add(1)
	p.sent(end, len(pkt))
}

// receive handles one datagram from a configured peer (the transport's
// Datagram handler).
func (d *dataPlane) receive(k transport.Key, payload []byte) {
	p := d.byKey[k]
	if p == nil {
		return
	}
	typ, body, err := wire.Parse(payload)
	if err != nil {
		p.c.Drops[DropMalformed].Add(1)
		return
	}
	switch typ {
	case wire.TypeBatch:
		if err := wire.Packets(body, func(pkt []byte) { d.deliver(p, pkt) }); err != nil {
			p.c.Drops[DropMalformed].Add(1)
		}
	case wire.TypeFragment:
		p.mu.Lock()
		before := p.reasm.Dropped
		pkt, err := p.reasm.Add(body, time.Now())
		lost := p.reasm.Dropped - before
		p.mu.Unlock()
		if err != nil {
			lost++
		}
		p.c.Drops[DropFragment].Add(lost)
		if pkt != nil {
			d.deliver(p, pkt)
		}
	case wire.TypePad:
	case wire.TypeIntro:
		d.introduction(p, body)
	}
}

// introduction checks an introduction p sent: only a relay peer introduces,
// and only another configured peer (never this member, never p itself).
func (d *dataPlane) introduction(p *peerPlane, body []byte) {
	in, err := wire.ParseIntro(body)
	if err != nil {
		p.c.Drops[DropMalformed].Add(1)
		return
	}
	q := d.byKey[transport.Key(in.Key)]
	if !p.relay || q == nil || q == p {
		p.c.Drops[DropBadIntro].Add(1)
		return
	}
	if d.introduced != nil {
		d.introduced(q.key, in.Addr)
	}
}

// deliver checks one inbound IPv4 packet and writes it to TUN.
func (d *dataPlane) deliver(p *peerPlane, pkt []byte) {
	if len(pkt) >= 1 && pkt[0]>>4 != 4 {
		p.c.Drops[DropNotIPv4].Add(1)
		return
	}
	if len(pkt) < 20 {
		p.c.Drops[DropBadPacket].Add(1)
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || ihl > len(pkt) || int(binary.BigEndian.Uint16(pkt[2:4])) != len(pkt) {
		p.c.Drops[DropBadPacket].Add(1)
		return
	}
	src := binary.BigEndian.Uint32(pkt[12:16])
	dst := binary.BigEndian.Uint32(pkt[16:20])
	v, to := d.table.Inbound(p.idx, src, dst, d.self, route.Relay{FromRelayPeer: p.relay, Forwarding: d.forwarding})
	switch v {
	case route.SpoofedSource:
		p.c.Drops[DropSpoofed].Add(1)
		return
	case route.NotForUs:
		p.c.Drops[DropNotForUs].Add(1)
		return
	case route.Forward:
		d.forward(p, d.peers[to], pkt)
		return
	}
	if _, err := d.dev.Write(pkt); err != nil {
		return // the device is closing
	}
	end := p
	if p.relay {
		// From a relay peer: the source may be another peer's.
		if i, ok := d.table.Lookup(src); ok {
			end = d.peers[i]
		}
	}
	p.received(end, len(pkt))
}

// forward passes a packet from peer p to peer q on a relay member: only
// over a direct connection, never through another relay.
func (d *dataPlane) forward(p, q *peerPlane, pkt []byte) {
	p.received(nil, len(pkt))
	if !d.tr.Connected(q.key) {
		q.c.Drops[DropNotConnected].Add(1)
		return
	}
	b := d.getBuf()
	if cap(*b) < len(pkt) {
		// From a peer with a larger MTU than this member's; rare.
		nb := make([]byte, len(pkt))
		b = &nb
	}
	*b = append((*b)[:0], pkt...)
	if d.enqueue(q, nil, q, b) {
		d.global.Forwarded.Add(1)
	}
	if d.punch {
		d.introduce(p, q)
	}
}

// introduce tells p and q each other's outer address, as this member
// observes it, when the pair is due for an introduction. The introduction to
// the nearer member is held back so that both dial at about the same time.
func (d *dataPlane) introduce(p, q *peerPlane) {
	pa, qa := d.tr.RemoteAddrPort(p.key), d.tr.RemoteAddrPort(q.key)
	if !d.intro.due(p.idx, q.idx, pa, qa, monotime()) {
		return
	}
	d.global.Introductions.Add(1)
	pd, qd := introDelays(d.tr.RTT(p.key), d.tr.RTT(q.key))
	d.sendCtrlAfter(p, wire.AppendIntro(nil, wire.Intro{Key: q.key, Addr: qa}), pd)
	d.sendCtrlAfter(q, wire.AppendIntro(nil, wire.Intro{Key: p.key, Addr: pa}), qd)
}

// sendCtrlAfter hands a control datagram to p's sender goroutine after
// delay.
func (d *dataPlane) sendCtrlAfter(p *peerPlane, b []byte, delay time.Duration) {
	if delay <= 0 {
		d.sendCtrl(p, b)
		return
	}
	time.AfterFunc(delay, func() { d.sendCtrl(p, b) })
}

// sendCtrl hands a control datagram to p's sender goroutine; the receive
// path that calls it must not send itself.
func (d *dataPlane) sendCtrl(p *peerPlane, b []byte) {
	select {
	case p.ctrl <- b:
	default:
		p.c.Drops[DropQueueFull].Add(1)
	}
}

// peerDown forgets the introductions of a peer whose connection is gone.
func (d *dataPlane) peerDown(k transport.Key) {
	if p := d.byKey[k]; p != nil && d.punch {
		d.intro.drop(p.idx)
	}
}
