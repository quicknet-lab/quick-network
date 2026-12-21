// Package transport carries qnet's datagrams over QUIC:
// one UDP socket for listening and dialing, TLS 1.3 with self-signed
// certificates pinned to the configured peer keys, tunnel packets as QUIC
// datagrams, no streams.
package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// Key is a peer's ed25519 public key.
type Key [ed25519.PublicKeySize]byte

// Errors.
var (
	ErrUnknownPeer  = errors.New("transport: peer is not configured")
	ErrNotConnected = errors.New("transport: peer is not connected")
	errUnexpected   = errors.New("transport: handshake from an unexpected address")
)

// Handler receives transport events. Every callback must return promptly and
// must not send to the peer it is called for.
type Handler struct {
	// Datagram gets the payload of one datagram from a configured peer; it
	// owns payload. Calls for one peer may run concurrently when the peer
	// has two connections.
	Datagram func(peer Key, payload []byte)
	// Changed is called after a connection to the peer is established or
	// gone; Connected tells which state the peer is in now.
	Changed func(peer Key)
}

// Liveness timing, set explicitly rather than taken from quic-go's
// defaults.
const (
	KeepAlivePeriod = 5 * time.Second
	MaxIdleTimeout  = 15 * time.Second
)

// alpn is what a passive observer sees.
const alpn = "h3"

// ExpectFor is how long an address named in an introduction may start a
// handshake with a member that accepts only expected addresses.
const ExpectFor = 30 * time.Second

// Transport is a QUIC endpoint restricted to the configured peers.
type Transport struct {
	tr      *quic.Transport
	pc      net.PacketConn
	cert    tls.Certificate
	peers   map[Key]*peerSlot // fixed after New: read without locks
	handler Handler
	retry   retryLimiter

	mu        sync.Mutex
	listening bool                         // a listener runs
	filtered  bool                         // it admits only expected addresses
	expected  map[netip.AddrPort]time.Time // address -> until when
	expectFor time.Duration                // ExpectFor; tests shorten it
	now       func() time.Time             // tests set it

	ctx    context.Context // ends on Close
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type peerSlot struct {
	mu      sync.Mutex
	conns   []*conn                   // in the order they were established
	send    atomic.Pointer[quic.Conn] // the newest outbound, else the newest inbound
	punched atomic.Bool               // send came from a punch
	// QUIC packets sent and lost on the peer's closed connections; guarded
	// by mu.
	closedSent, closedLost uint64
}

type conn struct {
	qc       *quic.Conn
	outbound bool
	punched  bool // dialed to, or accepted from, an address named in an introduction
	// The highest PacketsLost read so far: quic-go lowers it when a packet
	// declared lost arrives after all. Guarded by the slot's mu.
	maxLost uint64
}

// packets returns the connection's QUIC packets sent and lost so far, both
// never lower than before. Call with the slot's mu held.
func (c *conn) packets() (sent, lost uint64) {
	st := c.qc.ConnectionStats()
	c.maxLost = max(c.maxLost, st.PacketsLost)
	return st.PacketsSent, c.maxLost
}

// remove drops c from the peer's connections and keeps its packet counts.
// Call with mu held.
func (s *peerSlot) remove(c *conn) bool {
	for i, o := range s.conns {
		if o == c {
			sent, lost := c.packets()
			s.closedSent += sent
			s.closedLost += lost
			s.conns = append(s.conns[:i], s.conns[i+1:]...)
			return true
		}
	}
	return false
}

// New builds a transport on pc for the member with key priv that admits only
// the given peers; the transport owns pc. name tells this endpoint apart from
// others that may use the same key and must stay the same across restarts
// (the daemon passes the interface name and address). Call Listen to accept
// connections (an open member); without it the transport only dials out.
func New(pc net.PacketConn, priv ed25519.PrivateKey, name string, peers []ed25519.PublicKey, h Handler) (*Transport, error) {
	cert, err := certificate(priv)
	if err != nil {
		return nil, err
	}
	t := &Transport{
		pc:        pc,
		cert:      cert,
		peers:     make(map[Key]*peerSlot, len(peers)),
		handler:   h,
		expectFor: ExpectFor,
		now:       time.Now,
	}
	for _, p := range peers {
		if len(p) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("transport: bad public key length %d", len(p))
		}
		t.peers[Key(p)] = &peerSlot{}
	}
	reset, err := resetKey(priv, name)
	if err != nil {
		return nil, err
	}
	t.tr = &quic.Transport{Conn: pc, StatelessResetKey: reset, VerifySourceAddress: t.retry.verify}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	return t, nil
}

// resetKey derives the stateless reset key from the node key and the
// endpoint's name, so it is the same after a restart: a member that crashed
// and came back answers its old connections' packets with a stateless reset,
// and the peer drops them at once instead of after the idle timeout. The name
// keeps two endpoints that share a key from sharing the reset key too: either
// could otherwise be made to send a valid reset for the other's connections
// (RFC 9000 §21.11).
func resetKey(priv ed25519.PrivateKey, name string) (*quic.StatelessResetKey, error) {
	b, err := hkdf.Key(sha256.New, priv.Seed(), nil, "qnet stateless reset key\x00"+name, 32)
	if err != nil {
		return nil, err
	}
	k := quic.StatelessResetKey(b)
	return &k, nil
}

func quicConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:       true,
		KeepAlivePeriod:       KeepAlivePeriod,
		MaxIdleTimeout:        MaxIdleTimeout,
		MaxIncomingStreams:    -1, // no streams: datagrams are qnet's only bytes
		MaxIncomingUniStreams: -1,
	}
}

// Listen starts accepting connections from configured peers at any address
// (an open member).
func (t *Transport) Listen() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.listen(false)
}

// Expect lets a handshake from addr in for the next ExpectFor and marks a
// connection with addr as punched. A member that does not listen yet starts
// listening, but only for expected addresses: any other is refused before
// TLS, so it never sees this member's certificate.
func (t *Transport) Expect(addr netip.AddrPort) error {
	addr = unmap(addr)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	for a, until := range t.expected {
		if !now.Before(until) {
			delete(t.expected, a)
		}
	}
	if t.expected == nil {
		t.expected = make(map[netip.AddrPort]time.Time)
	}
	t.expected[addr] = now.Add(t.expectFor)
	if t.listening {
		return nil
	}
	return t.listen(true)
}

// isExpected reports whether addr was named in the last ExpectFor.
func (t *Transport) isExpected(addr net.Addr) bool {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	until, ok := t.expected[unmap(ua.AddrPort())]
	return ok && t.now().Before(until)
}

func unmap(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// listen starts the listener; call with mu held.
func (t *Transport) listen(filtered bool) error {
	if t.listening {
		return errors.New("transport: already listening")
	}
	conf := quicConfig()
	if filtered {
		conf.GetConfigForClient = func(info *quic.ClientInfo) (*quic.Config, error) {
			if !t.isExpected(info.RemoteAddr) {
				return nil, errUnexpected
			}
			return quicConfig(), nil
		}
	}
	ln, err := t.tr.Listen(t.serverTLS(), conf)
	if err != nil {
		return err
	}
	t.listening, t.filtered = true, filtered
	t.wg.Go(func() {
		for {
			qc, err := ln.Accept(t.ctx)
			if err != nil {
				return
			}
			t.accept(qc)
		}
	})
	return nil
}

// accept checks an inbound connection's key a second time,
// independently of the handshake check, before reading from it.
func (t *Transport) accept(qc *quic.Conn) {
	key, ok := peerKey(qc)
	if !ok {
		qc.CloseWithError(0, "")
		return
	}
	if _, ok := t.peers[key]; !ok {
		qc.CloseWithError(0, "")
		return
	}
	t.add(key, qc, false, t.isExpected(qc.RemoteAddr()))
}

// peerKey returns the key of the certificate the peer presented, or false
// when the connection cannot carry qnet traffic.
func peerKey(qc *quic.Conn) (Key, bool) {
	st := qc.ConnectionState()
	if !st.SupportsDatagrams.Remote || len(st.TLS.PeerCertificates) != 1 {
		return Key{}, false
	}
	pub, ok := st.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return Key{}, false
	}
	return Key(pub), true
}

// add registers a connection and serves its datagrams until it closes. A peer
// keeps at most one connection per direction: a new one
// replaces the older one, which is closed.
func (t *Transport) add(key Key, qc *quic.Conn, outbound, punched bool) {
	slot := t.peers[key]
	c := &conn{qc: qc, outbound: outbound, punched: punched}
	var old *conn
	slot.mu.Lock()
	for _, o := range slot.conns {
		if o.outbound == outbound {
			old = o
			slot.remove(o)
			break
		}
	}
	slot.conns = append(slot.conns, c)
	slot.pick()
	slot.mu.Unlock()
	if old != nil {
		old.qc.CloseWithError(0, "")
	}
	t.changed(key)

	t.wg.Go(func() {
		for {
			b, err := qc.ReceiveDatagram(t.ctx)
			if err != nil {
				break
			}
			if t.handler.Datagram != nil {
				t.handler.Datagram(key, b)
			}
		}
		qc.CloseWithError(0, "")
		slot.mu.Lock()
		slot.remove(c)
		slot.pick()
		slot.mu.Unlock()
		t.changed(key)
	})
}

// pick sets the connection to send on. Call with mu held.
func (s *peerSlot) pick() {
	var in, out *conn
	for _, c := range s.conns {
		if c.outbound {
			out = c
		} else {
			in = c
		}
	}
	if out == nil {
		out = in
	}
	if out == nil {
		s.send.Store(nil)
		s.punched.Store(false)
		return
	}
	s.send.Store(out.qc)
	s.punched.Store(out.punched)
}

func (t *Transport) changed(key Key) {
	if t.handler.Changed != nil {
		t.handler.Changed(key)
	}
}

// Dial connects to a configured peer at addr. It dials even when the peer
// already has an inbound connection; the caller decides when to dial.
func (t *Transport) Dial(ctx context.Context, peer Key, addr netip.AddrPort) error {
	return t.dial(ctx, peer, addr, false)
}

// Punch dials a peer at an address named in an introduction; call Expect
// with addr first, so the peer's own dial to this member gets in too.
func (t *Transport) Punch(ctx context.Context, peer Key, addr netip.AddrPort) error {
	return t.dial(ctx, peer, addr, true)
}

func (t *Transport) dial(ctx context.Context, peer Key, addr netip.AddrPort, punched bool) error {
	if _, ok := t.peers[peer]; !ok {
		return ErrUnknownPeer
	}
	qc, err := t.tr.Dial(ctx, net.UDPAddrFromAddrPort(addr), t.clientTLS(peer), quicConfig())
	if err != nil {
		return err
	}
	// The handshake already checked the key; check it again like accept does.
	if key, ok := peerKey(qc); !ok || key != peer {
		qc.CloseWithError(0, "")
		return ErrUnknownPeer
	}
	t.add(peer, qc, true, punched)
	return nil
}

// Punched reports whether the connection in use to the peer came from a
// punch.
func (t *Transport) Punched(peer Key) bool {
	slot, ok := t.peers[peer]
	return ok && slot.send.Load() != nil && slot.punched.Load()
}

func (t *Transport) conn(peer Key) (*quic.Conn, error) {
	slot, ok := t.peers[peer]
	if !ok {
		return nil, ErrUnknownPeer
	}
	qc := slot.send.Load()
	if qc == nil {
		return nil, ErrNotConnected
	}
	return qc, nil
}

// Connected reports whether the peer has a live connection in either
// direction.
func (t *Transport) Connected(peer Key) bool {
	_, err := t.conn(peer)
	return err == nil
}

// RemoteAddr returns the peer's outer address on the connection in use, or "".
func (t *Transport) RemoteAddr(peer Key) string {
	qc, err := t.conn(peer)
	if err != nil {
		return ""
	}
	return qc.RemoteAddr().String()
}

// RemoteAddrPort returns the peer's outer address on the connection in use
// (IPv4 unmapped), or the zero value.
func (t *Transport) RemoteAddrPort(peer Key) netip.AddrPort {
	qc, err := t.conn(peer)
	if err != nil {
		return netip.AddrPort{}
	}
	ua, ok := qc.RemoteAddr().(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap := ua.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// RTT returns the smoothed round-trip time of the connection in use, or 0.
func (t *Transport) RTT(peer Key) time.Duration {
	qc, err := t.conn(peer)
	if err != nil {
		return 0
	}
	return qc.ConnectionStats().SmoothedRTT
}

// Stats describes a peer's QUIC connections.
type Stats struct {
	// Of the connection in use; zero when the peer is not connected.
	RTT, MinRTT, RTTDeviation time.Duration
	// QUIC packets sent and declared lost, over all of the peer's
	// connections since the start; neither ever goes down.
	PacketsSent, PacketsLost uint64
}

// Stats returns the peer's QUIC statistics.
func (t *Transport) Stats(peer Key) Stats {
	var st Stats
	slot, ok := t.peers[peer]
	if !ok {
		return st
	}
	if qc := slot.send.Load(); qc != nil {
		cs := qc.ConnectionStats()
		st.RTT, st.MinRTT, st.RTTDeviation = cs.SmoothedRTT, cs.MinRTT, cs.MeanDeviation
	}
	slot.mu.Lock()
	defer slot.mu.Unlock()
	st.PacketsSent, st.PacketsLost = slot.closedSent, slot.closedLost
	for _, c := range slot.conns {
		sent, lost := c.packets()
		st.PacketsSent += sent
		st.PacketsLost += lost
	}
	return st
}

// Send sends payload to the peer as one datagram. A payload larger than
// MaxDatagramSize gets a *quic.DatagramTooLargeError. Send blocks while
// QUIC's datagram queue is full.
func (t *Transport) Send(peer Key, payload []byte) error {
	qc, err := t.conn(peer)
	if err != nil {
		return err
	}
	return qc.SendDatagram(payload)
}

// probe is larger than any QUIC packet: SendDatagram refuses it before
// reading it and reports the current limit.
var probe = make([]byte, 1<<16)

// MaxDatagramSize returns the largest payload Send accepts now, or 0 when the
// peer is not connected.
func (t *Transport) MaxDatagramSize(peer Key) int {
	qc, err := t.conn(peer)
	if err != nil {
		return 0
	}
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(qc.SendDatagram(probe), &tooLarge) {
		return int(tooLarge.MaxDatagramPayloadSize)
	}
	return 0
}

// Close closes every connection, telling the peers, and the socket.
func (t *Transport) Close() error {
	t.cancel()
	for _, slot := range t.peers {
		slot.mu.Lock()
		for _, c := range slot.conns {
			c.qc.CloseWithError(0, "")
		}
		slot.mu.Unlock()
	}
	err := t.tr.Close()
	t.wg.Wait()
	if cerr := t.pc.Close(); err == nil && !errors.Is(cerr, net.ErrClosed) {
		err = cerr
	}
	return err
}
