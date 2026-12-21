// Package peer keeps every configured peer connected: it decides
// who dials, retries with backoff, tries endpoints in order and re-resolves
// hostnames. QUIC's keepalive and idle timeout notice a dead connection.
package peer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quicknet-lab/quick-network/internal/config"
	"github.com/quicknet-lab/quick-network/internal/keys"
	"github.com/quicknet-lab/quick-network/internal/transport"
)

// Transport is what the manager needs from internal/transport.
type Transport interface {
	Dial(ctx context.Context, peer transport.Key, addr netip.AddrPort) error
	// Expect lets the peer's own punch dial from addr in; Punch dials addr.
	Expect(addr netip.AddrPort) error
	Punch(ctx context.Context, peer transport.Key, addr netip.AddrPort) error
	Connected(peer transport.Key) bool
	Punched(peer transport.Key) bool
	RemoteAddr(peer transport.Key) string
}

// Resolver looks up hostnames; *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Timing holds the peer manager's intervals; tests shorten them.
type Timing struct {
	WaitBeforeDial time.Duration // the higher key waits this long for the other side
	BackoffMin     time.Duration
	BackoffMax     time.Duration
	DialTimeout    time.Duration // per address, and for one DNS lookup
	PunchTimeout   time.Duration // one dial to an introduced address
}

// DefaultTiming returns the intervals used in production.
func DefaultTiming() Timing {
	return Timing{
		WaitBeforeDial: 10 * time.Second,
		BackoffMin:     time.Second,
		BackoffMax:     30 * time.Second,
		DialTimeout:    10 * time.Second,
		PunchTimeout:   5 * time.Second,
	}
}

// Role says whether this member dials a peer.
type Role uint8

const (
	// Wait: never dial; the peer dials in (it has no Endpoint in our config).
	Wait Role = iota
	// DialNow: dial as soon as there is no connection.
	DialNow
	// DialLater: give the peer WaitBeforeDial to dial in first.
	DialLater
)

func (r Role) String() string {
	return [...]string{"wait", "dial", "dial-later"}[r]
}

// Policy decides the role towards one peer. Both sides can dial when the peer
// has an Endpoint and this member listens; then the lower public key (raw
// bytes, big-endian) dials at once and the other waits. A closed member
// always dials.
func Policy(own, peer transport.Key, peerHasEndpoint, selfListens bool) Role {
	switch {
	case !peerHasEndpoint:
		return Wait
	case !selfListens:
		return DialNow
	case bytes.Compare(own[:], peer[:]) < 0:
		return DialNow
	}
	return DialLater
}

// Backoff is the dial backoff: Min after the first failure,
// doubling up to Max.
type Backoff struct {
	Min, Max time.Duration
	next     time.Duration
}

// Next returns the delay before the next attempt.
func (b *Backoff) Next() time.Duration {
	if b.next == 0 {
		b.next = b.Min
	}
	d := b.next
	b.next = min(2*b.next, b.Max)
	return d
}

// Reset starts over after a successful connection.
func (b *Backoff) Reset() { b.next = 0 }

// State of a peer, for `qnet show`.
type State uint8

const (
	StateDown State = iota
	StateConnecting
	StateUp
)

func (s State) String() string {
	return [...]string{"down", "connecting", "up"}[s]
}

// Status is a snapshot of one peer.
type Status struct {
	State State
	Since time.Time // when State last changed
	// Punch dials made on introductions, and how many of them ended with a
	// direct connection (in either direction).
	PunchAttempts, PunchSuccesses uint64
	Connects                      uint64 // times the peer came up
}

// Config is one peer to manage.
type Config struct {
	Key      transport.Key
	Name     string
	Endpoint *config.Endpoint
	Role     Role
}

func (c Config) label() string {
	if c.Name != "" {
		return c.Name
	}
	return keys.EncodePublic(ed25519.PublicKey(c.Key[:]))[:8]
}

type peer struct {
	Config
	changed chan struct{} // a connection came or went

	mu       sync.Mutex
	status   Status
	lastGood netip.AddrPort // dialed successfully

	punching atomic.Bool   // a punch dial is in flight
	punchWon chan struct{} // a punched connection came up while punching
}

func (p *peer) signal() {
	select {
	case p.changed <- struct{}{}:
	default:
	}
}

func (p *peer) set(f func(*Status)) {
	p.mu.Lock()
	old := p.status.State
	f(&p.status)
	if p.status.State != old {
		p.status.Since = time.Now()
	}
	p.mu.Unlock()
}

// Manager runs one goroutine per peer.
type Manager struct {
	tr     Transport
	res    Resolver
	timing Timing
	log    *slog.Logger
	peers  map[transport.Key]*peer
	order  []*peer

	mu      sync.Mutex
	ctx     context.Context // Run's; nil before Run
	done    bool            // Run is returning: no new punches
	punches sync.WaitGroup
}

// New builds a manager. Call Changed from the transport's handler.
func New(tr Transport, res Resolver, timing Timing, log *slog.Logger, peers []Config) *Manager {
	m := &Manager{tr: tr, res: res, timing: timing, log: log, peers: make(map[transport.Key]*peer, len(peers))}
	for _, c := range peers {
		p := &peer{Config: c, changed: make(chan struct{}, 1), punchWon: make(chan struct{}, 1)}
		p.status.Since = time.Now()
		m.peers[c.Key] = p
		m.order = append(m.order, p)
	}
	return m
}

// Changed records that a connection to the peer came or went. It never
// blocks.
func (m *Manager) Changed(k transport.Key) {
	p := m.peers[k]
	if p == nil {
		return
	}
	p.signal()
	if p.punching.Load() && m.tr.Punched(k) {
		select {
		case p.punchWon <- struct{}{}:
		default:
		}
	}
}

// Status returns a snapshot of a peer.
func (m *Manager) Status(k transport.Key) (Status, bool) {
	p := m.peers[k]
	if p == nil {
		return Status{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.status, true
}

// Run manages every peer until ctx is done.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, p := range m.order {
		wg.Go(func() { m.run(ctx, p) })
	}
	wg.Wait()
	m.mu.Lock()
	m.done = true
	m.mu.Unlock()
	m.punches.Wait()
}

// Introduce acts on an introduction from a relay peer: the peer with key k
// reached the relay from addr. When the peer has no direct connection and no
// punch is in flight, it lets the peer's own dial from addr in and dials addr
// once. A punched address is never remembered as one to dial again: the
// mapping on the peer's side does not outlive the connection. It never
// blocks.
func (m *Manager) Introduce(k transport.Key, addr netip.AddrPort) {
	p := m.peers[k]
	if p == nil || m.tr.Connected(k) || !p.punching.CompareAndSwap(false, true) {
		return
	}
	m.mu.Lock()
	ctx := m.ctx
	if ctx == nil || m.done {
		m.mu.Unlock()
		p.punching.Store(false)
		return
	}
	m.punches.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.punches.Done()
		defer p.punching.Store(false)
		m.punch(ctx, p, addr)
	}()
}

// punch makes one punch attempt. It succeeds when a punched connection
// comes up within PunchTimeout in either direction: this member's dial may
// fail while the peer's dial gets through, e.g. when the peer's dial reached
// this member before its own introduction and was refused.
func (m *Manager) punch(ctx context.Context, p *peer, addr netip.AddrPort) {
	p.set(func(s *Status) { s.PunchAttempts++ })
	select {
	case <-p.punchWon: // from an earlier attempt
	default:
	}
	if err := m.tr.Expect(addr); err != nil {
		m.log.Warn("punch: cannot accept the peer's dial", "peer", p.label(), "err", err)
		return
	}
	dctx, cancel := context.WithTimeout(ctx, m.timing.PunchTimeout)
	defer cancel()
	err := m.tr.Punch(dctx, p.Key, addr)
	if err == nil || m.tr.Punched(p.Key) {
		p.set(func(s *Status) { s.PunchSuccesses++ })
		return
	}
	select {
	case <-p.punchWon:
		p.set(func(s *Status) { s.PunchSuccesses++ })
		return
	case <-dctx.Done():
	}
	if m.tr.Punched(p.Key) {
		p.set(func(s *Status) { s.PunchSuccesses++ })
		return
	}
	if ctx.Err() == nil {
		m.log.Info("punch failed", "peer", p.label(), "addr", addr, "err", err)
	}
}

func (m *Manager) run(ctx context.Context, p *peer) {
	bo := Backoff{Min: m.timing.BackoffMin, Max: m.timing.BackoffMax}
	for ctx.Err() == nil {
		if m.tr.Connected(p.Key) {
			m.connected(ctx, p)
			bo.Reset()
			continue
		}
		switch p.Role {
		case Wait:
			m.wait(ctx, p, 0)
			continue
		case DialLater:
			if m.wait(ctx, p, m.timing.WaitBeforeDial) {
				continue // something changed: look again
			}
		}
		for ctx.Err() == nil && !m.tr.Connected(p.Key) {
			p.set(func(s *Status) { s.State = StateConnecting })
			err := m.dial(ctx, p)
			if err == nil {
				break
			}
			if ctx.Err() != nil {
				return
			}
			d := bo.Next()
			m.log.Debug("dial failed", "peer", p.label(), "err", err, "retry", d)
			p.set(func(s *Status) { s.State = StateDown })
			m.wait(ctx, p, d)
		}
	}
}

// wait blocks until the peer's connections change (true), d passes (false;
// d = 0 means no limit), or ctx is done.
func (m *Manager) wait(ctx context.Context, p *peer, d time.Duration) bool {
	var timeout <-chan time.Time
	if d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case <-p.changed:
		return true
	case <-timeout:
		return false
	case <-ctx.Done():
		return false
	}
}

// candidates lists the addresses to dial, in order: the last
// one that worked, then the configured Endpoint (a hostname is resolved now,
// all its addresses).
func (m *Manager) candidates(ctx context.Context, p *peer) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	add := func(a netip.AddrPort) {
		for _, o := range out {
			if o == a {
				return
			}
		}
		out = append(out, a)
	}
	p.mu.Lock()
	if p.lastGood.IsValid() {
		add(p.lastGood)
	}
	p.mu.Unlock()
	ep := p.Endpoint
	if ep == nil {
		return out, nil
	}
	if !ep.IsHostname() {
		add(netip.AddrPortFrom(netip.MustParseAddr(ep.Host), ep.Port))
		return out, nil
	}
	lctx, cancel := context.WithTimeout(ctx, m.timing.DialTimeout)
	defer cancel()
	addrs, err := m.res.LookupNetIP(lctx, "ip", ep.Host)
	for _, a := range addrs {
		add(netip.AddrPortFrom(a.Unmap(), ep.Port))
	}
	if len(out) == 0 {
		return nil, err
	}
	return out, nil
}

func (m *Manager) dial(ctx context.Context, p *peer) error {
	addrs, err := m.candidates(ctx, p)
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if m.tr.Connected(p.Key) {
			return nil // the peer dialed in meanwhile
		}
		dctx, cancel := context.WithTimeout(ctx, m.timing.DialTimeout)
		err = m.tr.Dial(dctx, p.Key, a)
		cancel()
		if err == nil {
			// Only a dialed address counts: an inbound connection's source may
			// be a NAT mapping, not the peer's listening port.
			p.mu.Lock()
			p.lastGood = a
			p.mu.Unlock()
			return nil
		}
		m.log.Debug("dial", "peer", p.label(), "addr", a, "err", err)
	}
	return err
}

// connected waits while the peer has a connection.
func (m *Manager) connected(ctx context.Context, p *peer) {
	p.set(func(s *Status) { s.State, s.Connects = StateUp, s.Connects+1 })
	m.log.Info("peer up", "peer", p.label(), "endpoint", m.tr.RemoteAddr(p.Key), "punched", m.tr.Punched(p.Key))
	defer func() {
		p.set(func(s *Status) { s.State = StateDown })
		if ctx.Err() == nil {
			m.log.Info("peer down", "peer", p.label())
		}
	}()
	for m.tr.Connected(p.Key) {
		select {
		case <-ctx.Done():
			return
		case <-p.changed:
		}
	}
}
