package peer

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/quicknet-lab/quick-network/internal/config"
	"github.com/quicknet-lab/quick-network/internal/transport"
)

func TestPolicy(t *testing.T) {
	low, high := transport.Key{1}, transport.Key{2}
	for _, tt := range []struct {
		own, peer      transport.Key
		endpoint, open bool
		want           Role
	}{
		{low, high, false, true, Wait},
		{low, high, false, false, Wait}, // two closed members: config rejects this; nobody dials
		{low, high, true, false, DialNow},
		{high, low, true, false, DialNow}, // a closed member always dials
		{low, high, true, true, DialNow},
		{high, low, true, true, DialLater},
	} {
		if got := Policy(tt.own, tt.peer, tt.endpoint, tt.open); got != tt.want {
			t.Errorf("Policy(%x<%x? endpoint=%v open=%v) = %v, want %v", tt.own[0], tt.peer[0], tt.endpoint, tt.open, got, tt.want)
		}
	}
}

func TestBackoff(t *testing.T) {
	b := Backoff{Min: time.Second, Max: 30 * time.Second}
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30}
	for i, w := range want {
		if got := b.Next(); got != w*time.Second {
			t.Fatalf("step %d: %v, want %v", i, got, w*time.Second)
		}
	}
	b.Reset()
	if b.Next() != time.Second {
		t.Fatal("reset")
	}
}

// fakeTransport connects on Dial to the addresses in ok.
type fakeTransport struct {
	mu        sync.Mutex
	m         *Manager
	connected map[transport.Key]bool
	ok        map[netip.AddrPort]bool
	dials     []dialRecord
	remote    string

	expected []netip.AddrPort
	punches  []netip.AddrPort
	punched  map[transport.Key]bool
	hold     chan struct{} // when set, Punch waits for it
}

func (f *fakeTransport) Expect(a netip.AddrPort) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expected = append(f.expected, a)
	return nil
}

func (f *fakeTransport) Punch(ctx context.Context, k transport.Key, a netip.AddrPort) error {
	f.mu.Lock()
	f.punches = append(f.punches, a)
	ok, hold := f.ok[a], f.hold
	f.mu.Unlock()
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if !ok {
		return errors.New("timeout")
	}
	f.mu.Lock()
	f.connected[k] = true
	f.punched[k] = true
	f.remote = a.String()
	f.mu.Unlock()
	f.m.Changed(k)
	return nil
}

func (f *fakeTransport) Punched(k transport.Key) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connected[k] && f.punched[k]
}

func (f *fakeTransport) punchCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.punches)
}

type dialRecord struct {
	at   time.Time
	addr netip.AddrPort
}

func (f *fakeTransport) Dial(_ context.Context, k transport.Key, a netip.AddrPort) error {
	f.mu.Lock()
	f.dials = append(f.dials, dialRecord{time.Now(), a})
	ok := f.ok[a]
	if ok {
		f.connected[k] = true
		f.remote = a.String()
	}
	f.mu.Unlock()
	if !ok {
		return errors.New("refused")
	}
	f.m.Changed(k)
	return nil
}

func (f *fakeTransport) Connected(k transport.Key) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connected[k]
}

// drop simulates the connection going away.
func (f *fakeTransport) drop(k transport.Key) {
	f.mu.Lock()
	f.connected[k] = false
	f.punched[k] = false
	f.mu.Unlock()
	f.m.Changed(k)
}

func (f *fakeTransport) RemoteAddr(transport.Key) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.remote
}

// inbound simulates the peer dialing in.
func (f *fakeTransport) inbound(k transport.Key, remote string) {
	f.mu.Lock()
	f.connected[k] = true
	f.remote = remote
	f.mu.Unlock()
	f.m.Changed(k)
}

func (f *fakeTransport) dialCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.dials)
}

type fakeResolver struct {
	mu    sync.Mutex
	calls int
	addrs []netip.Addr
}

func (r *fakeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if len(r.addrs) == 0 {
		return nil, errors.New("no such host")
	}
	return r.addrs, nil
}

func timing() Timing {
	return Timing{
		WaitBeforeDial: 150 * time.Millisecond,
		BackoffMin:     10 * time.Millisecond,
		BackoffMax:     40 * time.Millisecond,
		DialTimeout:    time.Second,
		PunchTimeout:   200 * time.Millisecond,
	}
}

var key = transport.Key{9}

func setup(t *testing.T, c Config, res *fakeResolver) (*fakeTransport, *Manager) {
	t.Helper()
	c.Key = key
	f := &fakeTransport{connected: map[transport.Key]bool{}, ok: map[netip.AddrPort]bool{}, punched: map[transport.Key]bool{}}
	if res == nil {
		res = &fakeResolver{}
	}
	m := New(f, res, timing(), slog.New(slog.NewTextHandler(io.Discard, nil)), []Config{c})
	f.m = m
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return f, m
}

// running waits until Run has started, so Introduce is not ignored.
func running(t *testing.T, m *Manager) {
	t.Helper()
	eventually(t, "running", func() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.ctx != nil })
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 300 {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func state(m *Manager) State {
	s, _ := m.Status(key)
	return s.State
}

var ep = netip.MustParseAddrPort("198.51.100.7:443")

func TestDialNowConnects(t *testing.T) {
	f, m := setup(t, Config{Role: DialNow, Endpoint: &config.Endpoint{Host: "198.51.100.7", Port: 443}}, nil)
	f.mu.Lock()
	f.ok[ep] = true
	f.mu.Unlock()
	eventually(t, "up", func() bool { return state(m) == StateUp })
	if f.dialCount() != 1 {
		t.Fatalf("%d dials", f.dialCount())
	}
}

func TestBackoffBetweenFailedDials(t *testing.T) {
	f, _ := setup(t, Config{Role: DialNow, Endpoint: &config.Endpoint{Host: "198.51.100.7", Port: 443}}, nil)
	eventually(t, "7 dials", func() bool { return f.dialCount() >= 7 })
	f.mu.Lock()
	defer f.mu.Unlock()
	// Gaps follow 10, 20, 40, 40, ... ms (and never shorter).
	want := []time.Duration{10, 20, 40, 40, 40}
	for i, w := range want {
		gap := f.dials[i+1].at.Sub(f.dials[i].at)
		if gap < w*time.Millisecond || gap > w*time.Millisecond+150*time.Millisecond {
			t.Errorf("gap %d = %v, want about %v", i, gap, w*time.Millisecond)
		}
	}
}

func TestWaitNeverDials(t *testing.T) {
	f, m := setup(t, Config{Role: Wait}, nil)
	time.Sleep(100 * time.Millisecond)
	if f.dialCount() != 0 {
		t.Fatal("a Wait peer was dialed")
	}
	f.inbound(key, "203.0.113.5:40000")
	eventually(t, "up", func() bool { return state(m) == StateUp })
	f.drop(key)
	eventually(t, "down", func() bool { return state(m) == StateDown })
	time.Sleep(100 * time.Millisecond)
	if f.dialCount() != 0 {
		t.Fatal("a Wait peer was dialed after it went down")
	}
}

func TestDialLaterGivesThePeerTime(t *testing.T) {
	// The peer dials in within WaitBeforeDial: we never dial.
	f, m := setup(t, Config{Role: DialLater, Endpoint: &config.Endpoint{Host: "198.51.100.7", Port: 443}}, nil)
	time.Sleep(50 * time.Millisecond)
	f.inbound(key, ep.String())
	eventually(t, "up", func() bool { return state(m) == StateUp })
	time.Sleep(200 * time.Millisecond)
	if f.dialCount() != 0 {
		t.Fatal("dialed although the peer connected in time")
	}

	// The peer does not dial: we dial after WaitBeforeDial.
	f2, _ := setup(t, Config{Role: DialLater, Endpoint: &config.Endpoint{Host: "198.51.100.7", Port: 443}}, nil)
	start := time.Now()
	eventually(t, "a dial", func() bool { return f2.dialCount() > 0 })
	if waited := time.Since(start); waited < 140*time.Millisecond {
		t.Fatalf("dialed after %v, before WaitBeforeDial", waited)
	}
}

func TestInboundSourceIsNotDialed(t *testing.T) {
	// The source of an inbound connection may be a NAT mapping;
	// after it drops, the configured Endpoint is dialed, not that source.
	nat := netip.MustParseAddrPort("203.0.113.5:40000")
	f, m := setup(t, Config{Role: DialLater, Endpoint: &config.Endpoint{Host: "198.51.100.7", Port: 443}}, nil)
	f.mu.Lock()
	f.ok[ep] = true
	f.ok[nat] = true
	f.mu.Unlock()
	f.inbound(key, nat.String())
	eventually(t, "up", func() bool { return state(m) == StateUp })
	f.drop(key)
	eventually(t, "redialed", func() bool { return f.dialCount() > 0 && state(m) == StateUp })
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dials[0].addr != ep {
		t.Fatalf("redial went to %v first", f.dials[0].addr)
	}
}

func TestEndpointOrderAndResolve(t *testing.T) {
	res := &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}}
	f, m := setup(t, Config{Role: DialNow, Endpoint: &config.Endpoint{Host: "node.example", Port: 443}}, res)
	v6 := netip.MustParseAddrPort("[2001:db8::1]:443")
	f.mu.Lock()
	f.ok[v6] = true // only the AAAA address answers
	f.mu.Unlock()
	eventually(t, "up", func() bool { return state(m) == StateUp })
	f.mu.Lock()
	if len(f.dials) != 2 || f.dials[0].addr != netip.MustParseAddrPort("192.0.2.1:443") || f.dials[1].addr != v6 {
		t.Fatalf("dials %v", f.dials)
	}
	f.mu.Unlock()
	if c := status(m).Connects; c != 1 {
		t.Fatalf("Connects = %d after the first connection", c)
	}

	// After a drop the address that worked is tried first, and the hostname
	// is resolved again.
	calls := res.calls
	f.drop(key)
	eventually(t, "up again", func() bool { return f.dialCount() == 3 && state(m) == StateUp })
	if c := status(m).Connects; c != 2 {
		t.Fatalf("Connects = %d after the reconnect", c)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dials[2].addr != v6 {
		t.Fatalf("redial went to %v first", f.dials[2].addr)
	}
	res.mu.Lock()
	defer res.mu.Unlock()
	if res.calls != calls+1 {
		t.Fatalf("resolver calls %d -> %d", calls, res.calls)
	}
}

func TestResolveFailureRetries(t *testing.T) {
	res := &fakeResolver{}
	f, _ := setup(t, Config{Role: DialNow, Endpoint: &config.Endpoint{Host: "node.example", Port: 443}}, res)
	eventually(t, "resolver retried", func() bool { res.mu.Lock(); defer res.mu.Unlock(); return res.calls >= 3 })
	if f.dialCount() != 0 {
		t.Fatal("dialed without an address")
	}
}

var natAddr = netip.MustParseAddrPort("203.0.113.5:51000")

func status(m *Manager) Status {
	s, _ := m.Status(key)
	return s
}

func TestIntroducePunches(t *testing.T) {
	f, m := setup(t, Config{Role: Wait}, nil)
	f.mu.Lock()
	f.ok[natAddr] = true
	f.mu.Unlock()
	running(t, m)
	m.Introduce(key, natAddr)
	eventually(t, "up", func() bool { return state(m) == StateUp })
	eventually(t, "success counted", func() bool { return status(m).PunchSuccesses == 1 })
	f.mu.Lock()
	if len(f.expected) != 1 || f.expected[0] != natAddr || len(f.punches) != 1 || f.punches[0] != natAddr {
		t.Fatalf("expected %v, punches %v", f.expected, f.punches)
	}
	f.mu.Unlock()
	if s := status(m); s.PunchAttempts != 1 {
		t.Fatalf("attempts %d", s.PunchAttempts)
	}

	// Connected: another introduction changes nothing.
	m.Introduce(key, natAddr)
	time.Sleep(50 * time.Millisecond)
	if f.punchCount() != 1 {
		t.Fatal("punched while connected")
	}

	// The punched path goes away: the address is not dialed again by
	// itself; only a new introduction punches again.
	f.drop(key)
	eventually(t, "down", func() bool { return state(m) == StateDown })
	time.Sleep(100 * time.Millisecond)
	if f.dialCount() != 0 || f.punchCount() != 1 {
		t.Fatalf("%d dials, %d punches after the punched path went away", f.dialCount(), f.punchCount())
	}
	m.Introduce(key, natAddr)
	eventually(t, "up again", func() bool { return state(m) == StateUp })
	if s := status(m); s.PunchAttempts != 2 || s.PunchSuccesses != 2 {
		t.Fatalf("attempts %d, successes %d", s.PunchAttempts, s.PunchSuccesses)
	}
}

func TestPunchedAddressNotRemembered(t *testing.T) {
	// A peer with an Endpoint: after a punched connection drops, the
	// configured Endpoint is dialed, never the punched address.
	f, m := setup(t, Config{Role: DialLater, Endpoint: &config.Endpoint{Host: "198.51.100.7", Port: 443}}, nil)
	f.mu.Lock()
	f.ok[natAddr] = true
	f.ok[ep] = true
	f.mu.Unlock()
	running(t, m)
	m.Introduce(key, natAddr)
	eventually(t, "up", func() bool { return state(m) == StateUp })
	f.drop(key)
	eventually(t, "redialed", func() bool { return f.dialCount() > 0 && state(m) == StateUp })
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, d := range f.dials {
		if d.addr == natAddr {
			t.Fatal("dialed the punched address")
		}
	}
}

func TestOnePunchAtATime(t *testing.T) {
	f, m := setup(t, Config{Role: Wait}, nil)
	f.mu.Lock()
	f.hold = make(chan struct{})
	f.mu.Unlock()
	running(t, m)
	m.Introduce(key, natAddr)
	eventually(t, "punch started", func() bool { return f.punchCount() == 1 })
	m.Introduce(key, netip.MustParseAddrPort("203.0.113.9:51000"))
	time.Sleep(50 * time.Millisecond)
	if f.punchCount() != 1 {
		t.Fatal("second punch while one is in flight")
	}
	// The first times out (PunchTimeout) and fails; a new introduction
	// punches again.
	eventually(t, "punch over", func() bool { return !m.peers[key].punching.Load() })
	if s := status(m); s.PunchAttempts != 1 || s.PunchSuccesses != 0 || s.State != StateDown {
		t.Fatalf("status %+v", s)
	}
	m.Introduce(key, natAddr)
	eventually(t, "second punch", func() bool { return f.punchCount() == 2 })
	f.mu.Lock()
	close(f.hold)
	f.mu.Unlock()
}

func TestPunchWonByThePeersDial(t *testing.T) {
	// Our dial is refused at once (the peer had not been introduced yet),
	// then the peer's own dial to us comes up: the attempt succeeded.
	f, m := setup(t, Config{Role: Wait}, nil)
	running(t, m)
	m.Introduce(key, natAddr)
	eventually(t, "punch dialed", func() bool { return f.punchCount() == 1 })
	time.Sleep(50 * time.Millisecond)
	f.mu.Lock()
	f.connected[key] = true
	f.punched[key] = true
	f.mu.Unlock()
	f.m.Changed(key)
	eventually(t, "success counted", func() bool { return status(m).PunchSuccesses == 1 })
	eventually(t, "punch over", func() bool { return !m.peers[key].punching.Load() })
	// The peer's own goroutine marks it up; the punch goroutine may have
	// counted the success first.
	eventually(t, "peer up", func() bool { return status(m).State == StateUp })
	if s := status(m); s.PunchAttempts != 1 {
		t.Fatalf("status %+v", s)
	}
}

func TestPunchFailsWithoutAnyConnection(t *testing.T) {
	// Our dial is refused and nothing comes in within PunchTimeout; an
	// inbound connection that is not punched does not count either.
	f, m := setup(t, Config{Role: Wait}, nil)
	running(t, m)
	m.Introduce(key, natAddr)
	eventually(t, "punch dialed", func() bool { return f.punchCount() == 1 })
	f.inbound(key, "192.0.2.1:443")
	eventually(t, "punch over", func() bool { return !m.peers[key].punching.Load() })
	if s := status(m); s.PunchAttempts != 1 || s.PunchSuccesses != 0 {
		t.Fatalf("status %+v", s)
	}
}

func TestIntroduceUnknownPeer(t *testing.T) {
	f, m := setup(t, Config{Role: Wait}, nil)
	running(t, m)
	m.Introduce(transport.Key{42}, natAddr)
	time.Sleep(50 * time.Millisecond)
	if f.punchCount() != 0 {
		t.Fatal("punched an unknown key")
	}
}
