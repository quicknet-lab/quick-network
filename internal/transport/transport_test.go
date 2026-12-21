package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quicknet-lab/quick-network/internal/wire"
)

type event struct {
	kind    string // "changed", "dgram"
	peer    Key
	payload []byte
}

type recorder struct {
	mu     sync.Mutex
	events []event
	ch     chan event
}

func newRecorder() *recorder { return &recorder{ch: make(chan event, 256)} }

func (r *recorder) add(e event) {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
	select {
	case r.ch <- e:
	default:
	}
}

func (r *recorder) handler() Handler {
	return Handler{
		Datagram: func(p Key, b []byte) { r.add(event{"dgram", p, b}) },
		Changed:  func(p Key) { r.add(event{"changed", p, nil}) },
	}
}

func (r *recorder) wait(t *testing.T, kind string, peer Key) event {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case e := <-r.ch:
			if e.kind == kind && e.peer == peer {
				return e
			}
		case <-timeout:
			t.Fatalf("no %s event for the peer", kind)
		}
	}
}

func (r *recorder) count(kind string, peer Key) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.events {
		if e.kind == kind && e.peer == peer {
			n++
		}
	}
	return n
}

type member struct {
	key  Key
	tr   *Transport
	rec  *recorder
	addr netip.AddrPort
}

func newKey(t *testing.T) (ed25519.PrivateKey, Key) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return priv, Key(pub)
}

func udp(t *testing.T) net.PacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return pc
}

// build makes a member that admits peers without listening yet.
func build(t *testing.T, priv ed25519.PrivateKey, peers ...Key) *member {
	t.Helper()
	pubs := make([]ed25519.PublicKey, len(peers))
	for i, k := range peers {
		pubs[i] = ed25519.PublicKey(k[:])
	}
	pc := udp(t)
	m := &member{key: Key(priv.Public().(ed25519.PublicKey)), rec: newRecorder(), addr: pc.LocalAddr().(*net.UDPAddr).AddrPort()}
	tr, err := New(pc, priv, "test", pubs, m.rec.handler())
	if err != nil {
		t.Fatal(err)
	}
	m.tr = tr
	t.Cleanup(func() { tr.Close() })
	return m
}

// start runs a member; listen=false makes it a closed member.
func start(t *testing.T, priv ed25519.PrivateKey, listen bool, peers ...Key) *member {
	t.Helper()
	m := build(t, priv, peers...)
	if listen {
		if err := m.tr.Listen(); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func dial(t *testing.T, from, to *member) error {
	t.Helper()
	return dialAt(from, to.key, to.addr)
}

func dialAt(from *member, key Key, addr netip.AddrPort) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return from.tr.Dial(ctx, key, addr)
}

func batch(t *testing.T, limit int, pkts ...[]byte) []byte {
	t.Helper()
	var b wire.Batch
	b.Reset(make([]byte, 0, limit), limit)
	for _, p := range pkts {
		if !b.Add(p) {
			t.Fatal("packet does not fit")
		}
	}
	return append([]byte(nil), b.Bytes()...)
}

func packetsOf(t *testing.T, payload []byte) [][]byte {
	t.Helper()
	typ, body, err := wire.Parse(payload)
	if err != nil || typ != wire.TypeBatch {
		t.Fatalf("Parse = %v, %v", typ, err)
	}
	var out [][]byte
	if err := wire.Packets(body, func(p []byte) { out = append(out, p) }); err != nil {
		t.Fatal(err)
	}
	return out
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 1000 {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func exchange(t *testing.T, a, b *member) {
	t.Helper()
	eventually(t, "a connected", func() bool { return a.tr.Connected(b.key) })
	eventually(t, "b connected", func() bool { return b.tr.Connected(a.key) })
	for _, dir := range []struct{ from, to *member }{{a, b}, {b, a}} {
		limit := dir.from.tr.MaxDatagramSize(dir.to.key)
		if limit < 1100 {
			t.Fatalf("MaxDatagramSize = %d", limit)
		}
		p1, p2 := bytes.Repeat([]byte{1}, 60), bytes.Repeat([]byte{2}, 500)
		if err := dir.from.tr.Send(dir.to.key, batch(t, limit, p1, p2)); err != nil {
			t.Fatal(err)
		}
		got := packetsOf(t, dir.to.rec.wait(t, "dgram", dir.from.key).payload)
		if len(got) != 2 || !bytes.Equal(got[0], p1) || !bytes.Equal(got[1], p2) {
			t.Fatal("batch differs")
		}
	}
}

// sendConn returns the connection the transport sends on.
func sendConn(t *testing.T, m *member, peer Key) *quic.Conn {
	t.Helper()
	qc, err := m.tr.conn(peer)
	if err != nil {
		t.Fatal(err)
	}
	return qc
}

func TestOpenMembersExchangeDatagrams(t *testing.T) {
	privA, keyA := newKey(t)
	privB, keyB := newKey(t)
	a := start(t, privA, true, keyB)
	b := start(t, privB, true, keyA)

	if err := dial(t, a, b); err != nil {
		t.Fatal(err)
	}
	a.rec.wait(t, "changed", keyB)
	b.rec.wait(t, "changed", keyA)
	if a.tr.RemoteAddr(keyB) != b.addr.String() {
		t.Fatalf("RemoteAddr = %q", a.tr.RemoteAddr(keyB))
	}
	// The address is unmapped IPv4 even on a dual-stack socket.
	if ap := b.tr.RemoteAddrPort(keyA); ap.String() != a.addr.String() || !ap.Addr().Is4() {
		t.Fatalf("RemoteAddrPort = %v, want %v", ap, a.addr)
	}
	exchange(t, a, b)
	if a.tr.RTT(keyB) <= 0 || b.tr.RTT(keyA) <= 0 {
		t.Fatal("no RTT")
	}

	limit := a.tr.MaxDatagramSize(keyB)
	var tooLarge *quic.DatagramTooLargeError
	if err := a.tr.Send(keyB, make([]byte, limit+1)); !errors.As(err, &tooLarge) {
		t.Fatalf("oversize Send = %v", err)
	}

	// A closing tells B at once (CONNECTION_CLOSE), without waiting for the
	// idle timeout.
	a.tr.Close()
	eventually(t, "b sees a gone", func() bool { return !b.tr.Connected(keyA) })
	if err := b.tr.Send(keyA, []byte{0x13}); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("Send after down = %v", err)
	}
	if b.tr.RTT(keyA) != 0 || b.tr.RemoteAddr(keyA) != "" || b.tr.RemoteAddrPort(keyA).IsValid() || b.tr.MaxDatagramSize(keyA) != 0 {
		t.Fatal("state left after down")
	}
}

func TestClosedMemberDials(t *testing.T) {
	privA, keyA := newKey(t)
	privC, keyC := newKey(t)
	a := start(t, privA, true, keyC)
	c := start(t, privC, false, keyA) // closed: never calls Listen

	if err := dial(t, c, a); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, c)

	// Nobody can dial a closed member.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := a.tr.Dial(ctx, c.key, c.addr); err == nil {
		t.Fatal("dialed a member that does not listen")
	}
}

func TestDuplicateConnections(t *testing.T) {
	// When both sides dial, both connections are kept; each side
	// sends on the one it dialed and receives on both; when one closes,
	// sending moves to the other.
	privA, keyA := newKey(t)
	privB, keyB := newKey(t)
	a := start(t, privA, true, keyB)
	b := start(t, privB, true, keyA)
	if err := dial(t, a, b); err != nil {
		t.Fatal(err)
	}
	eventually(t, "b accepted", func() bool { return b.tr.Connected(keyA) })
	aOut := sendConn(t, a, keyB)
	if err := dial(t, b, a); err != nil {
		t.Fatal(err)
	}
	bOut := sendConn(t, b, keyA)
	if aOut == bOut || sendConn(t, a, keyB) != aOut {
		t.Fatal("A does not send on the connection it dialed")
	}
	exchange(t, a, b)

	aOut.CloseWithError(0, "")
	eventually(t, "A moves to B's connection", func() bool {
		qc, err := a.tr.conn(keyB)
		return err == nil && qc != aOut
	})
	exchange(t, a, b)
}

func TestStats(t *testing.T) {
	// Packet counts keep growing across connections that close or are
	// replaced; RTTs exist only while a connection is up.
	privA, keyA := newKey(t)
	privB, keyB := newKey(t)
	a := start(t, privA, true, keyB)
	b := start(t, privB, true, keyA)
	if st := a.tr.Stats(keyB); st != (Stats{}) {
		t.Fatalf("before any connection: %+v", st)
	}
	if err := dial(t, a, b); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, b)
	st := a.tr.Stats(keyB)
	if st.RTT <= 0 || st.MinRTT <= 0 || st.MinRTT > st.RTT+st.RTTDeviation || st.PacketsSent == 0 {
		t.Fatalf("connected: %+v", st)
	}
	prev := st.PacketsSent

	// Replaced by a new dial in the same direction.
	if err := dial(t, a, b); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, b)
	if st = a.tr.Stats(keyB); st.PacketsSent <= prev {
		t.Fatalf("after a replacing dial: sent %d, was %d", st.PacketsSent, prev)
	}
	prev = st.PacketsSent

	sendConn(t, a, keyB).CloseWithError(0, "")
	eventually(t, "a down", func() bool { return !a.tr.Connected(keyB) })
	st = a.tr.Stats(keyB)
	if st.RTT != 0 || st.MinRTT != 0 || st.RTTDeviation != 0 || st.PacketsSent < prev || st.PacketsLost > st.PacketsSent {
		t.Fatalf("after close: %+v, sent was %d", st, prev)
	}
	if st := a.tr.Stats(Key{}); st != (Stats{}) {
		t.Fatalf("unknown peer: %+v", st)
	}
}

func TestOneConnectionPerDirection(t *testing.T) {
	// A peer that dials again replaces its older
	// connection on both sides, so it cannot pile up connections.
	privA, keyA := newKey(t)
	privB, keyB := newKey(t)
	a := start(t, privA, true, keyB)
	b := start(t, privB, true, keyA)
	conns := func(m *member, peer Key) int {
		slot := m.tr.peers[peer]
		slot.mu.Lock()
		defer slot.mu.Unlock()
		return len(slot.conns)
	}
	var first *quic.Conn
	for i := range 5 {
		if err := dial(t, b, a); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = sendConn(t, b, keyA)
		}
	}
	select {
	case <-first.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the replaced connection is still open")
	}
	if n := conns(b, keyA); n != 1 {
		t.Fatalf("B holds %d connections", n)
	}
	// B's last dial returns before A accepts it: wait until A holds that
	// connection (both ends export the same keying material) and only it.
	export := func(qc *quic.Conn) []byte {
		st := qc.ConnectionState().TLS
		b, err := st.ExportKeyingMaterial("qnet test", nil, 16)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	last := export(sendConn(t, b, keyA))
	eventually(t, "A holds only B's last connection", func() bool {
		qc, err := a.tr.conn(keyB)
		return err == nil && bytes.Equal(export(qc), last) && conns(a, keyB) == 1
	})
	exchange(t, a, b)
}

func TestUnknownKeyAsDialer(t *testing.T) {
	// A does not list X: X's handshake fails, and X never reaches A's code.
	privA, keyA := newKey(t)
	privB, keyB := newKey(t)
	privX, keyX := newKey(t)
	a := start(t, privA, true, keyB)
	b := start(t, privB, true, keyA)
	x := start(t, privX, false, keyA)

	if err := dial(t, b, a); err != nil {
		t.Fatal(err)
	}
	// In TLS 1.3 the client finishes before the server checks its
	// certificate, so X's Dial may return; A refuses the certificate and X's
	// connection is closed at once. Whatever X sends meanwhile never
	// reaches A.
	if err := dial(t, x, a); err == nil {
		for range 50 {
			x.tr.Send(keyA, batch(t, 1000, []byte("spoof")))
		}
		eventually(t, "X closed", func() bool { return !x.tr.Connected(keyA) })
	}
	time.Sleep(200 * time.Millisecond)
	if a.tr.Connected(keyX) || a.rec.count("changed", keyX)+a.rec.count("dgram", keyX) != 0 {
		t.Fatal("unknown key reached the transport")
	}
	exchange(t, a, b) // the member's connection is not disturbed

	if err := a.tr.Dial(context.Background(), keyX, x.addr); !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("Dial to an unknown key = %v", err)
	}
}

func TestUnknownKeyAsServer(t *testing.T) {
	// A dials B's address, but X answers there: X knows A, A does not know X.
	privA, keyA := newKey(t)
	_, keyB := newKey(t)
	privX, _ := newKey(t)
	a := start(t, privA, true, keyB)
	x := start(t, privX, true, keyA)
	if err := dialAt(a, keyB, x.addr); err == nil {
		t.Fatal("dialer accepted an unknown server key")
	}
	if a.tr.Connected(keyB) || x.tr.Connected(keyA) {
		t.Fatal("connected")
	}
}

func TestDialerRefusesAnotherConfiguredKey(t *testing.T) {
	// A knows B and C and dials B, but C answers: the dialer wants exactly B.
	privA, keyA := newKey(t)
	_, keyB := newKey(t)
	privC, keyC := newKey(t)
	a := start(t, privA, true, keyB, keyC)
	c := start(t, privC, true, keyA)
	if err := dialAt(a, keyB, c.addr); !errors.Is(err, errWrongKey) {
		t.Fatalf("Dial = %v", err)
	}
	if a.tr.Connected(keyB) || a.tr.Connected(keyC) {
		t.Fatal("connected")
	}
}

// rawServer is a QUIC server that takes any client certificate; it lets the
// tests look at what a qnet dialer sends and reach code behind the
// handshake check.
func rawServer(t *testing.T, onHello func(*tls.ClientHelloInfo)) (*quic.Listener, netip.AddrPort) {
	t.Helper()
	priv, _ := newKey(t)
	cert, err := certificate(priv)
	if err != nil {
		t.Fatal(err)
	}
	pc := udp(t)
	tr := &quic.Transport{Conn: pc}
	t.Cleanup(func() { tr.Close(); pc.Close() })
	ln, err := tr.Listen(&tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{alpn},
		ClientAuth:   tls.RequireAnyClientCert,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if onHello != nil {
				onHello(h)
			}
			return nil, nil
		},
	}, quicConfig())
	if err != nil {
		t.Fatal(err)
	}
	return ln, pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestAcceptChecksKeyAgain(t *testing.T) {
	// The second check on its own: a connection from a key A does not list,
	// handed to A's accept as if the handshake had let it through, is
	// closed and never reported.
	privA, _ := newKey(t)
	_, keyB := newKey(t)
	privX, keyX := newKey(t)
	a := build(t, privA, keyB)

	ln, addr := rawServer(t, nil)
	x := build(t, privX)
	cert, err := certificate(privX)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go x.tr.tr.Dial(ctx, net.UDPAddrFromAddrPort(addr), &tls.Config{
		Certificates: []tls.Certificate{cert}, InsecureSkipVerify: true, NextProtos: []string{alpn},
	}, quicConfig())
	qc, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := peerKey(qc); !ok || k != keyX {
		t.Fatal("peerKey")
	}
	a.tr.accept(qc)
	select {
	case <-qc.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("connection not closed")
	}
	if a.tr.Connected(keyX) || a.rec.count("changed", keyX) != 0 {
		t.Fatal("unknown key reported")
	}
}

func TestHandshakeLooksLikeHTTP3(t *testing.T) {
	// ALPN h3 and no SNI.
	privA, _ := newKey(t)
	_, keyB := newKey(t)
	a := start(t, privA, false, keyB)
	hello := make(chan *tls.ClientHelloInfo, 1)
	_, addr := rawServer(t, func(h *tls.ClientHelloInfo) {
		select {
		case hello <- h:
		default:
		}
	})
	dialAt(a, keyB, addr) // fails: the server's key is not B's
	select {
	case h := <-hello:
		if h.ServerName != "" {
			t.Fatalf("SNI %q sent", h.ServerName)
		}
		if len(h.SupportedProtos) != 1 || h.SupportedProtos[0] != "h3" {
			t.Fatalf("ALPN %q", h.SupportedProtos)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no ClientHello")
	}
}

func TestNoStreams(t *testing.T) {
	privA, keyA := newKey(t)
	privB, keyB := newKey(t)
	a := start(t, privA, true, keyB)
	b := start(t, privB, false, keyA)
	if err := dial(t, b, a); err != nil {
		t.Fatal(err)
	}
	qc := sendConn(t, b, keyA)
	if _, err := qc.OpenStream(); err == nil {
		t.Fatal("opened a stream")
	}
	if _, err := qc.OpenUniStream(); err == nil {
		t.Fatal("opened a unidirectional stream")
	}
}

func TestRetryUnderLoad(t *testing.T) {
	// Past retryFree attempts in a second, a new client must prove its
	// address with a Retry first; the handshake still completes.
	privA, keyA := newKey(t)
	privB, keyB := newKey(t)
	a := build(t, privA, keyB)
	var mu sync.Mutex
	var verified []bool
	a.tr.tr.ConnContext = func(ctx context.Context, ci *quic.ClientInfo) (context.Context, error) {
		mu.Lock()
		verified = append(verified, ci.AddrVerified)
		mu.Unlock()
		return ctx, nil
	}
	now := time.Now()
	a.tr.retry.now = func() time.Time { return now }
	if err := a.tr.Listen(); err != nil {
		t.Fatal(err)
	}
	b := start(t, privB, false, keyA)

	if err := dial(t, b, a); err != nil {
		t.Fatal(err)
	}
	for range retryFree {
		a.tr.retry.verify(nil)
	}
	if err := dial(t, b, a); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(verified) != 2 || verified[0] || !verified[1] {
		t.Fatalf("address verified per connection: %v", verified)
	}
}

func TestRetryLimiter(t *testing.T) {
	now := time.Now()
	r := retryLimiter{now: func() time.Time { return now }}
	for i := range retryFree {
		if r.verify(nil) {
			t.Fatalf("Retry at attempt %d", i+1)
		}
	}
	if !r.verify(nil) {
		t.Fatal("no Retry past the limit")
	}
	now = now.Add(time.Second)
	if r.verify(nil) {
		t.Fatal("Retry in a new second")
	}
}

func TestCertificate(t *testing.T) {
	priv, key := newKey(t)
	cert, err := certificate(priv)
	if err != nil {
		t.Fatal(err)
	}
	if k, err := certKey(cert.Certificate); err != nil || k != key {
		t.Fatalf("certKey = %x, %v", k, err)
	}
	for name, raw := range map[string][][]byte{
		"none":    nil,
		"two":     {cert.Certificate[0], cert.Certificate[0]},
		"garbage": {[]byte("not a certificate")},
	} {
		if _, err := certKey(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRestartedPeerResetsOldConnection(t *testing.T) {
	// A member that crashes sends no CONNECTION_CLOSE. Restarted with the
	// same key on the same port, it answers the old connection's packets
	// with a stateless reset, so the other side drops it at once instead
	// of after the idle timeout.
	privA, keyA := newKey(t)
	privB, keyB := newKey(t)
	a := start(t, privA, true, keyB)
	b := start(t, privB, true, keyA)
	if err := dial(t, a, b); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, b)

	// The crash: B's sockets and connections vanish without a word.
	b.tr.tr.Close()
	b.tr.pc.Close()
	pc, err := net.ListenPacket("udp", b.addr.String())
	if err != nil {
		t.Fatal(err)
	}
	b2, err := New(pc, privB, "test", []ed25519.PublicKey{ed25519.PublicKey(keyA[:])}, Handler{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b2.Close() })
	if err := b2.Listen(); err != nil {
		t.Fatal(err)
	}

	// quic-go answers with a stateless reset only packets longer than the
	// smallest reset it sends (42 bytes), so a packet that small cannot be
	// a reset itself. A one-byte payload makes a 28-byte packet that the
	// restarted B drops in silence; send one the size of a small IP packet.
	payload := bytes.Repeat([]byte("x"), 100)
	start := time.Now()
	for a.tr.Connected(keyB) {
		if time.Since(start) > MaxIdleTimeout/3 {
			t.Fatal("A still holds the dead connection")
		}
		a.tr.Send(keyB, batch(t, 1000, payload))
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("dead connection dropped after %v", time.Since(start))
}

func TestResetKey(t *testing.T) {
	// Stable across restarts, different per node and per endpoint that
	// shares a node key.
	privA, _ := newKey(t)
	privB, _ := newKey(t)
	a1, err1 := resetKey(privA, "qnet0 10.77.0.1/24")
	a2, err2 := resetKey(privA, "qnet0 10.77.0.1/24")
	b, err3 := resetKey(privB, "qnet0 10.77.0.1/24")
	a3, err4 := resetKey(privA, "qnet1 10.78.0.1/24")
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		t.Fatal(err)
	}
	if *a1 != *a2 {
		t.Fatal("reset key not stable across restarts")
	}
	if *a1 == *b || *a1 == *a3 {
		t.Fatal("reset key shared between endpoints")
	}
}
