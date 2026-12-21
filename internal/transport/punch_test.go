package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestPunchBetweenClosedMembers(t *testing.T) {
	// Neither member listens; each is told the other's address and both
	// dial at once from their one socket.
	privA, keyA := newKey(t)
	privB, keyB := newKey(t)
	a := start(t, privA, false, keyB)
	b := start(t, privB, false, keyA)
	if err := a.tr.Expect(b.addr); err != nil {
		t.Fatal(err)
	}
	if err := b.tr.Expect(a.addr); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, d := range []struct{ from, to *member }{{a, b}, {b, a}} {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			errs[i] = d.from.tr.Punch(ctx, d.to.key, d.to.addr)
		})
	}
	wg.Wait()
	if errs[0] != nil && errs[1] != nil {
		t.Fatalf("both punches failed: %v, %v", errs[0], errs[1])
	}
	exchange(t, a, b)
	if !a.tr.Punched(keyB) || !b.tr.Punched(keyA) {
		t.Fatalf("punched: a %v, b %v", a.tr.Punched(keyB), b.tr.Punched(keyA))
	}
}

func TestOpenMemberExpect(t *testing.T) {
	privA, keyA := newKey(t)
	privB, keyB := newKey(t)
	privC, keyC := newKey(t)
	a := start(t, privA, true, keyB, keyC)
	b := start(t, privB, false, keyA)
	c := start(t, privC, false, keyA)
	// An open member that expects an address still accepts any other.
	if err := a.tr.Expect(c.addr); err != nil {
		t.Fatal(err)
	}
	if err := dial(t, b, a); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, b)
	if a.tr.Punched(keyB) || b.tr.Punched(keyA) {
		t.Fatal("an ordinary connection is marked punched")
	}
	// A connection from the expected address is marked punched.
	if err := dial(t, c, a); err != nil {
		t.Fatal(err)
	}
	exchange(t, a, c)
	if !a.tr.Punched(keyC) || c.tr.Punched(keyA) {
		t.Fatalf("punched: a %v, c %v", a.tr.Punched(keyC), c.tr.Punched(keyA))
	}
}

// scanner makes a handshake from its own socket with any key and reports
// whether it saw the server's certificate and how it failed.
type scanner struct {
	tr   *quic.Transport
	addr net.Addr
}

func newScanner(t *testing.T) *scanner {
	t.Helper()
	pc := udp(t)
	tr := &quic.Transport{Conn: pc}
	t.Cleanup(func() { tr.Close(); pc.Close() })
	return &scanner{tr: tr, addr: pc.LocalAddr()}
}

func (p *scanner) handshake(to *member) (sawCert bool, err error) {
	var saw atomic.Bool
	conf := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{alpn},
		VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
			saw.Store(true)
			return errors.New("scanner: stop here")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	qc, err := p.tr.Dial(ctx, net.UDPAddrFromAddrPort(to.addr), conf, &quic.Config{})
	if err == nil {
		qc.CloseWithError(0, "")
	}
	return saw.Load(), err
}

func TestClosedMemberRefusesUnexpectedAddress(t *testing.T) {
	privA, _ := newKey(t)
	_, keyB := newKey(t)
	a := start(t, privA, false, keyB)
	a.tr.expectFor = 300 * time.Millisecond
	p, other := newScanner(t), newScanner(t)

	// A closed member that was never introduced does not listen: nothing
	// answers the probe.
	if saw, err := p.handshake(a); saw || err == nil {
		t.Fatalf("before any introduction: certificate %v, err %v", saw, err)
	}

	// Introduced to the probe's address: the listener starts and admits that
	// address only. Another address is refused before TLS and never sees the
	// certificate.
	if err := a.tr.Expect(p.addr.(*net.UDPAddr).AddrPort()); err != nil {
		t.Fatal(err)
	}
	saw, err := other.handshake(a)
	var te *quic.TransportError
	if saw || !errors.As(err, &te) || te.ErrorCode != quic.ConnectionRefused {
		t.Fatalf("unexpected address: certificate %v, err %v", saw, err)
	}
	if saw, _ := p.handshake(a); !saw {
		t.Fatal("expected address did not reach TLS")
	}

	// After the window the expected address is refused too.
	time.Sleep(400 * time.Millisecond)
	saw, err = p.handshake(a)
	if saw || !errors.As(err, &te) || te.ErrorCode != quic.ConnectionRefused {
		t.Fatalf("after expiry: certificate %v, err %v", saw, err)
	}
	if a.tr.Connected(keyB) || a.rec.count("changed", keyB) != 0 {
		t.Fatal("a probe reached the member")
	}
}
