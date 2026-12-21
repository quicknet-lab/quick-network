//go:build e2e && linux

package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/quicknet-lab/quick-network/internal/keys"
	"github.com/quicknet-lab/quick-network/internal/transport"
	"github.com/quicknet-lab/quick-network/internal/wire"
)

// The intruder runs as this test binary started again inside its own
// namespace with intruderEnv set (see TestMain).
const intruderEnv = "QNET_E2E_INTRUDER"

type intruderTask struct {
	Own      string   // the intruder's private key; "" makes a new one
	Key      string   // the target's public key
	Endpoint string   // the target's outer address
	Dst      string   // the target's internal address
	Srcs     []string // sources of the packets it sends
	Duration time.Duration
	// Probe: one handshake with any key, to see whether the target answers
	// and shows its certificate.
	Probe bool
}

type intruderResult struct {
	Attempts int // dials started
	Dials    int // dials that completed the handshake on the intruder's side
	Sent     int // datagrams sent
	// Probe results: the target showed its certificate; it refused the
	// connection (CONNECTION_REFUSED).
	SawCert bool
	Refused bool
	Err     string
}

// TestUnknownKey: a host whose key is not in A's config dials A again and
// again and sends datagrams with ICMP echo requests, from its own internal
// address and from B's. A refuses its certificate inside the handshake; in
// TLS 1.3 the client finishes first, so the intruder may count a completed
// dial and send until A's refusal closes it. Nothing it sends reaches A's
// interface, and B is not disturbed. Then Y, a peer A does know, does the
// same: Y's own packets do reach A, which shows the first part tested
// something.
func TestUnknownKey(t *testing.T) {
	a := member(t, "a", "10.77.0.1", true)
	b := member(t, "b", "10.77.0.2", true)
	x := member(t, "x", "10.77.0.9", false)
	y := member(t, "y", "10.77.0.10", false)
	network(t, a, b, x, y)
	a.configure(b, y)
	b.configure(a)
	a.start()
	b.start()
	a.reach(b, 30*time.Second)
	b.reach(a, 5*time.Second)

	task := intruderTask{
		Key:      a.pub,
		Endpoint: fmt.Sprintf("%s:%d", a.outer, port),
		Dst:      a.inner,
		Srcs:     []string{x.inner, b.inner},
		Duration: 5 * time.Second,
	}
	before := a.rxPackets()
	r := x.intrude(task)
	t.Logf("unknown key: %d dials, %d completed on its side, %d datagrams sent", r.Attempts, r.Dials, r.Sent)
	if r.Attempts < 5 {
		t.Fatal("the intruder hardly dialed: nothing was tested")
	}
	if after := a.rxPackets(); after != before {
		t.Fatalf("%d packets from the unknown key reached A's interface", after-before)
	}
	peers := a.show().Peers
	if len(peers) != 2 {
		t.Fatalf("a: peers %+v", peers)
	}
	for _, p := range peers {
		if p.Name == "y" && (p.State == "up" || p.RxPackets != 0) || p.Drops["spoofed-source"] != 0 {
			t.Fatalf("a: peer %+v", p)
		}
	}
	for _, n := range []*node{a, b} {
		if strings.Contains(n.log(), "peer down") {
			t.Fatalf("%s: a peer went down:\n%s", n.name, n.log())
		}
	}
	if !b.ping(a.inner) || !a.ping(b.inner) {
		t.Fatal("A and B lost each other")
	}

	// The control: Y with its own key, from its own address and B's.
	own, err := os.ReadFile(filepath.Join(y.dir, y.ifname+".key"))
	if err != nil {
		t.Fatal(err)
	}
	task.Own = strings.TrimSpace(string(own))
	task.Srcs = []string{y.inner, b.inner}
	task.Duration = 2 * time.Second
	before = a.rxPackets()
	r = y.intrude(task)
	t.Logf("known key: %d dials, %d completed, %d datagrams sent", r.Attempts, r.Dials, r.Sent)
	py := a.peer("y")
	if r.Dials == 0 || py.RxPackets == 0 || a.rxPackets() == before {
		t.Fatalf("Y's packets did not reach A: %+v, rx %d -> %d", py, before, a.rxPackets())
	}
	if py.Drops["spoofed-source"] == 0 {
		t.Fatalf("Y's packets from B's address were not counted as spoofed: %+v", py)
	}
}

// intrude runs the intruder in n's namespace and returns what it did.
func (n *node) intrude(task intruderTask) intruderResult {
	n.t.Helper()
	exe, err := os.Executable()
	if err != nil {
		n.t.Fatal(err)
	}
	b, err := json.Marshal(task)
	if err != nil {
		n.t.Fatal(err)
	}
	cmd := n.exec(exe)
	cmd.Env = append(os.Environ(), intruderEnv+"="+string(b))
	out, err := cmd.Output()
	if err != nil {
		n.t.Fatalf("intruder: %v\n%s", err, out)
	}
	var r intruderResult
	if err := json.Unmarshal(out, &r); err != nil {
		n.t.Fatalf("intruder output: %v\n%s", err, out)
	}
	if r.Err != "" {
		n.t.Fatalf("intruder: %s", r.Err)
	}
	return r
}

// intruder is the intruder process: it prints an intruderResult as JSON.
func intruder(env string) {
	var task intruderTask
	r := intruderResult{}
	if err := json.Unmarshal([]byte(env), &task); err != nil {
		r.Err = err.Error()
	} else {
		r = intrudeOnce(task)
	}
	json.NewEncoder(os.Stdout).Encode(r)
}

func intrudeOnce(task intruderTask) intruderResult {
	var r intruderResult
	fail := func(err error) intruderResult { r.Err = err.Error(); return r }
	if task.Probe {
		addr, err := netip.ParseAddrPort(task.Endpoint)
		if err != nil {
			return fail(err)
		}
		return probe(addr)
	}
	target, err := keys.ParsePublic(task.Key)
	if err != nil {
		return fail(err)
	}
	addr, err := netip.ParseAddrPort(task.Endpoint)
	if err != nil {
		return fail(err)
	}
	dst, err := netip.ParseAddr(task.Dst)
	if err != nil {
		return fail(err)
	}
	var batch wire.Batch
	batch.Reset(make([]byte, 0, 1200), 1200)
	for i, s := range task.Srcs {
		src, err := netip.ParseAddr(s)
		if err != nil {
			return fail(err)
		}
		batch.Add(echoRequest(src, dst, uint16(i)))
	}
	payload := batch.Bytes()

	// A transport of its own that knows the target, so it can dial it and
	// send to it.
	priv, err := keys.Generate()
	if task.Own != "" {
		priv, err = keys.ParsePrivate(task.Own)
	}
	if err != nil {
		return fail(err)
	}
	pc, err := net.ListenUDP("udp", nil)
	if err != nil {
		return fail(err)
	}
	tr, err := transport.New(pc, priv, "intruder", []ed25519.PublicKey{target}, transport.Handler{})
	if err != nil {
		pc.Close()
		return fail(err)
	}
	defer tr.Close()
	peer := transport.Key(target)
	deadline := time.Now().Add(task.Duration)
	for time.Now().Before(deadline) {
		r.Attempts++
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := tr.Dial(ctx, peer, addr)
		cancel()
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		r.Dials++
		// Send as fast as possible until the target closes the connection.
		for time.Now().Before(deadline) && tr.Send(peer, payload) == nil {
			r.Sent++
		}
	}
	return r
}

// probe makes one QUIC handshake to addr that accepts any certificate and
// stops right after seeing it.
func probe(addr netip.AddrPort) intruderResult {
	var r intruderResult
	conf := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
		VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
			r.SawCert = true
			return errors.New("probe: certificate seen")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(ctx, addr.String(), conf, &quic.Config{})
	if err == nil {
		qc.CloseWithError(0, "")
	}
	var te *quic.TransportError
	r.Refused = errors.As(err, &te) && te.ErrorCode == quic.ConnectionRefused
	return r
}

// echoRequest builds an IPv4 ICMP echo request from src to dst.
func echoRequest(src, dst netip.Addr, seq uint16) []byte {
	const ipLen, icmpLen = 20, 8 + 32
	p := make([]byte, ipLen+icmpLen)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8] = 64 // TTL
	p[9] = 1  // ICMP
	s, d := src.As4(), dst.As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	binary.BigEndian.PutUint16(p[10:], checksum(p[:ipLen]))
	icmp := p[ipLen:]
	icmp[0] = 8 // echo request
	binary.BigEndian.PutUint16(icmp[4:], 0x7171)
	binary.BigEndian.PutUint16(icmp[6:], seq)
	binary.BigEndian.PutUint16(icmp[2:], checksum(icmp))
	return p
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}
