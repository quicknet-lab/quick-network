package metrics

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// serve starts a server on 127.0.0.1 for network; local overrides the
// check for this host's own addresses when not nil.
func serve(t *testing.T, network string, local func(netip.Addr) bool) string {
	t.Helper()
	write := func(b *bytes.Buffer) error { return Write(b, sample(), reasons) }
	s, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParsePrefix(network), write, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if local != nil {
		s.ln.local = local
	}
	go s.Serve()
	t.Cleanup(func() { s.Close() })
	return s.Addr().String()
}

func notLocal(netip.Addr) bool { return false }

func client() *http.Client { return &http.Client{Timeout: 5 * time.Second} }

func TestServe(t *testing.T) {
	addr := serve(t, "127.0.0.0/8", notLocal)
	resp, err := client().Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != ContentType {
		t.Fatalf("GET: %s, %q", resp.Status, resp.Header.Get("Content-Type"))
	}
	var want bytes.Buffer
	Write(&want, sample(), reasons)
	if !bytes.Equal(body, want.Bytes()) {
		t.Fatal("GET body differs from Write")
	}

	resp, err = client().Head("http://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.ContentLength != int64(want.Len()) {
		t.Fatalf("HEAD: %s, length %d", resp.Status, resp.ContentLength)
	}

	for _, r := range []struct{ method, path string }{
		{"GET", "/"}, {"GET", "/metrics/"}, {"GET", "/debug/pprof/"}, {"POST", "/metrics"}, {"PUT", "/metrics"}, {"DELETE", "/metrics"},
	} {
		req, _ := http.NewRequest(r.method, "http://"+addr+r.path, strings.NewReader("x"))
		resp, err := client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s: %s", r.method, r.path, resp.Status)
		}
	}
}

func TestSourceCheck(t *testing.T) {
	// From outside the network and not from this host: closed before any
	// answer.
	addr := serve(t, "10.77.0.0/24", notLocal)
	if resp, err := client().Get("http://" + addr + "/metrics"); err == nil {
		resp.Body.Close()
		t.Fatalf("answered a source outside the network: %s", resp.Status)
	}

	// The same source is one of this host's addresses: admitted.
	addr = serve(t, "10.77.0.0/24", nil)
	resp, err := client().Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("local source: %s", resp.Status)
	}
}

func TestIsLocal(t *testing.T) {
	if !isLocal(netip.MustParseAddr("127.0.0.1")) || !isLocal(netip.MustParseAddr("::1")) {
		t.Fatal("loopback is not local")
	}
	if isLocal(netip.MustParseAddr("192.0.2.1")) { // TEST-NET-1, never configured
		t.Fatal("192.0.2.1 is local")
	}
}

func TestConnectionLimit(t *testing.T) {
	addr := serve(t, "127.0.0.0/8", notLocal)
	var idle []net.Conn
	for range maxConns {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		idle = append(idle, c)
	}
	// Every slot is taken by a connection that sends nothing: the next
	// request waits.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _ := c.Read(make([]byte, 1)); n != 0 {
		t.Fatal("answered past the connection limit")
	}
	// A slot frees up: it is answered.
	idle[0].Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 12)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "HTTP/1.1 200" {
		t.Fatalf("after a slot freed: %q, %v", b, err)
	}
}
