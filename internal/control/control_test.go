package control

import (
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeHandler struct{ down chan struct{} }

func (f *fakeHandler) Show() Show {
	return Show{Interface: "qnet0", Peers: []Peer{{Name: "alpha", State: "up", RxPackets: 7}}}
}
func (f *fakeHandler) Down() { close(f.down) }

func serve(t *testing.T) (string, *fakeHandler) {
	t.Helper()
	// Unix socket paths are short; t.TempDir can be too long on macOS.
	dir, err := os.MkdirTemp("/tmp", "qc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "run", "qnet0.sock")
	h := &fakeHandler{down: make(chan struct{})}
	s, err := Listen(path, h, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve()
	t.Cleanup(func() { s.Close() })
	return path, h
}

func TestShowAndDown(t *testing.T) {
	path, h := serve(t)
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v, %v", fi.Mode(), err)
	}
	if di, _ := os.Stat(filepath.Dir(path)); di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", di.Mode())
	}
	r, err := Query(path, CmdShow)
	if err != nil || r.Show == nil || r.Show.Interface != "qnet0" || r.Show.Peers[0].RxPackets != 7 {
		t.Fatalf("show = %+v, %v", r, err)
	}
	if _, err := Query(path, CmdDown); err != nil {
		t.Fatal(err)
	}
	select {
	case <-h.down:
	case <-time.After(5 * time.Second):
		t.Fatal("Down not called")
	}
	if _, err := Query(path, "reboot"); err == nil {
		t.Fatal("unknown command accepted")
	}
}

func TestAlreadyRunningAndStale(t *testing.T) {
	path, _ := serve(t)
	if _, err := Listen(path, &fakeHandler{}, slog.Default()); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("second Listen = %v", err)
	}

	// A socket file nobody serves is replaced.
	stale := filepath.Join(filepath.Dir(path), "qnet1.sock")
	ln, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	s, err := Listen(stale, &fakeHandler{}, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Fatal("Close left the socket file")
	}
}

func TestLooseDirTightened(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "qc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	os.Chmod(dir, 0o755)
	s, err := Listen(filepath.Join(dir, "q.sock"), &fakeHandler{}, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", fi.Mode())
	}
}

func TestParseRequest(t *testing.T) {
	for _, ok := range []string{`{"command":"show"}`, `{"command":"down"}` + "\n"} {
		if _, err := parseRequest([]byte(ok)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{``, `{}`, `{"command":"up"}`, `{"command":"show","x":1}`, `{"command":"show"}{"command":"down"}`, `[`, `null`} {
		if _, err := parseRequest([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func FuzzParseRequest(f *testing.F) {
	f.Add([]byte(`{"command":"show"}`))
	f.Add([]byte(`{"command":"down","command":"show"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := parseRequest(b)
		if err == nil && r.Command != CmdShow && r.Command != CmdDown {
			t.Fatalf("accepted command %q", r.Command)
		}
	})
}
