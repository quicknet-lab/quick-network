//go:build e2e && linux

package e2e

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/quicknet-lab/quick-network/internal/control"
	"github.com/quicknet-lab/quick-network/internal/keys"
)

const (
	unitDir = "/run/systemd/system" // runtime units: gone after a reboot
	hostBin = "/usr/local/bin/qnet-e2e"
)

func systemctl(t *testing.T, args ...string) string {
	t.Helper()
	return run(t, "systemctl", args...)
}

// installUnit installs deploy/systemd/qnet@.service as a runtime unit, with
// ExecStart pointing to a copy of the binary under test. Everything else in
// the unit (the hardening) stays as shipped.
func installUnit(t *testing.T) {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	unit, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "deploy", "systemd", "qnet@.service"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unit), "ExecStart=/usr/bin/qnet up %i\n") {
		t.Fatal("unexpected ExecStart in the unit")
	}
	unit = []byte(strings.Replace(string(unit), "/usr/bin/qnet", hostBin, 1))
	bin, err := os.ReadFile(qnetBin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostBin, bin, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(unitDir, "qnet@.service")
	if err := os.WriteFile(path, unit, 0o644); err != nil {
		t.Fatal(err)
	}
	systemctl(t, "daemon-reload")
	t.Cleanup(func() {
		os.Remove(path)
		os.Remove(hostBin)
		exec.Command("systemctl", "daemon-reload").Run()
	})
}

// TestSystemd: `systemctl restart` restores the network; after a crash
// (`kill -9`) systemd restarts the daemon and the stateless reset brings the
// network back within 12 s (RestartSec 5 s plus B's redial; B has the lower
// key, so it holds the connection the crash leaves dead); `qnet down` stops
// the unit cleanly; stop removes the interface. The host runs one member
// under systemd; B runs in a namespace.
func TestSystemd(t *testing.T) {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Skip("systemd is not running")
	}
	b := member(t, "b", "10.77.0.2", true)
	network(t, b)
	hostAddr := hostLink(t)

	// The host member keeps its files where the unit expects them.
	h := &node{t: t, name: "e", ifname: "qe0", inner: "10.77.0.1", listen: true, outer: hostAddr, dir: "/etc/qnet"}
	if err := os.MkdirAll(h.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	h.writeKey()
	// B gets the lower key, so B dials and holds the connection the crash
	// below leaves dead.
	for !lowerKey(t, b, h) {
		b.writeKey()
	}
	t.Cleanup(func() {
		os.Remove(filepath.Join(h.dir, "qe0.conf"))
		os.Remove(filepath.Join(h.dir, "qe0.key"))
		os.Remove(h.dir) // only if empty: never anything but the test's own files
	})
	h.configure(b)
	b.configure(h)

	installUnit(t)
	unit := "qnet@qe0.service"
	t.Cleanup(func() {
		exec.Command("systemctl", "stop", unit).Run()
		if t.Failed() {
			out, _ := exec.Command("journalctl", "-u", unit, "--no-pager", "-n", "100").CombinedOutput()
			t.Logf("--- journal of %s ---\n%s", unit, out)
		}
	})
	b.start()
	systemctl(t, "start", unit)
	h.reach(b, 30*time.Second)
	b.reach(h, 5*time.Second)
	if s := h.show(); s.Interface != "qe0" || s.Peers[0].State != "up" {
		t.Fatalf("show under systemd: %+v", s)
	}

	// Restart restores the network.
	systemctl(t, "restart", unit)
	h.reach(b, 30*time.Second)
	b.reach(h, 5*time.Second)

	// A crash sends no CONNECTION_CLOSE. systemd starts the daemon again
	// after RestartSec (5 s); it answers B's packets on the dead connection
	// with a stateless reset, so B redials at once. Without the reset B would
	// wait for the 15 s idle timeout.
	// --kill-who (systemd 249 on 22.04; 255 still accepts it): only the main
	// process, as a crash would.
	killed := time.Now()
	systemctl(t, "kill", "--kill-who=main", "--signal=KILL", unit)
	b.reach(h, 12*time.Second)
	t.Logf("network back %v after the crash", time.Since(killed).Round(100*time.Millisecond))
	h.reach(b, 5*time.Second)

	// qnet down stops the unit cleanly: inactive, not failed, not restarted.
	run(t, hostBin, "down", "qe0")
	h.waitFor("unit inactive", 10*time.Second, func() bool {
		out, _ := exec.Command("systemctl", "is-active", unit).Output()
		return strings.TrimSpace(string(out)) == "inactive"
	})
	if h.hasInterface() {
		t.Fatal("interface still exists after qnet down")
	}

	// Stop removes the interface and the socket.
	systemctl(t, "start", unit)
	h.reach(b, 30*time.Second)
	systemctl(t, "stop", unit)
	if h.hasInterface() {
		t.Fatal("interface still exists after systemctl stop")
	}
	if _, err := os.Lstat(control.SocketPath("qe0")); err == nil {
		t.Fatal("control socket still exists after stop")
	}
	if fi, err := os.Stat(control.Dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%s: %v, %v", control.Dir, fi.Mode(), err)
	}
}

// lowerKey reports whether a's public key is below b's, compared as the dial
// policy does.
func lowerKey(t *testing.T, a, b *node) bool {
	t.Helper()
	ka, err := keys.ParsePublic(a.pub)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := keys.ParsePublic(b.pub)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Compare(ka, kb) < 0
}
