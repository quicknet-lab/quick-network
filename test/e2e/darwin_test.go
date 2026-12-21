//go:build e2e && darwin

// On macOS the end-to-end test is one member on the host: there
// are no network namespaces, so traffic between members is tested by hand
// against a Linux member before a release. It needs root:
//
//	go build -o /tmp/qnet ./cmd/qnet
//	go test -c -tags e2e -o /tmp/e2e.test ./test/e2e
//	sudo QNET_BIN=/tmp/qnet /tmp/e2e.test -test.v
package e2e

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quicknet-lab/quick-network/internal/control"
	"github.com/quicknet-lab/quick-network/internal/keys"
)

func TestMain(m *testing.M) {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "e2e: needs root")
		os.Exit(1)
	}
	if os.Getenv("QNET_BIN") == "" {
		fmt.Fprintln(os.Stderr, "e2e: set QNET_BIN to a built qnet binary")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// TestDarwinMember runs one member with one unreachable peer: the utun
// comes up under the logical name, the own address answers (the data plane
// hands packets for it back to the kernel), the metrics endpoint answers on
// it, traffic to the peer reaches the data plane, and `qnet down` removes
// everything.
func TestDarwinMember(t *testing.T) {
	const ifname, own, peer = "qe0", "10.199.1.1", "10.199.1.2"
	bin := os.Getenv("QNET_BIN")
	dir := t.TempDir()
	priv, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	other, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ifname+".key"), []byte(keys.EncodePrivate(priv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, ifname+".conf")
	cfg := fmt.Sprintf("[Interface]\nPrivateKeyFile = %s.key\nAddress = %s/24\nMetricsPort = 9191\n\n[Peer]\nName = far\nPublicKey = %s\nEndpoint = 192.0.2.1:443\nAllowedIPs = %s/32\n",
		ifname, own, keys.EncodePublic(other.Public().(ed25519.PublicKey)), peer)
	if err := os.WriteFile(conf, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	cmd := exec.Command(bin, "up", "--debug", conf)
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() {
		cmd.Process.Kill()
		if t.Failed() {
			t.Logf("--- log ---\n%s", logs.String())
		}
	}()

	sock := control.SocketPath(ifname)
	var show *control.Show
	for deadline := time.Now().Add(10 * time.Second); show == nil; {
		if r, err := control.Query(sock, control.CmdShow); err == nil {
			show = r.Show
		} else if time.Now().After(deadline) {
			t.Fatalf("no answer on %s: %v", sock, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if show.Interface != ifname || !strings.HasPrefix(show.Device, "utun") {
		t.Fatalf("interface %q device %q", show.Interface, show.Device)
	}
	if ifi, err := net.InterfaceByName(show.Device); err != nil || ifi.MTU != 1280 {
		t.Fatalf("%s: %v %v", show.Device, ifi, err)
	}

	if out, err := exec.Command("ping", "-c", "1", "-t", "2", own).CombinedOutput(); err != nil {
		t.Fatalf("ping own address: %v\n%s", err, out)
	}
	ln, err := net.Listen("tcp4", own+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			io.Copy(c, c)
			c.Close()
		}
	}()
	c, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("TCP to own address: %v", err)
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 5)
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo %q %v", buf, err)
	}
	c.Close()

	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + own + ":9191/metrics")
	if err != nil {
		t.Fatalf("metrics on the own address: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Contains(body, []byte(`qnet_peer_state{peer="far",`)) {
		t.Fatalf("metrics: %s\n%.300s", resp.Status, body)
	}

	// The peer is never up: a packet to it is routed into the utun and
	// counted by the data plane.
	exec.Command("ping", "-c", "1", "-t", "1", peer).Run()
	r, err := control.Query(sock, control.CmdShow)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Show.Peers[0].Drops["not-connected"]; got == 0 {
		t.Fatalf("peer drops %v", r.Show.Peers[0].Drops)
	}

	if out, err := exec.Command(bin, "down", ifname).CombinedOutput(); err != nil {
		t.Fatalf("qnet down: %v\n%s", err, out)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("qnet up exited with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("qnet up still running after qnet down")
	}
	if _, err := net.InterfaceByName(show.Device); err == nil {
		t.Fatalf("%s still exists", show.Device)
	}
	if _, err := os.Stat(sock); err == nil {
		t.Fatalf("%s still exists", sock)
	}
}
