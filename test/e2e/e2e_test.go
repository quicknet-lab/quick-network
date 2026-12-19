//go:build e2e && linux

package e2e

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/quicknet-lab/quick-network/internal/control"
)

// mesh starts A and B (open) and C (closed: no ListenPort) with each other as
// peers.
func mesh(t *testing.T) (a, b, c *node) {
	a = member(t, "a", "10.77.0.1", true)
	b = member(t, "b", "10.77.0.2", true)
	c = member(t, "c", "10.77.0.3", false)
	network(t, a, b, c)
	a.configure(b, c)
	b.configure(a, c)
	c.configure(a, b)
	for _, n := range []*node{a, b, c} {
		n.start()
	}
	return a, b, c
}

// TestMesh: full mesh, ping between all pairs; the closed
// member reaches the open ones by dialing them.
func TestMesh(t *testing.T) {
	a, b, c := mesh(t)
	nodes := []*node{a, b, c}
	for _, from := range nodes {
		for _, to := range nodes {
			if from != to {
				from.reach(to, 30*time.Second)
			}
		}
	}
	if out := c.sh("ss", "-Huln", "sport", "=", fmt.Sprintf(":%d", port)); strings.TrimSpace(out) != "" {
		t.Fatalf("the closed member listens on %d:\n%s", port, out)
	}
	for _, n := range nodes {
		for _, p := range n.show().Peers {
			if p.State != "up" {
				t.Fatalf("%s: peer %s is %s", n.name, p.Name, p.State)
			}
		}
	}
	if s := c.show(); s.ListenPort != 0 || len(s.Peers) != 2 {
		t.Fatalf("c: show %+v", s)
	}

	// qnet down stops the daemon; the interface and the socket go away.
	b.sh(qnetBin, "down", b.ifname)
	b.mu.Lock()
	cmd := b.cmd
	b.mu.Unlock()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("b exited with %v after qnet down", err)
	}
	if b.hasInterface() {
		t.Fatal("interface still exists after qnet down")
	}
	// SIGTERM does the same.
	a.stop()
	if a.hasInterface() {
		t.Fatal("interface still exists after SIGTERM")
	}
	if _, err := control.Query(control.SocketPath(a.ifname), control.CmdShow); err == nil {
		t.Fatal("control socket still answers after stop")
	}
}

func pair(t *testing.T) (a, b *node) {
	a = member(t, "a", "10.77.0.1", true)
	b = member(t, "b", "10.77.0.2", true)
	network(t, a, b)
	a.configure(b)
	b.configure(a)
	a.start()
	b.start()
	a.reach(b, 30*time.Second)
	return a, b
}

type iperfResult struct {
	End struct {
		SumReceived struct {
			BitsPerSecond float64 `json:"bits_per_second"`
		} `json:"sum_received"`
		Sum struct {
			BitsPerSecond float64 `json:"bits_per_second"`
			LostPercent   float64 `json:"lost_percent"`
		} `json:"sum"`
	} `json:"end"`
}

func iperf(t *testing.T, server, client *node, args ...string) iperfResult {
	t.Helper()
	srv := server.exec("iperf3", "-s", "-1", "-B", server.inner)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { srv.Process.Kill(); srv.Wait() }()
	time.Sleep(500 * time.Millisecond)
	out := client.sh(append([]string{"iperf3", "-c", server.inner, "-t", "5", "-J"}, args...)...)
	var r iperfResult
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("iperf3 output: %v\n%s", err, out)
	}
	return r
}

// TestIperf: iperf3 TCP and UDP between two members.
func TestIperf(t *testing.T) {
	a, b := pair(t)
	tcp := iperf(t, b, a)
	t.Logf("TCP: %.1f Mbit/s", tcp.End.SumReceived.BitsPerSecond/1e6)
	if tcp.End.SumReceived.BitsPerSecond < 5e6 {
		t.Fatalf("TCP throughput %.1f Mbit/s", tcp.End.SumReceived.BitsPerSecond/1e6)
	}
	udp := iperf(t, b, a, "-u", "-b", "20M")
	t.Logf("UDP: %.1f Mbit/s, %.2f%% lost", udp.End.Sum.BitsPerSecond/1e6, udp.End.Sum.LostPercent)
	if udp.End.Sum.LostPercent > 5 {
		t.Fatalf("UDP lost %.2f%%", udp.End.Sum.LostPercent)
	}
	p := a.peer("b")
	t.Logf("a -> b: %d packets sent, %d fragmented", p.TxPackets, p.Fragmented)
	if p.Fragmented*100 > p.TxPackets {
		t.Fatalf("%d of %d packets fragmented (more than 1%%)", p.Fragmented, p.TxPackets)
	}
}

// TestLinkCut: a link cut for 30 s heals without a restart.
func TestLinkCut(t *testing.T) {
	a, b := pair(t)
	a.sh("tc", "qdisc", "add", "dev", "eth0", "root", "netem", "loss", "100%")
	time.Sleep(30 * time.Second)
	if a.ping(b.inner) {
		t.Fatal("ping went through a cut link")
	}
	a.sh("tc", "qdisc", "del", "dev", "eth0", "root")
	// Backoff is at most 30 s, plus a handshake.
	a.reach(b, 45*time.Second)
	b.reach(a, 5*time.Second)
}

// TestQuietLink: a quiet link stays up for 5 minutes.
func TestQuietLink(t *testing.T) {
	if testing.Short() {
		t.Skip("5 minutes")
	}
	a, b := pair(t)
	time.Sleep(5 * time.Minute)
	if !a.ping(b.inner, "-W", "2") {
		t.Fatal("no answer after 5 quiet minutes")
	}
	for _, n := range []*node{a, b} {
		if strings.Contains(n.log(), "peer down") {
			t.Fatalf("%s: the link went down while quiet:\n%s", n.name, n.log())
		}
	}
}

// TestSpoofedSource: a packet with a spoofed source (another member's address) is dropped
// and never reaches the receiver's interface.
func TestSpoofedSource(t *testing.T) {
	a, b, c := mesh(t)
	b.reach(a, 30*time.Second)
	c.reach(a, 30*time.Second)

	// B claims C's address and sends from it.
	b.sh("ip", "addr", "add", c.inner+"/32", "dev", b.ifname)
	before := a.rxPackets()
	for range 3 {
		if b.ping(a.inner, "-I", c.inner) {
			t.Fatal("a ping with a spoofed source was answered")
		}
	}
	if after := a.rxPackets(); after != before {
		t.Fatalf("%d spoofed packets reached A's qnet0", after-before)
	}
	// Sanity: B's own address still works and is counted.
	if !b.ping(a.inner, "-I", b.inner) {
		t.Fatal("B's own ping failed")
	}
	if a.rxPackets() == before {
		t.Fatal("rx counter did not move")
	}
	if got := a.peer("b").Drops["spoofed-source"]; got < 3 {
		t.Fatalf("spoofed-source drops from b = %d, want at least 3", got)
	}
	if got := a.peer("c").Drops["spoofed-source"]; got != 0 {
		t.Fatalf("spoofed-source drops counted against c: %d", got)
	}
}

func init() {
	// Tools the tests need.
	for _, tool := range []string{"ip", "ping", "tc", "iperf3", "ss"} {
		if _, err := exec.LookPath(tool); err != nil {
			panic("e2e: " + tool + " not found")
		}
	}
}
