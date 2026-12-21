//go:build e2e && linux

// Package e2e runs qnet daemons in Linux network namespaces. It
// needs root, iproute2, ping, tc (netem), iperf3 and curl:
//
//	go build -o /tmp/qnet ./cmd/qnet
//	go test -c -tags e2e -o /tmp/e2e.test ./test/e2e
//	sudo QNET_BIN=/tmp/qnet /tmp/e2e.test -test.v
package e2e

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/quicknet-lab/quick-network/internal/control"
	"github.com/quicknet-lab/quick-network/internal/keys"
)

var qnetBin string

func TestMain(m *testing.M) {
	if env := os.Getenv(intruderEnv); env != "" {
		intruder(env)
		return
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "e2e: needs root")
		os.Exit(1)
	}
	qnetBin = os.Getenv("QNET_BIN")
	if qnetBin == "" {
		fmt.Fprintln(os.Stderr, "e2e: set QNET_BIN to a built qnet binary")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

const (
	switchNS = "qe-sw"
	port     = 443
)

// node is one member in its own network namespace.
type node struct {
	t      *testing.T
	name   string // also the namespace suffix
	ns     string // "" for the host's own namespace
	ifname string // q<name>0, so control sockets in /run/qnet do not collide
	outer  string // 192.0.2.N, on the shared bridge
	inner  string // 10.77.0.N
	listen bool
	relay  bool // Relay = true in [Interface]: forwards between its peers
	punch  bool // Punch = true in [Interface]: introduces the peers it forwards between
	// relayPeer: the others mark it Relay = true in their [Peer] section.
	relayPeer bool
	metrics   bool // MetricsPort = metricsPort in [Interface]
	pub       string
	dir       string

	mu   sync.Mutex
	cmd  *exec.Cmd
	logs *bytes.Buffer
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func (n *node) exec(args ...string) *exec.Cmd {
	if n.ns == "" {
		return exec.Command(args[0], args[1:]...)
	}
	return exec.Command("ip", append([]string{"netns", "exec", n.ns}, args...)...)
}

func (n *node) sh(args ...string) string {
	n.t.Helper()
	out, err := n.exec(args...).CombinedOutput()
	if err != nil {
		n.t.Fatalf("%s: %s: %v\n%s", n.name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

// network creates the switch namespace and one namespace per node, each
// joined to the bridge by a veth pair named "eth0" inside the node.
func network(t *testing.T, nodes ...*node) {
	t.Helper()
	exec.Command("ip", "netns", "del", switchNS).Run()
	run(t, "ip", "netns", "add", switchNS)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", switchNS).Run() })
	run(t, "ip", "-n", switchNS, "link", "add", "br0", "type", "bridge")
	run(t, "ip", "-n", switchNS, "link", "set", "br0", "up")
	for i, n := range nodes {
		n.t = t
		n.ns = "qe-" + n.name
		n.outer = fmt.Sprintf("192.0.2.%d", i+1)
		exec.Command("ip", "netns", "del", n.ns).Run()
		run(t, "ip", "netns", "add", n.ns)
		t.Cleanup(func() { exec.Command("ip", "netns", "del", n.ns).Run() })
		host := "s-" + n.name
		run(t, "ip", "link", "add", host, "type", "veth", "peer", "name", "eth0", "netns", n.ns)
		run(t, "ip", "link", "set", host, "netns", switchNS)
		run(t, "ip", "-n", switchNS, "link", "set", host, "master", "br0", "up")
		run(t, "ip", "-n", n.ns, "addr", "add", n.outer+"/24", "dev", "eth0")
		run(t, "ip", "-n", n.ns, "link", "set", "eth0", "up")
		run(t, "ip", "-n", n.ns, "link", "set", "lo", "up")
	}
}

// hostLink joins the host's own namespace to the bridge as 192.0.2.100, for
// a member run by systemd on the host.
func hostLink(t *testing.T) string {
	t.Helper()
	const addr = "192.0.2.100"
	exec.Command("ip", "link", "del", "qe-host").Run()
	run(t, "ip", "link", "add", "qe-host", "type", "veth", "peer", "name", "s-host", "netns", switchNS)
	t.Cleanup(func() { exec.Command("ip", "link", "del", "qe-host").Run() })
	run(t, "ip", "-n", switchNS, "link", "set", "s-host", "master", "br0", "up")
	run(t, "ip", "addr", "add", addr+"/24", "dev", "qe-host")
	run(t, "ip", "link", "set", "qe-host", "up")
	return addr
}

// member makes a node with a fresh key; listen=false makes it a closed member.
func member(t *testing.T, name, inner string, listen bool) *node {
	t.Helper()
	n := &node{t: t, name: name, ifname: "q" + name + "0", inner: inner, listen: listen, dir: t.TempDir()}
	n.writeKey()
	return n
}

func (n *node) writeKey() {
	n.t.Helper()
	priv, err := keys.Generate()
	if err != nil {
		n.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(n.dir, n.ifname+".key"), []byte(keys.EncodePrivate(priv)+"\n"), 0o600); err != nil {
		n.t.Fatal(err)
	}
	n.pub = keys.EncodePublic(priv.Public().(ed25519.PublicKey))
}

// configure writes the node's config listing peers.
func (n *node) configure(peers ...*node) {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKeyFile = %s.key\nAddress = %s/24\n", n.ifname, n.inner)
	if n.listen {
		fmt.Fprintf(&b, "ListenPort = %d\n", port)
	}
	if n.relay {
		fmt.Fprintf(&b, "Relay = true\n")
	}
	if n.punch {
		fmt.Fprintf(&b, "Punch = true\n")
	}
	if n.metrics {
		fmt.Fprintf(&b, "MetricsPort = %d\n", metricsPort)
	}
	for _, p := range peers {
		fmt.Fprintf(&b, "\n[Peer]\nName = %s\nPublicKey = %s\nAllowedIPs = %s/32\n", p.name, p.pub, p.inner)
		if p.listen {
			fmt.Fprintf(&b, "Endpoint = %s:%d\n", p.outer, port)
		}
		if p.relayPeer {
			fmt.Fprintf(&b, "Relay = true\n")
		}
	}
	if err := os.WriteFile(n.confPath(), []byte(b.String()), 0o600); err != nil {
		n.t.Fatal(err)
	}
}

// start runs `qnet up --debug` in the node's namespace.
func (n *node) start() {
	n.t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	n.logs = &bytes.Buffer{}
	n.cmd = n.exec(qnetBin, "up", "--debug", n.confPath())
	// One locked writer for both: a bare *bytes.Buffer as Stdout would get
	// ReadFrom, which truncates what stderr wrote meanwhile.
	w := &lockedWriter{mu: &n.mu, w: n.logs}
	n.cmd.Stdout = w
	n.cmd.Stderr = w
	if err := n.cmd.Start(); err != nil {
		n.t.Fatal(err)
	}
	cmd := n.cmd
	n.t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
		}
		if n.t.Failed() {
			n.t.Logf("--- log of %s ---\n%s", n.name, n.log())
		}
	})
	n.waitFor("interface", 10*time.Second, n.hasInterface)
}

func (n *node) confPath() string { return filepath.Join(n.dir, n.ifname+".conf") }

func (n *node) hasInterface() bool { return n.exec("ip", "link", "show", n.ifname).Run() == nil }

// show asks the node's daemon for its state over the control socket.
func (n *node) show() *control.Show {
	n.t.Helper()
	r, err := control.Query(control.SocketPath(n.ifname), control.CmdShow)
	if err != nil {
		n.t.Fatalf("%s: show: %v", n.name, err)
	}
	return r.Show
}

// peer returns the show entry for the peer named name.
func (n *node) peer(name string) control.Peer {
	n.t.Helper()
	for _, p := range n.show().Peers {
		if p.Name == name {
			return p
		}
	}
	n.t.Fatalf("%s: no peer %s in show", n.name, name)
	return control.Peer{}
}

// stop sends SIGTERM and waits for a clean exit.
func (n *node) stop() {
	n.t.Helper()
	n.cmd.Process.Signal(syscall.SIGTERM)
	if err := n.cmd.Wait(); err != nil {
		n.t.Fatalf("%s: qnet exited with %v", n.name, err)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (n *node) log() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.logs.String()
}

func (n *node) waitFor(what string, d time.Duration, cond func() bool) {
	n.t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	n.t.Fatalf("%s: no %s after %v", n.name, what, d)
}

// ping sends one echo request over qnet0 and reports whether it was answered.
func (n *node) ping(to string, extra ...string) bool {
	args := append([]string{"ping", "-c", "1", "-W", "1"}, extra...)
	return n.exec(append(args, to)...).Run() == nil
}

// reach waits until n can ping to.
func (n *node) reach(to *node, d time.Duration) {
	n.t.Helper()
	n.waitFor("ping to "+to.name, d, func() bool { return n.ping(to.inner) })
}

// rxPackets reads the packets qnet wrote into the node's qnet0.
func (n *node) rxPackets() uint64 {
	n.t.Helper()
	out := strings.TrimSpace(n.sh("cat", "/sys/class/net/"+n.ifname+"/statistics/rx_packets"))
	v, err := strconv.ParseUint(out, 10, 64)
	if err != nil {
		n.t.Fatal(err)
	}
	return v
}
