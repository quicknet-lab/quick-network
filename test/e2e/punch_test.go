//go:build e2e && linux

package e2e

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// router is a namespace on the shared bridge that NATs a private LAN behind
// its outer address, like a home router: it rewrites the LAN's source
// addresses (MASQUERADE) and lets in only replies to what went out. Its
// INPUT chain drops UDP from outside, so an unsolicited packet leaves no
// connection-tracking entry that would make the next mapping take another
// port. randomPorts makes it a symmetric NAT: a new random port for every
// destination.
type router struct {
	*node
	lan int // the LAN is 172.16.<lan>.0/24
}

func newRouter(t *testing.T, name string, lan int) *router {
	return &router{node: &node{t: t, name: name}, lan: lan}
}

// setup turns on forwarding and NAT; call after network().
func (r *router) setup(randomPorts bool) {
	r.t.Helper()
	r.sh("sysctl", "-qw", "net.ipv4.ip_forward=1")
	masq := []string{"iptables", "-t", "nat", "-A", "POSTROUTING", "-o", "eth0", "-j", "MASQUERADE"}
	if randomPorts {
		masq = append(masq, "--random-fully")
	}
	r.sh(masq...)
	r.sh("iptables", "-A", "INPUT", "-i", "eth0", "-p", "udp", "-j", "DROP")
}

// attach puts member n in its own namespace on the router's LAN, with the
// router as its default gateway.
func (r *router) attach(n *node) {
	t := r.t
	t.Helper()
	n.t = t
	n.ns = "qe-" + n.name
	n.outer = r.outer
	exec.Command("ip", "netns", "del", n.ns).Run()
	run(t, "ip", "netns", "add", n.ns)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", n.ns).Run() })
	run(t, "ip", "link", "add", "lan-"+n.name, "type", "veth", "peer", "name", "eth0", "netns", n.ns)
	run(t, "ip", "link", "set", "lan-"+n.name, "netns", r.ns)
	gw := fmt.Sprintf("172.16.%d.1", r.lan)
	r.sh("ip", "addr", "add", gw+"/24", "dev", "lan-"+n.name)
	r.sh("ip", "link", "set", "lan-"+n.name, "up")
	n.sh("ip", "addr", "add", fmt.Sprintf("172.16.%d.2/24", r.lan), "dev", "eth0")
	n.sh("ip", "link", "set", "eth0", "up")
	n.sh("ip", "link", "set", "lo", "up")
	n.sh("ip", "route", "add", "default", "via", gw)
}

// block drops everything between the router's LAN and addr, both ways.
func (r *router) block(addr string, on bool) {
	r.t.Helper()
	op := "-I"
	if !on {
		op = "-D"
	}
	r.sh("iptables", op, "FORWARD", "-s", addr, "-j", "DROP")
	r.sh("iptables", op, "FORWARD", "-d", addr, "-j", "DROP")
}

// punchNet: R open on the bridge (relay with Punch = true); A and B closed,
// each behind its own NAT router; C closed with a public address on the
// bridge; X an outside host for probes.
func punchNet(t *testing.T, randomPortsA bool) (r, a, b, c, x *node, natA, natB *router) {
	t.Helper()
	if _, err := exec.LookPath("iptables"); err != nil {
		t.Fatal("e2e: iptables not found")
	}
	r = member(t, "r", "10.77.0.1", true)
	r.relay, r.relayPeer, r.punch = true, true, true
	a = member(t, "a", "10.77.0.2", false)
	b = member(t, "b", "10.77.0.3", false)
	c = member(t, "c", "10.77.0.4", false)
	x = &node{t: t, name: "x"}
	natA, natB = newRouter(t, "na", 1), newRouter(t, "nb", 2)
	network(t, r, natA.node, natB.node, c, x)
	natA.setup(randomPortsA)
	natB.setup(false)
	natA.attach(a)
	natB.attach(b)
	r.configure(a, b, c)
	a.configure(r, b, c)
	b.configure(r, a, c)
	c.configure(r, a, b)
	for _, n := range []*node{r, a, b, c} {
		n.start()
	}
	for _, n := range []*node{a, b, c} {
		n.reach(r, 30*time.Second)
	}
	return r, a, b, c, x, natA, natB
}

// punched reports whether n has a direct, punched connection to the peer.
func (n *node) punched(peer string) bool {
	p := n.peer(peer)
	return p.State == "up" && p.Punched
}

// TestHolePunching: two members behind two NATs start on the relay and get a
// direct connection after the relay introduces them; the relay stops
// carrying their traffic. When the direct path dies they fall back to the
// relay and punch again once it is back. A closed member with a public
// address shows nothing to a scanner, before or after its listener starts.
func TestHolePunching(t *testing.T) {
	r, a, b, c, x, natA, natB := punchNet(t, false)

	// C does not listen before an introduction: a probe gets no answer.
	cAddr := r.peer("c").Endpoint
	if p := x.intrude(intruderTask{Probe: true, Endpoint: cAddr}); p.SawCert || p.Refused {
		t.Fatalf("closed member answered a probe before any introduction: %+v", p)
	}

	// The first packets go through R; R introduces A and B; they punch.
	start := time.Now()
	a.reach(b, 10*time.Second)
	a.waitFor("punched path to b", 10*time.Second, func() bool {
		a.ping(b.inner)
		return a.punched("b") && b.punched("a")
	})
	t.Logf("direct after %v; a: %s", time.Since(start).Round(100*time.Millisecond), a.peer("b").Endpoint)
	if ep := a.peer("b").Endpoint; !strings.HasPrefix(ep, natB.outer+":") {
		t.Fatalf("a: punched endpoint of b = %q, want %s:*", ep, natB.outer)
	}
	// The success is counted when the punch dial returns, just after the
	// connection shows up.
	a.waitFor("punch success counted", 5*time.Second, func() bool { return a.peer("b").PunchSuccesses > 0 })
	if p := a.peer("b"); p.PunchAttempts == 0 {
		t.Fatalf("a: punch attempts %d, successes %d", p.PunchAttempts, p.PunchSuccesses)
	}
	if s := r.show(); !s.Punch || s.Introductions != 1 {
		t.Fatalf("r: punch %v, introductions %d", s.Punch, s.Introductions)
	}
	// R no longer carries A–B traffic.
	fwd := r.show().Forwarded
	for range 10 {
		if !a.ping(b.inner) {
			t.Fatal("a: ping to b over the punched path failed")
		}
	}
	if got := r.show().Forwarded; got != fwd {
		t.Fatalf("r forwarded %d packets after the pair went direct", got-fwd)
	}

	// C is introduced to A on their first relayed packet; its listener starts
	// and admits only addresses R named. X is refused before TLS and sees no
	// certificate.
	c.reach(a, 10*time.Second)
	c.waitFor("punched path to a", 10*time.Second, func() bool {
		c.ping(a.inner)
		return c.punched("a") && a.punched("c")
	})
	if p := x.intrude(intruderTask{Probe: true, Endpoint: cAddr}); p.SawCert || !p.Refused {
		t.Fatalf("closed member's listener and a probe from an unnamed address: %+v", p)
	}

	// The direct path between the two NATs dies: after the idle timeout the
	// pair is back on R. Each side times out on its own clock, so wait for
	// both: until B's direct connection times out too, B still answers over
	// it and the answers are lost. The punch R starts then fails while the
	// path is still cut; once it is back, a later introduction punches again.
	natA.block(natB.outer, true)
	a.waitFor("fall back to r", 30*time.Second, func() bool {
		a.ping(b.inner)
		return a.peer("b").State == "relayed" && b.peer("a").State == "relayed"
	})
	if !a.ping(b.inner) {
		t.Fatal("a: no ping to b through r after the fallback")
	}
	time.Sleep(7 * time.Second)
	natA.block(natB.outer, false)
	start = time.Now()
	a.waitFor("punched path to b again", 120*time.Second, func() bool {
		a.ping(b.inner)
		return a.punched("b") && b.punched("a")
	})
	t.Logf("direct again after %v; r introductions %d", time.Since(start).Round(time.Second), r.show().Introductions)
}

// TestHolePunchingSymmetricNAT: behind a NAT that picks a new port for every
// destination the punch fails and the pair stays on the relay, which
// introduces it less and less often. Without Punch = true on the relay
// nobody is introduced.
func TestHolePunchingSymmetricNAT(t *testing.T) {
	r, a, b, c, _, _, _ := punchNet(t, true)
	// 35 s of traffic: introductions at 0 and 20 s, the next not before 50 s.
	deadline := time.Now().Add(35 * time.Second)
	for time.Now().Before(deadline) {
		if !a.ping(b.inner) {
			t.Fatal("a: ping to b through r failed")
		}
		if a.punched("b") {
			t.Fatal("punched through a symmetric NAT")
		}
		time.Sleep(500 * time.Millisecond)
	}
	if p := a.peer("b"); p.State != "relayed" || p.PunchAttempts == 0 || p.PunchSuccesses != 0 {
		t.Fatalf("a: peer b state %q, punch attempts %d, successes %d", p.State, p.PunchAttempts, p.PunchSuccesses)
	}
	if n := r.show().Introductions; n != 2 {
		t.Fatalf("r: %d introductions in 35 s, want 2", n)
	}

	// The same pair with Punch off on R: relayed, never introduced.
	r.stop()
	r.punch = false
	r.configure(a, b, c)
	r.start()
	a.reach(r, 45*time.Second)
	b.reach(r, 45*time.Second)
	attempts := a.peer("b").PunchAttempts
	for range 10 {
		if !a.ping(b.inner) {
			t.Fatal("a: ping to b through r failed")
		}
	}
	if s := r.show(); s.Punch || s.Introductions != 0 || a.peer("b").PunchAttempts != attempts {
		t.Fatalf("r: punch %v, introductions %d; a: attempts %d -> %d", s.Punch, s.Introductions, attempts, a.peer("b").PunchAttempts)
	}
}
