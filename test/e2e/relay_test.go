//go:build e2e && linux

package e2e

import (
	"testing"
	"time"
)

// TestRelay: two closed members reach each other through an open relay
// member; without Relay = true on it nothing passes, and a spoofed source
// sent through it is dropped there.
func TestRelay(t *testing.T) {
	r := member(t, "r", "10.77.0.1", true)
	r.relay, r.relayPeer = true, true
	a := member(t, "a", "10.77.0.2", false)
	b := member(t, "b", "10.77.0.3", false)
	// D is configured everywhere but never runs: its address is the one A
	// tries to spoof.
	d := member(t, "d", "10.77.0.4", false)
	network(t, r, a, b)
	r.configure(a, b, d)
	a.configure(r, b, d)
	b.configure(r, a, d)
	for _, n := range []*node{r, a, b} {
		n.start()
	}

	a.reach(b, 30*time.Second)
	b.reach(a, 5*time.Second)
	// A's traffic with B is counted on B, and on R as carried for others.
	if p := a.peer("b"); p.State != "relayed" || p.Via != "r" || p.TxPackets == 0 || p.RxPackets == 0 {
		t.Fatalf("a: peer b = state %q via %q tx %d rx %d", p.State, p.Via, p.TxPackets, p.RxPackets)
	}
	if p := a.peer("r"); p.State != "up" || p.Via != "" || p.RelayTxPackets == 0 || p.RelayRxPackets == 0 {
		t.Fatalf("a: peer r = state %q via %q relay tx %d rx %d", p.State, p.Via, p.RelayTxPackets, p.RelayRxPackets)
	}
	if s := r.show(); !s.Relay || s.Forwarded == 0 {
		t.Fatalf("r: relay %v, forwarded %d", s.Relay, s.Forwarded)
	}
	if p := r.peer("a"); p.RelayRxPackets == 0 || p.RelayTxPackets == 0 {
		t.Fatalf("r: peer a relay rx %d tx %d", p.RelayRxPackets, p.RelayTxPackets)
	}

	tcp := iperf(t, b, a)
	t.Logf("TCP through the relay: %.1f Mbit/s", tcp.End.SumReceived.BitsPerSecond/1e6)
	if tcp.End.SumReceived.BitsPerSecond < 5e6 {
		t.Fatalf("TCP throughput %.1f Mbit/s", tcp.End.SumReceived.BitsPerSecond/1e6)
	}

	// A claims D's address and sends to B through the relay: R drops it.
	a.sh("ip", "addr", "add", d.inner+"/32", "dev", a.ifname)
	spoofedBefore := r.peer("a").Drops["spoofed-source"]
	rxBefore := b.rxPackets()
	for range 3 {
		if a.ping(b.inner, "-I", d.inner) {
			t.Fatal("a ping with a spoofed source was answered through the relay")
		}
	}
	if got := r.peer("a").Drops["spoofed-source"] - spoofedBefore; got < 3 {
		t.Fatalf("r: spoofed-source drops from a = %d, want at least 3", got)
	}
	if after := b.rxPackets(); after != rxBefore {
		t.Fatalf("%d spoofed packets reached B's interface", after-rxBefore)
	}

	// The same network with Relay = false on R: nothing passes between A and B.
	r.stop()
	r.relay = false
	r.configure(a, b, d)
	r.start()
	a.reach(r, 45*time.Second)
	b.reach(r, 45*time.Second)
	for range 3 {
		if a.ping(b.inner) {
			t.Fatal("a reached b through a member without Relay = true")
		}
	}
	if s := r.show(); s.Relay || s.Forwarded != 0 {
		t.Fatalf("r: relay %v, forwarded %d", s.Relay, s.Forwarded)
	}
	if got := r.peer("a").Drops["not-for-us"]; got < 3 {
		t.Fatalf("r: not-for-us drops from a = %d, want at least 3", got)
	}
}
