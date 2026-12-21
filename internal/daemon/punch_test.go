package daemon

import (
	"net/netip"
	"testing"
	"time"
)

var (
	addrA  = netip.MustParseAddrPort("198.51.100.7:40001")
	addrB  = netip.MustParseAddrPort("203.0.113.5:51000")
	addrB2 = netip.MustParseAddrPort("203.0.113.9:51000")
	addr6  = netip.MustParseAddrPort("[2001:db8::5]:51000")
)

func at(d time.Duration) int64 { return int64(d) }

func TestIntroducerBackoff(t *testing.T) {
	var in introducer
	s := time.Second
	// The pair stays on the relay with steady traffic: introductions 20 s,
	// 30 s, 30 s, 1 min, 2 min, 4 min apart, then every 5 min.
	want := []time.Duration{0, 20 * s, 50 * s, 80 * s, 140 * s, 260 * s, 500 * s, 800 * s}
	var got []time.Duration
	for now := time.Duration(0); now <= 900*s; now += s {
		if in.due(1, 2, addrA, addrB, at(now)) {
			got = append(got, now)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("introductions at %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("introductions at %v, want %v", got, want)
		}
	}
}

func TestIntroducerPunched(t *testing.T) {
	var in introducer
	s := time.Second
	if !in.due(1, 2, addrA, addrB, 0) {
		t.Fatal("first packet: no introduction")
	}
	// Packets just after the introduction, while the members dial.
	for _, now := range []time.Duration{s, 5 * s, 10 * s} {
		if in.due(1, 2, addrA, addrB, at(now)) {
			t.Fatalf("introduced again at %v", now)
		}
	}
	// The pair went direct; an hour later it falls back to the relay and is
	// introduced on its first forwarded packet, in either order.
	if !in.due(2, 1, addrB, addrA, at(time.Hour)) {
		t.Fatal("no introduction after falling back")
	}
}

func TestIntroducerAddressChange(t *testing.T) {
	var in introducer
	s := time.Second
	// Fail until the interval reaches 5 min: introductions at 0, 20, 50, 80,
	// 140, 260 and 500 s.
	var now time.Duration
	for ; now <= 509*s; now += s {
		in.due(1, 2, addrA, addrB, at(now))
	}
	// B moves 10 s after the last introduction: the interval starts at 20 s
	// again instead of 5 min.
	if in.due(1, 2, addrA, addrB2, at(now)) {
		t.Fatal("introduced within 20 s of the last introduction")
	}
	for ; !in.due(1, 2, addrA, addrB2, at(now)); now += s {
	}
	if now != 520*s {
		t.Fatalf("after the move introduced at %v, want 520s", now)
	}
}

func TestIntroducerIdleRestart(t *testing.T) {
	var in introducer
	s := time.Second
	// Steady traffic for 5 min: introductions up to 260 s, the next one due
	// only 4 min later.
	for now := time.Duration(0); now <= 300*s; now += s {
		in.due(1, 2, addrA, addrB, at(now))
	}
	// Nothing forwarded for 100 s (the pair went direct, then fell back):
	// introduced on its first packet, and the schedule starts over.
	var got []time.Duration
	for now := 400 * s; now <= 480*s; now += s {
		if in.due(1, 2, addrA, addrB, at(now)) {
			got = append(got, now)
		}
	}
	want := []time.Duration{400 * s, 420 * s, 450 * s, 480 * s}
	if len(got) != len(want) {
		t.Fatalf("introductions at %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("introductions at %v, want %v", got, want)
		}
	}
}

func TestIntroDelays(t *testing.T) {
	ms := time.Millisecond
	for _, c := range []struct{ rttP, rttQ, p, q time.Duration }{
		{200 * ms, 100 * ms, 0, 50 * ms},
		{100 * ms, 200 * ms, 50 * ms, 0},
		{100 * ms, 100 * ms, 0, 0},
		{0, 200 * ms, 0, 0},
		{3 * time.Second, 100 * ms, 0, introAlignMax},
	} {
		if p, q := introDelays(c.rttP, c.rttQ); p != c.p || q != c.q {
			t.Errorf("introDelays(%v, %v) = %v, %v, want %v, %v", c.rttP, c.rttQ, p, q, c.p, c.q)
		}
	}
}

func TestIntroducerFamilies(t *testing.T) {
	var in introducer
	if in.due(1, 2, addrA, addr6, 0) || in.due(1, 2, addr6, addrA, 0) {
		t.Fatal("IPv4 and IPv6 member introduced")
	}
	if in.due(1, 2, netip.AddrPort{}, addrB, 0) {
		t.Fatal("introduced without an address")
	}
	if !in.due(1, 2, netip.MustParseAddrPort("[2001:db8::1]:443"), addr6, 0) {
		t.Fatal("two IPv6 members not introduced")
	}
}

func TestIntroducerDrop(t *testing.T) {
	var in introducer
	in.due(1, 2, addrA, addrB, 0)
	in.due(1, 3, addrA, addrB2, 0)
	in.due(2, 3, addrB, addrB2, 0)
	in.drop(1)
	if len(in.pairs) != 1 {
		t.Fatalf("%d pairs left, want 1", len(in.pairs))
	}
	// A pair dropped on disconnect is introduced at once on its next packet.
	if !in.due(1, 2, addrA, addrB, int64(time.Second)) {
		t.Fatal("no introduction after reconnect")
	}
}
