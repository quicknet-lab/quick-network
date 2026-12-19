package route

import (
	"net/netip"
	"testing"
)

func a(s string) uint32 { return U32(netip.MustParseAddr(s)) }

func prefixes(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestLongestPrefixMatch(t *testing.T) {
	tab, err := New([][]netip.Prefix{
		prefixes("10.77.0.0/16"),
		prefixes("10.77.1.0/24"),
		prefixes("10.77.1.7/32", "10.77.2.0/31"),
		prefixes("0.0.0.0/0"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]int{
		"10.77.0.1":   0,
		"10.77.255.1": 0,
		"10.77.1.1":   1,
		"10.77.1.255": 1,
		"10.77.1.7":   2,
		"10.77.2.0":   2,
		"10.77.2.1":   2,
		"10.77.2.2":   0,
		"10.78.0.1":   3,
		"8.8.8.8":     3,
	} {
		got, ok := tab.Lookup(a(addr))
		if !ok || got != want {
			t.Errorf("Lookup(%s) = %d, %v; want %d", addr, got, ok, want)
		}
	}
}

func TestNoMatch(t *testing.T) {
	tab, err := New([][]netip.Prefix{prefixes("10.77.0.2/32"), prefixes("10.77.0.16/28")})
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"10.77.0.1", "10.77.0.3", "10.77.0.32", "10.77.0.255", "255.255.255.255", "224.0.0.1", "0.0.0.0"} {
		if p, ok := tab.Lookup(a(addr)); ok {
			t.Errorf("Lookup(%s) = %d", addr, p)
		}
	}
	if p, ok := tab.Lookup(a("10.77.0.20")); p != 1 || !ok {
		t.Errorf("Lookup(10.77.0.20) = %d, %v", p, ok)
	}
	empty, _ := New(nil)
	if _, ok := empty.Lookup(a("10.0.0.1")); ok {
		t.Error("empty table matched")
	}
}

func TestNewRejects(t *testing.T) {
	if _, err := New([][]netip.Prefix{prefixes("10.0.0.0/8"), prefixes("10.0.0.0/8")}); err == nil {
		t.Error("duplicate prefix accepted")
	}
	if _, err := New([][]netip.Prefix{prefixes("10.0.0.5/8"), prefixes("10.0.0.0/8")}); err == nil {
		t.Error("duplicate prefix with host bits accepted")
	}
	if _, err := New([][]netip.Prefix{prefixes("fd00::/64")}); err == nil {
		t.Error("IPv6 prefix accepted")
	}
	if _, err := New([][]netip.Prefix{{netip.Prefix{}}}); err == nil {
		t.Error("invalid prefix accepted")
	}
}

func TestInbound(t *testing.T) {
	// self 10.77.0.1; peer 0 = 10.77.0.2/32, peer 1 = 10.77.0.16/28.
	tab, err := New([][]netip.Prefix{prefixes("10.77.0.2/32"), prefixes("10.77.0.16/28")})
	if err != nil {
		t.Fatal(err)
	}
	self := a("10.77.0.1")
	tests := []struct {
		peer     int
		src, dst string
		want     Verdict
	}{
		{0, "10.77.0.2", "10.77.0.1", OK},
		{1, "10.77.0.17", "10.77.0.1", OK},
		{1, "10.77.0.31", "10.77.0.1", OK},
		// Source of another member: spoofing.
		{0, "10.77.0.17", "10.77.0.1", SpoofedSource},
		{1, "10.77.0.2", "10.77.0.1", SpoofedSource},
		// Source outside every AllowedIPs, or our own address.
		{0, "10.77.0.3", "10.77.0.1", SpoofedSource},
		{0, "8.8.8.8", "10.77.0.1", SpoofedSource},
		{0, "10.77.0.1", "10.77.0.1", SpoofedSource},
		// Valid source, but meant for someone else: no forwarding.
		{0, "10.77.0.2", "10.77.0.17", NotForUs},
		{0, "10.77.0.2", "8.8.8.8", NotForUs},
		{0, "10.77.0.2", "10.77.0.255", NotForUs},
		{0, "10.77.0.2", "224.0.0.1", NotForUs},
		// Source is checked first.
		{0, "10.77.0.17", "8.8.8.8", SpoofedSource},
	}
	for _, tt := range tests {
		if got, _ := tab.Inbound(tt.peer, a(tt.src), a(tt.dst), self, Relay{}); got != tt.want {
			t.Errorf("Inbound(peer %d, %s -> %s) = %v, want %v", tt.peer, tt.src, tt.dst, got, tt.want)
		}
	}
}

func TestInboundRelay(t *testing.T) {
	// Peer 0 is a relay peer (10.77.0.2), peers 1 and 2 are others.
	tab, err := New([][]netip.Prefix{
		{netip.MustParsePrefix("10.77.0.2/32")},
		{netip.MustParsePrefix("10.77.0.3/32")},
		{netip.MustParsePrefix("10.77.0.16/28")},
	})
	if err != nil {
		t.Fatal(err)
	}
	self := a("10.77.0.1")
	via := Relay{FromRelayPeer: true}
	fwd := Relay{Forwarding: true}
	tests := []struct {
		name     string
		peer     int
		src, dst string
		r        Relay
		want     Verdict
		to       int
	}{
		// A member using peer 0 as its relay.
		{"relayed source accepted", 0, "10.77.0.3", "10.77.0.1", via, OK, 0},
		{"relayed source of a range", 0, "10.77.0.20", "10.77.0.1", via, OK, 0},
		{"relay's own source", 0, "10.77.0.2", "10.77.0.1", via, OK, 0},
		{"relayed source outside every peer", 0, "10.77.0.99", "10.77.0.1", via, SpoofedSource, 0},
		{"relayed own address as source", 0, "10.77.0.1", "10.77.0.1", via, SpoofedSource, 0},
		{"relayed, not for us", 0, "10.77.0.3", "10.77.0.20", via, NotForUs, 0},
		{"other peer's source from a non-relay peer", 1, "10.77.0.20", "10.77.0.1", Relay{}, SpoofedSource, 0},

		// A relay member.
		{"forward to another peer", 1, "10.77.0.3", "10.77.0.20", fwd, Forward, 2},
		{"forward to the other way", 2, "10.77.0.17", "10.77.0.3", fwd, Forward, 1},
		{"for the relay itself", 1, "10.77.0.3", "10.77.0.1", fwd, OK, 0},
		{"never back to the sender", 2, "10.77.0.17", "10.77.0.18", fwd, NotForUs, 0},
		{"destination outside every peer", 1, "10.77.0.3", "10.77.0.99", fwd, NotForUs, 0},
		{"destination outside the network", 1, "10.77.0.3", "8.8.8.8", fwd, NotForUs, 0},
		{"spoofed source is not forwarded", 1, "10.77.0.2", "10.77.0.20", fwd, SpoofedSource, 0},
		{"not a relay: no forwarding", 1, "10.77.0.3", "10.77.0.20", Relay{}, NotForUs, 0},

		// A relay member that also uses a relay: a relayed packet is never relayed again.
		{"no re-relay", 0, "10.77.0.3", "10.77.0.20", Relay{FromRelayPeer: true, Forwarding: true}, NotForUs, 0},
		{"relay peer's own packet is forwarded", 0, "10.77.0.2", "10.77.0.20", Relay{FromRelayPeer: true, Forwarding: true}, Forward, 2},
	}
	for _, tt := range tests {
		v, to := tab.Inbound(tt.peer, a(tt.src), a(tt.dst), self, tt.r)
		if v != tt.want || to != tt.to {
			t.Errorf("%s: Inbound(peer %d, %s -> %s, %+v) = %v, %d; want %v, %d", tt.name, tt.peer, tt.src, tt.dst, tt.r, v, to, tt.want, tt.to)
		}
	}
}

func BenchmarkLookup(b *testing.B) {
	var allowed [][]netip.Prefix
	for i := range 250 {
		allowed = append(allowed, []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 77, 0, byte(i + 2)}), 32)})
	}
	tab, err := New(allowed)
	if err != nil {
		b.Fatal(err)
	}
	dst := a("10.77.0.200")
	for b.Loop() {
		tab.Lookup(dst)
	}
}
