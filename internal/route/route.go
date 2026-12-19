// Package route is the AllowedIPs table (cryptokey routing): it maps
// an IPv4 address to the peer whose AllowedIPs contain it, by longest-prefix
// match, and checks the addresses of inbound packets.
package route

import (
	"fmt"
	"net/netip"
	"slices"
)

// Table maps IPv4 prefixes to peer indexes. It is immutable after New and
// safe for concurrent use.
type Table struct {
	// lengths holds the prefix lengths in use, longest first; byLen[bits]
	// maps a masked address to its peer.
	lengths []int
	byLen   [33]map[uint32]int
}

// New builds a table; allowed[i] are the AllowedIPs of peer i. Prefixes must
// be IPv4; an exact duplicate prefix is an error.
func New(allowed [][]netip.Prefix) (*Table, error) {
	t := &Table{}
	for peer, prefixes := range allowed {
		for _, p := range prefixes {
			if !p.Addr().Is4() || !p.IsValid() {
				return nil, fmt.Errorf("route: %v is not an IPv4 prefix", p)
			}
			bits := p.Bits()
			if t.byLen[bits] == nil {
				t.byLen[bits] = make(map[uint32]int)
				t.lengths = append(t.lengths, bits)
			}
			key := U32(p.Masked().Addr())
			if other, dup := t.byLen[bits][key]; dup {
				return nil, fmt.Errorf("route: %v is given to peers %d and %d", p.Masked(), other, peer)
			}
			t.byLen[bits][key] = peer
		}
	}
	slices.SortFunc(t.lengths, func(a, b int) int { return b - a })
	return t, nil
}

// Lookup returns the peer whose longest matching prefix contains addr.
func (t *Table) Lookup(addr uint32) (peer int, ok bool) {
	for _, bits := range t.lengths {
		if peer, ok = t.byLen[bits][addr&mask(bits)]; ok {
			return peer, true
		}
	}
	return 0, false
}

func mask(bits int) uint32 {
	if bits == 0 {
		return 0
	}
	return ^uint32(0) << (32 - bits)
}

// Verdict is the result of checking an inbound packet; a non-OK verdict
// names the reason it is dropped, except Forward.
type Verdict uint8

const (
	OK Verdict = iota
	// SpoofedSource: an inbound source is outside the sending peer's AllowedIPs
	// (or, from a relay peer, outside every peer's).
	SpoofedSource
	// NotForUs: an inbound destination is not this member's own address and
	// the packet is not to be forwarded.
	NotForUs
	// Forward: a relay member passes the packet on to another peer.
	Forward
)

// Relay says how relaying applies to one inbound packet.
type Relay struct {
	// FromRelayPeer: the sender is a relay peer, so a source inside any
	// peer's AllowedIPs is accepted (a relayed packet), not only its own.
	FromRelayPeer bool
	// Forwarding: this member is a relay member; a packet from a peer's own
	// address for another peer is forwarded.
	Forwarding bool
}

// Inbound checks a packet received from peer: its source must be inside that
// peer's AllowedIPs (anti-spoofing) and its destination must be self. With
// r.FromRelayPeer a source of any other peer is accepted too, for self only.
// With r.Forwarding a packet from the peer's own AllowedIPs to another peer
// gets Forward and that peer's index; a relayed packet is never forwarded
// again, and never back to its sender.
func (t *Table) Inbound(peer int, src, dst, self uint32, r Relay) (v Verdict, to int) {
	owner, ok := t.Lookup(src)
	switch {
	case !ok || owner != peer && !r.FromRelayPeer:
		return SpoofedSource, 0
	case dst == self:
		return OK, 0
	case owner != peer || !r.Forwarding:
		return NotForUs, 0
	}
	if to, ok = t.Lookup(dst); ok && to != peer {
		return Forward, to
	}
	return NotForUs, 0
}

// U32 converts an IPv4 address to its big-endian integer form; it panics on
// anything but IPv4.
func U32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}
