package daemon

import (
	"net/netip"
	"sync"
	"time"
)

// introSchedule is the wait before each next introduction of a pair that
// stays on a relay member: short at first, since a punch can fail for
// reasons that pass within seconds (which side's packet reached a NAT
// first), then doubling up to 5 min. 30 s outlasts the state a NAT keeps
// for an unanswered UDP packet (30 s in Linux conntrack).
var introSchedule = []time.Duration{
	20 * time.Second, 30 * time.Second, 30 * time.Second, time.Minute,
	2 * time.Minute, 4 * time.Minute, 5 * time.Minute,
}

const (
	// A pair still forwarded this long after an introduction did not get a
	// direct connection from it (a punch dial times out after 5 s).
	introGrace = 10 * time.Second
	// A pair not forwarded for this long went direct or was quiet: its next
	// forwarded packet starts the schedule over instead of counting the last
	// introduction as failed.
	introIdle = time.Minute
	// introAlignMax bounds how long the introduction to the nearer member
	// is held back (see introDelays).
	introAlignMax = 500 * time.Millisecond
)

// pairKey names two peers by index, a < b.
type pairKey struct{ a, b int }

type pairState struct {
	last    int64         // monotime of the last introduction
	lastFwd int64         // monotime of the last forwarded packet
	wait    time.Duration // the next introduction is due wait after last
	step    int           // index into introSchedule for the wait after the next introduction
	judged  bool          // the last introduction's outcome is counted
	addrA   netip.AddrPort
	addrB   netip.AddrPort
}

// introducer decides when a relay member introduces two peers it forwards
// packets between.
type introducer struct {
	mu    sync.Mutex
	pairs map[pairKey]*pairState
}

// due records a packet forwarded between peers a and b, whose connections to
// this member come from aAddr and bAddr, at monotime now, and reports whether
// to introduce them now. A pair seen over different address families is
// never introduced: neither member could reach the other's address.
func (in *introducer) due(a, b int, aAddr, bAddr netip.AddrPort, now int64) bool {
	if a > b {
		a, b, aAddr, bAddr = b, a, bAddr, aAddr
	}
	if !aAddr.IsValid() || !bAddr.IsValid() || aAddr.Addr().Is4() != bAddr.Addr().Is4() {
		return false
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	k := pairKey{a, b}
	st := in.pairs[k]
	if st == nil {
		if in.pairs == nil {
			in.pairs = make(map[pairKey]*pairState)
		}
		in.pairs[k] = &pairState{last: now, lastFwd: now, wait: introSchedule[0], addrA: aAddr, addrB: bAddr}
		return true
	}
	restart := time.Duration(now-st.lastFwd) > introIdle
	st.lastFwd = now
	if st.addrA != aAddr || st.addrB != bAddr {
		// A member moved: what failed before may work now.
		st.addrA, st.addrB = aAddr, bAddr
		restart = true
	}
	if restart {
		st.step = 0
		st.wait = min(st.wait, introSchedule[0])
		st.judged = true
	}
	since := time.Duration(now - st.last)
	if !st.judged && since > introGrace {
		// Still on the relay: the punch failed.
		st.step = min(st.step+1, len(introSchedule)-1)
		st.judged = true
	}
	if since < st.wait {
		return false
	}
	st.last, st.wait, st.judged = now, introSchedule[st.step], false
	return true
}

// drop forgets every pair with peer i (its connection is gone).
func (in *introducer) drop(i int) {
	in.mu.Lock()
	defer in.mu.Unlock()
	for k := range in.pairs {
		if k.a == i || k.b == i {
			delete(in.pairs, k)
		}
	}
}

// introDelays returns how long to hold back the introductions to members p
// and q, whose round-trip times to this member are rttP and rttQ, so that
// both arrive at about the same time and both members dial at once: the one
// to the nearer member waits half the difference, at most introAlignMax.
// An unknown RTT (0) sends both at once.
func introDelays(rttP, rttQ time.Duration) (p, q time.Duration) {
	if rttP <= 0 || rttQ <= 0 {
		return 0, 0
	}
	if rttP > rttQ {
		return 0, min((rttP-rttQ)/2, introAlignMax)
	}
	return min((rttQ-rttP)/2, introAlignMax), 0
}
