package daemon

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// header builds an IPv4 header of ihl bytes with the given ECN bits and a
// valid checksum, followed by a payload.
func header(ihl int, ecn byte) []byte {
	p := make([]byte, ihl+20)
	p[0] = 0x40 | byte(ihl/4)
	p[1] = 0xb8 | ecn // DSCP EF, to check it is kept
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8], p[9] = 64, 6
	copy(p[12:], []byte{10, 77, 0, 1, 10, 77, 0, 2})
	for i := 20; i < ihl; i++ {
		p[i] = 1 // NOP options
	}
	binary.BigEndian.PutUint16(p[10:], ^ipSum(p[:ihl]))
	return p
}

// ipSum is the ones' complement sum of a header.
func ipSum(h []byte) uint16 {
	var s uint32
	for i := 0; i < len(h); i += 2 {
		s += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

func TestSetCE(t *testing.T) {
	for _, ihl := range []int{20, 24, 60} {
		for _, ecn := range []byte{0x01, 0x02} { // ECT(1), ECT(0)
			p := header(ihl, ecn)
			if !setCE(p) {
				t.Fatalf("ihl %d ecn %d: not marked", ihl, ecn)
			}
			if p[1] != 0xbb {
				t.Fatalf("ihl %d ecn %d: tos %#x, want 0xbb", ihl, ecn, p[1])
			}
			if ipSum(p[:ihl]) != 0xffff {
				t.Fatalf("ihl %d ecn %d: bad checksum after marking", ihl, ecn)
			}
		}
	}
	for name, p := range map[string][]byte{
		"not-ect":   header(20, 0x00),
		"short":     header(20, 0x02)[:19],
		"ihl small": func() []byte { p := header(20, 0x02); p[0] = 0x44; return p }(),
		"ihl large": func() []byte { p := header(20, 0x02); p[0] = 0x4f; return p[:40] }(),
	} {
		before := bytes.Clone(p)
		if setCE(p) {
			t.Fatalf("%s: marked", name)
		}
		if !bytes.Equal(p, before) {
			t.Fatalf("%s: changed", name)
		}
	}
	p := header(20, 0x03)
	before := bytes.Clone(p)
	if !setCE(p) || !bytes.Equal(p, before) {
		t.Fatal("a CE packet must count as marked and stay as it is")
	}
}

func TestMarkCECountsOwnMarks(t *testing.T) {
	var p peerPlane
	for _, ecn := range []byte{0x02, 0x03, 0x00} { // ECT(0), already CE, Not-ECT
		b := header(20, ecn)
		p.markCE(&b)
	}
	if n := p.c.ECNMarked.Load(); n != 1 {
		t.Fatalf("ECNMarked = %d, want 1", n)
	}
}

func FuzzSetCE(f *testing.F) {
	f.Add(header(20, 0x02))
	f.Add(header(24, 0x01))
	f.Add(header(20, 0x00))
	f.Add([]byte{0x45})
	f.Fuzz(func(t *testing.T, p []byte) {
		before := bytes.Clone(p)
		if !setCE(p) {
			if !bytes.Equal(p, before) {
				t.Fatal("unmarked packet changed")
			}
			return
		}
		if p[1]&0x03 != 0x03 {
			t.Fatal("marked packet without CE")
		}
		if before[1]&0x03 == 0x03 {
			if !bytes.Equal(p, before) {
				t.Fatal("CE packet changed")
			}
			return
		}
		ihl := int(p[0]&0x0f) * 4
		if ipSum(p[:ihl]) != 0xffff {
			t.Fatal("bad checksum after marking")
		}
		p[1], p[10], p[11] = before[1], before[10], before[11]
		if !bytes.Equal(p, before) {
			t.Fatal("bytes other than tos and checksum changed")
		}
	})
}

// sim feeds a queue through CoDel the way sendLoop does: one packet is
// queued and one sent every tick, each having waited sojourn; the queue never
// empties (a standing queue). ecn says whether packets are ECN-capable. It
// returns when each packet was dropped or marked, as time since the start.
func sim(t *testing.T, ticks int, tick, sojourn time.Duration, ecn byte) (dropped, marked []time.Duration) {
	t.Helper()
	var c codel
	start := int64(time.Hour) // any non-zero clock
	now := start
	newItem := func() item {
		b := header(20, ecn)
		return item{b: &b, t: now - int64(sojourn)}
	}
	next := func() (item, bool) { return newItem(), false }
	mark := func(b *[]byte) bool {
		if setCE(*b) {
			marked = append(marked, time.Duration(now-start))
			return true
		}
		return false
	}
	drop := func(*[]byte) { dropped = append(dropped, time.Duration(now-start)) }
	for range ticks {
		if it := c.dequeue(newItem(), false, now, next, mark, drop); it.b == nil {
			t.Fatal("standing queue came out empty")
		}
		now += int64(tick)
	}
	return dropped, marked
}

func TestCoDelLeavesShortQueueAlone(t *testing.T) {
	dropped, marked := sim(t, 2000, time.Millisecond, 4*time.Millisecond, 0)
	if len(dropped)+len(marked) != 0 {
		t.Fatalf("sojourn below target: %d dropped, %d marked", len(dropped), len(marked))
	}
}

func TestCoDelDropsStandingQueue(t *testing.T) {
	dropped, marked := sim(t, 2000, time.Millisecond, 50*time.Millisecond, 0)
	if len(marked) != 0 {
		t.Fatal("Not-ECT packet marked")
	}
	if len(dropped) < 5 {
		t.Fatalf("%d drops in 2 s of a standing queue", len(dropped))
	}
	// The first drop comes one interval after the queue stood above target.
	if dropped[0] < 100*time.Millisecond || dropped[0] > 110*time.Millisecond {
		t.Fatalf("first drop at %v", dropped[0])
	}
	// Drops come closer together while the queue stays (interval/sqrt(count)).
	first, last := dropped[1]-dropped[0], dropped[len(dropped)-1]-dropped[len(dropped)-2]
	if last >= first {
		t.Fatalf("drop spacing %v then %v: not shrinking", first, last)
	}
}

func TestCoDelMarksECNCapable(t *testing.T) {
	dropped, marked := sim(t, 2000, time.Millisecond, 50*time.Millisecond, 0x02)
	if len(dropped) != 0 {
		t.Fatalf("%d ECN-capable packets dropped", len(dropped))
	}
	if len(marked) < 5 {
		t.Fatalf("%d marks in 2 s of a standing queue", len(marked))
	}
}

func TestCoDelKeepsLastPacket(t *testing.T) {
	// A long wait alone is not a standing queue: the packet was the last one.
	var c codel
	now := int64(time.Hour)
	never := func(*[]byte) bool { t.Fatal("marked"); return false }
	for range 1000 {
		b := header(20, 0)
		it := c.dequeue(item{b: &b, t: now - int64(time.Second)}, true, now, nil, never, func(*[]byte) { t.Fatal("dropped") })
		if it.b == nil {
			t.Fatal("lost the packet")
		}
		now += int64(time.Millisecond)
	}
}

func TestCoDelRecovers(t *testing.T) {
	// After the queue drains below target, CoDel leaves the dropping state.
	var c codel
	now := int64(time.Hour)
	sojourn := int64(50 * time.Millisecond)
	next := func() (item, bool) { b := header(20, 0); return item{b: &b, t: now - sojourn}, false }
	drops := 0
	drop := func(*[]byte) { drops++ }
	no := func(*[]byte) bool { return false }
	for range 500 {
		it, _ := next()
		c.dequeue(it, false, now, next, no, drop)
		now += int64(time.Millisecond)
	}
	if !c.dropping {
		t.Fatal("not dropping on a standing queue")
	}
	sojourn = int64(time.Millisecond)
	before := drops
	for range 500 {
		it, _ := next()
		c.dequeue(it, false, now, next, no, drop)
		now += int64(time.Millisecond)
	}
	if c.dropping || drops > before+1 {
		t.Fatalf("still dropping after the queue drained (%d more drops)", drops-before)
	}
}
