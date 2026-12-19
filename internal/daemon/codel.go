package daemon

import (
	"encoding/binary"
	"math"
	"time"
)

// CoDel (RFC 8289) on each peer's send queue keeps it short when the
// connection is slower than what goes into it: a packet that waited too long
// is marked Congestion Experienced if it is ECN-capable, else dropped, as in
// Linux fq_codel.
const (
	codelTarget   = int64(5 * time.Millisecond)
	codelInterval = int64(100 * time.Millisecond)
)

// item is one queued packet and when it was queued (monotime).
type item struct {
	b *[]byte
	t int64
	// end is the peer the packet is for: the queue's own peer, or another
	// peer reached through the queue's peer as a relay; nil for a packet a
	// relay member forwards (neither end is this member).
	end *peerPlane
}

var epoch = time.Now()

// monotime is the monotonic clock in nanoseconds.
func monotime() int64 { return int64(time.Since(epoch)) }

// codel is the CoDel state of one queue; only its sender goroutine uses it.
type codel struct {
	firstAbove int64 // when the sojourn time may count as above target; 0: not above
	dropNext   int64
	count      uint32
	lastCount  uint32
	dropping   bool
}

// shouldDrop is RFC 8289's ok_to_drop for it, taken at now; last says the
// queue is empty after it. An empty item (nil b) means the queue was empty.
func (c *codel) shouldDrop(it item, now int64, last bool) bool {
	if it.b == nil || now-it.t < codelTarget || last {
		c.firstAbove = 0
		return false
	}
	if c.firstAbove == 0 {
		c.firstAbove = now + codelInterval
		return false
	}
	return now >= c.firstAbove
}

// dequeue applies CoDel to it, just taken off the queue, and returns the
// packet to send, or an empty item when every packet left was dropped. next
// takes another packet without blocking and reports whether the queue is then
// empty; mark sets Congestion Experienced on an ECN-capable packet; drop
// discards one. The flow follows Linux codel_dequeue.
func (c *codel) dequeue(it item, last bool, now int64, next func() (item, bool), mark func(*[]byte) bool, drop func(*[]byte)) item {
	ok := c.shouldDrop(it, now, last)
	if c.dropping {
		if !ok {
			c.dropping = false
			return it
		}
		for c.dropping && now >= c.dropNext {
			c.count++
			if mark(it.b) {
				c.dropNext = controlLaw(c.dropNext, c.count)
				return it
			}
			drop(it.b)
			it, last = next()
			if c.shouldDrop(it, now, last) {
				c.dropNext = controlLaw(c.dropNext, c.count)
			} else {
				c.dropping = false
			}
		}
		return it
	}
	if !ok {
		return it
	}
	if !mark(it.b) {
		drop(it.b)
		it, last = next()
		c.shouldDrop(it, now, last)
	}
	c.dropping = true
	// Start near the drop rate of the last episode if it ended recently.
	delta := c.count - c.lastCount
	if delta > 1 && now-c.dropNext < 16*codelInterval {
		c.count = delta
	} else {
		c.count = 1
	}
	c.lastCount = c.count
	c.dropNext = controlLaw(now, c.count)
	return it
}

// controlLaw is the next drop time: interval / sqrt(count) after t.
func controlLaw(t int64, count uint32) int64 {
	return t + int64(float64(codelInterval)/math.Sqrt(float64(count)))
}

// setCE marks an ECN-capable IPv4 packet Congestion Experienced and fixes its
// header checksum. It reports whether the packet now carries CE; a packet
// that is not ECN-capable, or has a bad header, is left as it is.
func setCE(pkt []byte) bool {
	if len(pkt) < 20 {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || ihl > len(pkt) {
		return false
	}
	switch pkt[1] & 0x03 {
	case 0x00: // Not-ECT
		return false
	case 0x03: // already CE
		return true
	}
	pkt[1] |= 0x03
	pkt[10], pkt[11] = 0, 0
	var sum uint32
	for i := 0; i < ihl; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(pkt[10:], ^uint16(sum))
	return true
}
