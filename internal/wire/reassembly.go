package wire

import "time"

// Reassembly limits: per peer, at most MaxSets incomplete packets,
// each kept for at most SetTimeout.
const (
	MaxSets    = 64
	SetTimeout = 2 * time.Second
)

type fragSet struct {
	used  bool
	id    uint32
	count uint8
	have  uint8 // bit i set: piece i received
	size  int
	start time.Time
	parts [MaxFragments][]byte
}

// Reassembler joins the fragments of one peer. Memory is bounded: MaxSets sets
// of at most MaxFragments pieces, each no larger than a datagram. It is not
// safe for concurrent use.
type Reassembler struct {
	sets [MaxSets]fragSet
	// Dropped counts incomplete sets thrown away: timed out, evicted to make
	// room, or broken by a mismatching fragment.
	Dropped uint64
}

// Add takes a FRAGMENT body and returns the whole packet when this fragment
// completes its set, or nil. Add keeps body until the set completes or is
// dropped: the caller must not reuse it.
func (r *Reassembler) Add(body []byte, now time.Time) ([]byte, error) {
	f, err := parseFragment(body)
	if err != nil {
		return nil, err
	}
	var s, free, oldest *fragSet
	for i := range r.sets {
		c := &r.sets[i]
		if c.used && now.Sub(c.start) >= SetTimeout {
			r.drop(c)
		}
		switch {
		case !c.used:
			if free == nil {
				free = c
			}
		case c.id == f.id:
			s = c
		case oldest == nil || c.start.Before(oldest.start):
			oldest = c
		}
	}
	if s == nil {
		if free == nil {
			r.drop(oldest)
			free = oldest
		}
		s = free
		*s = fragSet{used: true, id: f.id, count: f.count, start: now}
	}
	if s.count != f.count {
		r.drop(s)
		return nil, ErrMismatch
	}
	bit := uint8(1) << f.index
	if s.have&bit != 0 {
		return nil, ErrDuplicate
	}
	if s.size+len(f.data) > MaxPacket {
		r.drop(s)
		return nil, ErrTooLarge
	}
	s.have |= bit
	s.parts[f.index] = f.data
	s.size += len(f.data)
	if s.have != 1<<s.count-1 {
		return nil, nil
	}
	pkt := make([]byte, 0, s.size)
	for _, p := range s.parts[:s.count] {
		pkt = append(pkt, p...)
	}
	*s = fragSet{}
	return pkt, nil
}

func (r *Reassembler) drop(s *fragSet) {
	*s = fragSet{}
	r.Dropped++
}

// Pending returns the number of incomplete sets held now.
func (r *Reassembler) Pending() int {
	n := 0
	for i := range r.sets {
		if r.sets[i].used {
			n++
		}
	}
	return n
}
