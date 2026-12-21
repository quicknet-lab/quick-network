// Package wire is the qnet datagram payload format: a one-byte
// header (version and type), then a BATCH of IP packets, one FRAGMENT of an
// IP packet too large for a datagram, PAD, or an INTRO that tells a member
// another member's outer address.
package wire

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Version is the format version carried in the high 4 bits of the header.
const Version = 1

// Type is the datagram type carried in the low 4 bits of the header.
type Type uint8

// Datagram types.
const (
	TypeBatch    Type = 0x1
	TypeFragment Type = 0x2
	TypePad      Type = 0x3
	TypeIntro    Type = 0x4
)

// Sizes.
const (
	HeaderLen         = 1
	EntryHeaderLen    = 2                     // BATCH entry: len uint16 BE
	FragmentHeaderLen = HeaderLen + 4 + 1 + 1 // header, id uint32 BE, index, count
	MaxFragments      = 4
	MaxPacket         = 0xffff
	KeyLen            = 32                          // ed25519 public key
	IntroLen          = HeaderLen + KeyLen + 16 + 2 // header, key, IPv6 address, port
)

// Errors returned for malformed datagrams; each is one drop reason.
var (
	ErrEmpty     = errors.New("wire: empty datagram")
	ErrVersion   = errors.New("wire: unknown version")
	ErrType      = errors.New("wire: unknown type")
	ErrBatch     = errors.New("wire: malformed batch")
	ErrFragment  = errors.New("wire: malformed fragment")
	ErrTooLarge  = errors.New("wire: packet does not fit the fragment limit")
	ErrDuplicate = errors.New("wire: duplicate fragment")
	ErrMismatch  = errors.New("wire: fragment does not match its set")
	ErrIntro     = errors.New("wire: malformed introduction")
)

func header(t Type) byte { return Version<<4 | byte(t) }

// Parse returns the type and body of a datagram payload.
func Parse(payload []byte) (Type, []byte, error) {
	if len(payload) < HeaderLen {
		return 0, nil, ErrEmpty
	}
	if payload[0]>>4 != Version {
		return 0, nil, ErrVersion
	}
	t := Type(payload[0] & 0x0f)
	switch t {
	case TypeBatch, TypeFragment, TypePad, TypeIntro:
		return t, payload[HeaderLen:], nil
	}
	return 0, nil, ErrType
}

// Batch builds one BATCH datagram in a caller's buffer.
type Batch struct {
	buf   []byte
	limit int
	count int
}

// Reset starts a new batch in buf (its contents are overwritten) that grows to
// at most limit bytes; limit is capped at cap(buf).
func (b *Batch) Reset(buf []byte, limit int) {
	b.buf = append(buf[:0], header(TypeBatch))
	b.limit = min(limit, cap(buf))
	b.count = 0
}

// Fits reports whether a packet of n bytes fits the batch now.
func (b *Batch) Fits(n int) bool {
	return n > 0 && n <= MaxPacket && len(b.buf)+EntryHeaderLen+n <= b.limit
}

// Add appends pkt if it fits and reports whether it did. Empty packets are
// never added: a zero length marks the start of padding.
func (b *Batch) Add(pkt []byte) bool {
	if !b.Fits(len(pkt)) {
		return false
	}
	b.buf = binary.BigEndian.AppendUint16(b.buf, uint16(len(pkt)))
	b.buf = append(b.buf, pkt...)
	b.count++
	return true
}

// Count returns the number of packets in the batch.
func (b *Batch) Count() int { return b.count }

// Bytes returns the datagram payload.
func (b *Batch) Bytes() []byte { return b.buf }

// FitsBatch reports whether a packet of n bytes fits an empty batch of at most
// limit bytes; a larger one must be fragmented.
func FitsBatch(n, limit int) bool {
	return n > 0 && n <= MaxPacket && HeaderLen+EntryHeaderLen+n <= limit
}

// Packets checks a BATCH body and then calls fn for each packet in it, in
// order. A malformed body is rejected whole and fn is not called. Packets
// alias body.
func Packets(body []byte, fn func(pkt []byte)) error {
	n, err := scan(body, nil)
	if err != nil {
		return err
	}
	if n > 0 {
		scan(body, fn)
	}
	return nil
}

func scan(body []byte, fn func([]byte)) (int, error) {
	n := 0
	for len(body) > 0 {
		if len(body) < EntryHeaderLen {
			return 0, ErrBatch
		}
		l := int(binary.BigEndian.Uint16(body))
		if l == 0 {
			return n, nil // the rest is padding
		}
		body = body[EntryHeaderLen:]
		if l > len(body) {
			return 0, ErrBatch
		}
		if fn != nil {
			fn(body[:l:l])
		}
		body = body[l:]
		n++
	}
	return n, nil
}

// Fragments splits pkt into 2 to MaxFragments FRAGMENT datagrams of at most
// limit bytes each, of nearly equal size.
func Fragments(id uint32, pkt []byte, limit int) ([][]byte, error) {
	room := limit - FragmentHeaderLen
	if len(pkt) == 0 || len(pkt) > MaxPacket || room <= 0 {
		return nil, ErrTooLarge
	}
	count := max(2, (len(pkt)+room-1)/room)
	if count > MaxFragments || count > len(pkt) {
		return nil, ErrTooLarge
	}
	size := (len(pkt) + count - 1) / count
	out := make([][]byte, 0, count)
	for i := range count {
		piece := pkt[i*size : min((i+1)*size, len(pkt))]
		d := make([]byte, FragmentHeaderLen, FragmentHeaderLen+len(piece))
		d[0] = header(TypeFragment)
		binary.BigEndian.PutUint32(d[1:5], id)
		d[5] = byte(i)
		d[6] = byte(count)
		out = append(out, append(d, piece...))
	}
	return out, nil
}

// fragment is a parsed FRAGMENT body.
type fragment struct {
	id           uint32
	index, count uint8
	data         []byte
}

func parseFragment(body []byte) (fragment, error) {
	const bodyHeader = FragmentHeaderLen - HeaderLen
	if len(body) <= bodyHeader {
		return fragment{}, ErrFragment
	}
	f := fragment{
		id:    binary.BigEndian.Uint32(body),
		index: body[4],
		count: body[5],
		data:  body[bodyHeader:],
	}
	if f.count < 2 || f.count > MaxFragments || f.index >= f.count {
		return fragment{}, ErrFragment
	}
	return f, nil
}

// Intro tells a member the outer address at which another member, named by
// its key, reached the sender.
type Intro struct {
	Key  [KeyLen]byte
	Addr netip.AddrPort
}

// AppendIntro appends the INTRO datagram for in to b. An IPv4 address is
// carried as an IPv4-mapped IPv6 address.
func AppendIntro(b []byte, in Intro) []byte {
	b = append(b, header(TypeIntro))
	b = append(b, in.Key[:]...)
	a := in.Addr.Addr().As16()
	b = append(b, a[:]...)
	return binary.BigEndian.AppendUint16(b, in.Addr.Port())
}

// ParseIntro checks an INTRO body: exact length, a port, and a unicast
// address a member can dial (not unspecified, loopback, multicast,
// link-local or broadcast). An IPv4-mapped address comes back as IPv4.
func ParseIntro(body []byte) (Intro, error) {
	var in Intro
	if len(body) != IntroLen-HeaderLen {
		return in, ErrIntro
	}
	copy(in.Key[:], body[:KeyLen])
	addr := netip.AddrFrom16([16]byte(body[KeyLen : KeyLen+16])).Unmap()
	port := binary.BigEndian.Uint16(body[KeyLen+16:])
	if port == 0 || !addr.IsGlobalUnicast() {
		return in, ErrIntro
	}
	in.Addr = netip.AddrPortFrom(addr, port)
	return in, nil
}
