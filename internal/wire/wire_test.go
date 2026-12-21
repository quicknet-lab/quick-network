package wire

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func pkt(n int, seed byte) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = seed + byte(i)
	}
	return p
}

func collect(t *testing.T, payload []byte) [][]byte {
	t.Helper()
	typ, body, err := Parse(payload)
	if err != nil || typ != TypeBatch {
		t.Fatalf("Parse = %v, %v", typ, err)
	}
	var got [][]byte
	if err := Packets(body, func(p []byte) { got = append(got, append([]byte(nil), p...)) }); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestHeader(t *testing.T) {
	for _, tt := range []struct {
		b    byte
		typ  Type
		want error
	}{
		{0x11, TypeBatch, nil},
		{0x12, TypeFragment, nil},
		{0x13, TypePad, nil},
		{0x14, TypeIntro, nil},
		{0x10, 0, ErrType},
		{0x15, 0, ErrType},
		{0x1f, 0, ErrType},
		{0x01, 0, ErrVersion},
		{0x21, 0, ErrVersion},
		{0xf1, 0, ErrVersion},
	} {
		typ, body, err := Parse([]byte{tt.b, 0xaa})
		if !errors.Is(err, tt.want) || typ != tt.typ {
			t.Errorf("Parse(%#x) = %v, %v; want %v, %v", tt.b, typ, err, tt.typ, tt.want)
		}
		if err == nil && !bytes.Equal(body, []byte{0xaa}) {
			t.Errorf("Parse(%#x) body = %x", tt.b, body)
		}
	}
	if _, _, err := Parse(nil); !errors.Is(err, ErrEmpty) {
		t.Errorf("Parse(nil) = %v", err)
	}
}

func TestBatchRoundTrip(t *testing.T) {
	var b Batch
	b.Reset(make([]byte, 0, 2000), 1200)
	want := [][]byte{pkt(20, 1), pkt(1, 2), pkt(500, 3), pkt(600, 4)}
	for i, p := range want[:3] {
		if !b.Add(p) {
			t.Fatalf("packet %d did not fit", i)
		}
	}
	// 1 + (2+20) + (2+1) + (2+500) = 528; 528 + 2 + 600 = 1130 fits, then nothing more.
	if !b.Add(want[3]) {
		t.Fatal("last packet did not fit")
	}
	if b.Add(pkt(69, 5)) || b.Count() != 4 || len(b.Bytes()) != 1130 {
		t.Fatalf("count %d, len %d", b.Count(), len(b.Bytes()))
	}
	if !b.Add(pkt(68, 5)) || len(b.Bytes()) != 1200 {
		t.Fatalf("exact fill: len %d", len(b.Bytes()))
	}
	got := collect(t, b.Bytes())
	if len(got) != 5 {
		t.Fatalf("%d packets", len(got))
	}
	for i, p := range want {
		if !bytes.Equal(got[i], p) {
			t.Fatalf("packet %d differs", i)
		}
	}

	// Reset reuses the buffer.
	b.Reset(b.Bytes(), 1200)
	if b.Count() != 0 || len(b.Bytes()) != 1 || b.Add(nil) {
		t.Fatal("reset batch not empty, or empty packet added")
	}
	if got := collect(t, b.Bytes()); len(got) != 0 {
		t.Fatalf("empty batch gave %d packets", len(got))
	}
	// The limit never exceeds the buffer.
	b.Reset(make([]byte, 0, 100), 1200)
	if b.Add(pkt(98, 0)) || !b.Add(pkt(97, 0)) {
		t.Fatal("limit not capped at buffer capacity")
	}
	if !FitsBatch(1197, 1200) || FitsBatch(1198, 1200) || FitsBatch(0, 1200) {
		t.Fatal("FitsBatch")
	}
}

func TestBatchPadding(t *testing.T) {
	// One packet, then a zero-length entry and padding: the padding is ignored.
	payload := []byte{0x11, 0, 3, 'a', 'b', 'c', 0, 0, 0xde, 0xad, 0xbe, 0xef}
	got := collect(t, payload)
	if len(got) != 1 || string(got[0]) != "abc" {
		t.Fatalf("got %q", got)
	}
	// Padding only.
	if got := collect(t, []byte{0x11, 0, 0, 1, 2, 3}); len(got) != 0 {
		t.Fatalf("got %q", got)
	}
	// Padding may hold anything, even what looks like a truncated entry.
	if got := collect(t, []byte{0x11, 0, 1, 'x', 0, 0, 0xff}); len(got) != 1 {
		t.Fatalf("got %q", got)
	}
}

func TestBatchMalformed(t *testing.T) {
	for name, body := range map[string][]byte{
		"truncated length":   {0, 1, 'a', 0},
		"length past end":    {0, 4, 'a', 'b', 'c'},
		"second past end":    {0, 1, 'a', 0, 9, 'b'},
		"single length byte": {7},
	} {
		called := false
		if err := Packets(body, func([]byte) { called = true }); !errors.Is(err, ErrBatch) {
			t.Errorf("%s: err = %v", name, err)
		}
		if called {
			t.Errorf("%s: a packet of a malformed batch was delivered", name)
		}
	}
}

func TestFragmentsRoundTrip(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, tt := range []struct{ size, limit, count int }{
		{1281, 1200, 2},
		{2386, 1200, 2}, // exactly 2 × (1200-7)
		{2387, 1200, 3},
		{4772, 1200, 4},
		{2, 1200, 2},
		{1400, 1000, 2},
	} {
		p := pkt(tt.size, byte(tt.size))
		frags, err := Fragments(7, p, tt.limit)
		if err != nil {
			t.Fatalf("%d/%d: %v", tt.size, tt.limit, err)
		}
		if len(frags) != tt.count {
			t.Fatalf("%d/%d: %d fragments, want %d", tt.size, tt.limit, len(frags), tt.count)
		}
		var r Reassembler
		// Deliver in reverse order.
		var got []byte
		for i := len(frags) - 1; i >= 0; i-- {
			d := frags[i]
			if len(d) > tt.limit {
				t.Fatalf("fragment of %d bytes > limit %d", len(d), tt.limit)
			}
			typ, body, err := Parse(d)
			if err != nil || typ != TypeFragment {
				t.Fatalf("Parse = %v, %v", typ, err)
			}
			out, err := r.Add(body, now)
			if err != nil {
				t.Fatal(err)
			}
			if (out != nil) != (i == 0) {
				t.Fatalf("fragment %d: completed = %v", i, out != nil)
			}
			got = out
		}
		if !bytes.Equal(got, p) || r.Pending() != 0 || r.Dropped != 0 {
			t.Fatalf("%d/%d: packet differs or state left (pending %d, dropped %d)", tt.size, tt.limit, r.Pending(), r.Dropped)
		}
	}
	for _, tt := range []struct{ size, limit int }{{4773, 1200}, {0, 1200}, {1, 1200}, {100, 7}, {MaxPacket + 1, 1 << 20}} {
		if _, err := Fragments(1, pkt(tt.size, 0), tt.limit); !errors.Is(err, ErrTooLarge) {
			t.Errorf("Fragments(%d, limit %d) = %v", tt.size, tt.limit, err)
		}
	}
}

func fragBody(t *testing.T, id uint32, index, count byte, data string) []byte {
	t.Helper()
	return append([]byte{byte(id >> 24), byte(id >> 16), byte(id >> 8), byte(id), index, count}, data...)
}

func TestFragmentMalformed(t *testing.T) {
	var r Reassembler
	now := time.Unix(0, 0)
	for name, body := range map[string][]byte{
		"short":         {0, 0, 0, 1, 0},
		"no data":       {0, 0, 0, 1, 0, 2},
		"count 1":       fragBody(t, 1, 0, 1, "x"),
		"count 5":       fragBody(t, 1, 0, 5, "x"),
		"count 0":       fragBody(t, 1, 0, 0, "x"),
		"index = count": fragBody(t, 1, 2, 2, "x"),
	} {
		if _, err := r.Add(body, now); !errors.Is(err, ErrFragment) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if r.Pending() != 0 {
		t.Fatal("malformed fragment left state")
	}
}

func TestReassemblyRules(t *testing.T) {
	now := time.Unix(0, 0)

	t.Run("duplicate", func(t *testing.T) {
		var r Reassembler
		r.Add(fragBody(t, 1, 0, 2, "ab"), now)
		if _, err := r.Add(fragBody(t, 1, 0, 2, "zz"), now); !errors.Is(err, ErrDuplicate) {
			t.Fatalf("err = %v", err)
		}
		out, err := r.Add(fragBody(t, 1, 1, 2, "cd"), now)
		if err != nil || string(out) != "abcd" {
			t.Fatalf("out %q, err %v", out, err)
		}
	})

	t.Run("count mismatch drops the set", func(t *testing.T) {
		var r Reassembler
		r.Add(fragBody(t, 1, 0, 2, "ab"), now)
		if _, err := r.Add(fragBody(t, 1, 1, 3, "cd"), now); !errors.Is(err, ErrMismatch) {
			t.Fatalf("err = %v", err)
		}
		if r.Pending() != 0 || r.Dropped != 1 {
			t.Fatalf("pending %d, dropped %d", r.Pending(), r.Dropped)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		var r Reassembler
		r.Add(fragBody(t, 1, 0, 2, "ab"), now)
		out, err := r.Add(fragBody(t, 1, 1, 2, "cd"), now.Add(SetTimeout))
		if err != nil || out != nil {
			t.Fatalf("expired set completed: %q, %v", out, err)
		}
		if r.Dropped != 1 || r.Pending() != 1 {
			t.Fatalf("pending %d, dropped %d", r.Pending(), r.Dropped)
		}
		// Just inside the timeout a set still completes.
		var r2 Reassembler
		r2.Add(fragBody(t, 1, 0, 2, "ab"), now)
		if out, _ := r2.Add(fragBody(t, 1, 1, 2, "cd"), now.Add(SetTimeout-time.Nanosecond)); string(out) != "abcd" {
			t.Fatalf("out %q", out)
		}
	})

	t.Run("table bounded, oldest evicted", func(t *testing.T) {
		var r Reassembler
		for i := range MaxSets + 10 {
			r.Add(fragBody(t, uint32(i), 0, 2, "ab"), now.Add(time.Duration(i)*time.Millisecond))
		}
		if r.Pending() != MaxSets || r.Dropped != 10 {
			t.Fatalf("pending %d, dropped %d", r.Pending(), r.Dropped)
		}
		// Sets 0..9 are gone; set 10 is still there.
		if out, _ := r.Add(fragBody(t, 10, 1, 2, "cd"), now.Add(time.Second)); string(out) != "abcd" {
			t.Fatalf("kept set: %q", out)
		}
		if out, _ := r.Add(fragBody(t, 0, 1, 2, "cd"), now.Add(time.Second)); out != nil {
			t.Fatal("evicted set completed")
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add([]byte{0x11, 0, 3, 'a', 'b', 'c', 0, 0, 1})
	f.Add([]byte{0x12, 0, 0, 0, 1, 0, 2, 'x'})
	f.Add([]byte{0x12, 0, 0, 0, 1, 1, 2, 'y'})
	f.Add([]byte{0x13, 1, 2, 3})
	f.Add([]byte{0x21})
	f.Add(AppendIntro(nil, Intro{Key: [KeyLen]byte{1}, Addr: netip.MustParseAddrPort("198.51.100.7:443")}))
	f.Fuzz(func(t *testing.T, data []byte) {
		var r Reassembler
		now := time.Unix(0, 0)
		// Treat the input as a sequence of datagrams separated by 0xff 0xff.
		for i, d := range bytes.Split(data, []byte{0xff, 0xff}) {
			typ, body, err := Parse(d)
			if err != nil {
				continue
			}
			switch typ {
			case TypeBatch:
				total := 0
				err := Packets(body, func(p []byte) {
					if len(p) == 0 {
						t.Fatal("empty packet delivered")
					}
					total += EntryHeaderLen + len(p)
				})
				if err == nil && total > len(body) {
					t.Fatalf("delivered %d bytes from a %d-byte body", total, len(body))
				}
			case TypeFragment:
				out, err := r.Add(body, now.Add(time.Duration(i)*time.Millisecond))
				if out != nil && (err != nil || len(out) > MaxPacket) {
					t.Fatalf("bad reassembly: %d bytes, %v", len(out), err)
				}
				if r.Pending() > MaxSets {
					t.Fatal("table over its bound")
				}
			case TypeIntro:
				in, err := ParseIntro(body)
				if err != nil {
					continue
				}
				if !bytes.Equal(AppendIntro(nil, in), d) {
					t.Fatal("introduction does not round-trip")
				}
				if in.Addr.Port() == 0 || !in.Addr.Addr().IsGlobalUnicast() || in.Addr.Addr().Is4In6() {
					t.Fatalf("accepted address %v", in.Addr)
				}
			}
		}
	})
}

func TestIntro(t *testing.T) {
	key := [KeyLen]byte{1, 2, 3, 31: 9}
	for _, a := range []string{"198.51.100.7:443", "192.168.1.5:51820", "[2001:db8::1]:40001", "10.0.0.1:1"} {
		in := Intro{Key: key, Addr: netip.MustParseAddrPort(a)}
		d := AppendIntro(nil, in)
		if len(d) != IntroLen || d[0] != 0x14 {
			t.Fatalf("%s: %d bytes, header %#x", a, len(d), d[0])
		}
		typ, body, err := Parse(d)
		if err != nil || typ != TypeIntro {
			t.Fatalf("%s: Parse = %v, %v", a, typ, err)
		}
		got, err := ParseIntro(body)
		if err != nil || got != in {
			t.Fatalf("%s: ParseIntro = %+v, %v", a, got, err)
		}
	}
	// IPv4 travels as an IPv4-mapped IPv6 address.
	d := AppendIntro(nil, Intro{Key: key, Addr: netip.MustParseAddrPort("198.51.100.7:443")})
	if !bytes.Equal(d[33:51], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 7, 0x01, 0xbb}) {
		t.Fatalf("address bytes %x", d[33:])
	}

	for _, a := range []string{
		"198.51.100.7:0", "0.0.0.0:443", "[::]:443", "127.0.0.1:443", "[::1]:443",
		"224.0.0.1:443", "[ff02::1]:443", "169.254.1.1:443", "[fe80::1]:443", "255.255.255.255:443",
	} {
		d := AppendIntro(nil, Intro{Key: key, Addr: netip.MustParseAddrPort(a)})
		if _, err := ParseIntro(d[HeaderLen:]); !errors.Is(err, ErrIntro) {
			t.Errorf("%s accepted", a)
		}
	}
	d = AppendIntro(nil, Intro{Key: key, Addr: netip.MustParseAddrPort("198.51.100.7:443")})
	long := append(append([]byte(nil), d[HeaderLen:]...), 0)
	for _, body := range [][]byte{nil, d[HeaderLen : HeaderLen+1], d[HeaderLen : IntroLen-1], long} {
		if _, err := ParseIntro(body); !errors.Is(err, ErrIntro) {
			t.Errorf("body of %d bytes accepted", len(body))
		}
	}
}

func FuzzRoundTrip(f *testing.F) {
	f.Add([]byte("hello"), 1200, uint32(1))
	f.Add(make([]byte, 3000), 1200, uint32(2))
	f.Fuzz(func(t *testing.T, p []byte, limit int, id uint32) {
		if limit < FragmentHeaderLen+1 || limit > 1<<16 {
			return
		}
		if FitsBatch(len(p), limit) {
			var b Batch
			b.Reset(make([]byte, 0, limit), limit)
			if !b.Add(p) || len(b.Bytes()) > limit {
				t.Fatal("packet that fits was not added")
			}
			got := collect(t, b.Bytes())
			if len(got) != 1 || !bytes.Equal(got[0], p) {
				t.Fatal("batch round trip differs")
			}
			return
		}
		frags, err := Fragments(id, p, limit)
		if err != nil {
			return
		}
		var r Reassembler
		var out []byte
		for _, d := range frags {
			if len(d) > limit {
				t.Fatalf("fragment %d > limit %d", len(d), limit)
			}
			_, body, _ := Parse(d)
			if out, err = r.Add(body, time.Unix(0, 0)); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(out, p) {
			t.Fatal("fragment round trip differs")
		}
	})
}
