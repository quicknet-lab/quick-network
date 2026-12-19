package tun

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPrefixMask(t *testing.T) {
	for bits, want := range map[int][4]byte{0: {}, 8: {255}, 24: {255, 255, 255}, 30: {255, 255, 255, 252}, 32: {255, 255, 255, 255}} {
		if got := prefixMask(bits); got != want {
			t.Errorf("prefixMask(%d) = %v, want %v", bits, got, want)
		}
	}
}

func TestRouteAddMsg(t *testing.T) {
	b := routeAddMsg(netip.MustParsePrefix("10.199.0.0/24"), 7)
	if len(b) != 144 || int(binary.NativeEndian.Uint16(b)) != len(b) {
		t.Fatalf("length %d, header says %d", len(b), binary.NativeEndian.Uint16(b))
	}
	if b[2] != unix.RTM_VERSION || b[3] != unix.RTM_ADD {
		t.Fatalf("version %d type %d", b[2], b[3])
	}
	h := unix.SizeofRtMsghdr
	if !strings.HasPrefix(string(b[h:]), "\x10\x02\x00\x00\x0a\xc7\x00\x00") {
		t.Fatalf("destination % x", b[h:h+8])
	}
	gw := b[h+16:]
	if gw[0] != unix.SizeofSockaddrDatalink || gw[1] != unix.AF_LINK || binary.NativeEndian.Uint16(gw[2:]) != 7 {
		t.Fatalf("gateway % x", gw[:4])
	}
	if !strings.HasPrefix(string(b[h+36:]), "\x10\x02\x00\x00\xff\xff\xff\x00") {
		t.Fatalf("netmask % x", b[h+36:h+44])
	}
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

// echoRequest is an IPv4 ICMP echo request from src to dst.
func echoRequest(src, dst netip.Addr) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], 28)
	p[8] = 64
	p[9] = 1 // ICMP
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[10:], checksum(p[:20]))
	p[20] = 8 // echo request
	binary.BigEndian.PutUint16(p[24:], 0x5154)
	binary.BigEndian.PutUint16(p[22:], checksum(p[20:]))
	return p
}

// TestCreate needs root; it runs in CI on macOS.
func TestCreate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	own, peer := netip.MustParseAddr("10.199.0.1"), netip.MustParseAddr("10.199.0.2")
	d, err := Create(Config{Name: "qnettest0", Address: netip.MustParsePrefix("10.199.0.1/24"), MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	name := d.Name()
	if !strings.HasPrefix(name, "utun") {
		t.Fatalf("name %q", name)
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if ifi.MTU != 1280 || ifi.Flags&net.FlagUp == 0 {
		t.Fatalf("mtu %d flags %v", ifi.MTU, ifi.Flags)
	}
	addrs, _ := ifi.Addrs()
	found := false
	for _, a := range addrs {
		if a.String() == "10.199.0.1/24" {
			found = true
		}
	}
	if !found {
		t.Fatalf("addresses %v", addrs)
	}

	// A second interface with the same prefix fails on the route.
	if d2, err := Create(Config{Name: "qnettest1", Address: netip.MustParsePrefix("10.199.0.3/24"), MTU: 1280}); err == nil {
		d2.Close()
		t.Fatal("second Create with the same prefix succeeded")
	}

	// A packet to another address in the prefix comes out of the device: the
	// route is in place and Read strips the utun header.
	go func() {
		c, err := net.Dial("udp4", peer.String()+":9")
		if err == nil {
			c.Write([]byte("x"))
			c.Close()
		}
	}()
	buf := make([]byte, 1280)
	for {
		n, err := d.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if n >= 20 && buf[0]>>4 == 4 && netip.AddrFrom4([4]byte(buf[16:20])) == peer {
			break
		}
	}

	// A packet written to the device reaches the kernel: an echo request to
	// the own address gets its reply back through the device.
	if _, err := d.Write(echoRequest(peer, own)); err != nil {
		t.Fatal(err)
	}
	for {
		n, err := d.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if n >= 28 && buf[9] == 1 && buf[20] == 0 && binary.BigEndian.Uint16(buf[24:]) == 0x5154 {
			break
		}
	}

	done := make(chan error)
	go func() { _, err := d.Read(buf); done <- err }()
	d.Close()
	if err := <-done; err == nil {
		t.Fatal("Read after Close succeeded")
	}
	if _, err := net.InterfaceByName(name); err == nil {
		t.Fatal("interface still exists after Close")
	}
}
