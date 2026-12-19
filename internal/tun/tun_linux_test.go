package tun

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func nlmsg(typ uint16, seq uint32, payload []byte) []byte {
	b := make([]byte, unix.SizeofNlMsghdr, unix.SizeofNlMsghdr+len(payload))
	binary.NativeEndian.PutUint32(b[0:], uint32(unix.SizeofNlMsghdr+len(payload)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint32(b[8:], seq)
	b = append(b, payload...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func errPayload(errno int32) []byte {
	// struct nlmsgerr: int error, then the original header.
	return append(binary.NativeEndian.AppendUint32(nil, uint32(errno)), make([]byte, unix.SizeofNlMsghdr)...)
}

func TestParseAck(t *testing.T) {
	if done, err := parseAck(nlmsg(unix.NLMSG_ERROR, 7, errPayload(0)), 7); !done || err != nil {
		t.Fatalf("ack = %v, %v", done, err)
	}
	if done, err := parseAck(nlmsg(unix.NLMSG_ERROR, 7, errPayload(-int32(unix.EEXIST))), 7); !done || !errors.Is(err, syscall.EEXIST) {
		t.Fatalf("eexist = %v, %v", done, err)
	}
	// An ack for another request is skipped; the right one after it counts.
	b := append(nlmsg(unix.NLMSG_ERROR, 6, errPayload(-1)), nlmsg(unix.NLMSG_ERROR, 7, errPayload(0))...)
	if done, err := parseAck(b, 7); !done || err != nil {
		t.Fatalf("second = %v, %v", done, err)
	}
	if done, _ := parseAck(nlmsg(unix.RTM_NEWLINK, 7, make([]byte, 16)), 7); done {
		t.Fatal("non-error message taken as ack")
	}
	bad := nlmsg(unix.NLMSG_ERROR, 7, errPayload(0))
	binary.NativeEndian.PutUint32(bad, 1000)
	if done, err := parseAck(bad, 7); !done || err == nil {
		t.Fatal("length past the end accepted")
	}
	if done, err := parseAck(nlmsg(unix.NLMSG_ERROR, 7, []byte{1}), 7); !done || err == nil {
		t.Fatal("short error accepted")
	}
}

func FuzzParseAck(f *testing.F) {
	f.Add(nlmsg(unix.NLMSG_ERROR, 1, errPayload(0)))
	f.Add(nlmsg(unix.NLMSG_ERROR, 1, errPayload(-17)))
	f.Fuzz(func(t *testing.T, b []byte) {
		parseAck(b, 1)
	})
}

// TestCreate needs root (CAP_NET_ADMIN); it runs in CI.
func TestCreate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const name = "qnettest0"
	d, err := Create(Config{Name: name, Address: netip.MustParsePrefix("10.199.0.1/24"), MTU: 1280})
	if err != nil {
		t.Fatal(err)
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
	if _, err := Create(Config{Name: name, Address: netip.MustParsePrefix("10.199.0.1/24"), MTU: 1280}); err == nil {
		t.Fatal("second Create with the same name succeeded")
	}

	// A packet to another address in the prefix comes out of the device.
	go func() {
		c, err := net.Dial("udp4", "10.199.0.2:9")
		if err == nil {
			c.Write([]byte("x"))
			c.Close()
		}
	}()
	buf := make([]byte, 2000)
	for {
		n, err := d.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if n >= 20 && buf[0]>>4 == 4 && netip.AddrFrom4([4]byte(buf[16:20])) == netip.MustParseAddr("10.199.0.2") {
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
