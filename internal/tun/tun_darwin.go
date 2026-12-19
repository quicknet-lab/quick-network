package tun

import (
	"fmt"
	"net"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// From <net/if_utun.h> and <sys/kern_control.h>; not in x/sys.
const (
	utunControl    = "com.apple.net.utun_control"
	sysprotoCtl    = 2 // SYSPROTO_CONTROL
	utunOptIfname  = 2 // UTUN_OPT_IFNAME
	utunHeaderSize = 4 // address family, big-endian, before every packet
)

// Device is an open utun interface. Read and Write move one IP packet each
// and are safe for concurrent use; Close unblocks Read and removes the
// interface.
type Device struct {
	f    *os.File
	name string

	rmu  sync.Mutex
	rbuf []byte
}

// writeBufs holds packets with the utun header in front.
var writeBufs = sync.Pool{New: func() any { b := make([]byte, 0, 2048); return &b }}

// Create opens a new utun interface; the kernel picks a free utunN (macOS
// cannot name one), so c.Name is not used here. It sets the MTU, adds the
// address (point-to-point, the destination is the address itself) and
// routes the network prefix to the interface.
func Create(c Config) (*Device, error) {
	if !c.Address.Addr().Is4() {
		return nil, fmt.Errorf("tun: %v is not an IPv4 prefix", c.Address)
	}
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoCtl)
	if err != nil {
		return nil, fmt.Errorf("tun: utun socket: %w", err)
	}
	unix.CloseOnExec(fd)
	info := &unix.CtlInfo{}
	copy(info.Name[:], utunControl)
	if err := unix.IoctlCtlInfo(fd, info); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: %s: %w", utunControl, err)
	}
	// Unit 0: the kernel picks the first free utunN.
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: 0}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: create utun: %w", err)
	}
	name, err := unix.GetsockoptString(fd, sysprotoCtl, utunOptIfname)
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: utun name: %w", err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: %w", err)
	}
	// A non-blocking fd goes through the runtime poller, so Close wakes a
	// blocked Read.
	d := &Device{f: os.NewFile(uintptr(fd), name), name: name}
	if err := d.configure(c); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// ifAliasReq is struct in_aliasreq (<netinet/in_var.h>) for SIOCAIFADDR.
type ifAliasReq struct {
	name [unix.IFNAMSIZ]byte
	addr unix.RawSockaddrInet4
	dst  unix.RawSockaddrInet4
	mask unix.RawSockaddrInet4
}

func sockaddr4(a [4]byte) unix.RawSockaddrInet4 {
	return unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Addr: a}
}

func (d *Device) configure(c Config) error {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return fmt.Errorf("tun: %w", err)
	}
	defer unix.Close(s)

	mtu := unix.IfreqMTU{MTU: int32(c.MTU)}
	copy(mtu.Name[:], d.name)
	if err := unix.IoctlSetIfreqMTU(s, &mtu); err != nil {
		return fmt.Errorf("tun: set %s mtu %d: %w", d.name, c.MTU, err)
	}

	a := c.Address.Addr().As4()
	req := ifAliasReq{addr: sockaddr4(a), dst: sockaddr4(a), mask: sockaddr4(prefixMask(c.Address.Bits()))}
	copy(req.name[:], d.name)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(s), unix.SIOCAIFADDR, uintptr(unsafe.Pointer(&req))); errno != 0 {
		return fmt.Errorf("tun: add address %v to %s: %w", c.Address, d.name, errno)
	}

	ifi, err := net.InterfaceByName(d.name)
	if err != nil {
		return fmt.Errorf("tun: %w", err)
	}
	if err := addRoute(c.Address.Masked(), ifi.Index); err != nil {
		return fmt.Errorf("tun: route %v to %s: %w", c.Address.Masked(), d.name, err)
	}
	return nil
}

func prefixMask(bits int) [4]byte {
	m := ^uint32(0) << (32 - bits)
	if bits == 0 {
		m = 0
	}
	return [4]byte{byte(m >> 24), byte(m >> 16), byte(m >> 8), byte(m)}
}

// Name returns the kernel's interface name (utunN).
func (d *Device) Name() string { return d.name }

// Read reads one packet, without the utun header.
func (d *Device) Read(b []byte) (int, error) {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	if cap(d.rbuf) < utunHeaderSize+len(b) {
		d.rbuf = make([]byte, utunHeaderSize+len(b))
	}
	buf := d.rbuf[:utunHeaderSize+len(b)]
	n, err := d.f.Read(buf)
	if err != nil {
		return 0, err
	}
	if n < utunHeaderSize {
		return 0, nil
	}
	return copy(b, buf[utunHeaderSize:n]), nil
}

// Write writes one IPv4 packet (qnet writes no other kind).
func (d *Device) Write(b []byte) (int, error) {
	p := writeBufs.Get().(*[]byte)
	buf := append((*p)[:0], 0, 0, 0, unix.AF_INET)
	buf = append(buf, b...)
	_, err := d.f.Write(buf)
	*p = buf
	writeBufs.Put(p)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

// Close closes the device; the kernel removes the interface with its address
// and route.
func (d *Device) Close() error { return d.f.Close() }
