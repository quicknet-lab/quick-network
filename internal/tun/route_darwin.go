package tun

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// addRoute routes prefix to the interface with the given index over a
// PF_ROUTE socket (RTM_ADD); the kernel answers an invalid or duplicate
// route with an error from write. Closing the utun removes the route.
func addRoute(prefix netip.Prefix, index int) error {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_, err = unix.Write(fd, routeAddMsg(prefix, index))
	return err
}

// routeAddMsg builds an RTM_ADD message: destination, the interface as the
// gateway (a link-level address naming it by index, like `route add
// -interface`), netmask. The sockaddrs follow the header in RTA_ order, each
// a multiple of 4 bytes.
func routeAddMsg(prefix netip.Prefix, index int) []byte {
	dst := sockaddr4(prefix.Addr().As4())
	gw := unix.RawSockaddrDatalink{Len: unix.SizeofSockaddrDatalink, Family: unix.AF_LINK, Index: uint16(index)}
	mask := sockaddr4(prefixMask(prefix.Bits()))
	hdr := unix.RtMsghdr{
		Msglen:  unix.SizeofRtMsghdr + 2*unix.SizeofSockaddrInet4 + unix.SizeofSockaddrDatalink,
		Version: unix.RTM_VERSION,
		Type:    unix.RTM_ADD,
		Flags:   unix.RTF_UP | unix.RTF_STATIC,
		Addrs:   unix.RTA_DST | unix.RTA_GATEWAY | unix.RTA_NETMASK,
		Seq:     1,
	}
	b := make([]byte, 0, hdr.Msglen)
	b = append(b, unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), unix.SizeofRtMsghdr)...)
	b = append(b, unsafe.Slice((*byte)(unsafe.Pointer(&dst)), unix.SizeofSockaddrInet4)...)
	b = append(b, unsafe.Slice((*byte)(unsafe.Pointer(&gw)), unix.SizeofSockaddrDatalink)...)
	b = append(b, unsafe.Slice((*byte)(unsafe.Pointer(&mask)), unix.SizeofSockaddrInet4)...)
	return b
}
