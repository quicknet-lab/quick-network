// Package tun creates the qnet interface: a TUN device carrying raw IPv4
// packets. On Linux its address, MTU and link state are set over
// qnet's own minimal rtnetlink client; on macOS it is a utun whose name the
// kernel picks, set up with ioctls and a PF_ROUTE message. Other systems get
// their own backend behind the same API later.
package tun

import (
	"errors"
	"net/netip"
)

// ErrUnsupported is returned on systems without a TUN backend.
var ErrUnsupported = errors.New("tun: not supported on this system")

// Config describes the interface to create.
type Config struct {
	Name string
	// Address is the member's own address with the network prefix length;
	// the kernel adds the route for the prefix (and nothing else).
	Address netip.Prefix
	MTU     int
}
