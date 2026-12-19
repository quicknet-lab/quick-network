package tun

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// Device is an open TUN interface. Read and Write move one IP packet each and
// are safe for concurrent use; Close unblocks Read and removes the interface.
type Device struct {
	f    *os.File
	name string
}

// Create opens a new TUN interface (IFF_TUN | IFF_NO_PI), sets its MTU and
// brings it up, then adds the address with its prefix length. It fails if the
// name is in use.
func Create(c Config) (*Device, error) {
	if !c.Address.Addr().Is4() {
		return nil, fmt.Errorf("tun: %v is not an IPv4 prefix", c.Address)
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: open /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(c.Name)
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: interface name %q: %w", c.Name, err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: create %s: %w", c.Name, err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: %w", err)
	}
	// A non-blocking fd goes through the runtime poller, so Close wakes a
	// blocked Read.
	d := &Device{f: os.NewFile(uintptr(fd), "/dev/net/tun"), name: ifr.Name()}
	if err := d.configure(c); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func (d *Device) configure(c Config) error {
	ifi, err := net.InterfaceByName(d.name)
	if err != nil {
		return fmt.Errorf("tun: %w", err)
	}
	nl, err := dialNetlink()
	if err != nil {
		return err
	}
	defer nl.close()
	if err := nl.setLink(ifi.Index, c.MTU); err != nil {
		return fmt.Errorf("tun: set %s mtu %d up: %w", d.name, c.MTU, err)
	}
	if err := nl.addAddress(ifi.Index, c.Address); err != nil {
		return fmt.Errorf("tun: add address %v to %s: %w", c.Address, d.name, err)
	}
	return nil
}

// Name returns the interface name.
func (d *Device) Name() string { return d.name }

// Read reads one packet.
func (d *Device) Read(b []byte) (int, error) { return d.f.Read(b) }

// Write writes one packet.
func (d *Device) Write(b []byte) (int, error) { return d.f.Write(b) }

// Close closes the device; the kernel removes the interface with its address
// and route.
func (d *Device) Close() error { return d.f.Close() }
