package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/quicknet-lab/quick-network/internal/config"
	"github.com/quicknet-lab/quick-network/internal/control"
)

// controlError explains the usual reasons a socket cannot be used.
func controlError(ifname string, err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("%s is not running", ifname)
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("%s: permission denied (run as root)", ifname)
	}
	return fmt.Errorf("%s: %w", ifname, err)
}

func show(args []string, stdout, stderr io.Writer) int {
	if len(args) > 1 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	names := args
	if len(args) == 0 {
		var err error
		if names, err = control.Running(); err != nil {
			fmt.Fprintf(stderr, "qnet: %v\n", err)
			return exitRuntime
		}
	} else if err := config.ValidInterfaceName(args[0]); err != nil {
		fmt.Fprintf(stderr, "qnet: %v\n", err)
		return exitUsage
	}
	code := exitOK
	for i, name := range names {
		r, err := control.Query(control.SocketPath(name), control.CmdShow)
		if err != nil {
			fmt.Fprintf(stderr, "qnet: %v\n", controlError(name, err))
			code = exitRuntime
			continue
		}
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		printShow(stdout, r.Show, time.Now())
	}
	return code
}

func printShow(w io.Writer, s *control.Show, now time.Time) {
	fmt.Fprintf(w, "interface: %s\n", s.Interface)
	if s.Device != "" && s.Device != s.Interface {
		fmt.Fprintf(w, "  device: %s\n", s.Device)
	}
	fmt.Fprintf(w, "  public key: %s\n", s.PublicKey)
	fmt.Fprintf(w, "  address: %s\n", s.Address)
	if s.ListenPort != 0 {
		fmt.Fprintf(w, "  listening port: %d\n", s.ListenPort)
	} else {
		fmt.Fprintf(w, "  listening port: none (dials out only)\n")
	}
	if s.Metrics != "" {
		fmt.Fprintf(w, "  metrics: %s\n", s.Metrics)
	}
	if s.Relay {
		fmt.Fprintf(w, "  relay: on, %d packets forwarded", s.Forwarded)
		if s.Punch {
			fmt.Fprintf(w, ", %d introductions", s.Introductions)
		}
		fmt.Fprintln(w)
	}
	if len(s.Drops) > 0 {
		fmt.Fprintf(w, "  drops: %s\n", formatDrops(s.Drops))
	}
	for _, p := range s.Peers {
		name := p.Name
		if name == "" {
			name = p.PublicKey
		}
		fmt.Fprintf(w, "\npeer: %s\n", name)
		fmt.Fprintf(w, "  public key: %s\n", p.PublicKey)
		switch {
		case p.Via != "":
			fmt.Fprintf(w, "  endpoint: via %s\n", p.Via)
		case p.Punched:
			fmt.Fprintf(w, "  endpoint: %s, direct (punched)\n", p.Endpoint)
		case p.Endpoint != "":
			fmt.Fprintf(w, "  endpoint: %s\n", p.Endpoint)
		}
		fmt.Fprintf(w, "  state: %s since %s (%s ago)\n", p.State, p.Since.Local().Format(time.DateTime), now.Sub(p.Since).Round(time.Second))
		if p.RTT > 0 {
			fmt.Fprintf(w, "  rtt: %s\n", p.RTT.Round(10*time.Microsecond))
		}
		if p.PunchAttempts > 0 {
			fmt.Fprintf(w, "  hole punching: %d attempts, %d succeeded\n", p.PunchAttempts, p.PunchSuccesses)
		}
		fmt.Fprintf(w, "  transfer: %s received (%d packets), %s sent (%d packets)\n",
			formatBytes(p.RxBytes), p.RxPackets, formatBytes(p.TxBytes), p.TxPackets)
		fmt.Fprintf(w, "  fragmented packets: %d\n", p.Fragmented)
		if p.RelayRxPackets > 0 || p.RelayTxPackets > 0 {
			fmt.Fprintf(w, "  relayed for other peers: %s received (%d packets), %s sent (%d packets)\n",
				formatBytes(p.RelayRxBytes), p.RelayRxPackets, formatBytes(p.RelayTxBytes), p.RelayTxPackets)
		}
		if p.ECNMarked > 0 {
			fmt.Fprintf(w, "  congestion marked packets: %d\n", p.ECNMarked)
		}
		if len(p.Drops) > 0 {
			fmt.Fprintf(w, "  drops: %s\n", formatDrops(p.Drops))
		}
	}
}

func formatDrops(d map[string]uint64) string {
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s %d", k, d[k])
	}
	return strings.Join(parts, ", ")
}

func formatBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	v, i := float64(n)/unit, 0
	for v >= unit && i < 4 {
		v /= unit
		i++
	}
	return fmt.Sprintf("%.2f %ciB", v, "KMGTP"[i])
}

// down asks the daemon to stop and waits until it has removed the interface
// (its socket goes away last).
func down(args []string, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	name := args[0]
	if err := config.ValidInterfaceName(name); err != nil {
		fmt.Fprintf(stderr, "qnet: %v\n", err)
		return exitUsage
	}
	path := control.SocketPath(name)
	if _, err := control.Query(path, control.CmdDown); err != nil {
		fmt.Fprintf(stderr, "qnet: %v\n", controlError(name, err))
		return exitRuntime
	}
	for range 150 {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return exitOK
		}
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Fprintf(stderr, "qnet: %s did not stop within 15 s\n", name)
	return exitRuntime
}
