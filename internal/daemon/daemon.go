// Package daemon wires one qnet interface together: config, TUN,
// transport, peer manager and data plane; it runs until its context ends and
// then removes the interface.
package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quicknet-lab/quick-network/internal/config"
	"github.com/quicknet-lab/quick-network/internal/control"
	"github.com/quicknet-lab/quick-network/internal/keys"
	"github.com/quicknet-lab/quick-network/internal/metrics"
	"github.com/quicknet-lab/quick-network/internal/peer"
	"github.com/quicknet-lab/quick-network/internal/route"
	"github.com/quicknet-lab/quick-network/internal/transport"
	"github.com/quicknet-lab/quick-network/internal/tun"
	"github.com/quicknet-lab/quick-network/internal/version"
)

// ConfigError marks errors in the config or key files (exit code 2).
type ConfigError struct{ Err error }

func (e *ConfigError) Error() string { return e.Err.Error() }
func (e *ConfigError) Unwrap() error { return e.Err }

// Options for Run.
type Options struct {
	Interface  string
	ConfigPath string
	Log        *slog.Logger
	Timing     peer.Timing // zero: peer.DefaultTiming
	Socket     string      // control socket; "" means control.SocketPath(Interface)
}

// Run brings the interface up and serves it until ctx is done.
func Run(ctx context.Context, o Options) error {
	started := time.Now()
	log := o.Log
	cfg, priv, err := config.Load(o.ConfigPath)
	if err != nil {
		return &ConfigError{err}
	}
	if o.Timing == (peer.Timing{}) {
		o.Timing = peer.DefaultTiming()
	}

	in := cfg.Interface
	peerKeys := make([]ed25519.PublicKey, len(cfg.Peers))
	tkeys := make([]transport.Key, len(cfg.Peers))
	allowed := make([][]netip.Prefix, len(cfg.Peers))
	for i, p := range cfg.Peers {
		peerKeys[i] = p.PublicKey
		tkeys[i] = transport.Key(p.PublicKey)
		allowed[i] = p.AllowedIPs
	}
	table, err := route.New(allowed)
	if err != nil {
		return &ConfigError{err}
	}
	own := transport.Key(priv.Public().(ed25519.PublicKey))
	pcs := make([]peer.Config, len(cfg.Peers))
	for i, p := range cfg.Peers {
		pcs[i] = peer.Config{
			Key:      tkeys[i],
			Name:     p.Name,
			Endpoint: p.Endpoint,
			Role:     peer.Policy(own, tkeys[i], p.Endpoint != nil, in.ListenPort != 0),
		}
	}

	dev, err := tun.Create(tun.Config{Name: o.Interface, Address: in.Address, MTU: in.MTU})
	if err != nil {
		return err
	}
	defer dev.Close()

	// "udp" with no IP listens on both IPv4 and IPv6 where the host has them;
	// a closed member gets an ephemeral port and only dials.
	pc, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(in.ListenPort)})
	if err != nil {
		return fmt.Errorf("listen on UDP port %d: %w", in.ListenPort, err)
	}
	var (
		dp  *dataPlane
		mgr *peer.Manager
		tr  *transport.Transport
	)
	tr, err = transport.New(pc, priv, o.Interface+" "+in.Address.String(), peerKeys, transport.Handler{
		Datagram: func(k transport.Key, b []byte) { dp.receive(k, b) },
		Changed: func(k transport.Key) {
			if !tr.Connected(k) {
				dp.peerDown(k)
			}
			mgr.Changed(k)
		},
	})
	if err != nil {
		pc.Close()
		return err
	}
	defer tr.Close()
	dp = newDataPlane(dev, tr, table, route.U32(in.Address.Addr()), in.MTU, tkeys)
	var relayPeers []int
	for i, p := range cfg.Peers {
		if p.Relay {
			relayPeers = append(relayPeers, i)
		}
	}
	dp.setRelays(relayPeers, in.Relay, in.Punch)
	mgr = peer.New(tr, net.DefaultResolver, o.Timing, log, pcs)
	dp.introduced = mgr.Introduce

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var wg sync.WaitGroup

	st := &status{
		name: o.Interface, device: dev.Name(), pub: keys.EncodePublic(priv.Public().(ed25519.PublicKey)),
		started: started, cfg: cfg, dp: dp, mgr: mgr, tr: tr, stop: func() { cancel(nil) },
	}
	if in.MetricsPort != 0 {
		// The TUN device already carries the address to bind.
		ms, err := metrics.Listen(st.metricsAddr(), in.Network(), st.writeMetrics, log)
		if err != nil {
			return fmt.Errorf("metrics: %w", err)
		}
		defer ms.Close()
		go ms.Serve()
		log.Info("metrics endpoint", "addr", ms.Addr())
	}

	if o.Socket == "" {
		o.Socket = control.SocketPath(o.Interface)
	}
	ctl, err := control.Listen(o.Socket, st, log)
	if err != nil {
		return err
	}
	// Closed last: once the socket is gone, the interface is gone too.
	defer ctl.Close()
	go ctl.Serve()

	if in.ListenPort != 0 {
		if err := tr.Listen(); err != nil {
			return fmt.Errorf("transport: %w", err)
		}
	}

	log.Info("qnet up", "interface", o.Interface, "device", dev.Name(), "address", in.Address, "listen_port", in.ListenPort,
		"relay", in.Relay, "punch", in.Punch, "peers", len(cfg.Peers), "key", keys.EncodePublic(priv.Public().(ed25519.PublicKey)))
	for _, c := range pcs {
		log.Debug("peer", "name", c.Name, "role", c.Role)
	}

	wg.Go(func() { mgr.Run(ctx) })
	for _, p := range dp.peers {
		wg.Go(func() { dp.sendLoop(ctx, p) })
	}
	wg.Go(func() {
		if err := dp.readLoop(); err != nil && ctx.Err() == nil {
			cancel(fmt.Errorf("tun: %w", err))
		}
	})

	<-ctx.Done()
	err = context.Cause(ctx)
	if errors.Is(err, context.Canceled) {
		err = nil
	}
	tr.Close()
	dev.Close() // wakes readLoop; the kernel removes the interface
	wg.Wait()
	log.Info("qnet down", "interface", o.Interface)
	return err
}

// status answers the control socket.
type status struct {
	name    string
	device  string // the kernel interface: utunN on macOS, else name
	pub     string
	started time.Time
	cfg     *config.Config
	dp      *dataPlane
	mgr     *peer.Manager
	tr      *transport.Transport
	stop    func()
}

func (s *status) Down() { s.stop() }

// metricsAddr is where the metrics endpoint listens, or the zero value.
func (s *status) metricsAddr() netip.AddrPort {
	in := s.cfg.Interface
	if in.MetricsPort == 0 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(in.Address.Addr(), in.MetricsPort)
}

func (s *status) writeMetrics(b *bytes.Buffer) error {
	show := s.Show()
	return metrics.Write(b, &show, reasonNames[:])
}

func (s *status) Show() control.Show {
	out := control.Show{
		Interface:     s.name,
		Device:        s.device,
		PublicKey:     s.pub,
		Address:       s.cfg.Interface.Address.String(),
		ListenPort:    s.cfg.Interface.ListenPort,
		Version:       version.Version,
		Started:       s.started,
		Relay:         s.cfg.Interface.Relay,
		Punch:         s.dp.punch,
		Forwarded:     s.dp.global.Forwarded.Load(),
		Introductions: s.dp.global.Introductions.Load(),
		Drops:         drops(&s.dp.global),
	}
	if a := s.metricsAddr(); a.IsValid() {
		out.Metrics = a.String()
	}
	for i, p := range s.cfg.Peers {
		pp := s.dp.peers[i]
		st, _ := s.mgr.Status(pp.key)
		qs := s.tr.Stats(pp.key)
		// The live connection's address, else where this member would dial.
		endpoint := s.tr.RemoteAddr(pp.key)
		state := st.State.String()
		var via string
		if endpoint == "" {
			// No direct connection: through a relay peer, if one is up.
			if r := s.dp.relayFor(pp); r != nil {
				via, state = peerName(s.cfg.Peers[r.idx]), "relayed"
			}
			if p.Endpoint != nil {
				endpoint = p.Endpoint.String()
			}
		}
		out.Peers = append(out.Peers, control.Peer{
			Name:           p.Name,
			PublicKey:      keys.EncodePublic(p.PublicKey),
			Endpoint:       endpoint,
			Via:            via,
			State:          state,
			Since:          st.Since,
			Punched:        endpoint != "" && via == "" && s.tr.Punched(pp.key),
			PunchAttempts:  st.PunchAttempts,
			PunchSuccesses: st.PunchSuccesses,
			RTT:            qs.RTT,
			RxBytes:        pp.c.RxBytes.Load(),
			RxPackets:      pp.c.RxPackets.Load(),
			TxBytes:        pp.c.TxBytes.Load(),
			TxPackets:      pp.c.TxPackets.Load(),
			Fragmented:     pp.c.Fragmented.Load(),
			ECNMarked:      pp.c.ECNMarked.Load(),
			RelayRxBytes:   pp.c.RelayRxBytes.Load(),
			RelayRxPackets: pp.c.RelayRxPackets.Load(),
			RelayTxBytes:   pp.c.RelayTxBytes.Load(),
			RelayTxPackets: pp.c.RelayTxPackets.Load(),
			Drops:          drops(&pp.c),

			RTTMin:          qs.MinRTT,
			RTTDeviation:    qs.RTTDeviation,
			QUICPacketsSent: qs.PacketsSent,
			QUICPacketsLost: qs.PacketsLost,
			Connects:        st.Connects,
			Queue:           len(pp.queue),
		})
	}
	return out
}

// peerName is the peer's Name, else its public key.
func peerName(p config.Peer) string {
	if p.Name != "" {
		return p.Name
	}
	return keys.EncodePublic(p.PublicKey)
}

// drops returns the non-zero drop counters by reason name.
func drops(c *Counters) map[string]uint64 {
	m := map[string]uint64{}
	for r := range numReasons {
		if v := c.Drops[r].Load(); v != 0 {
			m[r.String()] = v
		}
	}
	return m
}
