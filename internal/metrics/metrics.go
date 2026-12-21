// Package metrics serves a member's state in the Prometheus text exposition
// format (version 0.0.4) over HTTP on the member's own internal address.
package metrics

import (
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/quicknet-lab/quick-network/internal/control"
)

// States are the values of qnet_peer_state's state label: every peer has one
// series per state, 1 for its current state and 0 for the others.
var States = []string{"up", "relayed", "connecting", "down"}

// Write renders s. reasons lists every drop reason, so a reason that never
// happened is a 0 series rather than a missing one.
func Write(w io.Writer, s *control.Show, reasons []string) error {
	var e enc

	e.family("qnet_info", "gauge", "Information about this member; the value is always 1.")
	e.sample("qnet_info", labels(
		"interface", s.Interface, "key", s.PublicKey, "address", s.Address, "version", s.Version,
		"relay", strconv.FormatBool(s.Relay), "punch", strconv.FormatBool(s.Punch)), 1)
	e.family("qnet_start_time_seconds", "gauge", "When the daemon started, in seconds since the Unix epoch.")
	e.sample("qnet_start_time_seconds", "", unixSeconds(s.Started))
	if s.Relay {
		e.family("qnet_forwarded_packets_total", "counter", "Packets this relay member passed between its peers.")
		e.sampleUint("qnet_forwarded_packets_total", "", s.Forwarded)
	}
	if s.Punch {
		e.family("qnet_introductions_sent_total", "counter", "Pairs of peers this relay member introduced to each other.")
		e.sampleUint("qnet_introductions_sent_total", "", s.Introductions)
	}
	e.family("qnet_drops_total", "counter", "Packets and datagrams dropped that belong to no peer, by reason.")
	for _, r := range reasons {
		e.sampleUint("qnet_drops_total", labels("reason", r), s.Drops[r])
	}

	// with returns the labels of peer i followed by kv.
	with := func(i int, kv ...string) string {
		p := &s.Peers[i]
		name := p.Name
		if name == "" {
			name = p.PublicKey
		}
		return labels(append([]string{"peer", name, "peer_key", p.PublicKey}, kv...)...)
	}
	peers := make([]string, len(s.Peers)) // each peer's labels alone
	for i := range s.Peers {
		peers[i] = with(i)
	}

	e.family("qnet_peer_info", "gauge", "A peer's outer endpoint, the relay peer it is reached through, and whether its direct connection was punched; the value is always 1.")
	for i, p := range s.Peers {
		e.sample("qnet_peer_info", with(i, "endpoint", p.Endpoint, "via", p.Via, "punched", strconv.FormatBool(p.Punched)), 1)
	}
	e.family("qnet_peer_state", "gauge", "1 for the peer's current state, 0 for the others.")
	for i, p := range s.Peers {
		for _, st := range States {
			v := 0.0
			if p.State == st {
				v = 1
			}
			e.sample("qnet_peer_state", with(i, "state", st), v)
		}
	}
	e.family("qnet_peer_state_since_seconds", "gauge", "When the peer's state last changed, in seconds since the Unix epoch.")
	for i, p := range s.Peers {
		e.sample("qnet_peer_state_since_seconds", peers[i], unixSeconds(p.Since))
	}

	durations := []struct {
		name, help string
		v          func(*control.Peer) time.Duration
	}{
		{"qnet_peer_rtt_seconds", "Smoothed round-trip time of the direct connection in use; absent without one.",
			func(p *control.Peer) time.Duration { return p.RTT }},
		{"qnet_peer_rtt_min_seconds", "Minimum round-trip time of the direct connection in use; absent without one.",
			func(p *control.Peer) time.Duration { return p.RTTMin }},
		{"qnet_peer_rtt_deviation_seconds", "Mean deviation of the round-trip time of the direct connection in use; absent without one.",
			func(p *control.Peer) time.Duration { return p.RTTDeviation }},
	}
	for _, d := range durations {
		e.family(d.name, "gauge", d.help)
		for i := range s.Peers {
			if p := &s.Peers[i]; p.RTT > 0 {
				e.sample(d.name, peers[i], d.v(p).Seconds())
			}
		}
	}

	counters := []struct {
		name, help string
		v          func(*control.Peer) uint64
	}{
		{"qnet_peer_connects_total", "Times the peer came up.",
			func(p *control.Peer) uint64 { return p.Connects }},
		{"qnet_peer_receive_bytes_total", "Bytes of the peer's own packets received, direct or through a relay.",
			func(p *control.Peer) uint64 { return p.RxBytes }},
		{"qnet_peer_receive_packets_total", "The peer's own packets received, direct or through a relay.",
			func(p *control.Peer) uint64 { return p.RxPackets }},
		{"qnet_peer_transmit_bytes_total", "Bytes of packets sent to the peer, direct or through a relay.",
			func(p *control.Peer) uint64 { return p.TxBytes }},
		{"qnet_peer_transmit_packets_total", "Packets sent to the peer, direct or through a relay.",
			func(p *control.Peer) uint64 { return p.TxPackets }},
		{"qnet_peer_relayed_receive_bytes_total", "Bytes the peer's connection carried in for other peers.",
			func(p *control.Peer) uint64 { return p.RelayRxBytes }},
		{"qnet_peer_relayed_receive_packets_total", "Packets the peer's connection carried in for other peers.",
			func(p *control.Peer) uint64 { return p.RelayRxPackets }},
		{"qnet_peer_relayed_transmit_bytes_total", "Bytes the peer's connection carried out for other peers.",
			func(p *control.Peer) uint64 { return p.RelayTxBytes }},
		{"qnet_peer_relayed_transmit_packets_total", "Packets the peer's connection carried out for other peers.",
			func(p *control.Peer) uint64 { return p.RelayTxPackets }},
		{"qnet_peer_fragmented_packets_total", "Packets sent to the peer as fragments.",
			func(p *control.Peer) uint64 { return p.Fragmented }},
		{"qnet_peer_ecn_marked_packets_total", "Packets to the peer marked Congestion Experienced by the send queue.",
			func(p *control.Peer) uint64 { return p.ECNMarked }},
		{"qnet_peer_quic_packets_sent_total", "QUIC packets sent to the peer, over all its connections.",
			func(p *control.Peer) uint64 { return p.QUICPacketsSent }},
		{"qnet_peer_quic_packets_lost_total", "QUIC packets to the peer declared lost, over all its connections.",
			func(p *control.Peer) uint64 { return p.QUICPacketsLost }},
		{"qnet_peer_punch_attempts_total", "Hole punching dials made on introductions.",
			func(p *control.Peer) uint64 { return p.PunchAttempts }},
		{"qnet_peer_punch_successes_total", "Hole punching attempts that ended with a direct connection.",
			func(p *control.Peer) uint64 { return p.PunchSuccesses }},
	}
	for _, c := range counters {
		e.family(c.name, "counter", c.help)
		for i := range s.Peers {
			e.sampleUint(c.name, peers[i], c.v(&s.Peers[i]))
		}
	}

	e.family("qnet_peer_drops_total", "counter", "Packets and datagrams of the peer dropped, by reason.")
	for i, p := range s.Peers {
		for _, r := range reasons {
			e.sampleUint("qnet_peer_drops_total", with(i, "reason", r), p.Drops[r])
		}
	}
	e.family("qnet_peer_queue_packets", "gauge", "Packets waiting in the peer's send queue.")
	for i, p := range s.Peers {
		e.sample("qnet_peer_queue_packets", peers[i], float64(p.Queue))
	}

	_, err := w.Write(e.b)
	return err
}

type enc struct{ b []byte }

func (e *enc) family(name, typ, help string) {
	e.b = append(e.b, "# HELP "...)
	e.b = append(e.b, name...)
	e.b = append(e.b, ' ')
	e.b = append(e.b, help...)
	e.b = append(e.b, "\n# TYPE "...)
	e.b = append(e.b, name...)
	e.b = append(e.b, ' ')
	e.b = append(e.b, typ...)
	e.b = append(e.b, '\n')
}

func (e *enc) sample(name, labels string, v float64) {
	e.b = append(e.b, name...)
	e.b = append(e.b, labels...)
	e.b = append(e.b, ' ')
	e.b = strconv.AppendFloat(e.b, v, 'g', -1, 64)
	e.b = append(e.b, '\n')
}

func (e *enc) sampleUint(name, labels string, v uint64) {
	e.b = append(e.b, name...)
	e.b = append(e.b, labels...)
	e.b = append(e.b, ' ')
	e.b = strconv.AppendUint(e.b, v, 10)
	e.b = append(e.b, '\n')
}

// labels formats name/value pairs as {name="value",...}.
func labels(kv ...string) string {
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < len(kv); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(kv[i])
		b.WriteString(`="`)
		b.WriteString(escaper.Replace(kv[i+1]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

// escaper escapes a label value as the text format requires.
var escaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// unixSeconds is t in seconds since the Unix epoch, 0 for the zero time.
func unixSeconds(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return float64(t.UnixNano()) / 1e9
}
