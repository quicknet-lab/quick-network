package daemon

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/quicknet-lab/quick-network/internal/config"
	"github.com/quicknet-lab/quick-network/internal/keys"
	"github.com/quicknet-lab/quick-network/internal/peer"
	"github.com/quicknet-lab/quick-network/internal/route"
	"github.com/quicknet-lab/quick-network/internal/transport"
	"github.com/quicknet-lab/quick-network/internal/version"
)

// newStatus builds a member's status from its real parts, with nobody
// connected.
func newStatus(t *testing.T, priv ed25519.PrivateKey, cfg *config.Config) *status {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var (
		pubs    []ed25519.PublicKey
		tkeys   []transport.Key
		allowed [][]netip.Prefix
		pcs     []peer.Config
	)
	for _, p := range cfg.Peers {
		pubs = append(pubs, p.PublicKey)
		tkeys = append(tkeys, transport.Key(p.PublicKey))
		allowed = append(allowed, p.AllowedIPs)
		pcs = append(pcs, peer.Config{Key: transport.Key(p.PublicKey), Name: p.Name, Endpoint: p.Endpoint})
	}
	tr, err := transport.New(pc, priv, "test", pubs, transport.Handler{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	table, err := route.New(allowed)
	if err != nil {
		t.Fatal(err)
	}
	in := cfg.Interface
	dp := newDataPlane(&fakeDev{}, tr, table, route.U32(in.Address.Addr()), in.MTU, tkeys)
	mgr := peer.New(tr, net.DefaultResolver, peer.DefaultTiming(), slog.New(slog.DiscardHandler), pcs)
	return &status{name: "qnet0", device: "qnet0", pub: keys.EncodePublic(priv.Public().(ed25519.PublicKey)),
		started: time.Now(), cfg: cfg, dp: dp, mgr: mgr, tr: tr}
}

func TestMetricsFromStatus(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	pubA, _, _ := ed25519.GenerateKey(nil)
	pubB, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{
		Interface: config.Interface{Address: netip.MustParsePrefix("10.77.0.1/24"), ListenPort: 443, MTU: 1280, MetricsPort: 9101},
		Peers: []config.Peer{
			{Name: "alpha", PublicKey: pubA, Endpoint: &config.Endpoint{Host: "198.51.100.7", Port: 443},
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")}},
			{PublicKey: pubB, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.3/32")}},
		},
	}
	st := newStatus(t, priv, cfg)
	st.dp.peers[0].c.Drops[DropSpoofed].Add(2)
	st.dp.peers[0].queue <- item{}

	var b bytes.Buffer
	if err := st.writeMetrics(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	keyA, keyB := keys.EncodePublic(pubA), keys.EncodePublic(pubB)
	for _, want := range []string{
		`qnet_info{interface="qnet0",key="` + st.pub + `",address="10.77.0.1/24",version="` + version.Version + `",relay="false",punch="false"} 1`,
		`qnet_peer_info{peer="alpha",peer_key="` + keyA + `",endpoint="198.51.100.7:443",via="",punched="false"} 1`,
		`qnet_peer_state{peer="` + keyB + `",peer_key="` + keyB + `",state="down"} 1`,
		`qnet_peer_drops_total{peer="alpha",peer_key="` + keyA + `",reason="spoofed-source"} 2`,
		`qnet_peer_drops_total{peer="alpha",peer_key="` + keyA + `",reason="bad-intro"} 0`,
		`qnet_drops_total{reason="bad-intro"} 0`,
		`qnet_peer_queue_packets{peer="alpha",peer_key="` + keyA + `"} 1`,
		`qnet_peer_quic_packets_sent_total{peer="alpha",peer_key="` + keyA + `"} 0`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(out, "qnet_peer_rtt_seconds{") {
		t.Error("RTT without a connection")
	}
	// Every drop reason is a series, for the member and for each peer.
	if n := strings.Count(out, "\nqnet_drops_total{"); n != int(numReasons) {
		t.Errorf("%d member drop series, want %d", n, numReasons)
	}
	if n := strings.Count(out, "\nqnet_peer_drops_total{"); n != 2*int(numReasons) {
		t.Errorf("%d peer drop series, want %d", n, 2*numReasons)
	}

	// The private key, in no form.
	for _, secret := range []string{
		keys.EncodePrivate(priv),
		base64.StdEncoding.EncodeToString(priv.Seed()),
		base64.RawStdEncoding.EncodeToString(priv.Seed()),
		base64.URLEncoding.EncodeToString(priv.Seed()),
		hex.EncodeToString(priv.Seed()),
		base64.StdEncoding.EncodeToString(priv),
	} {
		if strings.Contains(out, secret) {
			t.Fatal("the private key is in the metrics")
		}
	}

	if got := st.Show().Metrics; got != "10.77.0.1:9101" {
		t.Errorf("Show().Metrics = %q", got)
	}
	st.cfg.Interface.MetricsPort = 0
	if got := st.Show().Metrics; got != "" {
		t.Errorf("Show().Metrics without the key = %q", got)
	}
}
