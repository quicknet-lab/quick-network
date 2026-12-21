package metrics

import (
	"bytes"
	"flag"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/quicknet-lab/quick-network/internal/control"
)

var update = flag.Bool("update", false, "rewrite testdata/golden.txt")

var reasons = []string{"no-route", "spoofed-source"}

func sample() *control.Show {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 500_000_000, time.UTC)
	return &control.Show{
		Interface: "qnet0", PublicKey: "OWN=", Address: "10.77.0.1/24", ListenPort: 443, Metrics: "10.77.0.1:9101",
		Version: "1.2.0", Started: t0, Relay: true, Punch: true, Forwarded: 7, Introductions: 2,
		Drops: map[string]uint64{"no-route": 3},
		Peers: []control.Peer{
			{Name: "alpha", PublicKey: "A=", Endpoint: "198.51.100.7:443", State: "up", Since: t0.Add(time.Minute),
				RTT: 21500 * time.Microsecond, RTTMin: 20 * time.Millisecond, RTTDeviation: 750 * time.Microsecond,
				QUICPacketsSent: 1000, QUICPacketsLost: 4, Connects: 2, Queue: 5,
				RxBytes: 1536, RxPackets: 3, TxBytes: 5 << 20, TxPackets: 9, Fragmented: 1, ECNMarked: 2,
				RelayRxBytes: 100, RelayRxPackets: 1, RelayTxBytes: 2048, RelayTxPackets: 2,
				Drops: map[string]uint64{"spoofed-source": 3}},
			{PublicKey: "B=", Endpoint: "203.0.113.9:443", Via: "alpha", State: "relayed", Since: t0,
				PunchAttempts: 3, PunchSuccesses: 1},
			{Name: "gamma", PublicKey: "C=", Endpoint: "192.0.2.5:51000", Punched: true, State: "up", Since: t0,
				RTT: time.Millisecond, RTTMin: time.Millisecond},
		},
	}
}

func render(t *testing.T, s *control.Show) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, s, reasons); err != nil {
		t.Fatal(err)
	}
	check(t, b.String())
	return b.String()
}

func TestGolden(t *testing.T) {
	got := render(t, sample())
	const path = "testdata/golden.txt"
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("output differs from %s (go test -update rewrites it):\n%s", path, got)
	}
	// The same snapshot renders the same bytes.
	if again := render(t, sample()); again != got {
		t.Fatal("output is not stable")
	}
}

func TestSeries(t *testing.T) {
	out := render(t, sample())
	for _, want := range []string{
		`qnet_info{interface="qnet0",key="OWN=",address="10.77.0.1/24",version="1.2.0",relay="true",punch="true"} 1`,
		"qnet_start_time_seconds 1.7977608005e+09",
		`qnet_peer_state{peer="alpha",peer_key="A=",state="up"} 1`,
		`qnet_peer_state{peer="alpha",peer_key="A=",state="relayed"} 0`,
		`qnet_peer_state{peer="B=",peer_key="B=",state="relayed"} 1`,
		`qnet_peer_info{peer="B=",peer_key="B=",endpoint="203.0.113.9:443",via="alpha",punched="false"} 1`,
		`qnet_peer_info{peer="gamma",peer_key="C=",endpoint="192.0.2.5:51000",via="",punched="true"} 1`,
		`qnet_peer_rtt_seconds{peer="alpha",peer_key="A="} 0.0215`,
		`qnet_peer_rtt_deviation_seconds{peer="alpha",peer_key="A="} 0.00075`,
		`qnet_peer_drops_total{peer="alpha",peer_key="A=",reason="spoofed-source"} 3`,
		`qnet_peer_drops_total{peer="alpha",peer_key="A=",reason="no-route"} 0`,
		`qnet_drops_total{reason="no-route"} 3`,
		`qnet_drops_total{reason="spoofed-source"} 0`,
		`qnet_peer_quic_packets_lost_total{peer="alpha",peer_key="A="} 4`,
		`qnet_peer_queue_packets{peer="alpha",peer_key="A="} 5`,
		"qnet_forwarded_packets_total 7", "qnet_introductions_sent_total 2",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
	// No RTT for a peer without a direct connection.
	if strings.Contains(out, `rtt_seconds{peer="B="`) || strings.Contains(out, `rtt_min_seconds{peer="B="`) {
		t.Error("RTT series for a relayed peer")
	}

	// A member that does not relay has no relay counters.
	s := sample()
	s.Relay, s.Punch = false, false
	out = render(t, s)
	if strings.Contains(out, "qnet_forwarded_packets_total") || strings.Contains(out, "qnet_introductions_sent_total") {
		t.Error("relay counters on a member that does not relay")
	}

	// No peers: still valid, the families stay.
	s.Peers = nil
	if out := render(t, s); !strings.Contains(out, "# TYPE qnet_peer_state gauge\n") {
		t.Error("peer families missing without peers")
	}
}

func TestHostileNames(t *testing.T) {
	s := sample()
	long := strings.Repeat(`"\`, 32) // 64 characters, all to be escaped
	s.Peers[0].Name = `al"pha\` + "\nqnet_info 2"
	s.Peers[1].Name = long
	s.Peers[2].Via = "x\"} 1\nqnet_fake 1 #"
	out := render(t, s)
	for _, want := range []string{
		`peer="al\"pha\\\nqnet_info 2"`,
		`peer="` + strings.Repeat(`\"\\`, 32) + `"`,
		`via="x\"} 1\nqnet_fake 1 #"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(out, "\nqnet_fake") || strings.Count(out, "\nqnet_info") != 1 {
		t.Error("a name broke out of its label")
	}
}

var (
	nameRE   = `[a-zA-Z_:][a-zA-Z0-9_:]*`
	labelRE  = `[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\[\\"n])*"`
	sampleRE = regexp.MustCompile(`^(` + nameRE + `)(?:\{` + labelRE + `(?:,` + labelRE + `)*\})? (\S+)$`)
	helpRE   = regexp.MustCompile(`^# HELP (` + nameRE + `) \S.*$`)
	typeRE   = regexp.MustCompile(`^# TYPE (` + nameRE + `) (counter|gauge)$`)
)

// check validates the text format: every line parses, every family has
// HELP and TYPE once before its samples, a family's samples are together,
// counters end in _total, no series repeats.
func check(t *testing.T, out string) {
	t.Helper()
	if !strings.HasSuffix(out, "\n") {
		t.Fatal("output does not end with a newline")
	}
	seen := map[string]bool{}   // families
	series := map[string]bool{} // name + labels
	cur, curType := "", ""
	for i, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if m := helpRE.FindStringSubmatch(line); m != nil {
			if seen[m[1]] {
				t.Fatalf("line %d: family %s twice", i+1, m[1])
			}
			seen[m[1]], cur, curType = true, m[1], ""
			continue
		}
		if m := typeRE.FindStringSubmatch(line); m != nil {
			if m[1] != cur || curType != "" {
				t.Fatalf("line %d: TYPE out of place: %s", i+1, line)
			}
			curType = m[2]
			if (curType == "counter") != strings.HasSuffix(cur, "_total") {
				t.Fatalf("line %d: %s is a %s", i+1, cur, curType)
			}
			continue
		}
		m := sampleRE.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("line %d does not parse: %q", i+1, line)
		}
		if m[1] != cur || curType == "" {
			t.Fatalf("line %d: sample of %s outside its family", i+1, m[1])
		}
		key := strings.TrimSuffix(line, " "+m[2])
		if series[key] {
			t.Fatalf("line %d: series twice: %s", i+1, key)
		}
		series[key] = true
	}
}
