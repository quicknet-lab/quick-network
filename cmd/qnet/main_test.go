package main

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/quicknet-lab/quick-network/internal/control"

	"github.com/quicknet-lab/quick-network/internal/keys"
	"github.com/quicknet-lab/quick-network/internal/version"
)

func runCLI(stdin string, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestGenkeyPubkey(t *testing.T) {
	code, priv, _ := runCLI("", "genkey")
	if code != exitOK {
		t.Fatalf("genkey exit %d", code)
	}
	k, err := keys.ParsePrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	code, pub, _ := runCLI(priv, "pubkey")
	if code != exitOK {
		t.Fatalf("pubkey exit %d", code)
	}
	if want := keys.EncodePublic(k.Public().(ed25519.PublicKey)) + "\n"; pub != want {
		t.Fatalf("pubkey = %q, want %q", pub, want)
	}
	if _, second, _ := runCLI("", "genkey"); second == priv {
		t.Fatal("genkey returned the same key twice")
	}
}

func TestPubkeyBadInput(t *testing.T) {
	code, out, errOut := runCLI("garbage\n", "pubkey")
	if code != exitUsage || out != "" || !strings.Contains(errOut, "private key") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{nil, {"bogus"}, {"genkey", "x"}, {"pubkey", "x"}, {"version", "x"}, {"up"}, {"up", "a", "b"}, {"up", "bad/name"}, {"up", "--debug"}, {"down"}, {"down", "a", "b"}, {"down", "bad/name"}, {"show", "a", "b"}, {"show", "bad/name"}} {
		if code, _, _ := runCLI("", args...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, exitUsage)
		}
	}
}

func TestVersion(t *testing.T) {
	code, out, _ := runCLI("", "version")
	if code != exitOK || !strings.HasPrefix(out, "qnet "+version.Version+"\n") || !strings.Contains(out, "quic-go:") {
		t.Fatalf("exit %d, output %q", code, out)
	}
}

func TestUpConfigError(t *testing.T) {
	code, _, errOut := runCLI("", "up", t.TempDir()+"/missing.conf")
	if code != exitUsage || !strings.Contains(errOut, "missing.conf") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
}

func TestNotRunning(t *testing.T) {
	for _, args := range [][]string{{"show", "qnetnone9"}, {"down", "qnetnone9"}} {
		code, _, errOut := runCLI("", args...)
		// Without root, an existing /run/qnet (0700) cannot even be looked into.
		if code != exitRuntime || !strings.Contains(errOut, "qnetnone9 is not running") && !strings.Contains(errOut, "run as root") {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut)
		}
	}
}

func TestPrintShow(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.Local)
	var b bytes.Buffer
	printShow(&b, &control.Show{
		Interface: "qnet0", PublicKey: "OWN=", Address: "10.77.0.1/24", ListenPort: 443, Metrics: "10.77.0.1:9101", Relay: true, Punch: true, Forwarded: 7,
		Introductions: 2,
		Drops:         map[string]uint64{"not-ipv4": 4, "no-route": 2},
		Peers: []control.Peer{
			{Name: "alpha", PublicKey: "A=", Endpoint: "198.51.100.7:443", State: "up", Since: now.Add(-90 * time.Second),
				RTT: 1234 * time.Microsecond, RxBytes: 1536, RxPackets: 3, TxBytes: 5 << 20, TxPackets: 9, Fragmented: 1,
				RelayRxBytes: 100, RelayRxPackets: 1, RelayTxBytes: 2048, RelayTxPackets: 2,
				Drops: map[string]uint64{"spoofed-source": 3}},
			{PublicKey: "B=", State: "down", Since: now},
			{Name: "gamma", PublicKey: "C=", Endpoint: "192.168.1.5:443", Via: "alpha", State: "relayed", Since: now,
				RxBytes: 100, RxPackets: 1, TxBytes: 2048, TxPackets: 2, PunchAttempts: 3, PunchSuccesses: 1},
			{Name: "delta", PublicKey: "D=", Endpoint: "203.0.113.5:51000", Punched: true, State: "up", Since: now,
				PunchAttempts: 1, PunchSuccesses: 1},
		},
	}, now)
	for _, want := range []string{
		"interface: qnet0\n", "listening port: 443\n  metrics: 10.77.0.1:9101\n", "drops: no-route 2, not-ipv4 4",
		"peer: alpha\n", "endpoint: 198.51.100.7:443", "state: up since 2026-12-18 11:58:30 (1m30s ago)",
		"rtt: 1.23ms", "1.50 KiB received (3 packets), 5.00 MiB sent (9 packets)", "fragmented packets: 1",
		"drops: spoofed-source 3", "peer: B=\n", "relay: on, 7 packets forwarded, 2 introductions\n",
		"peer: gamma\n  public key: C=\n  endpoint: via alpha\n  state: relayed", "100 B received (1 packets), 2.00 KiB sent (2 packets)",
		"relayed for other peers: 100 B received (1 packets), 2.00 KiB sent (2 packets)",
		"hole punching: 3 attempts, 1 succeeded",
		"peer: delta\n  public key: D=\n  endpoint: 203.0.113.5:51000, direct (punched)\n", "hole punching: 1 attempts, 1 succeeded",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}

	// No metrics endpoint, no line.
	b.Reset()
	printShow(&b, &control.Show{Interface: "qnet0", PublicKey: "OWN=", Address: "10.77.0.1/24"}, now)
	if strings.Contains(b.String(), "metrics") {
		t.Errorf("metrics line without an endpoint:\n%s", b.String())
	}
}
