package config

import (
	"crypto/ed25519"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/quicknet-lab/quick-network/internal/keys"
)

func pubKey(t testing.TB, seed byte) string {
	t.Helper()
	s := make([]byte, 32)
	s[0] = seed
	return keys.EncodePublic(ed25519.NewKeyFromSeed(s).Public().(ed25519.PublicKey))
}

func base(t testing.TB) string {
	return `
# comment
[Interface]
PrivateKeyFile = /etc/qnet/qnet0.key
Address        = 10.77.0.1/24   # own address
ListenPort     = 443
MTU            = 1280

[Peer]
Name       = alpha
PublicKey  = ` + pubKey(t, 1) + `
Endpoint   = 198.51.100.7:443
AllowedIPs = 10.77.0.2/32

[Peer]
PublicKey  = ` + pubKey(t, 2) + `
AllowedIPs = 10.77.0.16/28, 10.77.0.3/32
`
}

func TestParseFull(t *testing.T) {
	cfg, err := Parse([]byte(base(t)))
	if err != nil {
		t.Fatal(err)
	}
	in := cfg.Interface
	if in.PrivateKeyFile != "/etc/qnet/qnet0.key" || in.Address != netip.MustParsePrefix("10.77.0.1/24") ||
		in.ListenPort != 443 || in.MTU != 1280 {
		t.Fatalf("interface = %+v", in)
	}
	if in.Network() != netip.MustParsePrefix("10.77.0.0/24") {
		t.Fatalf("network = %v", in.Network())
	}
	if len(cfg.Peers) != 2 {
		t.Fatalf("%d peers", len(cfg.Peers))
	}
	a, b := cfg.Peers[0], cfg.Peers[1]
	if a.Name != "alpha" || keys.EncodePublic(a.PublicKey) != pubKey(t, 1) || *a.Endpoint != (Endpoint{Host: "198.51.100.7", Port: 443}) ||
		len(a.AllowedIPs) != 1 || a.AllowedIPs[0] != netip.MustParsePrefix("10.77.0.2/32") {
		t.Fatalf("peer a = %+v", a)
	}
	if b.Name != "" || b.Endpoint != nil || len(b.AllowedIPs) != 2 || b.AllowedIPs[1] != netip.MustParsePrefix("10.77.0.3/32") {
		t.Fatalf("peer b = %+v", b)
	}
}

func TestDefaults(t *testing.T) {
	cfg, err := Parse([]byte("[Interface]\nPrivateKeyFile = k\nAddress = 10.0.0.1/16\n"))
	if err != nil {
		t.Fatal(err)
	}
	in := cfg.Interface
	if in.ListenPort != 0 || in.MTU != DefaultMTU {
		t.Fatalf("defaults = %+v", in)
	}
	cfg, err = Parse([]byte("[Interface]\nPrivateKeyFile = k\nAddress = 10.0.0.1/16\nListenPort =\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interface.ListenPort != DefaultListenPort {
		t.Fatalf("interface = %+v", cfg.Interface)
	}
}

// replace swaps one line of base for another ("" deletes it).
func replace(t *testing.T, old, new string) string {
	t.Helper()
	s := base(t)
	if !strings.Contains(s, old) {
		t.Fatalf("base has no %q", old)
	}
	return strings.Replace(s, old, new, 1)
}

func TestRules(t *testing.T) {
	k1 := pubKey(t, 1)
	tests := []struct {
		name, conf, want string
	}{
		// Structure.
		{"no interface", "[Peer]\nPublicKey = " + k1 + "\nAllowedIPs = 10.0.0.2/32\n", "no [Interface]"},
		{"two interfaces", base(t) + "[Interface]\n", "second [Interface]"},
		{"unknown section", base(t) + "[Relay]\n", "unknown section [Relay]"},
		{"unknown interface key", replace(t, "MTU            = 1280", "Table = off"), "unknown key Table in [Interface]"},
		{"unknown peer key", replace(t, "Name       = alpha", "PersistentKeepalive = 25"), "unknown key PersistentKeepalive in [Peer]"},
		{"key case matters", replace(t, "MTU            = 1280", "mtu = 1280"), "unknown key mtu"},
		{"duplicate key", replace(t, "MTU            = 1280", "MTU = 1280\nMTU = 1300"), "MTU set twice"},
		{"key outside section", "MTU = 1280\n" + base(t), "outside of a section"},
		{"no equals", replace(t, "MTU            = 1280", "MTU 1280"), "expected Key = Value"},
		{"bad header", replace(t, "[Interface]", "[Interface"), "malformed section header"},

		// [Interface].
		{"no key file", replace(t, "PrivateKeyFile = /etc/qnet/qnet0.key", ""), "has no PrivateKeyFile"},
		{"empty key file", replace(t, "PrivateKeyFile = /etc/qnet/qnet0.key", "PrivateKeyFile ="), "PrivateKeyFile is empty"},
		{"no address", replace(t, "Address        = 10.77.0.1/24   # own address", ""), "has no Address"},
		{"address without prefix", replace(t, "10.77.0.1/24", "10.77.0.1"), "not an IPv4 address with a prefix"},
		{"address ipv6", replace(t, "10.77.0.1/24", "fd00::1/64"), "not an IPv4 address with a prefix"},
		{"port zero", replace(t, "ListenPort     = 443", "ListenPort = 0"), "not a port"},
		{"port too big", replace(t, "ListenPort     = 443", "ListenPort = 65536"), "not a port"},
		{"port text", replace(t, "ListenPort     = 443", "ListenPort = quic"), "not a port"},
		{"metrics port empty", replace(t, "MTU            = 1280", "MetricsPort ="), "MetricsPort: \"\" is not a port"},
		{"metrics port zero", replace(t, "MTU            = 1280", "MetricsPort = 0"), "MetricsPort: \"0\" is not a port"},
		{"metrics port too big", replace(t, "MTU            = 1280", "MetricsPort = 65536"), "MetricsPort: \"65536\" is not a port"},
		{"metrics port text", replace(t, "MTU            = 1280", "MetricsPort = http"), "MetricsPort: \"http\" is not a port"},
		{"metrics port negative", replace(t, "MTU            = 1280", "MetricsPort = -1"), "MetricsPort: \"-1\" is not a port"},
		{"metrics port twice", replace(t, "MTU            = 1280", "MetricsPort = 9101\nMetricsPort = 9102"), "MetricsPort set twice"},
		{"mtu too small", replace(t, "MTU            = 1280", "MTU = 575"), "MTU"},
		{"mtu too big", replace(t, "MTU            = 1280", "MTU = 1421"), "MTU"},

		// [Peer].
		{"no public key", replace(t, "PublicKey  = "+k1, ""), "has no PublicKey"},
		{"bad public key", replace(t, "PublicKey  = "+k1, "PublicKey = abc"), "PublicKey"},
		{"no allowed ips", replace(t, "AllowedIPs = 10.77.0.2/32", ""), "has no AllowedIPs"},
		{"name control char", replace(t, "Name       = alpha", "Name = al\x1bpha"), "printable"},
		{"name too long", replace(t, "Name       = alpha", "Name = "+strings.Repeat("a", 65)), "printable"},

		// Endpoint forms.
		{"endpoint no port", replace(t, "198.51.100.7:443", "198.51.100.7"), "want IPv4:port"},
		{"endpoint bad port", replace(t, "198.51.100.7:443", "198.51.100.7:0"), "not a port"},
		{"endpoint bare ipv6", replace(t, "198.51.100.7:443", "2001:db8::1:443"), "want IPv4:port"},
		{"endpoint ipv6 unbracketed after split", replace(t, "198.51.100.7:443", "[198.51.100.7]:443"), "not an IPv6 address"},
		{"endpoint zone", replace(t, "198.51.100.7:443", "[fe80::1%eth0]:443"), "not an IPv6 address"},
		{"endpoint bad hostname", replace(t, "198.51.100.7:443", "bad_host:443"), "not a valid hostname"},
		{"endpoint malformed ipv4", replace(t, "198.51.100.7:443", "198.51.100:443"), "not a valid hostname"},
		{"endpoint hyphen label", replace(t, "198.51.100.7:443", "-a.example:443"), "not a valid hostname"},

		// AllowedIPs (inside the network, no overlap, not the own address).
		{"allowed default route", replace(t, "AllowedIPs = 10.77.0.2/32", "AllowedIPs = 0.0.0.0/0"), "outside the network"},
		{"allowed outside", replace(t, "AllowedIPs = 10.77.0.2/32", "AllowedIPs = 10.78.0.2/32"), "outside the network"},
		{"allowed wider than network", replace(t, "AllowedIPs = 10.77.0.2/32", "AllowedIPs = 10.77.0.0/23"), "outside the network"},
		{"allowed second entry outside", replace(t, "AllowedIPs = 10.77.0.2/32", "AllowedIPs = 10.77.0.2/32, 192.168.1.0/24"), "outside the network"},
		{"allowed own address", replace(t, "AllowedIPs = 10.77.0.2/32", "AllowedIPs = 10.77.0.1/32"), "own address"},
		{"allowed contains own address", replace(t, "AllowedIPs = 10.77.0.2/32", "AllowedIPs = 10.77.0.0/30"), "own address"},
		{"allowed overlap between peers", replace(t, "AllowedIPs = 10.77.0.2/32", "AllowedIPs = 10.77.0.20/32"), `overlaps 10.77.0.20/32 of peer "alpha"`},
		{"allowed overlap within peer", replace(t, "AllowedIPs = 10.77.0.2/32", "AllowedIPs = 10.77.0.2/32, 10.77.0.2/31"), "overlap"},
		{"allowed host bits", replace(t, "AllowedIPs = 10.77.0.2/32", "AllowedIPs = 10.77.0.5/30"), "host bits set; did you mean 10.77.0.4/30"},
		{"allowed ipv6", replace(t, "AllowedIPs = 10.77.0.2/32", "AllowedIPs = fd00::2/128"), "not an IPv4 prefix"},
		{"allowed empty item", replace(t, "AllowedIPs = 10.77.0.2/32", "AllowedIPs = 10.77.0.2/32,"), "not an IPv4 prefix"},

		// Keys.
		{"duplicate peer key", replace(t, "PublicKey  = "+pubKey(t, 2), "PublicKey = "+k1), "also used by peer"},

		// Reachability.
		{"unreachable peer", replace(t, "ListenPort     = 443\n", ""), "can never connect"},

		// Relay.
		{"relay not a bool", replace(t, "MTU            = 1280", "Relay = yes"), `Relay "yes": want true or false`},
		{"relay empty", replace(t, "Name       = alpha", "Relay ="), "want true or false"},
		{"relay member without port", strings.Replace(replace(t, "ListenPort     = 443\n", "Relay = true\n"),
			"AllowedIPs = 10.77.0.16/28", "Endpoint = node.example:443\nAllowedIPs = 10.77.0.16/28", 1), "Relay = true needs a ListenPort"},
		{"relay peer unreachable", strings.Replace(replace(t, "ListenPort     = 443\n", ""),
			"AllowedIPs = 10.77.0.16/28", "Relay = true\nAllowedIPs = 10.77.0.16/28", 1), "relay peer " + pubKey(t, 2) + " can never connect"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.conf))
			if err == nil {
				t.Fatalf("accepted:\n%s", tt.conf)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want it to contain %q", err, tt.want)
			}
			var ce *Error
			if !errors.As(err, &ce) {
				t.Fatalf("error %T is not *Error", err)
			}
		})
	}
}

func TestEndpointForms(t *testing.T) {
	for in, want := range map[string]Endpoint{
		"198.51.100.7:443":        {Host: "198.51.100.7", Port: 443},
		"[2001:db8::1]:443":       {Host: "2001:db8::1", Port: 443},
		"[2001:DB8:0::1]:1":       {Host: "2001:db8::1", Port: 1},
		"node.example.com:443":    {Host: "node.example.com", Port: 443},
		"node.example.com.:65535": {Host: "node.example.com.", Port: 65535},
		"localhost:443":           {Host: "localhost", Port: 443},
		"1node.example:443":       {Host: "1node.example", Port: 443},
	} {
		got, err := parseEndpoint(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("%s = %+v, want %+v", in, got, want)
		}
		if got.IsHostname() != (want.Host == "node.example.com" || want.Host == "node.example.com." || want.Host == "localhost" || want.Host == "1node.example") {
			t.Errorf("%s: IsHostname = %v", in, got.IsHostname())
		}
	}
	if s := (Endpoint{Host: "2001:db8::1", Port: 443}).String(); s != "[2001:db8::1]:443" {
		t.Errorf("String = %s", s)
	}
}

func TestClosedMemberWithEndpoints(t *testing.T) {
	// A closed member is fine when every peer has an Endpoint: it dials them.
	conf := strings.NewReplacer(
		"ListenPort     = 443\n", "",
		"AllowedIPs = 10.77.0.16/28", "Endpoint = node.example:443\nAllowedIPs = 10.77.0.16/28").Replace(base(t))
	cfg, err := Parse([]byte(conf))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interface.ListenPort != 0 {
		t.Fatalf("ListenPort = %d", cfg.Interface.ListenPort)
	}
}

func TestRelay(t *testing.T) {
	// A closed member reaches a peer without Endpoint through a relay peer.
	conf := strings.NewReplacer(
		"ListenPort     = 443\n", "",
		"Name       = alpha", "Name = alpha\nRelay = true").Replace(base(t))
	cfg, err := Parse([]byte(conf))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Peers[0].Relay || cfg.Peers[1].Relay || cfg.Interface.Relay {
		t.Fatalf("relay flags: interface %v, peers %v %v", cfg.Interface.Relay, cfg.Peers[0].Relay, cfg.Peers[1].Relay)
	}

	// A relay member: Relay = true in [Interface], with a ListenPort.
	cfg, err = Parse([]byte(replace(t, "MTU            = 1280", "MTU = 1280\nRelay = true")))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Interface.Relay {
		t.Fatal("Interface.Relay = false")
	}
	cfg, err = Parse([]byte(replace(t, "MTU            = 1280", "MTU = 1280\nRelay = false")))
	if err != nil || cfg.Interface.Relay {
		t.Fatalf("Relay = false: %v, %v", err, cfg)
	}
}

func TestPunch(t *testing.T) {
	cfg, err := Parse([]byte(replace(t, "MTU            = 1280", "MTU = 1280\nRelay = true\nPunch = true")))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Interface.Punch {
		t.Fatal("Interface.Punch = false")
	}
	cfg, err = Parse([]byte(base(t)))
	if err != nil || cfg.Interface.Punch {
		t.Fatalf("Punch absent: %v, %v", err, cfg)
	}
	for _, tt := range []struct{ name, conf, want string }{
		{"without relay", replace(t, "MTU            = 1280", "MTU = 1280\nPunch = true"), "Punch = true needs Relay = true"},
		{"relay false", replace(t, "MTU            = 1280", "MTU = 1280\nRelay = false\nPunch = true"), "Punch = true needs Relay = true"},
		{"not a bool", replace(t, "MTU            = 1280", "MTU = 1280\nRelay = true\nPunch = 1"), `Punch "1": want true or false`},
		{"in a peer", replace(t, "Name       = alpha", "Name = alpha\nPunch = true"), "unknown key Punch"},
	} {
		if _, err := Parse([]byte(tt.conf)); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error %v, want %q", tt.name, err, tt.want)
		}
	}
}

func TestMetricsPort(t *testing.T) {
	cfg, err := Parse([]byte(base(t)))
	if err != nil || cfg.Interface.MetricsPort != 0 {
		t.Fatalf("absent: %v, MetricsPort = %d", err, cfg.Interface.MetricsPort)
	}
	cfg, err = Parse([]byte(replace(t, "MTU            = 1280", "MetricsPort = 9101")))
	if err != nil || cfg.Interface.MetricsPort != 9101 {
		t.Fatalf("9101: %v, MetricsPort = %d", err, cfg.Interface.MetricsPort)
	}
	// TCP and UDP: the same number as ListenPort is fine.
	cfg, err = Parse([]byte(replace(t, "MTU            = 1280", "MetricsPort = 443")))
	if err != nil || cfg.Interface.MetricsPort != 443 {
		t.Fatalf("443: %v, MetricsPort = %d", err, cfg.Interface.MetricsPort)
	}
	if _, err := Parse([]byte(replace(t, "Name       = alpha", "Name = alpha\nMetricsPort = 9101"))); err == nil ||
		!strings.Contains(err.Error(), "unknown key MetricsPort in [Peer]") {
		t.Fatalf("in a peer: %v", err)
	}
}

func TestErrorPosition(t *testing.T) {
	_, err := Parse([]byte(replace(t, "MTU            = 1280", "MTU = 9000")))
	var ce *Error
	if !errors.As(err, &ce) || ce.Line != 7 {
		t.Fatalf("error = %v, want line 7", err)
	}
}

func TestInterfaceName(t *testing.T) {
	for _, tt := range []struct{ arg, name, path string }{
		{"qnet0", "qnet0", "/etc/qnet/qnet0.conf"},
		{"/etc/qnet/office.conf", "office", "/etc/qnet/office.conf"},
		{"./lab.conf", "lab", "./lab.conf"},
		{"lab.conf", "lab", "lab.conf"},
	} {
		name, path, err := InterfaceName(tt.arg)
		if err != nil || name != tt.name || path != tt.path {
			t.Errorf("InterfaceName(%q) = %q, %q, %v", tt.arg, name, path, err)
		}
	}
	for _, arg := range []string{"", "a/b", "/etc/qnet/qnet0", "toolonginterface0", "qnet 0", "../x", "..", "q/.conf", "/etc/qnet/a b.conf"} {
		if _, _, err := InterfaceName(arg); err == nil {
			t.Errorf("InterfaceName(%q) succeeded", arg)
		}
	}
}

func writeFile(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	priv, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "qnet0.key"), keys.EncodePrivate(priv)+"\n", 0o600)
	conf := replace(t, "PrivateKeyFile = /etc/qnet/qnet0.key", "PrivateKeyFile = qnet0.key")
	path := filepath.Join(dir, "qnet0.conf")
	writeFile(t, path, conf, 0o600)

	cfg, got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(priv) || len(cfg.Peers) != 2 {
		t.Fatal("wrong key or config")
	}

	t.Run("config readable by others", func(t *testing.T) {
		writeFile(t, path, conf, 0o644)
		defer writeFile(t, path, conf, 0o600)
		if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), "too open") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("config readable by group", func(t *testing.T) {
		writeFile(t, path, conf, 0o640)
		defer writeFile(t, path, conf, 0o600)
		if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), "too open") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("key readable by others", func(t *testing.T) {
		writeFile(t, filepath.Join(dir, "qnet0.key"), keys.EncodePrivate(priv)+"\n", 0o604)
		defer writeFile(t, filepath.Join(dir, "qnet0.key"), keys.EncodePrivate(priv)+"\n", 0o600)
		if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), "too open") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("peer with own key", func(t *testing.T) {
		own := keys.EncodePublic(priv.Public().(ed25519.PublicKey))
		bad := strings.Replace(conf, "PublicKey  = "+pubKey(t, 1), "PublicKey = "+own, 1)
		writeFile(t, path, bad, 0o600)
		defer writeFile(t, path, conf, 0o600)
		if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), "own key") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("error names the file", func(t *testing.T) {
		writeFile(t, path, conf+"[Bogus]\n", 0o600)
		defer writeFile(t, path, conf, 0o600)
		if _, _, err := Load(path); err == nil || !strings.HasPrefix(err.Error(), path+":") {
			t.Fatalf("error = %v", err)
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add(base(f))
	f.Add("[Interface]\nPrivateKeyFile = k\nAddress = 10.0.0.1/16\nListenPort =\n")
	f.Add("[Peer]\nEndpoint = [::1]:1\nAllowedIPs = 10.0.0.0/8, 10.0.0.1/32\n")
	f.Add("#\n[\n=\n[]\n= =\n")
	f.Fuzz(func(t *testing.T, s string) {
		cfg, err := Parse([]byte(s))
		if err != nil {
			var ce *Error
			if !errors.As(err, &ce) {
				t.Fatalf("error %T is not *Error: %v", err, err)
			}
			return
		}
		// Whatever is accepted obeys the routing invariants.
		network := cfg.Interface.Network()
		var seen []netip.Prefix
		for _, p := range cfg.Peers {
			if len(p.PublicKey) != ed25519.PublicKeySize || len(p.AllowedIPs) == 0 {
				t.Fatalf("accepted peer %+v", p)
			}
			for _, pfx := range p.AllowedIPs {
				if !network.Contains(pfx.Addr()) || pfx.Bits() < network.Bits() || pfx.Contains(cfg.Interface.Address.Addr()) {
					t.Fatalf("accepted AllowedIPs %s in network %s", pfx, network)
				}
				for _, q := range seen {
					if q.Overlaps(pfx) {
						t.Fatalf("accepted overlapping %s and %s", q, pfx)
					}
				}
				seen = append(seen, pfx)
			}
		}
	})
}
