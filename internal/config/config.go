// Package config reads and validates a qnet interface config file
// (/etc/qnet/<ifname>.conf).
package config

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/quicknet-lab/quick-network/internal/keys"
)

// Defaults.
const (
	DefaultListenPort = 443
	DefaultMTU        = 1280
	DefaultDir        = "/etc/qnet"

	MinMTU = 576
	MaxMTU = 1420

	maxFileSize = 1 << 20
	maxNameLen  = 64
)

// Config is a validated interface config.
type Config struct {
	Interface Interface
	Peers     []Peer
}

// Interface is the [Interface] section.
type Interface struct {
	PrivateKeyFile string
	// Address is this member's internal address with the network prefix
	// length, e.g. 10.77.0.1/24.
	Address netip.Prefix
	// ListenPort is the UDP port for QUIC; 0 means a closed member.
	ListenPort uint16
	MTU        int
	// Relay: this member forwards packets between its peers.
	Relay bool
	// Punch: a relay member tells two peers it forwards between each other's
	// outer address, so they can try a direct connection.
	Punch bool
	// MetricsPort is the TCP port of the Prometheus metrics endpoint on
	// Address; 0 means no endpoint.
	MetricsPort uint16
}

// Network returns the network prefix, e.g. 10.77.0.0/24.
func (i Interface) Network() netip.Prefix { return i.Address.Masked() }

// Peer is one [Peer] section.
type Peer struct {
	Name       string
	PublicKey  ed25519.PublicKey
	Endpoint   *Endpoint
	AllowedIPs []netip.Prefix
	// Relay: peers with no direct connection are reached through this one.
	Relay bool
}

// Endpoint is a peer's outer address: an IP literal or a hostname, and a port.
type Endpoint struct {
	// Host is an IPv4 or IPv6 literal (without brackets) or a hostname.
	Host string
	Port uint16
}

// IsHostname reports whether Host must be resolved.
func (e Endpoint) IsHostname() bool {
	_, err := netip.ParseAddr(e.Host)
	return err != nil
}

func (e Endpoint) String() string { return net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port))) }

// Error is a config error with the file position it refers to.
type Error struct {
	File string
	Line int // 0 when the error is about the file as a whole
	Msg  string
}

func (e *Error) Error() string {
	switch {
	case e.File != "" && e.Line > 0:
		return fmt.Sprintf("%s:%d: %s", e.File, e.Line, e.Msg)
	case e.File != "":
		return fmt.Sprintf("%s: %s", e.File, e.Msg)
	case e.Line > 0:
		return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
	}
	return e.Msg
}

// Load reads the config file at path and the private key it names, checks
// that both are private to the user running qnet, and validates everything,
// including that no peer has this member's own key.
func Load(path string) (*Config, ed25519.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	if err := keys.CheckPrivateFile(f); err != nil {
		return nil, nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxFileSize {
		return nil, nil, &Error{File: path, Msg: "file too large"}
	}
	cfg, err := Parse(data)
	if err != nil {
		var ce *Error
		if errors.As(err, &ce) {
			ce.File = path
		}
		return nil, nil, err
	}
	keyPath := cfg.Interface.PrivateKeyFile
	if !filepath.IsAbs(keyPath) {
		keyPath = filepath.Join(filepath.Dir(path), keyPath)
	}
	priv, err := keys.LoadPrivate(keyPath)
	if err != nil {
		return nil, nil, err
	}
	if err := cfg.checkOwnKey(priv.Public().(ed25519.PublicKey)); err != nil {
		err.File = path
		return nil, nil, err
	}
	return cfg, priv, nil
}

func (c *Config) checkOwnKey(own ed25519.PublicKey) *Error {
	for _, p := range c.Peers {
		if p.PublicKey.Equal(own) {
			return &Error{Msg: fmt.Sprintf("peer %s: PublicKey is this member's own key", p.label())}
		}
	}
	return nil
}

func (p Peer) label() string {
	if p.Name != "" {
		return strconv.Quote(p.Name)
	}
	return keys.EncodePublic(p.PublicKey)
}

// InterfaceName returns the interface name and config path for the argument
// of `qnet up`: a bare name means /etc/qnet/<name>.conf; a path ending in
// .conf names the interface after the file.
func InterfaceName(arg string) (name, path string, err error) {
	if strings.ContainsRune(arg, '/') || strings.HasSuffix(arg, ".conf") {
		base := filepath.Base(arg)
		name, ok := strings.CutSuffix(base, ".conf")
		if !ok {
			return "", "", fmt.Errorf("%s: config file name must end in .conf", arg)
		}
		if err := ValidInterfaceName(name); err != nil {
			return "", "", err
		}
		return name, arg, nil
	}
	if err := ValidInterfaceName(arg); err != nil {
		return "", "", err
	}
	return arg, filepath.Join(DefaultDir, arg+".conf"), nil
}

// ValidInterfaceName checks a Linux interface name: 1 to 15 characters of
// [a-zA-Z0-9_=+.-], not "." or "..".
func ValidInterfaceName(name string) error {
	if len(name) == 0 || len(name) > 15 || name == "." || name == ".." {
		return fmt.Errorf("invalid interface name %q: 1 to 15 characters", name)
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_=+.-", r)) {
			return fmt.Errorf("invalid interface name %q: allowed characters are a-z A-Z 0-9 _ = + . -", name)
		}
	}
	return nil
}

type section struct {
	name string
	line int
	keys map[string]entry
}

type entry struct {
	value string
	line  int
}

// Parse parses and validates config file contents. It checks every rule that
// does not need the key file; Load checks the rest.
func Parse(data []byte) (*Config, error) {
	sections, err := split(data)
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	seenInterface := false
	for _, s := range sections {
		switch s.name {
		case "Interface":
			if seenInterface {
				return nil, &Error{Line: s.line, Msg: "second [Interface] section"}
			}
			seenInterface = true
			if cfg.Interface, err = parseInterface(s); err != nil {
				return nil, err
			}
		case "Peer":
			p, err := parsePeer(s)
			if err != nil {
				return nil, err
			}
			cfg.Peers = append(cfg.Peers, p)
		default:
			return nil, &Error{Line: s.line, Msg: fmt.Sprintf("unknown section [%s]", s.name)}
		}
	}
	if !seenInterface {
		return nil, &Error{Msg: "no [Interface] section"}
	}
	if err := cfg.validate(sections); err != nil {
		return nil, err
	}
	return cfg, nil
}

// split turns the file into sections of unique Key = Value entries.
func split(data []byte) ([]*section, error) {
	var sections []*section
	var cur *section
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), maxFileSize)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") {
				return nil, &Error{Line: n, Msg: fmt.Sprintf("malformed section header %q", line)}
			}
			cur = &section{name: strings.TrimSpace(line[1 : len(line)-1]), line: n, keys: map[string]entry{}}
			sections = append(sections, cur)
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, &Error{Line: n, Msg: fmt.Sprintf("expected Key = Value, got %q", line)}
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if key == "" {
			return nil, &Error{Line: n, Msg: "empty key"}
		}
		if cur == nil {
			return nil, &Error{Line: n, Msg: fmt.Sprintf("%s outside of a section", key)}
		}
		if prev, dup := cur.keys[key]; dup {
			return nil, &Error{Line: n, Msg: fmt.Sprintf("%s set twice in [%s] (first on line %d)", key, cur.name, prev.line)}
		}
		cur.keys[key] = entry{value: value, line: n}
	}
	if err := sc.Err(); err != nil {
		return nil, &Error{Msg: err.Error()}
	}
	return sections, nil
}

func unknownKeys(s *section, known ...string) error {
	for key, e := range s.keys {
		found := false
		for _, k := range known {
			if key == k {
				found = true
				break
			}
		}
		if !found {
			return &Error{Line: e.line, Msg: fmt.Sprintf("unknown key %s in [%s]", key, s.name)}
		}
	}
	return nil
}

func required(s *section, key string) (entry, error) {
	e, ok := s.keys[key]
	if !ok {
		return e, &Error{Line: s.line, Msg: fmt.Sprintf("[%s] has no %s", s.name, key)}
	}
	if e.value == "" {
		return e, &Error{Line: e.line, Msg: fmt.Sprintf("%s is empty", key)}
	}
	return e, nil
}

func parseInterface(s *section) (Interface, error) {
	in := Interface{MTU: DefaultMTU}
	if err := unknownKeys(s, "PrivateKeyFile", "Address", "ListenPort", "MTU", "Relay", "Punch", "MetricsPort"); err != nil {
		return in, err
	}

	e, err := required(s, "PrivateKeyFile")
	if err != nil {
		return in, err
	}
	in.PrivateKeyFile = e.value

	e, err = required(s, "Address")
	if err != nil {
		return in, err
	}
	in.Address, err = netip.ParsePrefix(e.value)
	if err != nil || !in.Address.Addr().Is4() {
		return in, &Error{Line: e.line, Msg: fmt.Sprintf("Address %q is not an IPv4 address with a prefix length, like 10.77.0.1/24", e.value)}
	}

	if e, ok := s.keys["ListenPort"]; ok {
		in.ListenPort = DefaultListenPort
		if e.value != "" {
			if in.ListenPort, err = parsePort(e.value); err != nil {
				return in, &Error{Line: e.line, Msg: "ListenPort: " + err.Error()}
			}
		}
	}

	// No default port: the key is set by hand anyway, and every well-known
	// one belongs to another exporter.
	if e, ok := s.keys["MetricsPort"]; ok {
		if in.MetricsPort, err = parsePort(e.value); err != nil {
			return in, &Error{Line: e.line, Msg: "MetricsPort: " + err.Error()}
		}
	}

	if e, ok := s.keys["MTU"]; ok {
		in.MTU, err = strconv.Atoi(e.value)
		if err != nil || in.MTU < MinMTU || in.MTU > MaxMTU {
			return in, &Error{Line: e.line, Msg: fmt.Sprintf("MTU %q: want a number from %d to %d", e.value, MinMTU, MaxMTU)}
		}
	}

	if in.Relay, err = parseBool(s, "Relay"); err != nil {
		return in, err
	}
	if in.Relay && in.ListenPort == 0 {
		return in, &Error{Line: s.keys["Relay"].line, Msg: "Relay = true needs a ListenPort: members without an open port could not reach this relay"}
	}
	if in.Punch, err = parseBool(s, "Punch"); err != nil {
		return in, err
	}
	if in.Punch && !in.Relay {
		return in, &Error{Line: s.keys["Punch"].line, Msg: "Punch = true needs Relay = true: only a relay member introduces its peers to each other"}
	}

	return in, nil
}

func parsePeer(s *section) (Peer, error) {
	var p Peer
	if err := unknownKeys(s, "Name", "PublicKey", "Endpoint", "AllowedIPs", "Relay"); err != nil {
		return p, err
	}
	if e, ok := s.keys["Name"]; ok {
		if len(e.value) > maxNameLen || strings.IndexFunc(e.value, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return p, &Error{Line: e.line, Msg: fmt.Sprintf("Name: at most %d printable characters", maxNameLen)}
		}
		p.Name = e.value
	}

	e, err := required(s, "PublicKey")
	if err != nil {
		return p, err
	}
	if p.PublicKey, err = keys.ParsePublic(e.value); err != nil {
		return p, &Error{Line: e.line, Msg: fmt.Sprintf("PublicKey %q: %v", e.value, err)}
	}

	if e, ok := s.keys["Endpoint"]; ok {
		ep, err := parseEndpoint(e.value)
		if err != nil {
			return p, &Error{Line: e.line, Msg: fmt.Sprintf("Endpoint %q: %v", e.value, err)}
		}
		p.Endpoint = &ep
	}

	e, err = required(s, "AllowedIPs")
	if err != nil {
		return p, err
	}
	for _, item := range strings.Split(e.value, ",") {
		item = strings.TrimSpace(item)
		pfx, err := netip.ParsePrefix(item)
		if err != nil || !pfx.Addr().Is4() {
			return p, &Error{Line: e.line, Msg: fmt.Sprintf("AllowedIPs: %q is not an IPv4 prefix, like 10.77.0.2/32", item)}
		}
		if pfx != pfx.Masked() {
			return p, &Error{Line: e.line, Msg: fmt.Sprintf("AllowedIPs: %s has host bits set; did you mean %s?", pfx, pfx.Masked())}
		}
		p.AllowedIPs = append(p.AllowedIPs, pfx)
	}
	if p.Relay, err = parseBool(s, "Relay"); err != nil {
		return p, err
	}
	return p, nil
}

// parseBool reads an optional true/false key; absent means false.
func parseBool(s *section, key string) (bool, error) {
	e, ok := s.keys[key]
	if !ok {
		return false, nil
	}
	switch e.value {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, &Error{Line: e.line, Msg: fmt.Sprintf("%s %q: want true or false", key, e.value)}
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%q is not a port from 1 to 65535", s)
	}
	return uint16(n), nil
}

func parseEndpoint(s string) (Endpoint, error) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return Endpoint{}, errors.New("want IPv4:port, [IPv6]:port or hostname:port")
	}
	port, err := parsePort(portStr)
	if err != nil {
		return Endpoint{}, err
	}
	if strings.HasPrefix(s, "[") {
		a, err := netip.ParseAddr(host)
		if err != nil || !a.Is6() || a.Zone() != "" || a.Is4In6() {
			return Endpoint{}, fmt.Errorf("%q is not an IPv6 address", host)
		}
		return Endpoint{Host: a.String(), Port: port}, nil
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !a.Is4() {
			return Endpoint{}, errors.New("an IPv6 address must be in brackets: [IPv6]:port")
		}
		return Endpoint{Host: a.String(), Port: port}, nil
	}
	if !validHostname(host) {
		return Endpoint{}, fmt.Errorf("%q is not a valid hostname", host)
	}
	return Endpoint{Host: host, Port: port}, nil
}

func validHostname(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	// A name made only of digits and dots is a malformed IPv4 address.
	return strings.IndexFunc(h, func(r rune) bool { return r != '.' && (r < '0' || r > '9') }) >= 0
}

// validate checks the rules that span sections.
func (c *Config) validate(sections []*section) error {
	network := c.Interface.Network()
	own := c.Interface.Address.Addr()
	peerLine := make([]int, 0, len(c.Peers))
	for _, s := range sections {
		if s.name == "Peer" {
			peerLine = append(peerLine, s.keys["AllowedIPs"].line)
		}
	}
	type owner struct {
		peer int
		pfx  netip.Prefix
	}
	var all []owner
	hasRelay := false
	for _, p := range c.Peers {
		hasRelay = hasRelay || p.Relay
	}
	for i, p := range c.Peers {
		line := peerLine[i]
		for _, pfx := range p.AllowedIPs {
			if pfx.Bits() < network.Bits() || !network.Contains(pfx.Addr()) {
				return &Error{Line: line, Msg: fmt.Sprintf("peer %s: AllowedIPs %s is outside the network %s (qnet never routes outside its network)", p.label(), pfx, network)}
			}
			if pfx.Contains(own) {
				return &Error{Line: line, Msg: fmt.Sprintf("peer %s: AllowedIPs %s contains this member's own address %s", p.label(), pfx, own)}
			}
			for _, o := range all {
				if o.pfx.Overlaps(pfx) {
					if o.peer == i {
						return &Error{Line: line, Msg: fmt.Sprintf("peer %s: AllowedIPs %s and %s overlap", p.label(), o.pfx, pfx)}
					}
					return &Error{Line: line, Msg: fmt.Sprintf("peer %s: AllowedIPs %s overlaps %s of peer %s", p.label(), pfx, o.pfx, c.Peers[o.peer].label())}
				}
			}
			all = append(all, owner{peer: i, pfx: pfx})
		}
		for j := range i {
			if c.Peers[j].PublicKey.Equal(p.PublicKey) {
				return &Error{Line: line, Msg: fmt.Sprintf("peer %s: PublicKey is also used by peer %s", p.label(), c.Peers[j].label())}
			}
		}
		direct := p.Endpoint != nil || c.Interface.ListenPort != 0
		if p.Relay && !direct {
			return &Error{Line: line, Msg: fmt.Sprintf("relay peer %s can never connect: it has no Endpoint and this member has no ListenPort", p.label())}
		}
		if !direct && !hasRelay {
			return &Error{Line: line, Msg: fmt.Sprintf("peer %s can never connect: it has no Endpoint, this member has no ListenPort and no peer is a Relay", p.label())}
		}
	}
	return nil
}
