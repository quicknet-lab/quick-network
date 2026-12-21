// Package control is the local control socket of a running interface:
// <Dir>/<ifname>.sock (/run/qnet on Linux, /var/run/qnet
// on macOS), mode 0600 in a 0700 directory, for `qnet show` and `qnet down`.
// One JSON request per connection, one JSON response.
package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// SocketPath returns the socket of an interface.
func SocketPath(ifname string) string { return filepath.Join(Dir, ifname+".sock") }

// Commands.
const (
	CmdShow = "show"
	CmdDown = "down"
)

const (
	maxRequest = 4 << 10
	ioTimeout  = 5 * time.Second
)

// Request is what the client sends.
type Request struct {
	Command string `json:"command"`
}

// Response is what the daemon answers.
type Response struct {
	Error string `json:"error,omitempty"`
	Show  *Show  `json:"show,omitempty"`
}

// Show describes the interface and its peers.
type Show struct {
	Interface  string `json:"interface"`
	Device     string `json:"device"` // kernel interface (utunN on macOS)
	PublicKey  string `json:"public_key"`
	Address    string `json:"address"`
	ListenPort uint16 `json:"listen_port,omitempty"`
	Relay      bool   `json:"relay,omitempty"`     // this member forwards between its peers
	Punch      bool   `json:"punch,omitempty"`     // and introduces them to each other
	Forwarded  uint64 `json:"forwarded,omitempty"` // packets it forwarded
	// Pairs of peers it introduced to each other.
	Introductions uint64            `json:"introductions,omitempty"`
	Metrics       string            `json:"metrics,omitempty"` // the metrics endpoint's address, if any
	Version       string            `json:"version"`
	Started       time.Time         `json:"started"`
	Drops         map[string]uint64 `json:"drops,omitempty"` // drops that belong to no peer
	Peers         []Peer            `json:"peers"`
}

// Peer is one peer in Show.
type Peer struct {
	Name      string    `json:"name,omitempty"`
	PublicKey string    `json:"public_key"`
	Endpoint  string    `json:"endpoint,omitempty"`
	Via       string    `json:"via,omitempty"` // the relay peer it is reached through
	State     string    `json:"state"`
	Since     time.Time `json:"since"`
	// Punched: the direct connection came from an introduction. Punch dials
	// made on introductions, and those that ended with a direct connection.
	Punched        bool          `json:"punched,omitempty"`
	PunchAttempts  uint64        `json:"punch_attempts,omitempty"`
	PunchSuccesses uint64        `json:"punch_successes,omitempty"`
	RTT            time.Duration `json:"rtt_ns,omitempty"`
	RxBytes        uint64        `json:"rx_bytes"`
	RxPackets      uint64        `json:"rx_packets"`
	TxBytes        uint64        `json:"tx_bytes"`
	TxPackets      uint64        `json:"tx_packets"`
	Fragmented     uint64        `json:"fragmented"`
	ECNMarked      uint64        `json:"ecn_marked"`
	// Traffic its connection carried for other peers (as a relay peer, or
	// forwarded by this relay member); Rx/Tx count only the peer's own.
	RelayRxBytes   uint64            `json:"relay_rx_bytes,omitempty"`
	RelayRxPackets uint64            `json:"relay_rx_packets,omitempty"`
	RelayTxBytes   uint64            `json:"relay_tx_bytes,omitempty"`
	RelayTxPackets uint64            `json:"relay_tx_packets,omitempty"`
	Drops          map[string]uint64 `json:"drops,omitempty"`

	// The minimum and mean deviation of RTT, on the direct connection in
	// use; zero without one.
	RTTMin       time.Duration `json:"rtt_min_ns,omitempty"`
	RTTDeviation time.Duration `json:"rtt_deviation_ns,omitempty"`
	// QUIC packets sent to the peer and declared lost, over all its
	// connections since the start.
	QUICPacketsSent uint64 `json:"quic_packets_sent"`
	QUICPacketsLost uint64 `json:"quic_packets_lost"`
	Connects        uint64 `json:"connects"` // times the peer came up
	Queue           int    `json:"queue"`    // packets waiting in its send queue
}

// Handler serves the commands.
type Handler interface {
	Show() Show
	// Down asks the daemon to stop; it must not wait for the stop.
	Down()
}

var errRequest = errors.New("control: bad request")

// parseRequest reads one request; unknown fields and commands are errors.
func parseRequest(b []byte) (Request, error) {
	var r Request
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return r, errRequest
	}
	if d.More() {
		return r, errRequest
	}
	switch r.Command {
	case CmdShow, CmdDown:
		return r, nil
	}
	return r, errRequest
}

// Server listens on one interface's socket.
type Server struct {
	path string
	ln   *net.UnixListener
	h    Handler
	log  *slog.Logger
}

// Listen creates the socket at path. The directory is created 0700 if
// missing and must be owned by this user; a socket left by a crashed daemon
// is replaced, one that answers means the interface is already running.
func Listen(path string, h Handler, log *slog.Logger) (*Server, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("control: %s is not a directory owned by this user", dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, err
		}
	}
	if _, err := os.Lstat(path); err == nil {
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("control: %s answers: the interface is already running", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return &Server{path: path, ln: ln, h: h, log: log}, nil
}

// Serve answers requests until Close.
func (s *Server) Serve() {
	for {
		c, err := s.ln.AcceptUnix()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

// Close stops serving and removes the socket.
func (s *Server) Close() error { return s.ln.Close() }

func (s *Server) handle(c *net.UnixConn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(ioTimeout))
	if err := checkPeer(c); err != nil {
		s.log.Warn("control: refused", "err", err)
		return
	}
	b, err := io.ReadAll(io.LimitReader(c, maxRequest+1))
	var resp Response
	req, perr := parseRequest(b)
	switch {
	case err != nil || len(b) > maxRequest || perr != nil:
		resp.Error = errRequest.Error()
	case req.Command == CmdShow:
		show := s.h.Show()
		resp.Show = &show
	case req.Command == CmdDown:
		s.log.Info("down requested over the control socket")
		defer s.h.Down()
	}
	json.NewEncoder(c).Encode(resp)
}

// Query sends one command to the daemon at path.
func Query(path, command string) (*Response, error) {
	c, err := net.DialTimeout("unix", path, ioTimeout)
	if err != nil {
		return nil, err
	}
	uc := c.(*net.UnixConn)
	defer uc.Close()
	uc.SetDeadline(time.Now().Add(ioTimeout))
	if err := json.NewEncoder(uc).Encode(Request{Command: command}); err != nil {
		return nil, err
	}
	uc.CloseWrite()
	var r Response
	if err := json.NewDecoder(io.LimitReader(uc, 16<<20)).Decode(&r); err != nil {
		return nil, fmt.Errorf("control: reading the answer: %w", err)
	}
	if r.Error != "" {
		return &r, errors.New(r.Error)
	}
	return &r, nil
}

// Running lists the interfaces with a socket in Dir.
func Running() ([]string, error) {
	entries, err := os.ReadDir(Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".sock"); ok && e.Type()&os.ModeSocket != 0 {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}
