package metrics

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// Limits of the HTTP server: a scrape is one small request.
const (
	maxConns          = 16
	readHeaderTimeout = 5 * time.Second
	ioTimeout         = 10 * time.Second
	idleTimeout       = 30 * time.Second
	maxHeaderBytes    = 4 << 10
)

// ContentType is the text exposition format's media type.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// Server serves GET and HEAD /metrics.
type Server struct {
	srv *http.Server
	ln  *listener
}

// Listen binds addr, the member's own internal address, and accepts only
// connections from inside network or from this host: Linux and macOS take a
// packet for a local address in on any interface, so without the check a
// neighbour on the outer network with a route to addr through the host's
// outer address would reach the endpoint. write renders the metrics.
func Listen(addr netip.AddrPort, network netip.Prefix, write func(*bytes.Buffer) error, log *slog.Logger) (*Server, error) {
	tl, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	ln := &listener{TCPListener: tl, network: network, local: isLocal, sem: make(chan struct{}, maxConns), log: log}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			http.NotFound(w, r)
			return
		}
		var b bytes.Buffer
		if err := write(&b); err != nil {
			http.Error(w, "metrics unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Content-Length", strconv.Itoa(b.Len()))
		w.Write(b.Bytes())
	})
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       ioTimeout,
		WriteTimeout:      ioTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	return &Server{srv: srv, ln: ln}, nil
}

// Addr is the address the server listens on.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Serve answers requests until Close.
func (s *Server) Serve() {
	if err := s.srv.Serve(s.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		s.ln.log.Warn("metrics: server stopped", "err", err)
	}
}

// Close stops the server and closes every connection.
func (s *Server) Close() error { return s.srv.Close() }

// listener admits connections from allowed sources, at most cap(sem) at a
// time.
type listener struct {
	*net.TCPListener
	network netip.Prefix
	local   func(netip.Addr) bool
	sem     chan struct{}
	log     *slog.Logger
}

func (l *listener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	for {
		c, err := l.TCPListener.AcceptTCP()
		if err != nil {
			<-l.sem
			return nil, err
		}
		src := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		if l.network.Contains(src) || l.local(src) {
			return &conn{TCPConn: c, release: func() { <-l.sem }}, nil
		}
		l.log.Debug("metrics: refused a connection from outside the network", "src", src)
		c.Close()
	}
}

// conn gives its slot back once on Close.
type conn struct {
	*net.TCPConn
	once    sync.Once
	release func()
}

func (c *conn) Close() error {
	err := c.TCPConn.Close()
	c.once.Do(c.release)
	return err
}

// isLocal reports whether a is one of this host's addresses.
func isLocal(a netip.Addr) bool {
	if a.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, ia := range addrs {
		if n, ok := ia.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap() == a {
				return true
			}
		}
	}
	return false
}
