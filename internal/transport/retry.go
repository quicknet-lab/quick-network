package transport

import (
	"net"
	"sync"
	"time"
)

// retryFree is how many new connection attempts per second are served
// without a Retry. Above it, quic-go makes each new client prove its source
// address first, so spoofed addresses cost no handshake work.
// A network has a handful of members; anything near this rate is a flood.
const retryFree = 16

// retryLimiter counts new connection attempts in one-second windows.
type retryLimiter struct {
	mu    sync.Mutex
	start time.Time
	n     int
	now   func() time.Time // tests set it
}

// verify is quic.Transport.VerifySourceAddress: true asks for a Retry.
func (r *retryLimiter) verify(net.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if r.now != nil {
		now = r.now()
	}
	if now.Sub(r.start) >= time.Second {
		r.start, r.n = now, 0
	}
	r.n++
	return r.n > retryFree
}
