//go:build !linux && !darwin

package control

import "net"

// checkPeer relies on the socket's 0600 mode where SO_PEERCRED is missing.
func checkPeer(*net.UnixConn) error { return nil }
