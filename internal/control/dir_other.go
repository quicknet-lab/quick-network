//go:build !linux

package control

// Dir holds the sockets; /var/run is cleared at boot, like /run on Linux.
const Dir = "/var/run/qnet"
