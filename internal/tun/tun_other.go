//go:build !linux && !darwin

package tun

// Device is a TUN interface; there is no backend on this system.
type Device struct{}

// Create returns ErrUnsupported.
func Create(Config) (*Device, error) { return nil, ErrUnsupported }

func (*Device) Name() string              { return "" }
func (*Device) Read([]byte) (int, error)  { return 0, ErrUnsupported }
func (*Device) Write([]byte) (int, error) { return 0, ErrUnsupported }
func (*Device) Close() error              { return nil }
