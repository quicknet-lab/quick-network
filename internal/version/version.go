// Package version holds the qnet version. Version is the only place it is
// stored; release tags must equal "v" + Version.
package version

import (
	"runtime"
	"runtime/debug"
)

// Version is the qnet release version (semver).
const Version = "1.2.0"

// Commit is the git commit the binary was built from, set at build time:
//
//	-ldflags "-X github.com/quicknet-lab/quick-network/internal/version.Commit=<hash>"
var Commit = "unknown"

const libraryPath = "github.com/quic-go/quic-go"

// GoVersion is the Go toolchain the binary was built with.
func GoVersion() string { return runtime.Version() }

// Library returns the version of quic-go, as recorded in the
// build information, or "unknown" when the binary carries none.
func Library() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, dep := range info.Deps {
		if dep.Path == libraryPath {
			return dep.Version
		}
	}
	return "unknown"
}
