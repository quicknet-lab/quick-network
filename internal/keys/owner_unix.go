//go:build unix

package keys

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

func checkOwner(name string, info fs.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: cannot read file owner", name)
	}
	if euid := os.Geteuid(); int(st.Uid) != euid {
		return fmt.Errorf("%s: owned by uid %d, want uid %d (the user running qnet)", name, st.Uid, euid)
	}
	return nil
}
