//go:build darwin

package store

import (
	"fmt"
	"syscall"
)

// darwinMNTLocal is XNU's MNT_LOCAL mount flag (sys/mount.h), set on local
// filesystems (APFS, HFS+, tmpfs) and unset on remote mounts.
const darwinMNTLocal uint32 = 0x00001000

func checkLocalFS(dir string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return fmt.Errorf("store: statfs %s: %w", dir, err)
	}
	buf := make([]byte, 0, len(st.Fstypename))
	for _, b := range st.Fstypename {
		if b <= 0 {
			break
		}
		buf = append(buf, byte(b)) //nolint:gosec // guarded by b <= 0 above
	}
	fstype := string(buf)
	if name := classifyFSTypeName(fstype); name != "" {
		return fmt.Errorf("%w: %s (%s)", ErrNetworkFilesystem, dir, name)
	}
	if st.Flags&darwinMNTLocal == 0 {
		return fmt.Errorf("%w: %s (%s, non-local mount)", ErrNetworkFilesystem, dir, fstype)
	}
	return nil
}
