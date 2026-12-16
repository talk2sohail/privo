//go:build linux

package store

import (
	"fmt"
	"syscall"
)

func checkLocalFS(dir string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return fmt.Errorf("store: statfs %s: %w", dir, err)
	}
	if name := classifyLinuxFSMagic(int64(st.Type)); name != "" {
		return fmt.Errorf("%w: %s (%s)", ErrNetworkFilesystem, dir, name)
	}
	return nil
}
