package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// localFSCheck is the filesystem validator called by openDB and Restore. Tests
// may override it to exercise network-filesystem refusal without mounting NFS.
var localFSCheck = checkLocalFS

// rejectSymlink refuses database files that are symlinks, preventing a symlink
// inside a local PRIVO_DATA_DIR from redirecting SQLite WAL onto a network mount.
func rejectSymlink(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("store: stat %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: refusing symlinked database file %s", ErrNetworkFilesystem, path)
	}
	return nil
}

// ErrNetworkFilesystem is returned when the SQLite data directory sits on a
// network or distributed filesystem (NFS/EFS, SMB/CIFS/Azure Files, CephFS,
// etc.), where POSIX byte-range locks and SQLite WAL shared memory are unsafe
// (ADR 0002, ADR 0030).
var ErrNetworkFilesystem = errors.New("store: data directory is on a network filesystem (SQLite WAL requires local storage)")

// Linux statfs(2) f_type magic constants for network/distributed filesystems
// from linux/magic.h. Local container filesystems (ext4, xfs, btrfs, tmpfs,
// overlayfs, apfs) are intentionally permitted.
const (
	linuxMagicAFS      int64 = 0x5346414f
	linuxMagicBeeGFS   int64 = 0x19830326
	linuxMagicCeph     int64 = 0x00c36400
	linuxMagicCIFS     int64 = 0xff534d42
	linuxMagicCoda     int64 = 0x73757245
	linuxMagicGFS2     int64 = 0x01161970
	linuxMagicGPFS     int64 = 0x47504653
	linuxMagicKAFS     int64 = 0x6b414653
	linuxMagicLustre   int64 = 0x0bd00bd0
	linuxMagicNCP      int64 = 0x564c
	linuxMagicNFS      int64 = 0x6969
	linuxMagicOCFS2    int64 = 0x7461636f
	linuxMagicOrangeFS int64 = 0x20030528
	linuxMagicPanFS    int64 = 0xaad7aaea
	linuxMagicSMB      int64 = 0x517b
	linuxMagicSMB2     int64 = 0xfe534d42
	linuxMagicV9FS     int64 = 0x01021997
)

// classifyLinuxFSMagic returns a human-readable filesystem name if magic
// identifies a network/distributed filesystem unsafe for SQLite WAL, or "" if
// local/permitted.
func classifyLinuxFSMagic(magic int64) string {
	// Mask to unsigned 32-bit as well to handle sign-extended 32-bit archs.
	switch uint64(magic) & 0xffffffff { //nolint:gosec // intentional 32-bit bit-mask on statfs f_type magic
	case uint64(linuxMagicNFS):
		return "nfs"
	case uint64(linuxMagicSMB):
		return "smb"
	case uint64(linuxMagicCIFS):
		return "cifs"
	case uint64(linuxMagicSMB2):
		return "smb2"
	case uint64(linuxMagicAFS), uint64(linuxMagicKAFS):
		return "afs"
	case uint64(linuxMagicBeeGFS):
		return "beegfs"
	case uint64(linuxMagicCeph):
		return "cephfs"
	case uint64(linuxMagicCoda):
		return "coda"
	case uint64(linuxMagicGFS2):
		return "gfs2"
	case uint64(linuxMagicGPFS):
		return "gpfs"
	case uint64(linuxMagicLustre):
		return "lustre"
	case uint64(linuxMagicNCP):
		return "ncpfs"
	case uint64(linuxMagicOCFS2):
		return "ocfs2"
	case uint64(linuxMagicOrangeFS):
		return "orangefs"
	case uint64(linuxMagicPanFS):
		return "panfs"
	case uint64(linuxMagicV9FS):
		return "9p"
	default:
		return ""
	}
}

// classifyFSTypeName returns a normalized filesystem name if fstype (from BSD /
// macOS statfs f_fstypename) identifies a network filesystem unsafe for SQLite
// WAL, or "" if local/permitted.
func classifyFSTypeName(fstype string) string {
	name := strings.ToLower(strings.TrimSpace(fstype))
	switch name {
	case "nfs", "nfs4", "smbfs", "cifs", "smb", "smb2", "smb3", "afpfs", "afs", "openafs", "coda", "ncpfs", "webdav", "ftp", "autofs", "ceph", "glusterfs", "gfs2", "ocfs2", "lustre", "9p":
		return name
	default:
		return ""
	}
}
