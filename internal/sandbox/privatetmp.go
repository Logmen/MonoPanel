package sandbox

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// privateTmpOptions: 64 MB each, in memory. It is for what insists on /tmp;
// programs that need room are pointed elsewhere (TMPDIR).
const privateTmpOptions = "mode=1777,size=64m"

// PrivateTmp gives the calling thread a mount namespace of its own with an
// empty tmpfs on each of dirs, and with it whatever the thread execs: nothing
// written there reaches the caller's directories, and all of it is gone with
// the program. The caller has locked the thread (runtime.LockOSThread) and is
// root. A directory that does not exist is left out. As in buildMounts, the
// namespace is a slave of the caller's: what the system mounts later, or
// unmounts, still comes in.
func PrivateTmp(dirs ...string) error {
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("a mount namespace (unshare): %w", err)
	}
	if err := unix.Mount("none", "/", "", unix.MS_REC|unix.MS_SLAVE, ""); err != nil {
		return fmt.Errorf("making the mounts slaves: %w", err)
	}
	for _, d := range dirs {
		if err := unix.Mount("tmpfs", d, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, privateTmpOptions); err != nil && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("%s: %w", d, err)
		}
	}
	return nil
}
