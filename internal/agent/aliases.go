package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// aliasesFile is the alias table of the panel's main.cf (alias_maps and
// alias_database): local(8) looks root, the postmaster and every other local
// recipient up in it. A variable for the tests.
var aliasesFile = "/etc/aliases"

// aliasesMinimum is what Debian's postfix writes into a missing /etc/aliases
// when it configures the mail server itself (postfix.postinst: the header
// and the postmaster's alias; a root alias only when the administrator
// named an address for root, which nobody did here), with a line saying who
// made it. The EL setup package ships a fuller file of its own, which is
// never touched.
const aliasesMinimum = "# See man 5 aliases for format\n" +
	"# Made by MonoPanel where the postfix package made none; yours to edit, then run newaliases.\n" +
	"postmaster:    root\n"

// aliasesRun is newaliases with a missing /etc/aliases made first. Debian's
// and Ubuntu's postfix, installed with the mailer type "No configuration"
// (the panel writes main.cf itself), makes no /etc/aliases, newaliases
// fails on it, and local(8) then defers the mail of every local recipient —
// root@localhost, the postmaster — with "alias database unavailable" while
// the queue grows. The content is the agent's own, nothing of the request's,
// and whatever stands at the name — a file, a symlink, a directory — stays
// as it is: the file is made under a name of its own and linked into place,
// which fails where anything appeared meanwhile.
func (s *Server) aliasesRun(args []string) func(ctx context.Context, run toolRun, out io.Writer) (int, error) {
	return func(ctx context.Context, run toolRun, _ io.Writer) (int, error) {
		made, err := makeMissingFile(aliasesFile, []byte(aliasesMinimum), 0o644)
		if err != nil {
			return 0, &Error{Message: "newaliases: " + aliasesFile + " is missing and could not be made", Output: err.Error()}
		}
		if made {
			// etc_aliases_t on EL, which postfix's newaliases and local(8)
			// read: a file the agent makes in /etc gets etc_t.
			s.restorecon(ctx, aliasesFile)
			s.log.Info("made "+aliasesFile+", which was missing (postmaster: root)", "mode", "0644")
		}
		return run(args, nil)
	}
}

// makeMissingFile makes p, root's (when the agent runs as root) with mode
// and data, where nothing stands at the name at all, and says whether it
// did. A dangling symlink at the name counts as something: nothing is
// written through it. Where something is there, the directory is not even
// written to (a read-only /etc is no error then).
func makeMissingFile(p string, data []byte, mode uint32) (made bool, err error) {
	if _, err := os.Lstat(p); err == nil {
		return false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	return linkNewFile(filepath.Dir(p), filepath.Base(p), data, mode)
}

// linkNewFile makes the entry name of dirPath with data and mode unless the
// name is taken, and says whether it did: the file is written and synced
// under a temporary name of its own (O_EXCL, never through a symlink) and
// linked into place — link(2) never replaces an entry, so one that
// appeared since the caller looked stays as it is.
func linkNewFile(dirPath, name string, data []byte, mode uint32) (made bool, err error) {
	dir, err := unix.Open(dirPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, &os.PathError{Op: "open", Path: dirPath, Err: err}
	}
	defer unix.Close(dir) //nolint:errcheck // a directory opened for reading
	tmp := fmt.Sprintf(".%s.mp-%d-%d", name, os.Getpid(), time.Now().UnixNano())
	fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return false, &os.PathError{Op: "create", Path: filepath.Join(dirPath, tmp), Err: err}
	}
	f := os.NewFile(uintptr(fd), tmp)
	// The temporary name goes in any case: after the link the file has
	// its own, before it the write failed.
	defer unix.Unlinkat(dir, tmp, 0) //nolint:errcheck // best effort: the temporary name
	defer f.Close()                  //nolint:errcheck // the data is synced before the link
	if _, err := f.Write(data); err != nil {
		return false, err
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		return false, &os.PathError{Op: "chmod", Path: filepath.Join(dirPath, tmp), Err: err}
	}
	if os.Geteuid() == 0 {
		if err := unix.Fchown(fd, 0, 0); err != nil {
			return false, &os.PathError{Op: "chown", Path: filepath.Join(dirPath, tmp), Err: err}
		}
	}
	if err := f.Sync(); err != nil {
		return false, err
	}
	if err := unix.Linkat(dir, tmp, dir, name, 0); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return false, nil
		}
		return false, &os.PathError{Op: "link", Path: filepath.Join(dirPath, name), Err: err}
	}
	return true, nil
}
