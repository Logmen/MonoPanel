package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// fsopReadMax caps fsop read: its reader (internal/api: a site's
// configuration, a page) holds the answer in memory. A file of any size goes
// through fsop send.
const fsopReadMax = 16 << 20

// openRegular opens the regular file at p for reading. A directory, a FIFO
// or a device is refused, and O_NONBLOCK keeps a FIFO from holding the open
// until somebody writes into it.
func openRegular(p string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err == nil {
		err = checkRegular(p, st)
	}
	if err != nil {
		f.Close() //nolint:errcheck // read-only
		return nil, nil, err
	}
	return f, st, nil
}

// checkRegular refuses what is no regular file, by its name.
func checkRegular(p string, st os.FileInfo) error {
	switch {
	case st.Mode().IsRegular():
		return nil
	case st.IsDir():
		return fmt.Errorf(T("%s — каталог", "%s is a directory"), filepath.Base(p))
	default:
		return fmt.Errorf(T("%s — не обычный файл", "%s is not a regular file"), filepath.Base(p))
	}
}

// readFile writes the regular file at p to w, or refuses one larger than
// limit: a part of it is never passed off as the file.
func readFile(p string, limit int64, w io.Writer) error {
	f, st, err := openRegular(p)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // read-only
	n := st.Size()
	if n <= limit {
		// It may have grown since.
		n, err = io.Copy(w, io.LimitReader(f, limit+1))
	}
	if err == nil && n > limit {
		err = fmt.Errorf(T("%s больше %d МБ", "%s is larger than %d MB"), filepath.Base(p), limit>>20)
	}
	return err
}

// sendFile writes the regular file at p for the agent to pass on
// (agent.Transfers): its size on a line of its own, then exactly that many
// bytes. With the size first, whoever receives it can tell a whole file from
// a broken-off one. A log that grows meanwhile ends where it ended when it
// was opened; a file that got shorter is an error.
func sendFile(p string, w io.Writer) error {
	f, st, err := openRegular(p)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // read-only
	if _, err := fmt.Fprintln(w, st.Size()); err != nil {
		return err
	}
	n, err := io.CopyN(w, f, st.Size())
	if errors.Is(err, io.EOF) {
		return fmt.Errorf(T("%s стал короче, пока его читали: %d байт из %d", "%s got shorter while it was read: %d of %d bytes"), filepath.Base(p), n, st.Size())
	}
	return err
}

// save is one file being written: saveFile.
type save struct {
	// perm is the mode a new file is made with; the umask, or the default
	// access list of its directory, takes from it as for any new file.
	perm os.FileMode
	// size is how much is going to come, 0 when not known: one the disk has
	// no room for is refused before it begins.
	size int64
	// exclusive refuses a file that is there already (os.ErrExist).
	exclusive bool
	// begin is called once there is a file to write into, before the first
	// byte of the content is asked for.
	begin func() error
}

// saveFile puts what src gives in the place of the file at p: all of it, or
// nothing when src or the disk fails before its end. The content goes into a
// temporary file next to it first, which does not outlive an error.
//
// The file stays what it was to everybody else. A symbolic link is written
// through to the file it names (linkTarget). An existing file keeps its
// permissions — mode, access list, group —, and one that cannot be made again
// as it was (another account's in a shared folder, a group this account is
// not in) is written over in its place and stays its owner's.
//
// Others may write to the directory as well, in a shared folder or in /tmp,
// and what they put under the name decides neither where the content goes
// nor what this account's file may do: a link of theirs, or a file of theirs
// that is closed to this account, is replaced by a new file.
func saveFile(p string, src io.Reader, o save) (int64, error) {
	target := p
	if !o.exclusive {
		// A link is something that is there, wherever it leads.
		var err error
		if target, err = linkTarget(p); err != nil {
			return 0, err
		}
	}
	old, err := os.Lstat(target)
	own := err == nil && ownedBy(old, saverUID())
	switch {
	case errors.Is(err, os.ErrNotExist):
		old = nil
	case err != nil:
		return 0, err
	case o.exclusive:
		return 0, &os.PathError{Op: "open", Path: p, Err: os.ErrExist}
	case old.Mode()&os.ModeSymlink != 0:
		old = nil // one that linkTarget does not follow
	default:
		if err := checkRegular(target, old); err != nil {
			return 0, err
		}
		if !own {
			f, err := openOver(target)
			switch {
			case err == nil:
				f.Close() //nolint:errcheck // nothing was written yet
			case errors.Is(err, os.ErrPermission):
				old = nil // the right to its directory is enough to replace it
			default:
				return 0, err
			}
		}
	}
	if old != nil {
		// What replaces a closed file is closed from its first byte on.
		o.perm = 0o600
	}
	dir, _ := splitPath(target)
	if err := checkRoom(dir, o.size); err != nil {
		return 0, err
	}
	tmp, err := createTemp(dir, o.perm)
	if err != nil {
		return 0, err
	}
	defer func() {
		// Both fail after the rename, which took the name away.
		tmp.Close()           //nolint:errcheck // the error that counts is the one returned
		os.Remove(tmp.Name()) //nolint:errcheck // as above
	}()
	if o.begin != nil {
		if err := o.begin(); err != nil {
			return 0, err
		}
	}
	n, err := io.Copy(tmp, src)
	if err != nil {
		return 0, err
	}
	if old != nil && !takeAfter(tmp, target, old) {
		err := writeOver(target, tmp, n)
		if err == nil {
			return n, nil
		}
		// A read-only one of its own: the right to its directory is enough.
		if !own || !errors.Is(err, os.ErrPermission) {
			return 0, err
		}
	}
	// The rename takes the old content away, and a file system may write it
	// down before the new content: a power cut would leave an empty file. A
	// large one is not waited for, whoever sent it still has it.
	if old != nil && n <= syncedMax {
		if err := syncFile(tmp); err != nil && !errors.Is(err, unix.EINVAL) {
			return 0, err
		}
	}
	// Some file systems report a full disk or a quota only here.
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if o.exclusive {
		// Somebody else may have made it meanwhile.
		err := unix.Renameat2(unix.AT_FDCWD, tmp.Name(), unix.AT_FDCWD, target, unix.RENAME_NOREPLACE)
		if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOSYS) {
			if err != nil {
				return 0, &os.LinkError{Op: "rename", Old: tmp.Name(), New: target, Err: err}
			}
			return n, nil
		}
	}
	if err := os.Rename(tmp.Name(), target); err != nil {
		return 0, err
	}
	return n, nil
}

// saverUID is the user a save runs as; a test, which has no second user to
// make files as, puts another one here.
var saverUID = os.Geteuid

// syncFile puts a file on the disk; a test looks on.
var syncFile = (*os.File).Sync

// syncedMax is the largest file a save waits for the disk with: what is
// edited, a site's configuration or a page, is far smaller.
const syncedMax = 64 << 20

// ownedBy tells whether the entry is one of these users'.
func ownedBy(st os.FileInfo, uids ...int) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && slices.Contains(uids, int(sys.Uid))
}

// linkTarget follows the symbolic links at p to the name they end at, whether
// a file is there or not: writing through a link whose file is gone makes
// that file, as open(2) does. It goes no further than a link that is neither
// this user's own nor root's, and names that one: whoever put it there would
// choose which of this user's files is written. The kernel keeps to such a
// rule in directories like /tmp (fs.protected_symlinks), but it does not see
// a link that is followed here by its text.
func linkTarget(p string) (string, error) {
	name := p
	for range 40 {
		st, err := os.Lstat(name)
		switch {
		case errors.Is(err, os.ErrNotExist):
			return name, nil
		case err != nil:
			return "", err
		case st.Mode()&os.ModeSymlink == 0 || !ownedBy(st, saverUID(), 0):
			return name, nil
		}
		to, err := os.Readlink(name)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(to) {
			// Not cleaned: a ".." in it may stand behind another link.
			dir, _ := splitPath(name)
			to = dir + to
		}
		name = to
	}
	return "", &os.PathError{Op: "open", Path: p, Err: syscall.ELOOP}
}

// splitPath is p's directory, with the slash that ends it, and its last name,
// both as they are written: cleaning a path with a ".." behind a symbolic
// link makes another path of it.
func splitPath(p string) (dir, name string) {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return "./", p
	}
	return p[:i+1], p[i+1:]
}

// createTemp makes a temporary file in dir with the mode a file made there
// gets for perm (os.CreateTemp's is always 0600).
func createTemp(dir string, perm os.FileMode) (*os.File, error) {
	for try := 0; ; try++ {
		b := make([]byte, 8)
		rand.Read(b) //nolint:errcheck // it never fails (crypto/rand)
		f, err := os.OpenFile(dir+".mp-upload-"+hex.EncodeToString(b), os.O_RDWR|os.O_CREATE|os.O_EXCL, perm)
		if err == nil || !errors.Is(err, os.ErrExist) || try == 10 {
			return f, err
		}
	}
}

// checkRoom refuses a file the disk of dir has no room for. The disk is
// everybody's: an upload that fills it up before it fails stops the
// databases meanwhile.
func checkRoom(dir string, size int64) error {
	var st unix.Statfs_t
	if size <= 0 {
		return nil
	}
	if err := unix.Statfs(dir, &st); err != nil {
		return nil //nolint:nilerr // the write itself will tell
	}
	block := st.Frsize
	if block <= 0 {
		block = st.Bsize
	}
	if free := st.Bavail * uint64(block); uint64(size) > free {
		return fmt.Errorf(T("на диске не хватает места: в файле %s, свободно %s", "not enough space on the disk: the file has %s, %s are free"), humanBytes(uint64(size)), humanBytes(free))
	}
	return nil
}

const aclXattr = "system.posix_acl_access"

// takeAfter gives the new file the group, the access list and the mode of
// the old one at target, and tells whether that made it the same: the owner
// is only ever this account. Of another's file it takes nothing, not for a
// moment: with that one's setuid bit, what comes in would run as this
// account.
func takeAfter(f *os.File, target string, old os.FileInfo) bool {
	want, ok := old.Sys().(*syscall.Stat_t)
	if !ok || int(want.Uid) != saverUID() {
		return false
	}
	fd := int(f.Fd())
	f.Chown(-1, int(want.Gid)) //nolint:errcheck // judged by the result
	acl := make([]byte, 64<<10)
	n, err := unix.Lgetxattr(target, aclXattr, acl)
	if err == nil {
		err = unix.Fsetxattr(fd, aclXattr, acl[:n], 0)
	} else {
		// It has none: neither has the new one, whatever its directory gives.
		unix.Fremovexattr(fd, aclXattr) //nolint:errcheck // it may have none either
		err = nil
	}
	// After the list, whose mask chmod sets, and after the content: a write
	// takes setuid and setgid away.
	if cerr := unix.Fchmod(fd, want.Mode&0o7777); err == nil {
		err = cerr
	}
	var got unix.Stat_t
	return unix.Fstat(fd, &got) == nil && err == nil && got.Uid == want.Uid && got.Gid == want.Gid && got.Mode == want.Mode
}

// openOver opens the existing file at target to be written over. It asks to
// create it although it is there: only then does the kernel refuse a file
// somebody left in a directory like /tmp for others to write into
// (fs.protected_regular).
func openOver(target string) (*os.File, error) {
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil {
		err = checkRegular(target, st)
	}
	if err != nil {
		f.Close() //nolint:errcheck // nothing was written
		return nil, err
	}
	return f, nil
}

// writeOver writes the size bytes of the finished file src into the file at
// target. A reader may see it half-written for a moment, which a file put in
// its place would not show; its owner, its group and its permissions are the
// ones this account cannot give another file.
func writeOver(target string, src *os.File, size int64) error {
	f, err := openOver(target)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // closed below, where it counts
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if size > st.Size() {
		// Room for all of it before the first byte of the old content goes.
		if err := unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, size); errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) {
			return &os.PathError{Op: "write", Path: target, Err: err}
		}
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := io.Copy(f, src); err != nil {
		return err
	}
	if err := f.Truncate(size); err != nil {
		return err
	}
	return f.Close()
}

// untilDone is r as long as ctx lasts: a read that waits for more ends with
// ctx. A read of stdin does not end by itself when the helper is told to
// stop, and the save has its temporary file to take away.
func untilDone(ctx context.Context, r io.Reader) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		_, err := io.Copy(pw, r)
		pw.CloseWithError(err)
	}()
	context.AfterFunc(ctx, func() { pw.CloseWithError(context.Cause(ctx)) })
	return pr
}
