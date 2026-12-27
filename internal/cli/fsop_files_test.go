package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"golang.org/x/sys/unix"

	"monopanel/internal/apitypes"
)

// umask sets the umask for a test: the helper sets its own (newFileUmask),
// and the developer's may be another.
func umask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
}

// writeMode makes a file with exactly that unix mode.
func writeMode(t *testing.T, p, content string, mode uint32) {
	t.Helper()
	os.Remove(p) // a read-only one of before
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func wantFile(t *testing.T, p, content string, mode uint32) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Error(err)
		return
	}
	if string(b) != content {
		t.Errorf("%s: %q, want %q", filepath.Base(p), b, content)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil || st.Mode&0o7777 != mode {
		t.Errorf("%s: mode %#o, want %#o (%v)", filepath.Base(p), st.Mode&0o7777, mode, err)
	}
}

// names are the entries of a directory: a save leaves none of its own.
func names(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// within fails the test when f does not come back: what opens a FIFO waits
// for its other end.
func within(t *testing.T, what string, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("%s hangs", what)
		return nil
	}
}

// A file goes out with its size first and only when it is a file; one that
// gets shorter meanwhile is an error, one that grows ends where it ended.
func TestSendFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	writeMode(t, p, "hello", 0o644)
	var b bytes.Buffer
	if err := sendFile(p, &b); err != nil || b.String() != "5\nhello" {
		t.Errorf("%q %v", b.String(), err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink("a.txt", link); err != nil {
		t.Fatal(err)
	}
	if b.Reset(); sendFile(link, &b) != nil || b.String() != "5\nhello" {
		t.Errorf("through a link: %q", b.String())
	}

	// The header is out when the file changes.
	after := func(change func() error) io.Writer {
		return writerFunc(func(q []byte) (int, error) {
			if change != nil {
				if err := change(); err != nil {
					t.Fatal(err)
				}
				change = nil
			}
			return b.Write(q)
		})
	}
	b.Reset()
	if err := sendFile(p, after(func() error { return os.Truncate(p, 2) })); err == nil || !strings.Contains(err.Error(), "got shorter") {
		t.Errorf("a file that got shorter: %q %v", b.String(), err)
	}
	writeMode(t, p, "hello", 0o644)
	b.Reset()
	grow := func() error {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.WriteString(" world")
		return err
	}
	if err := sendFile(p, after(grow)); err != nil || b.String() != "5\nhello" {
		t.Errorf("a file that grew: %q %v", b.String(), err)
	}

	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	for what, want := range map[string]string{dir: "is a directory", fifo: "is not a regular file", "/dev/zero": "is not a regular file", filepath.Join(dir, "gone"): "no such file"} {
		b.Reset()
		err := within(t, "sending "+what, func() error { return sendFile(what, &b) })
		if err == nil || !strings.Contains(err.Error(), want) || b.Len() != 0 {
			t.Errorf("%s: %q %v", what, b.String(), err)
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// What is read into memory has a limit, and a longer file is an error: its
// beginning was passed off as all of it.
func TestReadFileRefusesWhatItWouldCut(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	writeMode(t, p, "0123456789", 0o644)
	var b bytes.Buffer
	if err := readFile(p, 10, &b); err != nil || b.String() != "0123456789" {
		t.Errorf("as long as the limit: %q %v", b.String(), err)
	}
	b.Reset()
	if err := readFile(p, 9, &b); err == nil || !strings.Contains(err.Error(), "larger than") || b.Len() != 0 {
		t.Errorf("longer than the limit: %q %v", b.String(), err)
	}
	if err := within(t, "reading a device", func() error { return readFile("/dev/zero", 9, io.Discard) }); err == nil {
		t.Error("a device was read")
	}
	if err := readFile(dir, 9, io.Discard); err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("a directory: %v", err)
	}
}

// A file that is saved stays what it was: it used to become 0644 whatever it
// was — a script lost its x, a closed file was opened to everybody.
func TestSaveFileKeepsTheMode(t *testing.T) {
	umask(t, 0o022)
	dir := t.TempDir()
	for _, mode := range []uint32{0o755, 0o600, 0o640, 0o444, 0o4755, 0o664} {
		p := filepath.Join(dir, "f")
		writeMode(t, p, "before", mode)
		if n, err := saveFile(p, strings.NewReader("after"), save{perm: 0o666}); err != nil || n != 5 {
			t.Fatalf("%#o: %d %v", mode, n, err)
		}
		wantFile(t, p, "after", mode)
	}
	p := filepath.Join(dir, "new")
	if _, err := saveFile(p, strings.NewReader("x"), save{perm: 0o666}); err != nil {
		t.Fatal(err)
	}
	wantFile(t, p, "x", 0o644)
	if got := names(t, dir); !slices.Equal(got, []string{"f", "new"}) {
		t.Errorf("left behind: %v", got)
	}
}

// While a closed file is replaced, what replaces it is closed too.
func TestSaveFileWritesAClosedFileClosed(t *testing.T) {
	umask(t, 0o022)
	dir := t.TempDir()
	p := filepath.Join(dir, "secret")
	writeMode(t, p, "before", 0o600)
	seen := false
	_, err := saveFile(p, strings.NewReader("after"), save{perm: 0o666, begin: func() error {
		for _, n := range names(t, dir) {
			if n == "secret" {
				continue
			}
			st, err := os.Stat(filepath.Join(dir, n))
			if err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("%s: %v %v", n, st.Mode(), err)
			}
			seen = true
		}
		return nil
	}})
	if err != nil || !seen {
		t.Errorf("%v, a temporary file seen: %v", err, seen)
	}
}

// A link is written through: it used to be replaced by a file, and what it
// led to stayed as it was.
func TestSaveFileWritesThroughLinks(t *testing.T) {
	umask(t, 0o022)
	dir := t.TempDir()
	for _, d := range []string{"shared/conf", "site"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(dir, "shared", "settings.php")
	writeMode(t, target, "before", 0o640)
	link := func(name, to string) string {
		p := filepath.Join(dir, "site", name)
		if err := os.Symlink(to, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link("dir", "../shared/conf")
	for _, p := range []string{
		link("relative.php", "../shared/settings.php"),
		link("absolute.php", target),
		link("chain.php", "relative.php"),
		// Behind the link to shared/conf, ".." is shared and not site.
		link("behind.php", "dir/../settings.php"),
	} {
		writeMode(t, target, "before", 0o640)
		if _, err := saveFile(p, strings.NewReader(p), save{perm: 0o666}); err != nil {
			t.Errorf("%s: %v", filepath.Base(p), err)
			continue
		}
		wantFile(t, target, p, 0o640)
		if st, err := os.Lstat(p); err != nil || st.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s is no link any more: %v %v", filepath.Base(p), st.Mode(), err)
		}
	}
	// One whose file is gone makes it, as writing into it does.
	if _, err := saveFile(link("gone.php", "../shared/new.php"), strings.NewReader("x"), save{perm: 0o666}); err != nil {
		t.Error(err)
	}
	wantFile(t, filepath.Join(dir, "shared", "new.php"), "x", 0o644)
	if _, err := saveFile(link("loop", "loop"), strings.NewReader("x"), save{perm: 0o666}); !errors.Is(err, syscall.ELOOP) {
		t.Errorf("a loop: %v", err)
	}
	if got := names(t, filepath.Join(dir, "shared")); !slices.Equal(got, []string{"conf", "new.php", "settings.php"}) {
		t.Errorf("left behind: %v", got)
	}
}

// In a directory others write to, what they put under a name does not lead a
// save: a link of theirs would choose which of this user's files is written,
// and a file of theirs which bits the new one has — with setuid it would run
// as whoever saved it.
func TestSaveFileIsNotLedByOthers(t *testing.T) {
	umask(t, 0o022)
	dir := t.TempDir()
	mine := filepath.Join(dir, "mine")
	writeMode(t, mine, "precious", 0o600)
	link := filepath.Join(dir, "link")
	lead := func(to string) {
		t.Helper()
		os.Remove(link) // the file of before
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}
	// Without the leave to replace something, a link is something that is
	// there, this user's own as well, and whether its file is there or not.
	for _, to := range []string{"mine", "gone"} {
		lead(to)
		if _, err := saveFile(link, strings.NewReader("x"), save{perm: 0o666, exclusive: true}); !errors.Is(err, fs.ErrExist) {
			t.Errorf("a link to %s that is there: %v", to, err)
		}
	}

	saverUID = func() int { return os.Geteuid() + 1 } // all of it is another's now
	t.Cleanup(func() { saverUID = os.Geteuid })
	for _, to := range []string{"mine", "gone"} {
		lead(to)
		if _, err := saveFile(link, strings.NewReader("new"), save{perm: 0o666}); err != nil {
			t.Errorf("over a link to %s: %v", to, err)
		}
		wantFile(t, link, "new", 0o644)
	}
	wantFile(t, mine, "precious", 0o600)

	// One this user may write into stays theirs, and the temporary file has
	// nothing of it meanwhile.
	theirs := filepath.Join(dir, "theirs")
	writeMode(t, theirs, "before", 0o4777)
	old, err := os.Stat(theirs)
	if err != nil {
		t.Fatal(err)
	}
	tmp, err := createTemp(dir+"/", 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer tmp.Close()
	if takeAfter(tmp, theirs, old) {
		t.Error("the file of another user passed for this one's")
	}
	wantFile(t, tmp.Name(), "", 0o600)
	os.Remove(tmp.Name())
	if _, err := saveFile(theirs, strings.NewReader("after"), save{perm: 0o666}); err != nil {
		t.Error(err)
	}
	if now, err := os.Stat(theirs); err != nil || !os.SameFile(old, now) {
		t.Errorf("another file took its place: %v", err)
	}
	// One that is closed to this user is replaced by a new file.
	if os.Getuid() != 0 { // no file is closed to root
		writeMode(t, theirs, "before", 0o4555)
		if _, err := saveFile(theirs, strings.NewReader("after"), save{perm: 0o666}); err != nil {
			t.Error(err)
		}
		wantFile(t, theirs, "after", 0o644)
	}
	if got := names(t, dir); !slices.Equal(got, []string{"link", "mine", "theirs"}) {
		t.Errorf("left behind: %v", got)
	}
}

// A save that fails changes nothing and leaves nothing: neither a source
// that ends early, nor a directory or a FIFO in the place of the file, nor a
// disk without the room.
func TestSaveFileLeavesNothingBehind(t *testing.T) {
	umask(t, 0o022)
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	writeMode(t, p, "before", 0o644)
	broken := errors.New("broken off")
	if _, err := saveFile(p, io.MultiReader(strings.NewReader("half"), iotest.ErrReader(broken)), save{perm: 0o666}); !errors.Is(err, broken) {
		t.Errorf("a source that broke off: %v", err)
	}
	if _, err := saveFile(p, strings.NewReader("x"), save{perm: 0o666, size: 1 << 60}); err == nil || !strings.Contains(err.Error(), "not enough space") {
		t.Errorf("more than the disk has room for: %v", err)
	}
	asked := false
	unasked := writerTo(func() { asked = true })
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"d": "is a directory", "fifo": "is not a regular file"} {
		if _, err := saveFile(filepath.Join(dir, name), unasked, save{perm: 0o666}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := saveFile(p, unasked, save{perm: 0o666, exclusive: true}); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a file that is there: %v", err)
	}
	if asked {
		t.Error("the content of a refused file was asked for")
	}
	wantFile(t, p, "before", 0o644)
	if got := names(t, dir); !slices.Equal(got, []string{"a.txt", "d", "fifo"}) {
		t.Errorf("left behind: %v", got)
	}

	// One made meanwhile is not replaced either.
	n := filepath.Join(dir, "new")
	_, err := saveFile(n, strings.NewReader("mine"), save{perm: 0o666, exclusive: true, begin: func() error { return os.WriteFile(n, []byte("theirs"), 0o644) }})
	if !errors.Is(err, fs.ErrExist) {
		t.Errorf("a file made meanwhile: %v", err)
	}
	wantFile(t, n, "theirs", 0o644)
	if got := names(t, dir); !slices.Equal(got, []string{"a.txt", "d", "fifo", "new"}) {
		t.Errorf("left behind: %v", got)
	}
}

// writerTo is a source that tells when it is asked.
func writerTo(asked func()) io.Reader {
	return readerFunc(func([]byte) (int, error) { asked(); return 0, io.EOF })
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// acl is a POSIX access list as the kernel takes it: the owner, one more
// user, the group, the mask, the others.
func acl(user, uid, group, mask, other uint32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range [][3]uint32{{1, user, 1<<32 - 1}, {2, 6, uid}, {4, group, 1<<32 - 1}, {16, mask, 1<<32 - 1}, {32, other, 1<<32 - 1}} {
		b = binary.LittleEndian.AppendUint16(b, uint16(e[0]))
		b = binary.LittleEndian.AppendUint16(b, uint16(e[1]))
		b = binary.LittleEndian.AppendUint32(b, e[2])
	}
	return b
}

// An access list stays with the file, and a new file takes the default one of
// its directory: in a shared folder that is how the other side can write what
// this one made (0644 took it away).
func TestSaveFileKeepsAccessLists(t *testing.T) {
	umask(t, 0o022)
	dir := t.TempDir()
	const nobody = 65534
	if err := unix.Setxattr(dir, "system.posix_acl_default", acl(7, nobody, 5, 7, 5), 0); err != nil {
		t.Skip("no access lists on this file system: ", err)
	}
	get := func(p string) []byte {
		b := make([]byte, 1024)
		n, err := unix.Lgetxattr(p, aclXattr, b)
		if err != nil {
			return nil
		}
		return b[:n]
	}
	fresh := filepath.Join(dir, "new")
	if _, err := saveFile(fresh, strings.NewReader("x"), save{perm: 0o666}); err != nil {
		t.Fatal(err)
	}
	if got, want := get(fresh), acl(6, nobody, 5, 6, 4); !bytes.Equal(got, want) {
		t.Errorf("a new file:\n%x, want the directory's\n%x", got, want)
	}

	// The list of an existing file, not the directory's.
	p := filepath.Join(dir, "listed")
	writeMode(t, p, "before", 0o600)
	list := acl(6, nobody, 0, 6, 0)
	if err := unix.Setxattr(p, aclXattr, list, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := saveFile(p, strings.NewReader("after"), save{perm: 0o666}); err != nil {
		t.Fatal(err)
	}
	wantFile(t, p, "after", 0o660)
	if got := get(p); !bytes.Equal(got, list) {
		t.Errorf("an existing list:\n%x, want\n%x", got, list)
	}
	// And none for a file without one.
	p = filepath.Join(dir, "plain")
	writeMode(t, p, "before", 0o600)
	if err := unix.Removexattr(p, aclXattr); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := saveFile(p, strings.NewReader("after"), save{perm: 0o666}); err != nil {
		t.Fatal(err)
	}
	wantFile(t, p, "after", 0o640)
	if got := get(p); got != nil {
		t.Errorf("a file without a list got one: %x", got)
	}
}

// A file this account can write but not make again (another account's in a
// shared folder) is written over in its place: longer, shorter, and never
// through a link put there meanwhile.
func TestWriteOver(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "theirs")
	var before, after syscall.Stat_t
	for _, content := range []string{"longer than before", "short", ""} {
		writeMode(t, p, "as it was", 0o664)
		if err := syscall.Stat(p, &before); err != nil {
			t.Fatal(err)
		}
		src, err := os.CreateTemp(t.TempDir(), "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := src.WriteString(content); err != nil {
			t.Fatal(err)
		}
		if err := writeOver(p, src, int64(len(content))); err != nil {
			t.Fatal(err)
		}
		src.Close()
		wantFile(t, p, content, 0o664)
		if err := syscall.Stat(p, &after); err != nil || after.Ino != before.Ino {
			t.Errorf("another file took its place: %v", err)
		}
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink("theirs", link); err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if err := writeOver(link, src, 0); err == nil {
		t.Error("a link was followed")
	}
}

// What takes the place of a file is on the disk before it does: a power cut
// right after the rename would otherwise leave an empty file where a site's
// configuration was. A new file has nothing to lose.
func TestSaveFileIsOnTheDiskFirst(t *testing.T) {
	umask(t, 0o022)
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	var synced []string
	var answer error
	syncFile = func(f *os.File) error {
		b, err := os.ReadFile(f.Name())
		if err != nil {
			t.Error(err)
		}
		there, _ := os.ReadFile(p)
		synced = append(synced, string(b)+" over "+string(there))
		return answer
	}
	t.Cleanup(func() { syncFile = (*os.File).Sync })
	write := func(name, content string) error {
		_, err := saveFile(filepath.Join(dir, name), strings.NewReader(content), save{perm: 0o666})
		return err
	}
	for _, content := range []string{"one", "two"} {
		if err := write("a.txt", content); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"two over one"}; !slices.Equal(synced, want) {
		t.Errorf("synced: %q, want %q", synced, want)
	}

	answer = unix.EDQUOT // which NFS tells only now
	if err := write("a.txt", "three"); !errors.Is(err, unix.EDQUOT) {
		t.Errorf("a file that did not get to the disk: %v", err)
	}
	wantFile(t, p, "two", 0o644)
	answer = unix.EINVAL // a file system that has no such call
	if err := write("a.txt", "four"); err != nil {
		t.Error(err)
	}
	wantFile(t, p, "four", 0o644)
	if got := names(t, dir); !slices.Equal(got, []string{"a.txt"}) {
		t.Errorf("left behind: %v", got)
	}
}

// Told to stop, a save ends although nothing more comes in, and takes its
// temporary file away.
func TestSaveFileEndsWhenToldTo(t *testing.T) {
	umask(t, 0o022)
	dir := t.TempDir()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := w.WriteString("the beginning"); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "a.txt")
	err = within(t, "a save that was told to stop", func() error {
		_, err := saveFile(p, untilDone(ctx, r), save{perm: 0o666, begin: func() error {
			time.AfterFunc(50*time.Millisecond, cancel)
			return nil
		}})
		return err
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	if got := names(t, dir); len(got) != 0 {
		t.Errorf("left behind: %v", got)
	}
}

// An app's program, directory and environment file, as the account sees
// them. A path that leads through a directory closed to it reads the same
// whether something is there or not.
func TestCheckAppPaths(t *testing.T) {
	dir := t.TempDir()
	program, workdir, env := filepath.Join(dir, "run"), filepath.Join(dir, "app"), filepath.Join(dir, ".env")
	writeMode(t, program, "#!/bin/sh\n", 0o755)
	writeMode(t, env, "A=1\n", 0o600)
	closed := filepath.Join(dir, "closed")
	for _, d := range []string{workdir, closed} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeMode(t, filepath.Join(closed, "there"), "x", 0o755)
	link := filepath.Join(dir, "link")
	if err := os.Symlink("app", link); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(closed, 0o755) }) //nolint:errcheck // so that the test can remove it

	run := func(args ...string) string {
		c := fsopCmd()
		c.SetArgs(append([]string{"app-paths"}, args...))
		c.SilenceErrors, c.SilenceUsage = true, true
		if err := c.Execute(); err != nil {
			return err.Error()
		}
		return ""
	}
	for _, ok := range [][]string{{program, workdir}, {program, link, env}} {
		if got := run(ok...); got != "" {
			t.Errorf("%q: %s", ok, got)
		}
	}
	const program404, dir404, file404 = ": no such program, or the account cannot reach it", ": no such directory, or the account cannot reach it", ": no such file, or the account cannot reach it"
	for want, args := range map[string][]string{
		"command: " + dir + "/gone" + program404:           {dir + "/gone", workdir},
		"command: " + workdir + program404:                 {workdir, workdir},
		"command: " + program + "/x" + program404:          {program + "/x", workdir},
		"workdir: " + dir + "/gone" + dir404:               {program, dir + "/gone"},
		"workdir: " + program + dir404:                     {program, program},
		"env_file: " + dir + "/gone" + file404:             {program, workdir, dir + "/gone"},
		"env_file: " + workdir + file404:                   {program, workdir, workdir},
		"command: " + closed + "/not-there" + program404:   {closed + "/not-there", workdir},
		"workdir: " + closed + "/not-there" + dir404:       {program, closed + "/not-there"},
		"env_file: " + closed + "/not-there" + file404:     {program, workdir, closed + "/not-there"},
		"command: " + closed + "/not-there/x" + program404: {closed + "/not-there/x", workdir},
	} {
		if got := run(args...); got != want {
			t.Errorf("%q: %q", args, got)
		}
	}
	if os.Getuid() == 0 {
		return // every directory is open to root
	}
	for want, args := range map[string][]string{
		"command: " + closed + "/there" + program404: {closed + "/there", workdir},
		"env_file: " + closed + "/there" + file404:   {program, workdir, closed + "/there"},
	} {
		if got := run(args...); got != want {
			t.Errorf("behind a closed directory, %q: %q", args, got)
		}
	}
}

// The links on the way to a directory of the account's, each with what it
// leads to in the end: the way goes on behind a link, and ends where nothing
// is or where the account gets no further.
func TestLinksOnTheWay(t *testing.T) {
	dir := t.TempDir()
	home, disk := filepath.Join(dir, "alex"), filepath.Join(dir, "disk")
	for _, d := range []string{home + "/data/www/plain/public", disk + "/deep", disk + "/public", disk + "/closed/site"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		home + "/data/www/deep":   "../../../disk/step",
		disk + "/step":            "deep",
		disk + "/deep/public":     disk + "/public",
		home + "/data/www/closed": "../../../disk/closed/site",
		home + "/data/www/gone":   "nowhere",
		home + "/data/www/loop":   "loop",
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(disk+"/closed", 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(disk+"/closed", 0o755) }) //nolint:errcheck // for TempDir's removal
	me := os.Getuid()
	for p, want := range map[string][]apitypes.WayLink{
		"plain/public": {},
		"deep/public": {
			{Path: home + "/data/www/deep", Target: disk + "/deep", Owner: me, TargetOwner: me},
			{Path: disk + "/deep/public", Target: disk + "/public", Owner: me, TargetOwner: me},
		},
		"closed/public": {{Path: home + "/data/www/closed", Target: disk + "/closed/site", Owner: me, TargetOwner: -1}},
		"gone/public":   {},
		"loop":          {},
	} {
		if p == "closed/public" && me == 0 {
			continue // root gets everywhere
		}
		if got := linksOnWay(home, home+"/data/www/"+p); !slices.Equal(got, want) {
			t.Errorf("%s: %+v, want %+v", p, got, want)
		}
	}
	if got := linksOnWay(home, home); len(got) != 0 {
		t.Errorf("the home itself: %+v", got)
	}
}
