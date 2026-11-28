package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// A new account never gets an id an earlier one had: useradd's max+1 gave
// the newest account's ids, once it was removed, to the next one, with the
// home it kept and its site logs. The id is above every id seen — the mark of
// the highest handed out, /etc/passwd and /etc/group, the owners found in the
// web root — and one nobody has.
func TestNextClientIDNeverReusesAnID(t *testing.T) {
	r := unixIDRange{lo: 1000, hi: 60000}
	none := func(int) bool { return false }
	cases := []struct {
		name string
		seen []int
		take func(int) bool
		want int
	}{
		{"an empty host", []int{0, 33, 65534}, none, 1000},
		{"the first account", []int{0, 1000}, none, 1001},
		// toolkit: tus2 (1012:1013) removed, its kept home still owned so
		{"a kept home's owners", []int{1000, 1011, 1012, 1013}, none, 1014},
		// the mark of an account removed with its home and logs (--purge)
		{"the mark", []int{1000, 1011, 1020}, none, 1021},
		{"a uid taken in a directory service", []int{1000}, func(n int) bool { return n == 1001 }, 1002},
		{"ids outside the range", []int{999, 60001, 65534}, none, 1000},
	}
	for _, c := range cases {
		if got := nextClientID(r, c.seen, c.take); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	if got := nextClientID(unixIDRange{lo: 1000, hi: 1001}, []int{1001}, none); got != 0 {
		t.Errorf("a full range: %d, want 0 (useradd chooses)", got)
	}
}

func TestUnixIDMarkKeepsTheHighest(t *testing.T) {
	p := filepath.Join(t.TempDir(), unixIDMarkFile)
	if n := readUnixIDMark(p); n != 0 {
		t.Fatalf("no mark yet: %d", n)
	}
	for _, id := range []int{1014, 1012} {
		if err := writeUnixIDMark(p, id); err != nil {
			t.Fatal(err)
		}
	}
	if n := readUnixIDMark(p); n != 1014 {
		t.Fatalf("mark %d, want 1014", n)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("the mark is %v", st.Mode())
	}
}

// The owners of a kept home's top and of what is directly in it are seen;
// a symlink is taken as it is, never followed.
func TestOwnerIDsLookTwoLevelsDeep(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "uitest")
	if err := os.MkdirAll(filepath.Join(home, "data", "www"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", filepath.Join(home, "etc")); err != nil {
		t.Fatal(err)
	}
	ids := ownerIDs(root, 2)
	if !slices.Contains(ids, os.Getuid()) || !slices.Contains(ids, os.Getgid()) {
		t.Fatalf("ids %v miss the owner %d:%d", ids, os.Getuid(), os.Getgid())
	}
	// uitest, data and the link: three entries, two ids each
	if len(ids) != 6 {
		t.Errorf("%d ids seen (%v), want 6: the walk went deeper or through the link", len(ids), ids)
	}
}

// otherGroup is a group of the test's user besides its primary one: only
// root gives files to other users, but anyone may give its own files to its
// own groups, and that is what shows the handover.
func otherGroup(t *testing.T) int {
	t.Helper()
	groups, _ := os.Getgroups()
	for _, g := range groups {
		if g != os.Getgid() {
			return g
		}
	}
	t.Skip("the test's user has a single group")
	return -1
}

func gidOf(t *testing.T, p string) int {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		t.Fatal(err)
	}
	return int(st.Gid)
}

// A removal without --purge hands the kept home to root: the home itself
// closed (0700, whatever it was), the account's entries in it root's —
// symlinks themselves, never what they point to. The test hands the group
// over, the one change its own user may make.
func TestRetireHomeHandsTheKeptTreeOver(t *testing.T) {
	to := otherGroup(t)
	root := filepath.Join(t.TempDir(), "www")
	home := filepath.Join(root, "tus2")
	outside := filepath.Join(t.TempDir(), "victim")
	for _, d := range []string{filepath.Join(home, "data", "www", "b.example.net"), filepath.Join(home, ".ssh")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(home, 0o710); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(home, ".bashrc"), filepath.Join(home, "data", "private.txt"), outside} {
		if err := os.WriteFile(f, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(home, "data", "link")); err != nil {
		t.Fatal(err)
	}
	me := os.Getgid()
	retired, changed, err := retireHome(context.Background(), root, home, 1<<30, me, os.Getuid(), to, true)
	if err != nil || !retired {
		t.Fatalf("retireHome: %v %v", retired, err)
	}
	if st, _ := os.Stat(home); st.Mode().Perm() != keptHomeMode {
		t.Errorf("the kept home is %v, want 0700", st.Mode())
	}
	n := 0
	err = filepath.Walk(home, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		n++
		if g := gidOf(t, p); g != to {
			t.Errorf("%s kept the group %d", p, g)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if changed != n {
		t.Errorf("%d entries changed, %d in the tree", changed, n)
	}
	if g := gidOf(t, outside); g != me {
		t.Errorf("the file the symlink points to changed hands: group %d", g)
	}
	// A home that is not a directory of the web root is refused, a missing
	// one is no error.
	if _, _, err := retireHome(context.Background(), root, filepath.Join(home, "data"), -1, me, os.Getuid(), to, true); err == nil {
		t.Error("a directory below a home was handed over")
	}
	if retired, _, err := retireHome(context.Background(), root, filepath.Join(root, "gone"), -1, me, os.Getuid(), to, true); err != nil || retired {
		t.Errorf("a missing home: %v %v", retired, err)
	}
}

// The kept site logs go to root with the home, and an account made again
// under the login gets them back: the directory root:<login> 0751, the
// servers' logs root:<login>, the PHP error logs (rotated ones too) the
// account's. Adopt makes no directory that is not there.
func TestSiteLogsRetiredAndAdopted(t *testing.T) {
	to := otherGroup(t)
	logDir := t.TempDir()
	files := []string{"example.com.access.log", "example.com.php.error.log"}
	if _, err := ensureSiteLogTree(logDir, "alex", myIDs(), files); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(logDir, "sites", "alex")
	rotated := filepath.Join(dir, "example.com.php.error.log.1")
	if err := os.WriteFile(rotated, []byte("old\n"), 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rotated, 0o660); err != nil { // past the umask
		t.Fatal(err)
	}
	ok, err := retireSiteLogTree(context.Background(), logDir, "alex", os.Getuid(), os.Getuid(), to)
	if err != nil || !ok {
		t.Fatalf("retireSiteLogTree: %v %v", ok, err)
	}
	for _, p := range []string{dir, rotated, filepath.Join(dir, files[0]), filepath.Join(dir, files[1])} {
		if g := gidOf(t, p); g != to {
			t.Errorf("%s kept the group %d after the removal", p, g)
		}
	}
	resp, err := siteLogTree(logDir, "alex", myIDs(), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, rotated, filepath.Join(dir, files[0]), filepath.Join(dir, files[1])} {
		if g := gidOf(t, p); g != os.Getgid() {
			t.Errorf("%s not handed back: group %d", p, g)
		}
	}
	if resp.Changed != 4 || perm(t, dir) != siteLogsLoginMode {
		t.Errorf("adopt: %d changed, the directory %v", resp.Changed, perm(t, dir))
	}
	if perm(t, rotated) != 0o660 {
		t.Errorf("adopt changed a mode: %v", perm(t, rotated))
	}
	if resp, err := siteLogTree(logDir, "bob", myIDs(), nil, true); err != nil || len(resp.Created) != 0 {
		t.Fatalf("adopt for an account without logs: %+v %v", resp, err)
	}
	if _, err := os.Lstat(filepath.Join(logDir, "sites", "bob")); !os.IsNotExist(err) {
		t.Error("adopt made a directory")
	}
	if ok, err := retireSiteLogTree(context.Background(), logDir, "bob", os.Getuid(), os.Getuid(), to); err != nil || ok {
		t.Errorf("retiring the logs of an account without any: %v %v", ok, err)
	}
}
