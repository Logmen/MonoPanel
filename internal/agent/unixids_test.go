package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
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
	// Adopted, the logs are in the account's group: asked again (every
	// provision asks), nothing changes — not even a log whose owner is not
	// the one adopt gives (the nginx master hands its logs to its worker
	// user): the account here has a uid the test cannot give anything to.
	again := myIDs()
	again.uid = 1 << 30
	if resp, err := siteLogTree(logDir, "alex", again, nil, true); err != nil || resp.Changed != 0 {
		t.Errorf("adopt of logs that are the account's already: %+v %v", resp, err)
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

// A home is found still as a removal left it, by the home itself: root:root
// 0700 as retireKept leaves it, or the top owned by numbers no user or
// group has (older panels). A live account's home, SFTP or shell, is not,
// and neither is a symlink.
func TestKeptHomeStateFindsAHomeLeftKept(t *testing.T) {
	known := func(int) bool { return false }
	gone := func(id int) bool { return id >= 1012 }
	dir := uint32(unix.S_IFDIR)
	for _, c := range []struct {
		name     string
		mode     uint32
		uid, gid uint32
		want     bool
	}{
		{"retired", dir | 0o700, 0, 0, true},
		{"older panel, SFTP", dir | 0o750, 0, 1013, true},
		{"older panel, shell", dir | 0o710, 1012, 1013, true},
		{"SFTP home", dir | 0o750, 0, 1005, false},
		{"shell home", dir | 0o710, 1005, 1005, false},
		{"root's, not closed", dir | 0o755, 0, 0, false},
		{"a symlink", unix.S_IFLNK | 0o777, 0, 0, false},
		{"a symlink to nobody's", unix.S_IFLNK | 0o777, 1012, 1013, false},
	} {
		st := unix.Stat_t{Mode: c.mode, Uid: c.uid, Gid: c.gid}
		if got := keptHomeState(&st, 0, 0, gone, gone); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// a lookup that fails otherwise finds no orphan
	if keptHomeState(&unix.Stat_t{Mode: dir | 0o710, Uid: 1012, Gid: 1013}, 0, 0, known, known) {
		t.Error("an owner the lookups do not call unknown was taken for an orphan")
	}
	home := t.TempDir()
	if homeLeftKept(home) {
		t.Errorf("the test's own directory was taken for a kept home")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	if homeLeftKept(link) || homeLeftKept(filepath.Join(home, "missing")) {
		t.Error("a symlink or a missing home was taken for a kept home")
	}
}

// A removal without --purge finishes whatever the kept home is: a symlink (a
// home moved elsewhere and linked back) or a file is left as it is, with
// what it points to, and a home that cannot be handed over (here: the test
// is not root) is left as it was. The reason goes to the job log (Note);
// the removal gets no error, so it is not left half-done for every retry to
// stop at again.
func TestRetireKeptNeverFailsTheRemoval(t *testing.T) {
	ctx := context.Background()
	s := policyServer(t, debian13)
	root := s.cfg.WWWRoot
	elsewhere := t.TempDir()
	if err := os.Chmod(elsewhere, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(root, "rvd")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "rvf"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mkdirs(t, filepath.Join(root, "rvb", "data"))
	cases := []struct{ login, note string }{
		{"rvd", root + "/rvd is a symlink or not a directory: it is left as it is"},
		{"rvf", root + "/rvf is a symlink or not a directory"},
	}
	if os.Geteuid() != 0 {
		cases = append(cases, struct{ login, note string }{"rvb", "the kept home " + root + "/rvb is left as it was"})
	}
	for _, c := range cases {
		resp := &RemoveUnixUserResponse{Removed: true}
		s.retireKept(ctx, c.login, filepath.Join(root, c.login), 1<<30, 1<<30, resp)
		if resp.HomeRetired || !strings.Contains(resp.Note, c.note) {
			t.Errorf("%s: retired %v, note %q", c.login, resp.HomeRetired, resp.Note)
		}
	}
	if perm(t, elsewhere) != 0o750 {
		t.Errorf("what the symlink points to changed: %v", perm(t, elsewhere))
	}
	// Notes add up.
	resp := &RemoveUnixUserResponse{}
	resp.addNote("one")
	resp.addNote("two")
	if resp.Note != "one; two" {
		t.Errorf("notes: %q", resp.Note)
	}
}
