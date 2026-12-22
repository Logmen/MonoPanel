package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// owner is uid:gid, and in a listing the names a snapshot has for them.
type owner struct {
	uid, gid    int
	user, group string
}

func (o owner) ids() owner { return owner{uid: o.uid, gid: o.gid} }

// findOutput is restic find --json of a snapshot whose nodes have the owners.
func findOutput(owners ...owner) string {
	var b strings.Builder
	b.WriteString(`[{"matches":[`)
	for i, o := range owners {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"path":"/n%d","permissions":"-rw-r--r--","type":"file","mode":420,"mtime":"2026-11-21T10:00:00Z","uid":%d,"gid":%d`, i, o.uid, o.gid)
		if o.user != "" {
			fmt.Fprintf(&b, `,"user":%q`, o.user)
		}
		if o.group != "" {
			fmt.Fprintf(&b, `,"group":%q`, o.group)
		}
		b.WriteString(`,"inode":7,"device_id":40,"size":3,"links":1}`)
	}
	fmt.Fprintf(&b, `],"hits":%d,"snapshot":"%s"}]`+"\n", len(owners), snapID)
	return b.String()
}

// withGroups replaces the group database for the test.
func withGroups(t *testing.T, groups map[string]int) {
	t.Helper()
	old := lookupGroup
	lookupGroup = func(name string) (*user.Group, error) {
		gid, ok := groups[name]
		if !ok {
			return nil, user.UnknownGroupError(name)
		}
		return &user.Group{Name: name, Gid: strconv.Itoa(gid)}, nil
	}
	t.Cleanup(func() { lookupGroup = old })
}

// stagedOwners stands in for the owners of the staged files, by their path in
// the snapshot: a test cannot give a file to anybody. What it does not name
// is root's, the test's own user.
type stagedOwners struct {
	bases []string // where a staging lies: <base>/<staging>/<the snapshot's path>
	of    map[string]owner
}

func fakeStagedOwners(t *testing.T, bases []string, of map[string]owner) *stagedOwners {
	t.Helper()
	f := &stagedOwners{bases: bases, of: maps.Clone(of)}
	oldIDs, oldChown := stagedIDs, chownStaged
	stagedIDs = func(p string, st fs.FileInfo) (int, int) {
		if o, ok := f.of[f.path(p)]; ok {
			return o.uid, o.gid
		}
		return oldIDs(p, st)
	}
	chownStaged = func(p string, uid, gid int) error {
		f.of[f.path(p)] = owner{uid: uid, gid: gid}
		return nil
	}
	t.Cleanup(func() { stagedIDs, chownStaged = oldIDs, oldChown })
	return f
}

func (f *stagedOwners) path(p string) string {
	for _, b := range f.bases {
		if rel, ok := strings.CutPrefix(p, b+"/"); ok {
			_, rest, _ := strings.Cut(rel, "/")
			return "/" + rest
		}
	}
	return p
}

// restoringRestic is a restic whose restore puts the files (path → content;
// a target after "-> " makes a symlink) into the staging, and whose find
// answers with names.
func restoringRestic(t *testing.T, names string, files map[string]string, then func(staging string)) toolRun {
	t.Helper()
	sizes := map[string]uint64{}
	for p, c := range files {
		sizes[p] = uint64(len(c))
	}
	return func(args []string, stdout io.Writer) (int, error) {
		switch args[0] {
		case "ls":
			io.WriteString(stdout, lsNodes(sizes))
		case "find":
			if want := []string{"find", "--json", "--snapshot", snapID, "*"}; !slices.Equal(args, want) {
				t.Errorf("restic argv %q, want %q", args, want)
			}
			if names == "" {
				return 1, nil
			}
			io.WriteString(stdout, names)
		case "restore":
			for p, c := range files {
				full := filepath.Join(args[3], p)
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Error(err)
				}
				var err error
				if to, ok := strings.CutPrefix(c, "-> "); ok {
					err = os.Symlink(to, full)
				} else {
					err = os.WriteFile(full, []byte(c), 0o640)
				}
				if err != nil {
					t.Error(err)
				}
			}
			if then != nil {
				then(args[3])
			}
		default:
			t.Errorf("restic %q", args)
		}
		return 0, nil
	}
}

// ownersServer is a server on which alice has other numbers than in the
// snapshot of these tests, her old ones are bob's, and the web group's old
// number is the database's.
func ownersServer(t *testing.T) *Server {
	t.Helper()
	s := stagingServer(t)
	www := s.cfg.WWWRoot
	withAccounts(t,
		testAccount{"alice", "1010", "1010", www + "/alice", []string{"alice", sftpGroup}},
		testAccount{"bob", "1005", "1005", www + "/bob", []string{"bob", sftpGroup}},
		testAccount{"www-data", "33", "33", "/var/www", nil},
		testAccount{"vmail", "991", "991", mailStore, nil},
		testAccount{"mysql", "990", "990", "/nonexistent", nil},
		testAccount{s.cfg.ServiceUser, strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid()), s.cfg.DataDir, nil},
	)
	withGroups(t, map[string]int{"alice": 1010, "bob": 1005, "www-data": 33, "vmail": 991, "mysql": 990, s.cfg.WebGroup: 985, sftpGroup: 984})
	return s
}

// The owners of alice's snapshot: the numbers of another day.
var (
	aliceWas = owner{1005, 1005, "alice", "alice"}
	carolWas = owner{1007, 1007, "carol", "carol"}
	webWas   = owner{1005, 990, "alice", "monopanel-web"}
	wwwWas   = owner{33, 33, "www-data", "www-data"}
	bobWas   = owner{1006, 1006, "bob", "bob"}
	aliceNow = owner{uid: 1010, gid: 1010}
)

// aliceHome is a home as a snapshot has it: a chroot of root's with the
// account's group, the account's tree below it, a file in the web group, one
// of a guest's and one of the web server's.
func aliceHome(home string) (files map[string]string, owners map[string]owner, now map[string]owner) {
	files = map[string]string{
		home + "/data/www/index.php":   "<?php",
		home + "/data/www/mail/config": "webmail",
		home + "/data/www/guest.txt":   "carol's",
		home + "/data/www/cache":       "the web server's",
		home + "/data/www/current":     "-> index.php",
		home + "/root.txt":             "root's",
	}
	owners = map[string]owner{
		home:                           {uid: os.Getuid(), gid: 1005},
		home + "/data":                 aliceWas,
		home + "/data/www":             aliceWas,
		home + "/data/www/index.php":   aliceWas,
		home + "/data/www/mail":        webWas,
		home + "/data/www/mail/config": aliceWas,
		home + "/data/www/guest.txt":   {1007, 1005, "carol", "alice"},
		home + "/data/www/cache":       wwwWas,
		home + "/data/www/current":     aliceWas,
	}
	now = map[string]owner{
		home:                           {uid: os.Getuid(), gid: 1010},
		home + "/data":                 aliceNow,
		home + "/data/www":             aliceNow,
		home + "/data/www/index.php":   aliceNow,
		home + "/data/www/mail":        {uid: 1010, gid: 985},
		home + "/data/www/mail/config": aliceNow,
		home + "/data/www/guest.txt":   aliceNow,
		home + "/data/www/cache":       aliceNow,
		home + "/data/www/current":     aliceNow,
	}
	return files, owners, now
}

func checkOwners(t *testing.T, got *stagedOwners, want map[string]owner) {
	t.Helper()
	for p, w := range want {
		if g := got.of[p].ids(); g != w {
			t.Errorf("%s: %d:%d, want %d:%d", p, g.uid, g.gid, w.uid, w.gid)
		}
	}
	for p, g := range got.of {
		if _, ok := want[p]; !ok {
			t.Errorf("%s was given to %d:%d", p, g.uid, g.gid)
		}
	}
}

// The files of an account removed and made again, or restored on another
// server, are the account's by its numbers here, and nobody's who has its old
// ones: root's stay root's, the web group's stay the web group's, all else in
// the home is the account's. The order of the snapshot's nodes, a notice of
// restic's before them, and a backup without the names change nothing.
func TestRestoreGivesFilesOwnersOfThisServer(t *testing.T) {
	names := findOutput(owner{0, 0, "root", "root"}, aliceWas, carolWas, webWas, wwwWas, owner{0, 1005, "root", "alice"})
	for _, c := range []struct{ name, find string }{
		{"with names", names},
		{"after a notice", "repository 1a2b3c4d opened (version 2)\n" + names},
		// The layout says who alice was. A group by its number alone is the
		// account's: only the ACL of the home shows the web group's.
		{"without names", findOutput(owner{uid: 1005, gid: 1005}, owner{uid: 1005, gid: 990})},
		{"an older restic's failure", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := ownersServer(t)
			home := filepath.Join(s.cfg.WWWRoot, "alice")
			mkdirs(t, home)
			files, owners, want := aliceHome(home)
			if !strings.Contains(c.find, "monopanel-web") {
				want[home+"/data/www/mail"] = aliceNow
			}
			got := fakeStagedOwners(t, []string{s.restoreArea(), s.restoreRoot}, owners)
			var out bytes.Buffer
			code, err := s.restoreInPlace(context.Background(), restoringRestic(t, c.find, files, nil), "latest", []string{home}, &out)
			if err != nil || code != 0 {
				t.Fatalf("restore: %d %v\n%s", code, err, out.String())
			}
			checkOwners(t, got, want)
			if !strings.Contains(out.String(), "in place: "+home+": the snapshot is of an account with other numbers; the files are given to alice, 1010:1010 here") {
				t.Errorf("the restore does not say whose the files are now:\n%s", out.String())
			}
			if unnamed := strings.Contains(out.String(), "could not be read"); unnamed != (c.find == "") {
				t.Errorf("the names: %s", out.String())
			}
			if readFileT(t, home+"/data/www/index.php") != "<?php" {
				t.Error("not moved into place")
			}
		})
	}
}

// An account whose numbers are the snapshot's keeps them, and the restore
// has nothing to say about it.
func TestRestoreOwnersUnchangedOnTheSameServer(t *testing.T) {
	s := ownersServer(t)
	home := filepath.Join(s.cfg.WWWRoot, "bob")
	bob, web := owner{1005, 1005, "bob", "bob"}, owner{1005, 985, "bob", "monopanel-web"}
	owners := map[string]owner{home: bob, home + "/data": bob, home + "/data/index.php": web}
	got := fakeStagedOwners(t, []string{s.restoreArea()}, owners)
	var out bytes.Buffer
	code, err := s.restoreInPlace(context.Background(), restoringRestic(t, findOutput(bob, web), map[string]string{home + "/data/index.php": "x"}, nil), "latest", []string{home}, &out)
	if err != nil || code != 0 {
		t.Fatalf("restore: %d %v\n%s", code, err, out.String())
	}
	checkOwners(t, got, map[string]owner{home: bob.ids(), home + "/data": bob.ids(), home + "/data/index.php": web.ids()})
	if strings.Contains(out.String(), "other numbers") {
		t.Errorf("nothing changed hands:\n%s", out.String())
	}
}

// A home whose account is not on this server is nobody's: not of who has the
// account's old number now. It is closed and its files are root's, the state
// a removal leaves a home in, which an account made with that login takes
// over. A directory of a system user's in the web root goes by the name.
func TestRestoreHomeWithoutItsAccountIsClosed(t *testing.T) {
	s := ownersServer(t)
	// a group left with the account's name is not the account
	withGroups(t, map[string]int{"dave": 1020, "bob": 1005, "www-data": 33, s.cfg.WebGroup: 985})
	home, html := filepath.Join(s.cfg.WWWRoot, "dave"), filepath.Join(s.cfg.WWWRoot, "html")
	dave := owner{1005, 1005, "dave", "dave"}
	owners := map[string]owner{
		home: dave, home + "/data": dave, home + "/data/a": dave, home + "/data/b": bobWas,
		html: {34, 34, "www-data", "www-data"}, html + "/index.html": {34, 34, "www-data", "www-data"},
	}
	files := map[string]string{home + "/data/a": "a", home + "/data/b": "b", html + "/index.html": "hi"}
	got := fakeStagedOwners(t, []string{s.restoreArea()}, owners)
	var out bytes.Buffer
	run := restoringRestic(t, findOutput(dave, bobWas, owners[html]), files, func(staging string) {
		// open to others and, by an ACL, to the web group: closed all the same
		p := filepath.Join(staging, home)
		if err := os.Chmod(p, 0o711); err != nil {
			t.Error(err)
		}
		acl := []aclEntry{{0x01, 7, ^uint32(0)}, {aclGroupObj, 1, ^uint32(0)}, {aclGroup, 1, 990}, {0x10, 1, ^uint32(0)}, {aclOther, 1, ^uint32(0)}}
		if err := writeACL(p, aclAccess, acl); err != nil && !errors.Is(err, unix.ENOTSUP) {
			t.Error(err)
		}
	})
	code, err := s.restoreInPlace(context.Background(), run, "latest", []string{home, html}, &out)
	if err != nil || code != 0 {
		t.Fatalf("restore: %d %v\n%s", code, err, out.String())
	}
	root := owner{uid: os.Getuid(), gid: os.Getgid()}
	checkOwners(t, got, map[string]owner{
		home: root, home + "/data": root, home + "/data/a": root, home + "/data/b": {uid: 1005, gid: 1005},
		html: {uid: 33, gid: 33}, html + "/index.html": {uid: 33, gid: 33},
	})
	var st unix.Stat_t
	if err := unix.Lstat(home, &st); err != nil {
		t.Fatal(err)
	}
	some := func(int) bool { return false }
	if !keptHomeState(&st, os.Getuid(), os.Getgid(), some, some) {
		t.Errorf("mode %#o %d:%d: not the state of a home kept by a removal", st.Mode&0o7777, st.Uid, st.Gid)
	}
	if !strings.Contains(out.String(), "there is no account dave here: the directory is closed and its files are root's until one is made (mp user add dave)") || strings.Contains(out.String(), "account html") {
		t.Errorf("what the restore says:\n%s", out.String())
	}
}

// The configuration's files are root's, in the service group where they were
// in it: by its name, or by the group the directory itself has when the
// snapshot has no names — not by a number, which is another group's here.
func TestRestoreServiceGroupByName(t *testing.T) {
	s := ownersServer(t)
	conf := s.cfg.ConfigDir
	me := strconv.Itoa(os.Getuid())
	for _, c := range []struct {
		name    string
		names   *ownerNames
		dir     int // the staged directory's group
		file    int // the staged file's
		now     int // the service group's number here
		service bool
	}{
		{"by name", &ownerNames{groups: map[int]string{987: "monopanel"}}, 987, 987, 986, true},
		{"another group's number is the service group's now", &ownerNames{groups: map[int]string{987: "monopanel", 986: "ssl-cert"}}, 987, 986, 986, false},
		{"without names, by the directory", nil, 987, 987, 986, true},
		{"without names, another group", nil, 987, 986, 986, false},
		{"without either, the number", nil, os.Getgid(), 986, 986, true},
		{"root's", &ownerNames{groups: map[int]string{987: "monopanel"}}, 987, os.Getgid(), 986, false},
	} {
		staging := t.TempDir()
		stage(t, staging, map[string]string{conf + "/templates/site.tmpl": "tmpl"})
		fakeStagedOwners(t, []string{filepath.Dir(staging)}, map[string]owner{conf: {uid: os.Getuid(), gid: c.dir}})
		withAccounts(t, testAccount{s.cfg.ServiceUser, me, strconv.Itoa(c.now), s.cfg.DataDir, nil})
		o := newRestoreOwners(s, c.names)
		if got := o.service(staging, c.file, c.now); got != c.service {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// Aside, what the snapshot brings has owners of this server as well: a file
// copied from there with its owner must not be whoever's has the number now.
// A system user's files go by its name; what nobody here owned is root's,
// and the restore says so.
func TestRestoreAsideGivesOwnersOfThisServer(t *testing.T) {
	s := ownersServer(t)
	target := filepath.Join(t.TempDir(), "latest")
	home := filepath.Join(s.cfg.WWWRoot, "alice")
	files, owners, want := aliceHome(home)
	files[mailStore+"/example.com/box/cur/1"] = "mail"
	files["/srv/old/x"] = "x"
	vmail, gone := owner{995, 995, "vmail", "vmail"}, owner{1008, 1008, "olduser", "olduser"}
	for _, p := range []string{mailStore, mailStore + "/example.com", mailStore + "/example.com/box", mailStore + "/example.com/box/cur", mailStore + "/example.com/box/cur/1"} {
		owners[p], want[p] = vmail, owner{uid: 991, gid: 991}
	}
	owners["/srv/old/x"], want["/srv/old/x"] = gone, owner{uid: os.Getuid(), gid: os.Getgid()}
	got := fakeStagedOwners(t, []string{filepath.Dir(target)}, owners)
	var out bytes.Buffer
	run := restoringRestic(t, findOutput(webWas, aliceWas, carolWas, wwwWas, vmail, gone), files, nil)
	code, err := s.restoreAside(context.Background(), run, "latest", target, nil, &out)
	if err != nil || code != 0 {
		t.Fatalf("restore: %d %v\n%s", code, err, out.String())
	}
	checkOwners(t, got, want)
	if !strings.Contains(out.String(), "1 files whose owner or group is not on this server, now root's") || !strings.Contains(out.String(), "aside: "+home) {
		t.Errorf("what the restore says:\n%s", out.String())
	}
}

// Further names of one file: in the same home the owner is settled once — the
// numbers it has then are not the snapshot's —, in another home the file
// would be of two accounts: it stays out, named.
func TestRestoreHardLinks(t *testing.T) {
	s := ownersServer(t)
	alice, bob := filepath.Join(s.cfg.WWWRoot, "alice"), filepath.Join(s.cfg.WWWRoot, "bob")
	files := map[string]string{alice + "/a": "one", bob + "/own": "bob's"}
	// The web group's old number is mysql's here, its present one was
	// staff's there: settled twice, the file would end up in alice's group.
	staff := owner{1005, 985, "alice", "staff"}
	owners := map[string]owner{alice: aliceWas, alice + "/a": webWas, alice + "/b": webWas, bob: bobWas, bob + "/own": bobWas, bob + "/stolen": webWas}
	got := fakeStagedOwners(t, []string{s.restoreArea()}, owners)
	chown := chownStaged
	chownStaged = func(p string, uid, gid int) error {
		// one file, whatever its name
		if n := got.path(p); n == alice+"/a" || n == alice+"/b" {
			got.of[alice+"/a"], got.of[alice+"/b"] = owner{uid: uid, gid: gid}, owner{uid: uid, gid: gid}
			return nil
		}
		return chown(p, uid, gid)
	}
	t.Cleanup(func() { chownStaged = chown })
	run := restoringRestic(t, findOutput(webWas, aliceWas, bobWas, staff), files, func(staging string) {
		for _, n := range []string{alice + "/b", bob + "/stolen"} {
			if err := os.Link(filepath.Join(staging, alice, "a"), filepath.Join(staging, n)); err != nil {
				t.Error(err)
			}
		}
	})
	var out bytes.Buffer
	code, err := s.restoreInPlace(context.Background(), run, "latest", []string{alice, bob}, &out)
	if err != nil || code != 1 {
		t.Fatalf("restore: %d %v\n%s", code, err, out.String())
	}
	if want := (owner{uid: 1010, gid: 985}); got.of[alice+"/a"].ids() != want || got.of[alice+"/b"].ids() != want {
		t.Errorf("the file of two names: %v", got.of)
	}
	if _, err := os.Lstat(bob + "/stolen"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file of alice's in bob's home: %v", err)
	}
	if readFileT(t, alice+"/b") != "one" || readFileT(t, bob+"/own") != "bob's" {
		t.Error("the rest was not restored")
	}
	if !strings.Contains(out.String(), bob+"/stolen: the snapshot has it as a hard link to "+alice+"/a, which has another owner: restore it by itself") {
		t.Errorf("what the restore says:\n%s", out.String())
	}
}

// A server backup reads a shared folder twice, in the site and where its
// guest sees it, and hard links in it are names of one file in both places:
// the file stays the site's, though the walk comes to the guest's home first,
// and the restore has nothing to fail for.
func TestRestoreHardLinksInASharedFolder(t *testing.T) {
	s := ownersServer(t)
	www := s.cfg.WWWRoot
	folder := www + "/bob/data/www/site/upload"
	views := []string{www + "/alice/upload", www + "/" + sharesDirName + "/carol/upload"}
	home := func(o owner) owner { return owner{uid: os.Getuid(), gid: o.gid} }
	for _, aside := range []bool{false, true} {
		t.Run(map[bool]string{false: "in place", true: "aside"}[aside], func(t *testing.T) {
			owners := map[string]owner{
				www + "/alice": home(aliceWas), www + "/alice/data": aliceWas, www + "/" + sharesDirName + "/carol": home(carolWas),
				www + "/bob": home(bobWas), www + "/bob/data": bobWas, www + "/bob/data/www": bobWas, www + "/bob/data/www/site": bobWas,
			}
			for _, d := range append([]string{folder}, views...) {
				owners[d], owners[d+"/a"], owners[d+"/b"], owners[d+"/one"] = bobWas, bobWas, bobWas, bobWas
			}
			files := map[string]string{www + "/alice/data/own": "alice's", folder + "/a": "linked", folder + "/one": "one"}
			for _, v := range views {
				files[v+"/one"] = "one"
			}
			run := restoringRestic(t, findOutput(aliceWas, bobWas, carolWas), files, func(staging string) {
				for _, d := range append([]string{folder}, views...) {
					for _, n := range []string{"/a", "/b"} {
						if d+n == folder+"/a" {
							continue
						}
						if err := os.Link(filepath.Join(staging, folder, "a"), filepath.Join(staging, d+n)); err != nil {
							t.Error(err)
						}
					}
				}
			})
			var out bytes.Buffer
			var code int
			var err error
			var got *stagedOwners
			at := ""
			if aside {
				at = filepath.Join(t.TempDir(), "latest")
				got = fakeStagedOwners(t, []string{filepath.Dir(at)}, owners)
				code, err = s.restoreAside(context.Background(), run, "latest", at, nil, &out)
			} else {
				mkdirs(t, www)
				got = fakeStagedOwners(t, []string{s.restoreArea()}, owners)
				code, err = s.restoreInPlace(context.Background(), run, "latest", []string{www}, &out)
			}
			if err != nil || code != 0 {
				t.Fatalf("restore: %d %v\n%s", code, err, out.String())
			}
			// bob's number here is alice's old one
			for _, n := range []string{"", "/one", "/a"} {
				if g := got.of[folder+n].ids(); g != (owner{uid: 1005, gid: 1005}) {
					t.Errorf("%s: %d:%d", folder+n, g.uid, g.gid)
				}
			}
			if readFileT(t, at+folder+"/a") != "linked" || readFileT(t, at+folder+"/b") != "linked" {
				t.Error("the folder's own files were not restored")
			}
			for _, v := range views {
				if _, err := os.Lstat(at + v + "/a"); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("bob's file is in %s as well: %v", v, err)
				}
			}
			if !strings.Contains(out.String(), "4 hard links where an account sees a shared folder (they are in the folder itself)") {
				t.Errorf("what the restore says:\n%s", out.String())
			}
		})
	}
}

// A file of the configuration that is one of the panel's data as well would
// be the service user's to write after the configuration's checks passed it:
// the second name the walk meets stays out.
func TestRestoreHardLinkOutOfTheConfiguration(t *testing.T) {
	s := stagingServer(t)
	conf, certs := s.cfg.ConfigDir, filepath.Join(s.cfg.DataDir, "certs")
	tmpl, cert := conf+"/templates/site.tmpl", certs+"/example.com/fullchain.pem"
	staging := t.TempDir()
	stage(t, staging, map[string]string{tmpl: "tmpl", certs + "/example.com/privkey.pem": "key"})
	if err := os.Link(filepath.Join(staging, tmpl), filepath.Join(staging, cert)); err != nil {
		t.Fatal(err)
	}
	m, out := runMerge(t, s, staging, conf, certs)
	if m.failed != 1 || !strings.Contains(out, tmpl+": the snapshot has it as a hard link to "+cert+", which has another owner") {
		t.Fatalf("failed %d:\n%s", m.failed, out)
	}
	if _, err := os.Lstat(tmpl); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the second name was restored: %v", err)
	}
	if readFileT(t, cert) != "tmpl" || readFileT(t, certs+"/example.com/privkey.pem") != "key" {
		t.Error("the rest was not restored")
	}
}

// The names are read from what restic find prints and from nothing else:
// whatever is no such list is an error, and the restore goes on without them.
func TestReadOwnerNames(t *testing.T) {
	read := func(s string) (*ownerNames, error) {
		n := &ownerNames{users: map[int]string{}, groups: map[int]string{}}
		return n, n.read(strings.NewReader(s))
	}
	n, err := read("a notice\n" + strings.Repeat("x", 200<<10) + "\n" + findOutput(aliceWas, webWas, owner{uid: 5, gid: 5}, owner{1005, 990, "second", "second"}, owner{6, 6, "a:b", "a\nb"}))
	if err != nil || !maps.Equal(n.users, map[int]string{1005: "alice"}) || !maps.Equal(n.groups, map[int]string{1005: "alice", 990: "monopanel-web"}) {
		t.Errorf("%v %v (%v)", n.users, n.groups, err)
	}
	if n, err := read("[]\n"); err != nil || len(n.users) != 0 {
		t.Errorf("an empty list: %v %v", n.users, err)
	}
	whole := findOutput(aliceWas)
	for _, bad := range []string{"", "Fatal: wrong password\n", whole[:len(whole)/2], `{"matches":[]}`, `[{"matches":{}}]`, `[1]`, `[{"matches":[{"uid":"x"}]}]`, `[{"matches":[]}`} {
		if _, err := read(bad); err == nil {
			t.Errorf("%q was read as a list", bad)
		}
	}
}

// The entries of an ACL follow the files' owners: the account's and the web
// group's get their numbers here — the web group's told by the way through
// the home when only ACLs name it —, somebody the snapshot names keeps the
// entry, and one of nobody known goes instead of opening the file to who has
// the number now.
func TestRestoreMapsACLs(t *testing.T) {
	s := ownersServer(t)
	home := filepath.Join(s.cfg.WWWRoot, "alice")
	const x, rx, rwx = 1, 5, 7
	const none = ^uint32(0)
	base := func(named ...aclEntry) []aclEntry {
		acl := []aclEntry{{0x01, rwx, none}}
		for _, e := range named {
			if e.tag == aclUser {
				acl = append(acl, e)
			}
		}
		acl = append(acl, aclEntry{aclGroupObj, rx, none})
		for _, e := range named {
			if e.tag == aclGroup {
				acl = append(acl, e)
			}
		}
		return append(acl, aclEntry{0x10, rwx, none}, aclEntry{aclOther, 0, none})
	}
	files := map[string]string{home + "/data/www/site/shared/f": "f"}
	site := home + "/data/www/site"
	owners := map[string]owner{home: {uid: os.Getuid(), gid: 1005}, home + "/data": aliceWas, home + "/data/www": aliceWas, site: aliceWas}
	fakeStagedOwners(t, []string{s.restoreArea()}, owners)
	shared := base(aclEntry{aclUser, rwx, 1005}, aclEntry{aclUser, rwx, 1006}, aclEntry{aclUser, rx, 1009}, aclEntry{aclGroup, rx, 990}, aclEntry{aclGroup, rx, 1005}, aclEntry{aclGroup, rx, 1009})
	probe := filepath.Join(t.TempDir(), "d")
	mkdirs(t, probe)
	if err := writeACL(probe, aclAccess, shared); errors.Is(err, unix.ENOTSUP) {
		t.Skip("the test's file system takes no ACLs")
	} else if err != nil {
		t.Fatal(err)
	}
	run := restoringRestic(t, findOutput(aliceWas, bobWas), files, func(staging string) {
		for p, acls := range map[string]map[string][]aclEntry{
			home:               {aclAccess: base(aclEntry{aclGroup, x, 990})},
			home + "/data":     {aclAccess: base(aclEntry{aclGroup, x, 990})},
			home + "/data/www": {aclAccess: base(aclEntry{aclGroup, x, 990})},
			site:               {aclAccess: base(aclEntry{aclGroup, rx, 990}), aclDefault: base(aclEntry{aclGroup, rx, 990})},
			site + "/shared":   {aclAccess: shared, aclDefault: shared},
			site + "/shared/f": {aclAccess: shared},
		} {
			for name, acl := range acls {
				if err := writeACL(filepath.Join(staging, p), name, acl); err != nil {
					t.Error(err)
				}
			}
		}
	})
	var out bytes.Buffer
	code, err := s.restoreInPlace(context.Background(), run, "latest", []string{home}, &out)
	if err != nil || code != 0 {
		t.Fatalf("restore: %d %v\n%s", code, err, out.String())
	}
	// bob by his name; 1009, whom nothing names, is out
	sharedNow := base(aclEntry{aclUser, rwx, 1005}, aclEntry{aclUser, rwx, 1010}, aclEntry{aclGroup, rx, 985}, aclEntry{aclGroup, rx, 1010})
	for p, acls := range map[string]map[string][]aclEntry{
		home:               {aclAccess: base(aclEntry{aclGroup, x, 985}), aclDefault: nil},
		home + "/data/www": {aclAccess: base(aclEntry{aclGroup, x, 985})},
		site:               {aclAccess: base(aclEntry{aclGroup, rx, 985}), aclDefault: base(aclEntry{aclGroup, rx, 985})},
		site + "/shared":   {aclAccess: sharedNow, aclDefault: sharedNow},
		site + "/shared/f": {aclAccess: sharedNow},
	} {
		for name, want := range acls {
			got, err := readACL(p, name)
			if err != nil || !slices.Equal(got, want) {
				t.Errorf("%s of %s: %v (%v), want %v", name, p, got, err, want)
			}
		}
	}
	if !strings.Contains(out.String(), "3 ACL entries of users or groups the snapshot does not name or this server does not have") {
		t.Errorf("what the restore says:\n%s", out.String())
	}
	// two numbers of one account are one entry; neither is the number the tests
	// run under (1001 on GitHub's runners), which stands for root and stays
	was := os.Getuid() + 1
	o := newRestoreOwners(s, &ownerNames{users: map[int]string{was: "alice", was + 1: "alice"}})
	h := &homeOwners{dir: home, login: "alice", uid: 1010, gid: 1010, wasUID: -1, wasGID: -1, wasWeb: -1}
	if got, dropped := o.acl(h, base(aclEntry{aclUser, x, uint32(was)}, aclEntry{aclUser, 4, uint32(was + 1)})); dropped != 0 || !slices.Equal(got, base(aclEntry{aclUser, rx, 1010})) {
		t.Errorf("merged: %v, %d dropped", got, dropped)
	}
}

// A home whose layout does not show the web group's number, in a snapshot that
// does not name it: the number it has here stays the web group's — a restore
// on the same server must not take the sites from the web server —, unless it
// was the account's own there. A name of the snapshot's outweighs both.
func TestRestoreWebGroupWithoutALayout(t *testing.T) {
	s := ownersServer(t)
	home := filepath.Join(s.cfg.WWWRoot, "alice")
	staging := t.TempDir()
	mkdirs(t, filepath.Join(staging, home, "data", "www"))
	for _, c := range []struct {
		name   string
		gid    int // the home's group in the snapshot
		groups map[int]string
		want   int
	}{
		{"unnamed", 1005, nil, 985},
		{"the account's own", 985, nil, 1010},
		{"another group's", 1005, map[int]string{985: "staff"}, -1},
	} {
		fakeStagedOwners(t, []string{filepath.Dir(staging)}, map[string]owner{home: {uid: 1005, gid: c.gid}, home + "/data": {uid: 1005, gid: c.gid}})
		o := newRestoreOwners(s, &ownerNames{groups: c.groups})
		h := o.home(staging, home)
		if got, ok := o.aclID(h, aclGroup, 985); got != c.want || ok != (c.want >= 0) {
			t.Errorf("%s: the entry goes to %d (%v), want %d", c.name, got, ok, c.want)
		}
		if got, ok := o.aclID(h, aclGroup, 777); ok {
			t.Errorf("%s: an entry of nobody's goes to %d", c.name, got)
		}
	}
}

// usernsEnv marks the test run again as root of a user namespace.
const usernsEnv = "MP_TEST_USERNS"

// The whole way with real files and real owners: as root of a user namespace
// a restore leaves nothing of alice's to whoever has her old number, at any
// moment — the merge finds the staged files settled already.
func TestRestoreOwnersForReal(t *testing.T) {
	if os.Getenv(usernsEnv) == "" {
		unshare, err := exec.LookPath("unshare")
		if err != nil {
			t.Skip("no unshare here")
		}
		ns := []string{"--user", "--map-root-user", "--map-auto"}
		if out, err := exec.Command(unshare, append(ns, "true")...).CombinedOutput(); err != nil {
			t.Skipf("no user namespace with a range of ids here: %v %s", err, out)
		}
		cmd := exec.Command(unshare, append(ns, os.Args[0], "-test.run=^TestRestoreOwnersForReal$", "-test.v")...)
		cmd.Env = append(os.Environ(), usernsEnv+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("--- PASS")) {
			t.Fatalf("as root of a user namespace: %v\n%s", err, out)
		}
		return
	}
	s := ownersServer(t)
	home := filepath.Join(s.cfg.WWWRoot, "alice")
	live := filepath.Join(home, "data", "www")
	mkdirs(t, live)
	for _, p := range []string{home, filepath.Join(home, "data"), live} {
		if err := os.Chown(p, 1010, 1010); err != nil {
			t.Fatal(err)
		}
	}
	files, owners, want := aliceHome(home)
	run := restoringRestic(t, findOutput(webWas, aliceWas, carolWas, wwwWas), files, func(staging string) {
		for p, o := range owners {
			if err := os.Lchown(filepath.Join(staging, p), o.uid, o.gid); err != nil {
				t.Error(err)
			}
		}
		shared := filepath.Join(staging, home, "data", "www", "mail")
		if err := os.Chmod(shared, 0o770|os.ModeSetgid); err != nil {
			t.Error(err)
		}
	})
	var out bytes.Buffer
	code, err := s.restoreInPlace(context.Background(), run, "latest", []string{home}, &out)
	if err != nil || code != 0 {
		t.Fatalf("restore: %d %v\n%s", code, err, out.String())
	}
	seen := 0
	err = filepath.WalkDir(home, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		st, err := os.Lstat(p)
		if err != nil {
			return err
		}
		sys := st.Sys().(*syscall.Stat_t)
		w := want[p] // root's what it does not name
		if int(sys.Uid) != w.uid || int(sys.Gid) != w.gid {
			t.Errorf("%s: %d:%d, want %d:%d", p, sys.Uid, sys.Gid, w.uid, w.gid)
		}
		seen++
		return nil
	})
	if err != nil || seen != len(want)+1 {
		t.Errorf("%d entries, want %d (%v)", seen, len(want)+1, err)
	}
	if st, err := os.Stat(filepath.Join(live, "mail")); err != nil || st.Mode()&os.ModeSetgid == 0 {
		t.Errorf("the set-group-ID bit of a directory went: %v %v", st.Mode(), err)
	}
}
