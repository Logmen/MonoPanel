package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The doctor's "kept files": the homes a removal kept (root's 0700 at the
// top) or an older panel left to a number nobody has, named like a login,
// and the entries two levels deep whose owner or group nobody has — nothing
// of what lies in such a home or directory, and nothing a live account owns.
// The test's user stands in for root, and a group of its own for a number
// nobody has: only root gives files away.
func TestKeptEntries(t *testing.T) {
	gone := otherGroup(t)
	me, myGroup := os.Getuid(), os.Getgid()
	root := filepath.Join(t.TempDir(), "www")
	mk := func(p string, mode os.FileMode, gid int) {
		t.Helper()
		if err := os.MkdirAll(p, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if gid >= 0 {
			if err := os.Lchown(p, -1, gid); err != nil {
				t.Fatal(err)
			}
		}
	}
	file := func(p string, gid int) {
		t.Helper()
		if err := os.WriteFile(p, []byte("x\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		if gid >= 0 {
			if err := os.Lchown(p, -1, gid); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk(filepath.Join(root, "bob", "data"), 0o750, -1) // its data first: the home is closed after
	mk(filepath.Join(root, "bob"), 0o700, -1)         // kept by a removal
	mk(filepath.Join(root, "uitest", "www"), 0o750, gone)
	mk(filepath.Join(root, "uitest"), 0o750, gone) // an older panel's
	mk(filepath.Join(root, "alex", "data"), 0o750, -1)
	mk(filepath.Join(root, "alex"), 0o710, -1) // a live account's
	file(filepath.Join(root, "alex", "old.zip"), gone)
	file(filepath.Join(root, "alex", "data", "deep.txt"), gone) // three levels: not looked at
	mk(filepath.Join(root, ".restore"), 0o700, -1)
	mk(filepath.Join(root, "lost+found"), 0o700, -1)
	mk(filepath.Join(root, "Old.Site", "x"), 0o755, gone)
	mk(filepath.Join(root, "Old.Site"), 0o755, gone)
	file(filepath.Join(root, "notes.txt"), -1)
	if err := os.Symlink("/etc", filepath.Join(root, "etc")); err != nil {
		t.Fatal(err)
	}
	ids := keptIDs{
		rootUID: me, rootGID: myGroup,
		noUser:       func(uid int) bool { return false },
		noGroup:      func(gid int) bool { return gid == gone },
		hasUser:      func(string) bool { return true },
		userAccount:  func(int) string { return "" },
		groupAccount: func(int) string { return "" },
	}
	got, more, err := keptEntries(context.Background(), root, ids, 10)
	if err != nil || more != 0 {
		t.Fatalf("keptEntries: %v (%d more)", err, more)
	}
	var paths []string
	for _, e := range got {
		rel, _ := filepath.Rel(root, e.Path)
		if e.Home {
			rel += " home"
		}
		paths = append(paths, rel)
	}
	if want := []string{"Old.Site", "alex/old.zip", "bob home", "uitest home"}; !slices.Equal(paths, want) {
		t.Errorf("kept %v, want %v", paths, want)
	}
	for _, e := range got {
		switch e.Path {
		case filepath.Join(root, "bob"):
			if e.Mode != 0o700 || !e.IsDir || e.UID != me || e.NoUser || e.NoGroup {
				t.Errorf("bob: %+v", e)
			}
		case filepath.Join(root, "alex", "old.zip"):
			if e.IsDir || e.GID != gone || e.NoUser || !e.NoGroup {
				t.Errorf("old.zip: %+v", e)
			}
		}
	}
	// Past the limit: counted.
	if got, more, _ := keptEntries(context.Background(), root, ids, 1); len(got) != 1 || more != 3 {
		t.Errorf("limit 1: %d named, %d more", len(got), more)
	}
	// No web root: nothing kept.
	if got, _, err := keptEntries(context.Background(), filepath.Join(root, "none"), ids, 10); err != nil || len(got) != 0 {
		t.Errorf("no web root: %v %v", got, err)
	}
}

// A web root an administrator moved elsewhere is a symlink of root's in a
// directory of root's (/var/www -> /srv/www): it is looked through where it
// points, under the name it has; a symlink below it is still not followed.
func TestKeptEntriesThroughASymlinkedWebRoot(t *testing.T) {
	asRoot(t)
	gone := otherGroup(t)
	base := t.TempDir()
	real := filepath.Join(base, "srv", "www")
	if err := os.MkdirAll(filepath.Join(real, "bob"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "old.zip"), []byte("x\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Lchown(filepath.Join(real, "old.zip"), -1, gone); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "www")
	if err := os.Symlink(real, root); err != nil {
		t.Fatal(err)
	}
	ids := keptIDs{
		rootUID: os.Getuid(), rootGID: os.Getgid(),
		noUser:       func(int) bool { return false },
		noGroup:      func(gid int) bool { return gid == gone },
		hasUser:      func(string) bool { return true },
		userAccount:  func(int) string { return "" },
		groupAccount: func(int) string { return "" },
	}
	got, _, err := keptEntries(context.Background(), root, ids, 10)
	if err != nil {
		t.Fatalf("a symlinked web root: %v", err)
	}
	var paths []string
	for _, e := range got {
		paths = append(paths, e.Path)
	}
	if want := []string{filepath.Join(root, "bob"), filepath.Join(root, "old.zip")}; !slices.Equal(paths, want) {
		t.Errorf("kept %v, want %v", paths, want)
	}
}

// Up to 0.9.13 useradd gave a removed account's uid and gid to the next
// account made, and with them the home the removal kept: a directory named
// like a login nobody has, owned (or grouped) by another account, is a kept
// home too, and named with that account. An account's own home, by its
// owner or its group (SFTP: root:<login>), and a directory of a login that
// is there are not. The test's own uid and group stand for the accounts'.
func TestKeptHomesOfAnotherAccount(t *testing.T) {
	me, myGroup := os.Getuid(), os.Getgid()
	root := filepath.Join(t.TempDir(), "www")
	for _, d := range []string{"rvka", "rvkold", "sftpold", "taken"} {
		if err := os.MkdirAll(filepath.Join(root, d, "www"), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	ids := keptIDs{
		rootUID: -1, rootGID: -1, // nothing here is root's
		noUser:      func(int) bool { return false },
		noGroup:     func(int) bool { return false },
		hasUser:     func(login string) bool { return login == "rvka" || login == "taken" },
		userAccount: func(uid int) string { return map[bool]string{true: "rvka"}[uid == me] },
	}
	ids.groupAccount = func(gid int) string { return map[bool]string{true: "rvka"}[gid == myGroup] }
	got, _, err := keptEntries(context.Background(), root, ids, 10)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, e := range got {
		rel, _ := filepath.Rel(root, e.Path)
		if !e.Home || e.Account != "rvka" || e.NoUser || e.NoGroup {
			t.Errorf("%s: %+v", rel, e)
		}
		paths = append(paths, rel)
	}
	if want := []string{"rvkold", "sftpold"}; !slices.Equal(paths, want) {
		t.Errorf("kept %v, want %v", paths, want)
	}
	// By the group alone: the owner is root (an SFTP-only home, root:<login>).
	ids.rootUID = me
	got, _, _ = keptEntries(context.Background(), root, ids, 10)
	if len(got) != 2 || got[0].Account != "rvka" || got[1].Account != "rvka" {
		t.Errorf("by the group: %+v", got)
	}
	// An account's own: nothing.
	ids.userAccount = func(int) string { return "" }
	ids.groupAccount = func(int) string { return "" }
	if got, _, _ := keptEntries(context.Background(), root, ids, 10); len(got) != 0 {
		t.Errorf("no other account's: %+v", got)
	}
}
