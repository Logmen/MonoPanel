package agent

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// withAliasesFile points the agent's /etc/aliases at p for the test.
func withAliasesFile(t *testing.T, p string) {
	t.Helper()
	old := aliasesFile
	aliasesFile = p
	t.Cleanup(func() { aliasesFile = old })
}

// newaliasesPlan is the agent's plan for newaliases as the panel sends it,
// with a stand-in for the program that reports whether it ran and what
// /etc/aliases held then.
func newaliasesPlan(t *testing.T) (run func() (int, error), ran *[]string) {
	t.Helper()
	return newaliasesPlanOn(t, debian13)
}

// newaliasesPlanOn is newaliasesPlan on the system of an os-release.
func newaliasesPlanOn(t *testing.T, osRelease string) (run func() (int, error), ran *[]string) {
	t.Helper()
	s := policyServer(t, osRelease)
	call := tc(modeTool, "newaliases")
	plan, err := s.planTool(&call)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(plan.close)
	if plan.wrap == nil {
		t.Fatal("newaliases runs without making a missing /etc/aliases")
	}
	var seen []string
	program := func(args []string, _ io.Writer) (int, error) {
		if len(args) != 0 {
			t.Errorf("newaliases ran with %q", args)
		}
		b, err := os.ReadFile(aliasesFile)
		if err != nil {
			seen = append(seen, "missing: "+err.Error())
		} else {
			seen = append(seen, string(b))
		}
		return 0, nil
	}
	return func() (int, error) { return plan.wrap(context.Background(), program, io.Discard) }, &seen
}

// A missing /etc/aliases is made before newaliases runs: Debian's own
// minimum, 0644, nothing else in the directory.
func TestNewaliasesMakesMissingAliases(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "aliases")
	withAliasesFile(t, p)
	run, seen := newaliasesPlan(t)
	if code, err := run(); err != nil || code != 0 {
		t.Fatalf("newaliases: %d %v", code, err)
	}
	if len(*seen) != 1 || (*seen)[0] != aliasesMinimum {
		t.Fatalf("newaliases saw %q", *seen)
	}
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o644 {
		t.Fatalf("made %v %v", st, err)
	}
	if !strings.Contains(aliasesMinimum, "\npostmaster:    root\n") || !strings.HasPrefix(aliasesMinimum, "# See man 5 aliases for format\n") {
		t.Errorf("not Debian's minimum: %q", aliasesMinimum)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
}

// withRestorecon stands a program in for restorecon that writes what it was
// asked to relabel, one line per run, into the file it returns.
func withRestorecon(t *testing.T) (calls string) {
	t.Helper()
	dir := t.TempDir()
	calls = filepath.Join(dir, "calls")
	bin := filepath.Join(dir, "restorecon")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$*\" >> '"+calls+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := restoreconBin
	restoreconBin = bin
	t.Cleanup(func() { restoreconBin = old })
	return calls
}

// On SELinux the /etc/aliases the agent makes gets the policy's label
// (etc_aliases_t on EL, which newaliases and local(8) read; a file made in
// /etc has etc_t): restorecon on it, once it is there. A file that was
// there keeps its label — nothing relabels it —, and without SELinux
// nothing runs.
func TestNewaliasesRelabelsWhatItMakes(t *testing.T) {
	calls := withRestorecon(t)
	p := filepath.Join(t.TempDir(), "aliases")
	withAliasesFile(t, p)
	run, seen := newaliasesPlanOn(t, alma9)
	if _, err := run(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(calls)
	if string(b) != "-F "+p+"\n" {
		t.Errorf("restorecon over the made file: %q", b)
	}
	if len(*seen) != 1 || (*seen)[0] != aliasesMinimum {
		t.Errorf("newaliases saw %q", *seen)
	}

	// There now: no relabelling.
	if _, err := run(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(calls); string(b) != "-F "+p+"\n" {
		t.Errorf("restorecon over a file that was there: %q", b)
	}

	// No SELinux: nothing.
	q := filepath.Join(t.TempDir(), "aliases")
	withAliasesFile(t, q)
	run, _ = newaliasesPlanOn(t, debian13)
	if _, err := run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(q); err != nil {
		t.Fatalf("not made on Debian: %v", err)
	}
	if b, _ := os.ReadFile(calls); string(b) != "-F "+p+"\n" {
		t.Errorf("restorecon without SELinux: %q", b)
	}
}

// Whatever stands at the name stays as it is, and newaliases runs all the
// same: an administrator's file (on a directory the agent could not even
// write to), a symlink — dangling or not, never written through —, a
// directory.
func TestNewaliasesLeavesWhatIsThere(t *testing.T) {
	t.Run("file", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "aliases")
		mine := "root: alex\n"
		if err := os.WriteFile(p, []byte(mine), 0o600); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-time.Hour).Truncate(time.Second)
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
		// A read-only /etc: the agent does not write to the directory
		// where the file is there.
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o755) }) //nolint:errcheck // so that the test can remove it
		withAliasesFile(t, p)
		run, seen := newaliasesPlan(t)
		if _, err := run(); err != nil {
			t.Fatal(err)
		}
		st, _ := os.Stat(p)
		if b, _ := os.ReadFile(p); string(b) != mine || st.Mode().Perm() != 0o600 || !st.ModTime().Equal(old) {
			t.Errorf("an administrator's file changed: %q %v %v", b, st.Mode(), st.ModTime())
		}
		if len(*seen) != 1 || (*seen)[0] != mine {
			t.Errorf("newaliases saw %q", *seen)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "aliases")
		target := filepath.Join(dir, "elsewhere")
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		withAliasesFile(t, p)
		run, seen := newaliasesPlan(t)
		if _, err := run(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			t.Errorf("written through the symlink: %v", err)
		}
		if l, err := os.Readlink(p); err != nil || l != target {
			t.Errorf("the symlink changed: %q %v", l, err)
		}
		if len(*seen) != 1 {
			t.Errorf("newaliases ran %d times", len(*seen))
		}
	})
	t.Run("directory", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "aliases")
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
		withAliasesFile(t, p)
		run, seen := newaliasesPlan(t)
		if _, err := run(); err != nil {
			t.Fatal(err)
		}
		if st, err := os.Lstat(p); err != nil || !st.IsDir() {
			t.Errorf("the directory changed: %v %v", st, err)
		}
		if len(*seen) != 1 {
			t.Errorf("newaliases ran %d times", len(*seen))
		}
	})
}

// An entry that appears between the look and the link stays: the file is
// linked into place, never renamed over it.
func TestLinkNewFileNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "aliases")
	if err := os.WriteFile(p, []byte("root: alex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	made, err := linkNewFile(dir, "aliases", []byte(aliasesMinimum), 0o644)
	if err != nil || made {
		t.Fatalf("made %v, %v", made, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "root: alex\n" {
		t.Errorf("replaced: %q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
}

// Where /etc/aliases cannot be made, newaliases does not run: the answer
// says why, not newaliases' own failure on the missing file.
func TestNewaliasesWhereAliasesCannotBeMade(t *testing.T) {
	withAliasesFile(t, filepath.Join(t.TempDir(), "gone", "aliases"))
	run, seen := newaliasesPlan(t)
	_, err := run()
	var ae *Error
	if !errors.As(err, &ae) || ae.Status >= 400 && ae.Status < 500 || !strings.Contains(err.Error(), "is missing and could not be made") {
		t.Fatalf("answer: %v", err)
	}
	if len(*seen) != 0 {
		t.Errorf("newaliases ran: %q", *seen)
	}
}
