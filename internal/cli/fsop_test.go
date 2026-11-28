package cli

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"monopanel/internal/apitypes"
	"monopanel/internal/i18n"
)

// fsop run executes nothing but a PHP interpreter, and extract can drop a
// distribution's top-level folder.
func TestFsopRunAllowsOnlyPHPAndStripsComponents(t *testing.T) {
	home := "/var/www/alex"
	for bin, ok := range map[string]bool{
		"php": true, home + "/data/bin/php": true, "/usr/bin/php8.4": true, "/usr/bin/php84": true, "/opt/remi/php84/root/usr/bin/php": true,
		"/bin/sh": false, "/usr/bin/php-cgi": false, home + "/data/www/x/php": false, "/usr/bin/python3": false,
	} {
		if got := phpBinaryAllowed(home, bin); got != ok {
			t.Errorf("phpBinaryAllowed(%q) = %v, want %v", bin, got, ok)
		}
	}
	for _, c := range []struct {
		name string
		n    int
		want string
	}{
		{"wordpress/wp-config.php", 1, "wp-config.php"},
		{"wordpress/", 1, ""},
		{"opencart-4.1.0.4/upload/index.php", 2, "upload/index.php"[len("upload/"):]},
		{"opencart-4.1.0.4/upload/", 2, ""},
		{"index.php", 0, "index.php"},
		{"./bitrix/.settings.php", 1, "bitrix/.settings.php"},
	} {
		if got := stripComponents(c.name, c.n); got != c.want {
			t.Errorf("stripComponents(%q, %d) = %q, want %q", c.name, c.n, got, c.want)
		}
	}
}

// fsop tail gives the size of a regular file, when it was last written and
// its last bytes, says that a file is missing, and refuses what is no
// regular file — a FIFO among them, without waiting for a writer.
func TestFsopTail(t *testing.T) {
	dir := t.TempDir()
	read := func(p string, n int64) (fsopTailOut, error) {
		t.Helper()
		var b bytes.Buffer
		if err := fsopTail(p, n, &b); err != nil {
			return fsopTailOut{}, err
		}
		var out fsopTailOut
		if err := json.Unmarshal(b.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out, nil
	}
	log := filepath.Join(dir, "example.com.access.log")
	if err := os.WriteFile(log, []byte("one\ntwo\nthree\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	written := time.Date(2026, 11, 21, 4, 0, 12, 0, time.UTC)
	if err := os.Chtimes(log, written, written); err != nil {
		t.Fatal(err)
	}
	if got, err := read(log, 6); err != nil || got.Size != 14 || got.Content != "three\n" || got.Missing || got.ModTime != "2026-11-21T04:00:12Z" {
		t.Errorf("the tail: %+v %v", got, err)
	}
	if got, err := read(log, 100); err != nil || got.Content != "one\ntwo\nthree\n" {
		t.Errorf("more than there is: %+v %v", got, err)
	}
	if got, err := read(filepath.Join(dir, "gone.log"), 10); err != nil || !got.Missing {
		t.Errorf("a missing file: %+v %v", got, err)
	}
	fifo := filepath.Join(dir, "fifo.log")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := read(fifo, 10); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("a FIFO: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a FIFO holds the read")
	}
	if _, err := read(dir, 10); err == nil {
		t.Error("a directory was read")
	}
}

// chmod gives the raw unix mode, setuid, setgid and sticky included
// (os.Chmod took an os.FileMode and dropped them while reporting success),
// and the listing shows them, so the web UI's dialog keeps a setgid folder's
// bit when it saves.
func TestFsopChmodKeepsSpecialBits(t *testing.T) {
	dir := t.TempDir()
	zip, f := filepath.Join(dir, "zip"), filepath.Join(dir, "f.sh")
	if err := os.Mkdir(zip, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		p    string
		mode uint32
	}{{zip, 0o2770}, {zip, 0o1777}, {f, 0o4755}, {f, 0o644}} {
		if err := chmodPath(c.p, c.mode); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(c.p)
		if err != nil {
			t.Fatal(err)
		}
		if got := unixMode(info); got != c.mode {
			t.Errorf("chmod %o %s: the mode is %o", c.mode, filepath.Base(c.p), got)
		}
	}
	if err := chmodPath(filepath.Join(dir, "gone"), 0o644); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("chmod of a missing path: %v", err)
	}
}

// size of a missing path is an error like any other operation's on it, not
// 0; an empty directory is 0; what cannot be read below the path is skipped.
func TestFsopSizeOfAMissingPathFails(t *testing.T) {
	dir := t.TempDir()
	if _, err := treeSize(filepath.Join(dir, "does-not-exist")); err == nil || !os.IsNotExist(err) {
		t.Errorf("size of a missing path: %v", err)
	}
	if n, err := treeSize(dir); err != nil || n != 0 {
		t.Errorf("an empty directory: %d %v", n, err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	for p, body := range map[string]string{"a/one": "123456", "a/b/two": "1234"} {
		if err := os.WriteFile(filepath.Join(dir, p), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := treeSize(dir); err != nil || n != 10 {
		t.Errorf("a tree: %d %v", n, err)
	}
	if n, err := treeSize(filepath.Join(dir, "a", "one")); err != nil || n != 6 {
		t.Errorf("a file: %d %v", n, err)
	}
	if os.Getuid() != 0 {
		if err := os.Chmod(filepath.Join(dir, "a", "b"), 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(filepath.Join(dir, "a", "b"), 0o755) //nolint:errcheck // the temporary directory's cleanup
		if n, err := treeSize(dir); err != nil || n != 6 {
			t.Errorf("an unreadable directory below: %d %v", n, err)
		}
	}
}

// extract counts what it made and the links and special entries it left
// out, and an archive with an entry that would land outside the destination
// is refused before anything of it is written.
func TestFsopExtractReportsAndRefusesWhole(t *testing.T) {
	dir := t.TempDir()
	tgz := filepath.Join(dir, "sym.tar.gz")
	writeTarGz(t, tgz, []tarEntry{
		{name: "/abs.txt", body: "a"},
		{name: "lnk", link: "/etc", sym: true},
		{name: "hard", link: "/etc/hostname"},
		{name: "lnk/through-link.txt", body: "b"},
		{name: "suid.sh", body: "c", mode: 0o4755},
		{name: "sub/", dir: true},
		{name: "fifo", fifo: true},
	})
	res, err := extractArchive(tgz, filepath.Join(dir, "x3"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 3 || res.Dirs != 1 || res.SkippedLinks != 2 || res.SkippedOther != 1 {
		t.Errorf("result %+v, want 3 files, 1 directory, 2 links and 1 special entry", res)
	}
	if st, err := os.Lstat(filepath.Join(dir, "x3", "lnk")); err != nil || !st.IsDir() {
		t.Errorf("lnk: %v %v, want a plain directory", st, err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "x3", "suid.sh")); st.Mode()&os.ModeSetuid != 0 {
		t.Errorf("setuid survived: %v", st.Mode())
	}

	// ok/inside.txt first, then ../../escape.txt: nothing is written.
	for _, arc := range []string{filepath.Join(dir, "slip.zip"), filepath.Join(dir, "slip.tar")} {
		entries := []tarEntry{{name: "ok/inside.txt", body: "in"}, {name: "../../escape.txt", body: "out"}}
		if strings.HasSuffix(arc, ".zip") {
			writeZip(t, arc, entries)
		} else {
			writeTar(t, arc, entries)
		}
		dest := filepath.Join(dir, "x1"+filepath.Ext(arc))
		if _, err := extractArchive(arc, dest, 0); err == nil || !strings.Contains(err.Error(), "escapes destination") {
			t.Errorf("%s: %v, want a refusal", filepath.Base(arc), err)
		}
		if _, err := os.Lstat(dest); !os.IsNotExist(err) {
			t.Errorf("%s: the refused archive left %s behind", filepath.Base(arc), dest)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "escape.txt")); err == nil {
		t.Error("an entry escaped")
	}

	// An archive of links alone extracts nothing and says so.
	only := filepath.Join(dir, "onlylinks.tar")
	writeTar(t, only, []tarEntry{{name: "l1", link: "/etc/passwd", sym: true}})
	if res, err := extractArchive(only, filepath.Join(dir, "x0"), 0); err != nil || res.Files != 0 || res.SkippedLinks != 1 {
		t.Errorf("links only: %+v %v", res, err)
	}

	// A zip whose second file is broken (its checksum does not match) is
	// refused whole as well: the first pass reads the data too.
	broken := filepath.Join(dir, "broken.zip")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range []string{"a.txt", "b.txt"} {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(strings.Repeat(n[:1], 64))); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := bytes.Replace(buf.Bytes(), []byte(strings.Repeat("b", 64)), []byte(strings.Repeat("b", 63)+"x"), 1)
	if err := os.WriteFile(broken, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "xb")
	if _, err := extractArchive(broken, dest, 0); err == nil || !strings.Contains(err.Error(), "b.txt") {
		t.Errorf("a broken zip: %v, want a refusal naming b.txt", err)
	}
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		t.Error("the broken zip left files behind")
	}
}

// The pax global header git archive starts every tarball with is metadata,
// not an entry: it is not reported as a special entry skipped.
func TestFsopExtractTakesAGlobalHeaderAsMetadata(t *testing.T) {
	dir := t.TempDir()
	arc := filepath.Join(dir, "release.tar")
	f, err := os.Create(arc)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": "0123456789abcdef"}}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "app/index.php", Mode: 0o644, Size: 5}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("<?php")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	res, err := extractArchive(arc, filepath.Join(dir, "x"), 0)
	if err != nil || res.Files != 1 || res.SkippedOther != 0 || res.SkippedLinks != 0 {
		t.Errorf("a git-archive tarball: %+v %v, want 1 file and nothing skipped", res, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "x", "pax_global_header")); !os.IsNotExist(err) {
		t.Error("the global header was written as a file")
	}
}

// extractSummary is labelled and says what was skipped, even when nothing
// was extracted (the CLI printed a bare count, and nothing at all for 0).
func TestExtractSummary(t *testing.T) {
	was := i18n.RU()
	t.Cleanup(func() { i18n.Set(map[bool]string{true: "ru", false: "en"}[was]) })
	i18n.Set("en")
	if got, want := extractSummary(&apitypes.FileExtract{Files: 3, Dirs: 1, SkippedLinks: 2}), "files extracted: 3, directories: 1; links skipped: 2 (symbolic and hard links of an archive are never created)"; got != want {
		t.Errorf("summary %q, want %q", got, want)
	}
	if got := extractSummary(&apitypes.FileExtract{SkippedLinks: 1}); !strings.HasPrefix(got, "files extracted: 0,") {
		t.Errorf("nothing extracted: %q", got)
	}
	i18n.Set("ru")
	if got := extractSummary(&apitypes.FileExtract{Files: 3, SkippedOther: 1}); !strings.Contains(got, "распаковано файлов: 3") || !strings.Contains(got, "особых записей: 1") {
		t.Errorf("summary in Russian %q", got)
	}
}
