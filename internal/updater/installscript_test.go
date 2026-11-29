package updater

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"monopanel/internal/osprofile"
)

// scriptFunctions are the named shell functions of packaging/install.sh, as
// it defines them: from "name() {" to the "}" that ends it.
func scriptFunctions(t *testing.T, names ...string) string {
	t.Helper()
	b, err := os.ReadFile("../../packaging/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(b)
	var defs []string
	for _, name := range names {
		start := strings.Index(script, "\n"+name+"() {\n")
		if start < 0 {
			t.Fatalf("packaging/install.sh defines no %s", name)
		}
		end := strings.Index(script[start:], "\n}\n")
		if end < 0 {
			t.Fatalf("packaging/install.sh: %s has no end", name)
		}
		defs = append(defs, script[start+1:start+end+2])
	}
	return strings.Join(defs, "\n")
}

// The bootstrap's index update and dnf install run again after a pause
// while a repository's mirror is caught in the middle of a sync — apt's
// index file of another size or hashes than the Release file says, dnf's
// file of repodata/ that repomd.xml names and the mirror does not serve —,
// as the agent runs the panel's own; a failure of any other kind (a key, a
// repository that is gone, no network) ends the install at once, with the
// package manager's exit status, and so does a mirror still mid-sync after
// the last pause.
func TestInstallScriptWaitsOutAMirrorSync(t *testing.T) {
	funcs := scriptFunctions(t, "mid_sync_retry", "apt_mid_sync", "dnf_mid_sync")
	const (
		aptSync = "E: Failed to fetch https://packages.sury.org/php/dists/jammy/main/binary-amd64/Packages.xz  File has unexpected size (232868 != 232864). Mirror sync in progress? [IP: 2a04:4e42::820 443]\n" +
			"   Hashes of expected file:\n    - Filesize:232864 [weak]\n" +
			"E: Some index files failed to download. They have been ignored, or old ones used instead.\n"
		aptHash   = "E: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/jammy-updates/main/binary-amd64/by-hash/SHA256/4b6d  Hash Sum mismatch\n"
		aptKey    = "E: The repository 'https://repo.example.com/apt stable InRelease' is not signed.\n"
		apt404    = "E: Failed to fetch https://packages.sury.org/php/dists/jammy/main/binary-amd64/Packages  404  Not Found [IP: 2a04:4e42::820 443]\n"
		dnfSync   = "Error: Failed to download metadata for repo 'baseos': Yum repo downloading error: Downloading error(s): repodata/0efd-primary.xml.gz - Cannot download, all mirrors were already tried without success\n"
		dnfRepomd = "Error: Failed to download metadata for repo 'baseos': Cannot download repomd.xml: Cannot download repodata/repomd.xml: All mirrors were tried\n"
		ok        = "Reading package lists...\n"
	)
	const dnfInterrupted = "Error: Failed to download metadata for repo 'baseos': Yum repo downloading error: Downloading error(s): repodata/0efd-primary.xml.gz - Interrupted by signal\n"
	for _, c := range []struct {
		name  string
		check string
		outs  []string
		codes []int
		// code is the script's exit status, runs the package manager's,
		// slept its pauses
		code  int
		runs  int
		slept string
	}{
		{"apt: a mirror mid-sync, twice", "apt_mid_sync", []string{aptSync, aptHash, ok}, []int{100, 100, 0}, 0, 3, "20 60 "},
		{"apt: mid-sync at every try", "apt_mid_sync", []string{aptSync}, []int{100}, 100, 4, "20 60 120 "},
		{"apt: a key lacking", "apt_mid_sync", []string{aptKey}, []int{100}, 100, 1, ""},
		{"apt: mid-sync and a key lacking", "apt_mid_sync", []string{aptSync + aptKey}, []int{100}, 100, 1, ""},
		{"apt: an index's 404", "apt_mid_sync", []string{apt404}, []int{100}, 100, 1, ""},
		{"apt: warnings only", "apt_mid_sync", []string{"W: Failed to fetch https://x.example.com/dists/y/InRelease  Temporary failure resolving 'x.example.com'\n"}, []int{100}, 100, 1, ""},
		{"apt: at once", "apt_mid_sync", []string{ok}, []int{0}, 0, 1, ""},
		{"dnf: a primary not there yet", "dnf_mid_sync", []string{dnfSync, "Installed:\n"}, []int{1, 0}, 0, 2, "20 "},
		{"dnf: repomd.xml", "dnf_mid_sync", []string{dnfRepomd}, []int{1}, 1, 1, ""},
		{"dnf: mid-sync and no match", "dnf_mid_sync", []string{dnfSync + "Error: Unable to find a match: x\n"}, []int{1}, 1, 1, ""},
		{"dnf: a file that failed otherwise", "dnf_mid_sync", []string{dnfInterrupted}, []int{1}, 1, 1, ""},
	} {
		dir := t.TempDir()
		for i, out := range c.outs {
			if err := os.WriteFile(filepath.Join(dir, "out."+strconv.Itoa(i+1)), []byte(out), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "code."+strconv.Itoa(i+1)), []byte(strconv.Itoa(c.codes[i])), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		// The package manager: the next of the outputs and exit statuses,
		// the last one from then on.
		pm := filepath.Join(dir, "pm")
		last := strconv.Itoa(len(c.outs))
		if err := os.WriteFile(pm, []byte(`#!/bin/sh
d=$(dirname "$0"); n=$(($(cat "$d/runs" 2>/dev/null || echo 0) + 1)); echo "$n" >"$d/runs"
i=$n; [ "$i" -le `+last+` ] || i=`+last+`
cat "$d/out.$i"; exit "$(cat "$d/code.$i")"
`), 0o755); err != nil {
			t.Fatal(err)
		}
		tmp := filepath.Join(dir, "tmp")
		if err := os.Mkdir(tmp, 0o700); err != nil {
			t.Fatal(err)
		}
		script := "set -eu\ntmp=" + tmp + "\nsleep() { printf '%s ' \"$1\" >>\"$tmp/slept\"; }\n" + funcs + "\nmid_sync_retry " + c.check + " " + pm + "\n"
		cmd := exec.Command("sh", "-c", script)
		out, err := cmd.CombinedOutput()
		code := 0
		if ee, isExit := err.(*exec.ExitError); isExit {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		runs, _ := os.ReadFile(filepath.Join(dir, "runs"))
		slept, _ := os.ReadFile(filepath.Join(tmp, "slept"))
		if code != c.code || strings.TrimSpace(string(runs)) != strconv.Itoa(c.runs) || string(slept) != c.slept {
			t.Errorf("%s: exit %d, %s runs, pauses %q; want %d, %d, %q\n%s", c.name, code, strings.TrimSpace(string(runs)), slept, c.code, c.runs, c.slept, out)
		}
		if !strings.Contains(string(out), c.outs[min(c.runs, len(c.outs))-1]) {
			t.Errorf("%s: the package manager's words are not shown:\n%s", c.name, out)
		}
	}
}

// install.sh reads a package manager's output as the agent does: for every
// output, apt_mid_sync and dnf_mid_sync call it a mirror's sync exactly when
// osprofile's IndexMidSync names repositories of it, so that the install
// and the panel it installs wait out the same failures and no other.
func TestInstallScriptReadsMidSyncAsTheAgent(t *testing.T) {
	funcs := scriptFunctions(t, "apt_mid_sync", "dnf_mid_sync")
	apt, err := osprofile.FromRelease(osprofile.Release{ID: "debian", VersionID: "13"})
	if err != nil {
		t.Fatal(err)
	}
	dnf, err := osprofile.FromRelease(osprofile.Release{ID: "rocky", IDLike: []string{"rhel", "centos", "fedora"}, VersionID: "9.6"})
	if err != nil {
		t.Fatal(err)
	}
	const (
		fetch  = "E: Failed to fetch https://packages.sury.org/php/dists/trixie/main/binary-amd64/Packages.xz  "
		repo   = "Error: Failed to download metadata for repo 'remi-safe': "
		files  = repo + "Yum repo downloading error: Downloading error(s): "
		cannot = " - Cannot download, all mirrors were already tried without success"
	)
	for _, c := range []struct {
		check string
		pm    osprofile.PackageManager
		out   string
	}{
		{"apt_mid_sync", apt.Packages(), fetch + "File has unexpected size (232868 != 232864). Mirror sync in progress? [IP: 2a04:4e42::820 443]\nE: Some index files failed to download. They have been ignored, or old ones used instead.\n"},
		{"apt_mid_sync", apt.Packages(), fetch + "Hash Sum mismatch\n   Hashes of expected file:\n"},
		{"apt_mid_sync", apt.Packages(), "E: Failed to fetch store:/var/lib/apt/lists/partial/deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages.xz  Hash Sum mismatch\n"},
		{"apt_mid_sync", apt.Packages(), fetch + "404  Not Found [IP: 2a04:4e42::820 443]\n"},
		{"apt_mid_sync", apt.Packages(), fetch + "Hash Sum mismatch\nE: The repository 'https://repo.example.com/apt stable InRelease' is not signed.\n"},
		{"apt_mid_sync", apt.Packages(), "E: Failed to fetch https://packages.sury.org/php/dists/trixie/InRelease\n"},
		{"apt_mid_sync", apt.Packages(), "E: Some index files failed to download. They have been ignored, or old ones used instead.\n"},
		{"apt_mid_sync", apt.Packages(), "W: Failed to fetch https://x.example.com/dists/y/InRelease  Hash Sum mismatch\n"},
		{"apt_mid_sync", apt.Packages(), "Reading package lists...\n"},
		{"dnf_mid_sync", dnf.Packages(), files + "repodata/f4e4-primary.xml.gz" + cannot + "\n"},
		{"dnf_mid_sync", dnf.Packages(), files + "repodata/f4e4-primary.xml.gz" + cannot + "; repodata/9a1b-filelists.xml.gz" + cannot + ";\n"},
		{"dnf_mid_sync", dnf.Packages(), "  " + files + "repodata/f4e4-primary.xml.gz" + cannot + "  \n"},
		{"dnf_mid_sync", dnf.Packages(), files + "repodata/repomd.xml.asc" + cannot + "\n"},
		{"dnf_mid_sync", dnf.Packages(), files + "repodata/repomd.xml" + cannot + "\n"},
		{"dnf_mid_sync", dnf.Packages(), files + "repodata/f4e4-primary.xml.gz - Interrupted by signal\n"},
		{"dnf_mid_sync", dnf.Packages(), files + "repodata/f4e4-primary.xml.gz" + cannot + "; repodata/9a1b-filelists.xml.gz - Interrupted by signal\n"},
		{"dnf_mid_sync", dnf.Packages(), files + "Packages/f4e4.rpm" + cannot + "\n"},
		{"dnf_mid_sync", dnf.Packages(), files + "\n"},
		{"dnf_mid_sync", dnf.Packages(), "Error: Failed to download metadata for repo '': Yum repo downloading error: Downloading error(s): repodata/f4e4-primary.xml.gz" + cannot + "\n"},
		{"dnf_mid_sync", dnf.Packages(), repo + "Cannot download repomd.xml: Cannot download repodata/repomd.xml: All mirrors were tried\n"},
		{"dnf_mid_sync", dnf.Packages(), files + "repodata/f4e4-primary.xml.gz" + cannot + "\nError: Unable to find a match: x\n"},
		{"dnf_mid_sync", dnf.Packages(), "Last metadata expiration check: 0:00:01 ago\n"},
	} {
		dir := t.TempDir()
		file := filepath.Join(dir, "out")
		if err := os.WriteFile(file, []byte(c.out), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", "set -eu\ntmp="+dir+"\n"+funcs+"\n"+c.check+" "+file+"\n")
		out, err := cmd.CombinedOutput()
		if _, isExit := err.(*exec.ExitError); err != nil && !isExit {
			t.Fatal(err)
		}
		if script, agent := err == nil, c.pm.IndexMidSync(c.out) != nil; script != agent || len(out) != 0 {
			t.Errorf("%s says mid-sync %v, the agent %v, of:\n%s%s", c.check, script, agent, c.out, out)
		}
	}
}
