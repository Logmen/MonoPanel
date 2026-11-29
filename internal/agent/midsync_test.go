package agent

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"monopanel/internal/systemd"
)

// suryMidSync is apt-get update while packages.sury.org's CDN synced
// (2026-11-29, Ubuntu 22.04): the Release file new, the index of another
// size.
const suryMidSync = "Get:5 https://packages.sury.org/php jammy/main amd64 Packages [233 kB]\n" +
	"Err:5 https://packages.sury.org/php jammy/main amd64 Packages\n" +
	"  File has unexpected size (232868 != 232864). Mirror sync in progress? [IP: 2a04:4e42::820 443]\n" +
	"Reading package lists...\n" +
	"E: Failed to fetch https://packages.sury.org/php/dists/jammy/main/binary-amd64/Packages.xz  File has unexpected size (232868 != 232864). Mirror sync in progress? [IP: 2a04:4e42::820 443]\n" +
	"   Hashes of expected file:\n" +
	"    - Filesize:232864 [weak]\n" +
	"   Release file created at: Sun, 29 Nov 2026 00:08:46 +0000\n" +
	"E: Some index files failed to download. They have been ignored, or old ones used instead.\n"

// updated is apt-get update that went through.
const updated = "Hit:1 https://packages.sury.org/php jammy InRelease\nReading package lists...\n"

// errExit100 is how apt-get's run in its unit failed.
var errExit100 = errors.New("exit status 100 (monopanel-pkg-0123456789abcdef.service)")

// withMidSyncPauses shortens the pauses before the runs again.
func withMidSyncPauses(t *testing.T, pauses ...time.Duration) {
	t.Helper()
	old := midSyncPauses
	midSyncPauses = pauses
	t.Cleanup(func() { midSyncPauses = old })
}

// playRuns has the package manager's runs print and end as outs and errs
// say, one after the other, and counts them.
func playRuns(t *testing.T, outs []string, errs []error) *int {
	t.Helper()
	old := runPackageManager
	t.Cleanup(func() { runPackageManager = old })
	runs := 0
	runPackageManager = func(*Server, context.Context, string, []string, ...string) (string, error) {
		i := min(runs, len(outs)-1)
		runs++
		return outs[i], errs[i]
	}
	return &runs
}

// A repository caught in the middle of a sync of its mirror fails the index
// update for a few minutes: the agent runs it again after a pause, each
// time logged with the repository's name, and the update that goes through
// in the end is the request's answer — logged as well, so that the
// administrator sees why it took longer. The other index update's lock met
// in between is waited for as before. An update that went through at once
// logs nothing of it.
func TestIndexUpdateRunsAgainAfterAMirrorSync(t *testing.T) {
	withMidSyncPauses(t, time.Millisecond, 2*time.Millisecond, 3*time.Millisecond)
	oldPoll := pkgWaitPoll
	pkgWaitPoll = time.Millisecond
	t.Cleanup(func() { pkgWaitPoll = oldPoll })
	deb := withTrees(t, policyServer(t, debian13))
	var logs bytes.Buffer
	deb.log = slog.New(slog.NewTextHandler(&logs, nil))
	runs := playRuns(t, []string{suryMidSync, listsLocked, suryMidSync, updated}, []error{errExit100, errExit100, errExit100, nil})
	resp, err := deb.pkg(context.Background(), &PkgRequest{Action: "update-index"})
	if err != nil || *runs != 4 || resp.Output != updated {
		t.Fatalf("an index update behind a mirror's sync: %d runs, %v %+v", *runs, err, resp)
	}
	log := logs.String()
	if n := strings.Count(log, "as on a mirror in the middle of a sync"); n != 2 || !strings.Contains(log, "repositories=[https://packages.sury.org/php]") {
		t.Errorf("the runs again logged %d times, want 2:\n%s", n, log)
	}
	if !strings.Contains(log, "went through at a later try") || !strings.Contains(log, "holds the lock of the index") {
		t.Errorf("the end of the wait, or the lock's, not logged:\n%s", log)
	}

	logs.Reset()
	runs = playRuns(t, []string{updated}, []error{nil})
	if _, err := deb.pkg(context.Background(), &PkgRequest{Action: "update-index"}); err != nil || *runs != 1 || strings.Contains(logs.String(), "mirror") {
		t.Fatalf("an index update that went through: %d runs, %v\n%s", *runs, err, logs.String())
	}
}

// A failure of another kind is not run again: a key apt lacks, a repository
// that is gone, sources that conflict last — the update fails at once, with
// apt's words, as before. Nor is an apt-get install whose package file did
// not match: apt's installs fetch no index.
func TestIndexUpdateFailureThatLastsRunsOnce(t *testing.T) {
	withMidSyncPauses(t, time.Hour)
	deb := withTrees(t, policyServer(t, debian13))
	var logs bytes.Buffer
	deb.log = slog.New(slog.NewTextHandler(&logs, nil))
	for _, out := range []string{
		suryMidSync + "E: The repository 'https://repo.example.com/apt stable InRelease' is not signed.\n",
		"E: The repository 'https://ppa.launchpadcontent.net/x/y/ubuntu jammy Release' does not have a Release file.\n",
		"E: Failed to fetch https://packages.sury.org/php/dists/jammy/main/binary-amd64/Packages  404  Not Found [IP: 2a04:4e42::820 443]\n",
	} {
		runs := playRuns(t, []string{out}, []error{errExit100})
		start := time.Now()
		_, err := deb.pkg(context.Background(), &PkgRequest{Action: "update-index"})
		var ae *Error
		if !errors.As(err, &ae) || *runs != 1 || ae.Output != out || strings.Contains(ae.Message, "middle of a sync") || time.Since(start) > 10*time.Second {
			t.Fatalf("an index update that failed for good: %d runs, %v", *runs, err)
		}
	}
	runs := playRuns(t, []string{"E: Failed to fetch https://packages.sury.org/php/pool/main/p/php8.3/php8.3-fpm_8.3.14-1_amd64.deb  Hash Sum mismatch\nE: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?\n"}, []error{errExit100})
	stubInstalled(t, map[string]string{})
	if _, err := deb.pkg(context.Background(), &PkgRequest{Action: "install", Packages: []string{"nginx"}}); err == nil || *runs != 1 {
		t.Fatalf("an install whose package file did not match: %d runs, %v", *runs, err)
	}
	if strings.Contains(logs.String(), "mirror") {
		t.Errorf("a failure that lasts logged as a mirror's sync:\n%s", logs.String())
	}
}

// The runs again have an end: a mirror mid-sync at every try fails the
// update with apt's words, and the error says which repository it was and
// over how many tries, for mp job show. dnf's install fetches what expired
// of the metadata first, and a repository mid-sync there is run again as
// well; one whose repomd.xml does not come — no network, a repository that
// is gone — is not.
func TestMirrorSyncTriesHaveAnEnd(t *testing.T) {
	withMidSyncPauses(t, time.Millisecond, time.Millisecond, time.Millisecond)
	deb := withTrees(t, policyServer(t, debian13))
	runs := playRuns(t, []string{suryMidSync}, []error{errExit100})
	_, err := deb.pkg(context.Background(), &PkgRequest{Action: "update-index"})
	var ae *Error
	if !errors.As(err, &ae) || *runs != 4 || ae.Output != suryMidSync {
		t.Fatalf("a mirror mid-sync at every try: %d runs, %v", *runs, err)
	}
	for _, want := range []string{"apt update-index failed: exit status 100", "the index files of https://packages.sury.org/php did not match their Release file or repomd.xml", "(a mirror in the middle of a sync, or a proxy serving stale files)", "at 4 tries over", "try again later"} {
		if !strings.Contains(ae.Message, want) {
			t.Errorf("the error %q does not say %q", ae.Message, want)
		}
	}

	const primary = "Error: Failed to download metadata for repo 'nginx-stable': Yum repo downloading error: Downloading error(s): repodata/0efd-primary.xml.gz - Cannot download, all mirrors were already tried without success\n"
	el := withTrees(t, policyServer(t, alma9))
	stubInstalled(t, map[string]string{})
	runs = playRuns(t, []string{primary, "Installed:\n  nginx-1.28.0-1.el9.ngx.x86_64\n"}, []error{errExit100, nil})
	if _, err := el.pkg(context.Background(), &PkgRequest{Action: "install", Packages: []string{"nginx"}}); err != nil || *runs != 2 {
		t.Fatalf("dnf's install behind nginx.org's sync: %d runs, %v", *runs, err)
	}
	runs = playRuns(t, []string{"Error: Failed to download metadata for repo 'nginx-stable': Cannot download repomd.xml: Cannot download repodata/repomd.xml: All mirrors were tried\n"}, []error{errExit100})
	if _, err := el.pkg(context.Background(), &PkgRequest{Action: "update-index"}); err == nil || *runs != 1 {
		t.Fatalf("dnf without its repository's repomd.xml: %d runs, %v", *runs, err)
	}
}

// The end of the request stops the pauses — nobody waits for the run then
// — and so does the run's own limit: no run after it, the error the last
// run's, saying why there was no other.
func TestMirrorSyncWaitStopsWithTheRequest(t *testing.T) {
	withMidSyncPauses(t, time.Hour, time.Hour, time.Hour)
	deb := withTrees(t, policyServer(t, debian13))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	old := runPackageManager
	t.Cleanup(func() { runPackageManager = old })
	runs := 0
	runPackageManager = func(*Server, context.Context, string, []string, ...string) (string, error) {
		runs++
		go func() { time.Sleep(10 * time.Millisecond); cancel() }()
		return suryMidSync, errExit100
	}
	start := time.Now()
	_, err := deb.pkg(ctx, &PkgRequest{Action: "update-index"})
	var ae *Error
	if !errors.As(err, &ae) || runs != 1 || !strings.Contains(ae.Message, "the request ended before the next try") || time.Since(start) > 10*time.Second {
		t.Fatalf("a request that ended in the pause: %d runs, %v", runs, err)
	}

	rctx, rcancel := context.WithCancel(context.Background())
	rcancel()
	runs = 0
	again := func() (string, error) { runs++; return updated, nil }
	out, err := deb.retryMidSync(context.Background(), rctx, deb.profile.Packages(), "update-index", pkgUnit(testRun), again, suryMidSync, errExit100)
	if runs != 0 || out != suryMidSync || !errors.Is(err, errExit100) || !strings.Contains(err.Error(), "time limit") {
		t.Fatalf("a run past its limit: %d runs, %v", runs, err)
	}
}

// The runs again go the first run's way: in the request's own unit, started
// again once systemd reset the failed one, with the package manager's
// environment.
func TestMirrorSyncRunsInTheSameUnit(t *testing.T) {
	withMidSyncPauses(t, time.Millisecond, time.Millisecond, time.Millisecond)
	deb := withTrees(t, policyServer(t, debian13))
	f := withUnits(t, deb)
	runs := 0
	f.play = func(o systemd.Oneshot) (string, string, systemd.Exit) {
		if len(f.reset) < runs {
			t.Errorf("run %d of %s started before systemd reset the failed one", runs+1, o.Unit)
		}
		runs++
		if runs < 3 {
			return suryMidSync, "failed", systemd.Exit{Code: 1, Status: 100, Result: "exit-code"}
		}
		return updated, "done", systemd.Exit{Code: 1, Result: "success"}
	}
	resp, err := deb.pkg(context.Background(), &PkgRequest{Action: "update-index", Run: testRun})
	if err != nil || resp.Output != updated || len(f.started) != 3 || len(f.reset) != 2 {
		t.Fatalf("runs %d, reset %v: %v %+v", len(f.started), f.reset, err, resp)
	}
	pm := deb.profile.Packages()
	for i, o := range f.started {
		if o.Unit != pkgUnit(testRun) || strings.Join(o.Env, " ") != strings.Join(pm.Env(), " ") {
			t.Errorf("run %d in %s with %v", i+1, o.Unit, o.Env)
		}
	}
}

// fakeDnf puts a dnf of the test's in front of PATH: run n prints outs[n]
// and exits with codes[n], the last ones from then on; runs counts them.
func fakeDnf(t *testing.T, outs []string, codes []int) (runs func() int) {
	t.Helper()
	dir := t.TempDir()
	for i := range outs {
		n := strconv.Itoa(i + 1)
		if err := os.WriteFile(filepath.Join(dir, "out."+n), []byte(outs[i]), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "code."+n), []byte(strconv.Itoa(codes[i])), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	script := "#!/bin/sh\nd=" + dir + "\nn=$(($(cat $d/runs 2>/dev/null || echo 0) + 1)); echo $n >$d/runs\n" +
		"i=$n; [ $i -le " + strconv.Itoa(len(outs)) + " ] || i=" + strconv.Itoa(len(outs)) + "\ncat $d/out.$i; exit $(cat $d/code.$i)\n"
	if err := os.WriteFile(filepath.Join(dir, "dnf"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return func() int {
		b, _ := os.ReadFile(filepath.Join(dir, "runs"))
		n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		return n
	}
}

// dnf's look at what the repositories offer fetches what expired of the
// metadata first — Remi's, added a moment before at the first PHP install,
// has none —: a repository it caught in the middle of a sync is asked again
// after a pause, and one mid-sync at every try fails the look with dnf's
// words and the repository's name, rather than the packages passing for
// ones no repository carries ("PHP 8.3 is not available on this OS"). A
// name no repository has is no failure, whatever dnf's exit status.
func TestDnfAvailableAsksAgainAfterAMirrorSync(t *testing.T) {
	withMidSyncPauses(t, time.Millisecond, time.Millisecond, time.Millisecond)
	const remi = "Error: Failed to download metadata for repo 'remi-safe': Yum repo downloading error: Downloading error(s): repodata/f4e4-primary.xml.gz - Cannot download, all mirrors were already tried without success\n"
	el := policyServer(t, alma9)
	runs := fakeDnf(t, []string{remi, "php83-php-fpm 8.3.37-1.el9.remi\n"}, []int{1, 0})
	resp, err := el.pkg(context.Background(), &PkgRequest{Action: "available", Packages: []string{"php83-php-fpm"}})
	if err != nil || runs() != 2 || resp.Available["php83-php-fpm"] != "8.3.37-1.el9.remi" {
		t.Fatalf("dnf behind Remi's sync: %d runs, %v %+v", runs(), err, resp)
	}

	runs = fakeDnf(t, []string{remi}, []int{1})
	_, err = el.pkg(context.Background(), &PkgRequest{Action: "available", Packages: []string{"php83-php-fpm"}})
	var ae *Error
	if !errors.As(err, &ae) || runs() != 4 || !strings.Contains(ae.Message, "the index files of remi-safe did not match") || !strings.Contains(ae.Output, "remi-safe") {
		t.Fatalf("Remi mid-sync at every try: %d runs, %v", runs(), err)
	}

	runs = fakeDnf(t, []string{"No match for argument: php99-php-fpm\n"}, []int{1})
	resp, err = el.pkg(context.Background(), &PkgRequest{Action: "available", Packages: []string{"php99-php-fpm"}})
	if err != nil || runs() != 1 || len(resp.Available) != 0 {
		t.Fatalf("a branch no repository carries: %d runs, %v %+v", runs(), err, resp)
	}
}

// dnf install with CodeReady Builder (planDnf: the mail's install on EL 9)
// fetches what expired of the metadata first, as /v1/pkg's install does: a
// repository caught in the middle of a sync there is run again in the same
// unit, and the install that goes through is the tool's answer. One mid-sync
// at every try ends with dnf's exit status and its words, and the note that
// names the repository and the tries.
func TestPkgToolRunsAgainAfterAMirrorSync(t *testing.T) {
	withMidSyncPauses(t, time.Millisecond, time.Millisecond, time.Millisecond)
	const epel = "Error: Failed to download metadata for repo 'epel': Yum repo downloading error: Downloading error(s): repodata/1a2b-primary.xml.zck - Cannot download, all mirrors were already tried without success\n"
	const installed = "Installed:\n  opendkim-2.11.0-0.35.el9.x86_64\n"
	s := withTrees(t, policyServer(t, alma9))
	f := withUnits(t, s)
	argv := []string{"dnf", "-y", "install", "--enablerepo=crb", "opendkim"}
	runs, fails := 0, 1
	f.play = func(systemd.Oneshot) (string, string, systemd.Exit) {
		runs++
		if runs <= fails {
			return epel, "failed", systemd.Exit{Code: 1, Status: 1, Result: "exit-code"}
		}
		return installed, "done", systemd.Exit{Code: 1, Result: "success"}
	}
	var out bytes.Buffer
	code, err := s.runPkgTool(context.Background(), testRun, argv, &out)
	if err != nil || code != 0 || runs != 2 || out.String() != installed {
		t.Fatalf("dnf behind EPEL's sync: %d runs, exit %d, %v\n%s", runs, code, err, out.String())
	}
	for i, o := range f.started {
		if o.Unit != pkgUnit(testRun) || len(o.Argv) != len(argv) || strings.Join(o.Argv[1:], " ") != strings.Join(argv[1:], " ") {
			t.Errorf("run %d: %s %v", i+1, o.Unit, o.Argv)
		}
	}

	runs, fails = 0, 99
	out.Reset()
	code, err = s.runPkgTool(context.Background(), testRun, argv, &out)
	if err != nil || code != 1 || runs != 4 || !strings.HasPrefix(out.String(), epel) ||
		!strings.Contains(out.String(), "[the index files of epel did not match their Release file or repomd.xml at 4 tries over") {
		t.Fatalf("EPEL mid-sync at every try: %d runs, exit %d, %v\n%s", runs, code, err, out.String())
	}

	runs, fails = 0, 99
	out.Reset()
	f.play = func(systemd.Oneshot) (string, string, systemd.Exit) {
		runs++
		return "Error: Unable to find a match: opendkim\n", "failed", systemd.Exit{Code: 1, Status: 1, Result: "exit-code"}
	}
	if code, err = s.runPkgTool(context.Background(), testRun, argv, &out); err != nil || code != 1 || runs != 1 || strings.Contains(out.String(), "index files") {
		t.Fatalf("a failure that lasts: %d runs, exit %d, %v\n%s", runs, code, err, out.String())
	}
}
