package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
	"monopanel/internal/systemd"
)

// pkgChanges are the runs of the package manager that change packages from
// call from on, as upgradeTrace has them.
func pkgChanges(f *siteFixture, from int) []string {
	return slices.DeleteFunc(upgradeTrace(f, from), func(l string) bool {
		return !strings.HasPrefix(l, "pkg install ") && !strings.HasPrefix(l, "pkg upgrade ") && !strings.HasPrefix(l, "pkg remove ")
	})
}

// On Debian and Ubuntu the upgrade's run keeps running the php-fpm of the
// branches whose packages it changes — and of those alone —, and the
// panel's reload after it is what brings each onto them: an extension's
// upgrade alone is loaded by that reload now, which the packages' restart
// on the conf.d trigger did before. A branch the run does not touch is left
// as it is.
func TestStackUpgradeKeepsTheChangedBranchesRunning(t *testing.T) {
	f := newSiteFixture(t)
	f.installedPHP("8.3")
	f.agent.PackageVersions = map[string]string{"php8.3-fpm": "8.3.29-1", "php8.3-redis": "6.3.0-1", "php8.4-fpm": "8.4.27-1"}
	f.agent.SetUpgrades(map[string]osprofile.Candidate{"php8.3-redis": {Version: "6.3.0-2", Origin: "packages.sury.org"}})
	from := len(f.agent.Calls())
	job := f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{"component": "php"})
	if job.Status != store.JobDone {
		t.Fatalf("php: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	want := []string{"pkg update-index", "check /usr/sbin/php-fpm8.3", "pkg upgrade php8.3-redis keep-fpm 8.3", "check /usr/sbin/php-fpm8.3 reload php8.3-fpm.service"}
	if got := withoutCandidates(upgradeTrace(f, from)); !slices.Equal(got, want) {
		t.Fatalf("an extension's upgrade:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	full, _ := f.db.GetJob(f.ctx, job.ID)
	if line := "php8.3-fpm.service: php-fpm -t passed with the new PHP 8.3; reloaded: its master executes php-fpm anew once the requests that run have finished"; !strings.Contains(full.Log, line) {
		t.Errorf("the job's log lacks %q:\n%s", line, full.Log)
	}
	if kept := keptBranches(f); len(kept) > 0 {
		t.Errorf("left to settle after a run that answered: %v", kept)
	}

	// Both branches, and php-common with the newest.
	f.agent.SetUpgrades(map[string]osprofile.Candidate{"php8.3-fpm": {Version: "8.3.30-1"}, "php8.4-fpm": {Version: "8.4.28-1"}, "php-common": {Version: "2:97"}})
	from = len(f.agent.Calls())
	if job := f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{}); job.Status != store.JobDone {
		t.Fatalf("all: %s %s", job.Status, job.Error)
	}
	if got, want := pkgChanges(f, from), []string{"pkg upgrade php8.3-fpm php8.4-fpm php-common keep-fpm 8.3 8.4"}; !slices.Equal(got, want) {
		t.Fatalf("both branches: %q, want %q", got, want)
	}
}

// isUpgrade tells the agent's call that runs an upgrade.
func isUpgrade(p string, body []byte) bool {
	var req agent.PkgRequest
	return p == "/v1/pkg" && json.Unmarshal(body, &req) == nil && req.Action == "upgrade"
}

// A run that fails after it configured packages of a branch it kept running
// — apt goes on to the end of what it can, a trigger fails last — leaves
// that php-fpm on what it ran before: the panel brings it onto them as
// after a run that succeeded (php-fpm -t, the reload), or an extension's
// new version would wait for some unrelated restart, with nothing to say
// so. A branch whose packages did not change runs on as it was; when the
// query of the versions fails, every branch the run kept is reloaded, which
// lets the requests finish. When the agent did not answer — it went away in
// the middle of the call — the run may still go on, and nothing is
// reloaded under it.
func TestStackUpgradeBringsTheKeptBranchesOntoWhatAFailedRunChanged(t *testing.T) {
	const failed = "E: Sub-process /usr/bin/dpkg returned an error code (1)"
	for _, c := range []struct {
		name string
		// run is what the run did before it failed
		run                 func(f *siteFixture)
		queryFails          bool
		reloaded            []string
		says, saysNot, logs []string
		// gone: the answer is lost, and the branches stay to settle
		gone bool
	}{
		{name: "an extension configured, then php-fpm failed",
			run: func(f *siteFixture) {
				f.agent.SetPackageVersion("php8.3-redis", "6.3.0-2")
				// unpacked, not configured: dpkg-query does not call it
				// installed
				f.agent.SetPackageVersion("php8.4-fpm", "8.4.28-1")
				f.agent.NotInstalled = map[string]bool{"php8.4-fpm": true}
			},
			reloaded: []string{"8.3"},
			says:     []string{failed, "the php-fpm of PHP 8.4 was kept running through the run and runs on as it was", "the run changed packages of PHP 8.3 before it failed, and the panel brought the php-fpm it kept running onto them"},
			saysNot:  []string{"the panel restarted no service"},
			logs:     []string{"php: the run failed after it changed packages of PHP 8.3", "php8.3-fpm.service: php-fpm -t passed with the new PHP 8.3; reloaded"}},
		{name: "nothing configured",
			says:    []string{"the panel restarted no service", "the php-fpm of PHP 8.3, 8.4 was kept running through the run and runs on as it was"},
			saysNot: []string{"the run changed packages"}},
		{name: "the versions not known",
			queryFails: true,
			reloaded:   []string{"8.3", "8.4"},
			says:       []string{"the run changed packages of PHP 8.3, 8.4 before it failed"}},
		{name: "the agent gone in the middle",
			run: func(f *siteFixture) {
				f.agent.SetPackageVersion("php8.3-redis", "6.3.0-2")
				panic(http.ErrAbortHandler)
			},
			gone:    true,
			says:    []string{"the agent went away", "the panel restarted no service", "the php-fpm of PHP 8.3, 8.4 was kept running through the run, which may go on still: the panel reloads it once the run is over"},
			saysNot: []string{"the run changed packages", "runs on as it was"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSiteFixture(t)
			f.installedPHP("8.3")
			f.agent.PackageVersions = map[string]string{"php8.3-fpm": "8.3.29-1", "php8.3-redis": "6.3.0-1", "php8.4-fpm": "8.4.27-1"}
			f.agent.SetUpgrades(map[string]osprofile.Candidate{"php8.3-redis": {Version: "6.3.0-2"}, "php8.4-fpm": {Version: "8.4.28-1"}})
			f.agent.UpgradeFails = map[string]string{"php8.4-fpm": failed}
			f.agent.SetBefore(func(p string, body []byte) {
				if !isUpgrade(p, body) {
					return
				}
				if c.queryFails {
					f.agent.PkgFails = map[string]string{"query": "dpkg-query: error: parsing file '/var/lib/dpkg/status'"}
				}
				if c.run != nil {
					c.run(f)
				}
			})
			t.Cleanup(func() { f.agent.SetBefore(nil) })
			from := len(f.agent.Calls())
			job := f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{"component": "php"})
			if job.Status != store.JobFailed {
				t.Fatalf("%s %s", job.Status, job.Error)
			}
			trace := upgradeTrace(f, from)
			var after []string
			for i, l := range trace {
				if strings.HasPrefix(l, "pkg upgrade ") {
					after = trace[i+1:]
				}
			}
			var want []string
			for _, v := range c.reloaded {
				want = append(want, "check /usr/sbin/php-fpm"+v+" reload php"+v+"-fpm.service")
			}
			if !slices.Equal(after, want) {
				t.Errorf("after the run:\n%s\nwant:\n%s", strings.Join(after, "\n"), strings.Join(want, "\n"))
			}
			for _, w := range c.says {
				if !strings.Contains(job.Error, w) {
					t.Errorf("the job's error lacks %q:\n%s", w, job.Error)
				}
			}
			for _, w := range c.saysNot {
				if strings.Contains(job.Error, w) {
					t.Errorf("the job's error says %q:\n%s", w, job.Error)
				}
			}
			full, _ := f.db.GetJob(f.ctx, job.ID)
			for _, w := range c.logs {
				if !strings.Contains(full.Log, w) {
					t.Errorf("the job's log lacks %q:\n%s", w, full.Log)
				}
			}
			// Only a run whose end the panel did not see leaves its
			// branches to settle later.
			if kept := keptBranches(f); c.gone != slices.Equal(kept, []string{"8.3", "8.4"}) || !c.gone && len(kept) > 0 {
				t.Errorf("left to settle: %v", kept)
			}
		})
	}
}

// keptBranches are the branches left to settle (settingFPMKept), sorted.
func keptBranches(f *siteFixture) []string {
	f.t.Helper()
	kept, err := f.s.fpmKept(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return keptVersions(kept)
}

// lostUpgrade has the stack upgrade of PHP lose the answer of its run —
// the agent restarted in the middle — after the run upgraded php8.3-redis
// and php8.4-fpm, as the detached run goes on to do: it answers the run's
// name, which the panel recorded with the branches before the call. The
// hourly settle comes while the request waits in the agent for its turn —
// no unit of the run yet —, and leaves the branches alone and recorded:
// the run is still the job's.
func lostUpgrade(t *testing.T, f *siteFixture) string {
	t.Helper()
	f.installedPHP("8.3")
	f.agent.PackageVersions = map[string]string{"php8.3-fpm": "8.3.29-1", "php8.3-redis": "6.3.0-1", "php8.4-fpm": "8.4.27-1"}
	f.agent.SetUpgrades(map[string]osprofile.Candidate{"php8.3-redis": {Version: "6.3.0-2"}, "php8.4-fpm": {Version: "8.4.28-1"}})
	var run string
	f.agent.SetBefore(func(p string, body []byte) {
		var req agent.PkgRequest
		if p != "/v1/pkg" || json.Unmarshal(body, &req) != nil || req.Action != "upgrade" {
			return
		}
		run = req.Run
		kept, _ := f.s.fpmKept(f.ctx)
		if !slices.Equal(kept[req.Run], []string{"8.3", "8.4"}) {
			t.Errorf("not recorded before the run %s: %v", req.Run, kept)
		}
		from := len(f.agent.Calls())
		f.s.settleKeptFPM(f.ctx)
		if got := fpmReloads(f, from); len(got) > 0 {
			t.Errorf("reloaded while the run waits for its turn: %v", got)
		}
		if kept, _ := f.s.fpmKept(f.ctx); !slices.Equal(kept[req.Run], []string{"8.3", "8.4"}) {
			t.Errorf("cleared while the run waits for its turn: %v", kept)
		}
		f.agent.SetPackageVersion("php8.3-redis", "6.3.0-2")
		f.agent.SetPackageVersion("php8.4-fpm", "8.4.28-1")
		f.agent.SetUpgrades(nil)
		panic(http.ErrAbortHandler)
	})
	job := f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{"component": "php"})
	f.agent.SetBefore(nil)
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "the agent went away") {
		t.Fatalf("%s %s", job.Status, job.Error)
	}
	if run == "" {
		t.Fatal("no run")
	}
	return run
}

// fpmReloads are the reloads of php-fpm (php-fpm -t, then the reload) the
// trace from call from on has, as "8.3".
func fpmReloads(f *siteFixture, from int) []string {
	var out []string
	for _, l := range upgradeTrace(f, from) {
		var v string
		if _, err := fmt.Sscanf(l, "check /usr/sbin/php-fpm%s", &v); err == nil && strings.HasSuffix(l, " reload php"+v+"-fpm.service") {
			out = append(out, v)
		}
	}
	return out
}

// An upgrade whose answer is lost leaves its run going detached, with the
// panel's policy-rc.d holding the branches' php-fpm, and the new modules
// on disk that nothing loads: a second upgrade finds nothing to do, and
// the binary in place says nothing either. The branches stay recorded,
// and are reloaded — php-fpm -t, then the reload, as after a run that
// answered — once the run is over: not while its unit still goes on. A
// branch whose php-fpm does not run starts on the new modules as it is;
// one whose check fails stays for the next try.
func TestKeptBranchesAreReloadedOnceTheLostRunIsOver(t *testing.T) {
	f := newSiteFixture(t)
	run := lostUpgrade(t, f)
	if kept := keptBranches(f); !slices.Equal(kept, []string{"8.3", "8.4"}) {
		t.Fatalf("left to settle after the lost answer: %v", kept)
	}

	unit := agent.PkgRunUnit(run)
	f.agent.SetActiveState(unit, "activating")
	from := len(f.agent.Calls())
	f.s.settleKeptFPM(f.ctx)
	if got := fpmReloads(f, from); len(got) > 0 {
		t.Errorf("reloaded under a run that still goes on: %v", got)
	}
	if kept := keptBranches(f); !slices.Equal(kept, []string{"8.3", "8.4"}) {
		t.Errorf("left to settle while the run goes on: %v", kept)
	}

	// A status that does not answer decides nothing either.
	f.agent.SetActiveState(unit, "")
	f.agent.ServiceFails[unit+" status"] = "Failed to connect to bus"
	from = len(f.agent.Calls())
	f.s.settleKeptFPM(f.ctx)
	delete(f.agent.ServiceFails, unit+" status")
	if got := fpmReloads(f, from); len(got) > 0 {
		t.Errorf("reloaded with the run's status unknown: %v", got)
	}
	if kept := keptBranches(f); !slices.Equal(kept, []string{"8.3", "8.4"}) {
		t.Errorf("left to settle with the run's status unknown: %v", kept)
	}

	f.agent.CheckFails = map[string]string{"/usr/sbin/php-fpm8.4": "ERROR: failed to open configuration file"}
	from = len(f.agent.Calls())
	f.s.settleKeptFPM(f.ctx)
	// 8.4's set fails at its check, which reloads nothing.
	if got := fpmReloads(f, from); !slices.Equal(got, []string{"8.3", "8.4"}) {
		t.Errorf("reloaded once the run was over: %v", got)
	}
	if kept := keptBranches(f); !slices.Equal(kept, []string{"8.4"}) {
		t.Errorf("left to settle: %v, want the branch whose check failed", kept)
	}

	f.agent.CheckFails = nil
	f.agent.SetActiveState("php8.4-fpm.service", "inactive")
	from = len(f.agent.Calls())
	f.s.settleKeptFPM(f.ctx)
	if got := upgradeTrace(f, from); len(got) > 0 {
		t.Errorf("a php-fpm that does not run was acted on: %v", got)
	}
	if kept := keptBranches(f); len(kept) > 0 {
		t.Errorf("left to settle: %v", kept)
	}
}

// The record keeps each run with its own branches: the end of one run
// clears none of another's, earlier or later, whose own end may still be
// to come; an empty record is no setting.
func TestFPMKeptRecordKeepsEveryRun(t *testing.T) {
	f := newSiteFixture(t)
	first, second := agent.NewPkgRun(), agent.NewPkgRun()
	f.s.fpmKeptBegin(f.ctx, first, []string{"8.4", "8.3"})()
	f.s.fpmKeptBegin(f.ctx, second, []string{"8.4"})()
	f.s.fpmKeptDone(f.ctx, second, "8.4")
	if kept, _ := f.s.fpmKept(f.ctx); len(kept) != 1 || !slices.Equal(kept[first], []string{"8.3", "8.4"}) {
		t.Fatalf("after the later run's end: %v", kept)
	}
	f.s.fpmKeptBegin(f.ctx, second, []string{"8.4"})()
	f.s.fpmKeptDone(f.ctx, first, "8.3", "8.4")
	if kept, _ := f.s.fpmKept(f.ctx); len(kept) != 1 || !slices.Equal(kept[second], []string{"8.4"}) {
		t.Fatalf("after the earlier run's end: %v", kept)
	}
	f.s.fpmKeptDone(f.ctx, second, "8.4")
	if _, err := f.db.GetSetting(f.ctx, settingFPMKept); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an empty record stays: %v", err)
	}
}

// A later run that keeps a branch an earlier one, whose answer was lost,
// still goes on with: the agent runs it after that one, and the settle
// reloads nothing while either goes on — not while the later request waits
// in the agent for its turn with no unit yet, nor after it answered and
// was settled, while the earlier run still goes on —, then every branch
// once both are over.
func TestKeptBranchesWaitForEveryRun(t *testing.T) {
	f := newSiteFixture(t)
	first := lostUpgrade(t, f)
	unit := agent.PkgRunUnit(first)
	f.agent.SetActiveState(unit, "active")
	f.agent.DirEntries["/etc/php/8.4/mods-available"] = []string{"opcache.ini"}
	f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini"}
	var later string
	f.agent.SetBefore(func(p string, body []byte) {
		var req agent.PkgRequest
		if p != "/v1/pkg" || json.Unmarshal(body, &req) != nil || req.Action != "install" {
			return
		}
		later = req.Run
		from := len(f.agent.Calls())
		f.s.settleKeptFPM(f.ctx)
		if got := fpmReloads(f, from); len(got) > 0 {
			t.Errorf("reloaded while the earlier run goes on and the later one waits for it: %v", got)
		}
		if kept, _ := f.s.fpmKept(f.ctx); !slices.Equal(kept[first], []string{"8.3", "8.4"}) || !slices.Equal(kept[req.Run], []string{"8.4"}) {
			t.Errorf("the record while both runs go on: %v", kept)
		}
	})
	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "memcache", "enabled": true}, http.StatusOK, nil)
	f.agent.SetBefore(nil)
	if later == "" || later == first {
		t.Fatalf("the extension's run: %q", later)
	}
	if kept, _ := f.s.fpmKept(f.ctx); len(kept) != 1 || !slices.Equal(kept[first], []string{"8.3", "8.4"}) {
		t.Fatalf("after the later run was settled: %v", kept)
	}

	// A later run this process no longer holds and whose unit is gone —
	// its request cancelled in the agent before its turn, the API
	// restarted — is no reason to reload either.
	f.s.fpmKeptBegin(f.ctx, agent.NewPkgRun(), []string{"8.4"})()
	from := len(f.agent.Calls())
	f.s.settleKeptFPM(f.ctx)
	if got := fpmReloads(f, from); len(got) > 0 {
		t.Errorf("reloaded while the earlier run goes on: %v", got)
	}
	if kept := keptBranches(f); !slices.Equal(kept, []string{"8.3", "8.4"}) {
		t.Errorf("left to settle while the earlier run goes on: %v", kept)
	}

	f.agent.SetActiveState(unit, "")
	from = len(f.agent.Calls())
	f.s.settleKeptFPM(f.ctx)
	if got := fpmReloads(f, from); !slices.Equal(got, []string{"8.3", "8.4"}) {
		t.Errorf("reloaded once every run was over: %v", got)
	}
	if _, err := f.db.GetSetting(f.ctx, settingFPMKept); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("left to settle: %v", err)
	}

	// Nor while a run that keeps another branch goes on: the agent runs
	// them one after another, and the record cannot tell which of them
	// replaces what.
	other, mine := agent.NewPkgRun(), agent.NewPkgRun()
	f.s.fpmKeptBegin(f.ctx, other, []string{"8.3"})()
	f.s.fpmKeptBegin(f.ctx, mine, []string{"8.4"})()
	f.agent.SetActiveState(agent.PkgRunUnit(other), "activating")
	from = len(f.agent.Calls())
	f.s.settleKeptFPM(f.ctx)
	if got := fpmReloads(f, from); len(got) > 0 {
		t.Errorf("reloaded while a run of another branch goes on: %v", got)
	}
	if kept := keptBranches(f); !slices.Equal(kept, []string{"8.3", "8.4"}) {
		t.Errorf("left to settle while a run of another branch goes on: %v", kept)
	}
}

// What a lost answer left to settle is settled where nothing waits for the
// panel: at its next start — the API itself restarted in the middle of the
// run, say —, within the hour after it (retryMoves), and by the next
// upgrade of PHP, which finds nothing more to upgrade.
func TestKeptBranchesAreSettledLater(t *testing.T) {
	for _, c := range []struct {
		name   string
		settle func(f *siteFixture)
	}{
		{"the next start", func(f *siteFixture) { f.s.startupRefresh(f.ctx) }},
		{"within the hour", func(f *siteFixture) { f.s.refreshed.Store(true); f.s.retryMoves(f.ctx) }},
		{"the next upgrade", func(f *siteFixture) {
			from := len(f.agent.Calls())
			job := f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{"component": "php"})
			if job.Status != store.JobDone {
				t.Fatalf("the next upgrade: %s %s", job.Status, job.Error)
			}
			if got := pkgChanges(f, from); len(got) > 0 {
				t.Errorf("the next upgrade ran %v", got)
			}
			if got := fpmReloads(f, from); !slices.Equal(got, []string{"8.3", "8.4"}) {
				t.Errorf("the next upgrade reloaded %v", got)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSiteFixture(t)
			lostUpgrade(t, f)
			// An account's own php-fpm on one of them, down since.
			for _, k := range []string{settingApache, settingApacheInstances, settingApacheBackends} {
				if err := f.db.SetSetting(f.ctx, k, map[bool]string{true: "installed", false: "yes"}[k == settingApache]); err != nil {
					t.Fatal(err)
				}
			}
			own := alexFPM("8.4")
			if _, err := f.s.agent.ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: own.FPMConf, Content: "[global]\nprocess_control_timeout = 0\n"}, {Path: ownPool("8.4", "a.example.com"), Content: "[a.example.com]\n"}}}); err != nil {
				t.Fatal(err)
			}
			f.agent.SetInstance(own.FPMService, false, true)
			c.settle(f)
			if active, _ := f.agent.InstanceState(own.FPMService); !active {
				t.Errorf("%s stays down", own.FPMService)
			}
			if kept := keptBranches(f); len(kept) > 0 {
				t.Errorf("left to settle: %v", kept)
			}
		})
	}
}

// Switching on an extension that is not installed installs its package
// with the branch's php-fpm kept running, and the reload after loads it.
func TestPHPExtensionInstallKeepsTheBranchRunning(t *testing.T) {
	f := newSiteFixture(t)
	f.agent.DirEntries["/etc/php/8.4/mods-available"] = []string{"opcache.ini"}
	f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini"}
	from := len(f.agent.Calls())
	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "memcache", "enabled": true}, http.StatusOK, nil)
	if got, want := pkgChanges(f, from), []string{"pkg install php8.4-memcache keep-fpm 8.4"}; !slices.Equal(got, want) {
		t.Fatalf("the extension's install: %q, want %q", got, want)
	}
	if act := f.agent.UnitAction("php8.4-fpm.service"); act != "reload-or-restart" {
		t.Fatalf("php-fpm after the install: %q", act)
	}
	if kept := keptBranches(f); len(kept) > 0 {
		t.Errorf("left to settle after the reload: %v", kept)
	}
}

// On EL the run kept nothing running — Remi's trigger restarts php-fpm —,
// and a run that failed is left as it was: nothing reloaded after it.
func TestStackUpgradeELLeavesAFailedRun(t *testing.T) {
	withOSRelease(t, "ID=almalinux\nVERSION_ID=9.6\nID_LIKE=\"rhel centos fedora\"\n")
	f := newSiteFixture(t)
	f.agent.SetUpgrades(map[string]osprofile.Candidate{"php84-php-fpm": {Version: "8.4.28-1.el9.remi", Origin: "remi-safe"}, "php84-php-pecl-redis6": {Version: "6.3.0-2.el9.remi", Origin: "remi-safe"}})
	f.agent.UpgradeFails = map[string]string{"php84-php-fpm": "Error: Transaction test error"}
	f.agent.SetBefore(func(p string, body []byte) {
		if isUpgrade(p, body) {
			// a scriptlet failed after rpm put both in
			f.agent.SetPackageVersion("php84-php-fpm", "8.4.28-1.el9.remi")
			f.agent.SetPackageVersion("php84-php-pecl-redis6", "6.3.0-2.el9.remi")
		}
	})
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	from := len(f.agent.Calls())
	job := f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{"component": "php"})
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "the panel restarted no service") || strings.Contains(job.Error, "kept running") {
		t.Fatalf("%s %s", job.Status, job.Error)
	}
	trace := upgradeTrace(f, from)
	if last := trace[len(trace)-1]; !strings.HasPrefix(last, "pkg upgrade ") || strings.Contains(last, "keep-fpm") {
		t.Errorf("after the run:\n%s", strings.Join(trace, "\n"))
	}
	if _, err := f.db.GetSetting(f.ctx, settingFPMKept); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a run that kept nothing recorded branches to settle: %v", err)
	}
}

// The extension's package goes on to its end when the client stops waiting
// — apt may wait minutes for the lock of an unattended upgrade —, and so
// do the switch and the reload after it: its scripts did not restart
// php-fpm, so nothing else would load it.
func TestPHPExtensionInstallGoesOnWithoutTheClient(t *testing.T) {
	f := newSiteFixture(t)
	f.agent.DirEntries["/etc/php/8.4/mods-available"] = []string{"opcache.ini"}
	f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini"}
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	f.agent.SetBefore(func(p string, body []byte) {
		var req agent.PkgRequest
		if p == "/v1/pkg" && json.Unmarshal(body, &req) == nil && req.Action == "install" {
			cancel()
			// for the API to see the client gone before the run's answer
			time.Sleep(300 * time.Millisecond)
		}
	})
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	raw, _ := json.Marshal(map[string]any{"name": "memcache", "enabled": true})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.ts.URL+"/api/v1/php/versions/8.4/extensions", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(f.cookie)
	if res, err := http.DefaultClient.Do(req); err == nil {
		res.Body.Close()
		t.Fatalf("the client was not cancelled: %s", res.Status)
	}
	deadline := time.Now().Add(10 * time.Second)
	for f.agent.UnitAction("php8.4-fpm.service") != "reload-or-restart" {
		if time.Now().After(deadline) {
			t.Fatalf("php-fpm was not reloaded after the install; tools: %+v", f.agent.Tools())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if tools := f.agent.Tools(); len(tools) == 0 || tools[len(tools)-1].Name != "phpenmod" {
		t.Errorf("not switched on: %+v", tools)
	}
}

// A run that fails after the extension's package went in — on another
// package it brought, in a trigger — leaves it enabled by the package and
// loaded by nothing on Debian and Ubuntu: the branch is reloaded all the
// same, and the error says so. One whose package did not go in reloads
// nothing; nor does EL, whose package's trigger restarts php-fpm itself.
func TestPHPExtensionInstallThatFailedReloadsWhatWentIn(t *testing.T) {
	const failed = "E: Sub-process /usr/bin/dpkg returned an error code (1)"
	for _, c := range []struct {
		name          string
		el, in, gone  bool
		reloaded      bool
		says, saysNot string
	}{
		{name: "the package in", in: true, reloaded: true, says: "php8.4-memcache is installed all the same: php8.4-fpm.service was reloaded, which loads it"},
		{name: "the package not in", saysNot: "installed all the same"},
		// the run may still go on: nothing is reloaded under it, and the
		// branch is left to settle once it is over
		{name: "the agent gone in the middle", in: true, gone: true, says: "PHP 8.4's php-fpm, which it keeps running, is reloaded once it is over", saysNot: "installed all the same"},
		{name: "EL", el: true, in: true, saysNot: "installed all the same"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.el {
				withOSRelease(t, "ID=rocky\nVERSION_ID=10.1\nID_LIKE=\"rhel centos fedora\"\n")
			}
			f := newSiteFixture(t)
			l := osprofile.PHP(f.s.profile, "8.4")
			pkg := "php8.4-memcache"
			if c.el {
				f.agent.DirEntries[l.IniDirs[0]] = []string{"10-opcache.ini"}
				f.agent.ReadFile[l.IniDirs[0]+"/10-opcache.ini"] = "zend_extension=opcache\n"
				pkg = ""
			} else {
				f.agent.DirEntries["/etc/php/8.4/mods-available"] = []string{"opcache.ini"}
				f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini"}
			}
			var mods apitypes.PHPExtensions
			f.call(http.MethodGet, "/php/versions/8.4/extensions", nil, http.StatusOK, &mods)
			for _, m := range mods.Extensions {
				if m.Name == "memcache" {
					pkg = m.Package
				}
			}
			if pkg == "" {
				t.Fatalf("no memcache to install: %+v", mods.Extensions)
			}
			f.agent.InstallFails = map[string]string{pkg: failed}
			if c.gone {
				f.agent.InstallFails = nil
				f.agent.SetBefore(func(p string, body []byte) {
					var req agent.PkgRequest
					if p == "/v1/pkg" && json.Unmarshal(body, &req) == nil && req.Action == "install" {
						// The hourly settle while the request waits in
						// the agent, no unit of its run yet: the run is
						// still the request's.
						from := len(f.agent.Calls())
						f.s.settleKeptFPM(f.ctx)
						if got := fpmReloads(f, from); len(got) > 0 {
							t.Errorf("reloaded while the run waits for its turn: %v", got)
						}
						if kept, _ := f.s.fpmKept(f.ctx); !slices.Equal(kept[req.Run], []string{"8.4"}) {
							t.Errorf("the record while the run waits for its turn: %v", kept)
						}
						panic(http.ErrAbortHandler)
					}
				})
				t.Cleanup(func() { f.agent.SetBefore(nil) })
			}
			if !c.in {
				f.agent.NotInstalled = map[string]bool{pkg: true}
			}
			var out struct{ Detail string }
			f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "memcache", "enabled": true}, http.StatusBadGateway, &out)
			if got := f.agent.UnitAction(l.FPMService) != ""; got != c.reloaded {
				t.Errorf("reloaded: %v, want %v (%q)", got, c.reloaded, f.agent.UnitAction(l.FPMService))
			}
			if !c.gone && !strings.Contains(out.Detail, failed) || c.says != "" && !strings.Contains(out.Detail, c.says) || c.saysNot != "" && strings.Contains(out.Detail, c.saysNot) {
				t.Errorf("the error: %s", out.Detail)
			}
			if c.gone && !strings.Contains(out.Detail, "the agent went away") {
				t.Errorf("the error: %s", out.Detail)
			}
			if kept := keptBranches(f); c.gone != slices.Equal(kept, []string{"8.4"}) || !c.gone && len(kept) > 0 {
				t.Errorf("left to settle: %v", kept)
			}
			if !c.gone {
				return
			}
			f.agent.SetBefore(nil)
			from := len(f.agent.Calls())
			f.s.settleKeptFPM(f.ctx)
			if got := fpmReloads(f, from); !slices.Equal(got, []string{"8.4"}) {
				t.Errorf("reloaded once the run was over: %v", got)
			}
			if kept := keptBranches(f); len(kept) > 0 {
				t.Errorf("left to settle after the reload: %v", kept)
			}
		})
	}
}

// A branch's install starts its php-fpm as its packages do: the core run
// keeps nothing. The optional extensions' runs after it — in one, and one
// by one when that one fails — keep the php-fpm they started running, and
// the install's reload loads them. The branch's removal keeps nothing
// either: its php-fpm goes with its package.
func TestPHPInstallKeepsTheBranchRunningForTheExtras(t *testing.T) {
	stubSury(t, true)
	f := newSiteFixture(t)
	configureChecks(t, f)
	// One extra no repository carries by its name goes in a run of its
	// own (another package may provide it), keeping php-fpm as well.
	l := osprofile.PHP(f.s.profile, "8.3")
	provided := l.ExtraPackages[len(l.ExtraPackages)-1]
	f.agent.MissingPackages = map[string]bool{provided: true}
	from := len(f.agent.Calls())
	installPHP(t, f, "8.3")
	runs := pkgChanges(f, from)
	if len(runs) != 3 || runs[0] != "pkg install "+strings.Join(l.CorePackages, " ") || runs[2] != "pkg install "+provided+" keep-fpm 8.3" {
		t.Fatalf("the core packages, the extras, the one provided: %q", runs)
	}
	for _, r := range runs[1:] {
		if !strings.HasSuffix(r, " keep-fpm 8.3") || !strings.HasPrefix(r, "pkg install ") {
			t.Errorf("an extras' run: %q", r)
		}
	}
	if req := applies(t, f); len(req) == 0 || !slices.Contains(req[len(req)-1].Reload, l.FPMService) {
		t.Fatalf("no reload after the extras: %+v", req)
	}

	// One by one after the one run failed: of the extras the repositories
	// carry, and of those they do not.
	l = osprofile.PHP(f.s.profile, "8.2")
	others := l.ExtraPackages[len(l.ExtraPackages)-2:]
	f.agent.MissingPackages = map[string]bool{others[0]: true, others[1]: true}
	f.agent.InstallFails = map[string]string{"php8.2-imagick": "E: Unable to locate package php8.2-imagick", others[0]: "E: Unable to locate package " + others[0]}
	from = len(f.agent.Calls())
	installPHP(t, f, "8.2")
	runs = pkgChanges(f, from)
	each := map[string]bool{}
	for _, r := range runs[1:] {
		if !strings.HasSuffix(r, " keep-fpm 8.2") {
			t.Errorf("an extras' run: %q", r)
		}
		if fs := strings.Fields(r); len(fs) == 5 { // pkg install <package> keep-fpm 8.2
			each[fs[2]] = true
		}
	}
	if !each["php8.2-imagick"] || !each[others[0]] || !each[others[1]] || len(each) < 4 {
		t.Fatalf("the extras were not installed one by one: %q", runs)
	}

	from = len(f.agent.Calls())
	if job := f.stackJob(t, http.MethodDelete, "/php/versions/8.2", nil); job.Status != store.JobDone {
		t.Fatalf("remove: %s %s", job.Status, job.Error)
	}
	for _, r := range pkgChanges(f, from) {
		if strings.Contains(r, "keep-fpm") {
			t.Errorf("the removal keeps php-fpm: %q", r)
		}
	}
}

// The failure of the panel's own step names it: a reload that took the
// service down is a reload (nginx's, php-fpm's), and php-fpm's restart after
// a reload that left it down follows a failed reload; one whose check
// failed then is down since that reload, not since its package's restart.
func TestStackUpgradeSaysWhichStepTookItDown(t *testing.T) {
	const unit = "php8.4-fpm.service"
	f := newSiteFixture(t)
	f.agent.PackageVersions = map[string]string{"nginx": "1.30.5-1~trixie", "php8.4-fpm": "8.4.27-1"}
	f.agent.SetUpgrades(map[string]osprofile.Candidate{"nginx": {Version: "1.30.7-1~trixie"}, "php8.4-fpm": {Version: "8.4.28-1"}})
	f.agent.SetBinaryReplaced(unit)
	f.agent.SetRestartFails("nginx.service", "Job for nginx.service failed because the control process exited with error code.")
	f.agent.SetBefore(func(p string, body []byte) {
		var req agent.ApplyConfigSetRequest
		if p != "/v1/config/apply" || json.Unmarshal(body, &req) != nil {
			return
		}
		if slices.Contains(req.Reload, unit) {
			f.agent.SetActiveState(unit, "failed")
		}
		if slices.Contains(req.Restart, unit) {
			f.agent.SetRestartFails(unit, "Job for "+unit+" failed because the control process exited with error code.")
		}
	})
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	job := f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{})
	if job.Status != store.JobFailed || strings.Contains(job.Error, "runs on as it was") {
		t.Fatalf("upgrade: %s %s", job.Status, job.Error)
	}
	for _, want := range []string{
		"nginx.service was reloaded and is failed now: journalctl -u nginx.service",
		unit + " was restarted after a failed reload but did not come up (failed): journalctl -u " + unit,
	} {
		if !strings.Contains(job.Error, want) {
			t.Errorf("the job's error lacks %q:\n%s", want, job.Error)
		}
	}
	if strings.Contains(job.Error, "nginx.service was restarted") {
		t.Errorf("nginx was reloaded, not restarted: %s", job.Error)
	}

	down := systemd.Status{ActiveState: "failed"}
	if got := leftAs(unit, down, "runs on", stepRestartAfterReload); !strings.Contains(got, unit+" is failed since the panel's reload, and the panel did not start it again") {
		t.Errorf("a check that failed after the reload: %s", got)
	}
	if got := leftAs(unit, down, "runs on", stepReload); !strings.Contains(got, unit+" is failed since its package restarted it during the upgrade") {
		t.Errorf("a check that failed after the package's restart: %s", got)
	}
	if got := leftAs(unit, systemd.Status{ActiveState: "active"}, "runs on", stepRestartAfterReload); got != "runs on" {
		t.Errorf("a check that failed on one that runs: %s", got)
	}
	for step, want := range map[settleAct]string{
		stepReload:             "nginx.service was reloaded and is inactive now: journalctl -u nginx.service",
		stepRestart:            "nginx.service was restarted but did not come up (inactive): journalctl -u nginx.service",
		stepStart:              "nginx.service was started again but did not come up (inactive): journalctl -u nginx.service",
		stepRestartAfterReload: "nginx.service was restarted after a failed reload but did not come up (inactive): journalctl -u nginx.service",
	} {
		if got := step.down("nginx.service", "inactive"); got != want {
			t.Errorf("%d: %s", step, got)
		}
	}
}

// Each settle names its own step when the service is down after it: a
// start of one the upgrade left down (nginx, php-fpm, the shared Apache),
// php-fpm's restart after a reload that left its master on the replaced
// binary, the shared Apache's graceful restart.
func TestStackUpgradeSaysWhichSettleTookItDown(t *testing.T) {
	const fpm = "php8.4-fpm.service"
	fails := func(f *siteFixture, unit string) {
		f.agent.SetActiveState(unit, "failed")
		f.agent.SetRestartFails(unit, "Job for "+unit+" failed because the control process exited with error code.")
	}
	t.Run("started again", func(t *testing.T) {
		f := newSiteFixture(t)
		f.agent.PackageVersions = map[string]string{"nginx": "1.30.5-1~trixie", "php8.4-fpm": "8.4.27-1"}
		f.agent.SetUpgrades(map[string]osprofile.Candidate{"nginx": {Version: "1.30.7-1~trixie"}, "php8.4-fpm": {Version: "8.4.28-1"}})
		for comp, unit := range map[string]string{"nginx": "nginx.service", "php": fpm} {
			f.agent.SetBefore(func(p string, body []byte) {
				var req agent.PkgRequest
				if p == "/v1/pkg" && json.Unmarshal(body, &req) == nil && req.Action == "upgrade" {
					fails(f, unit)
				}
			})
			job := f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{"component": comp})
			f.agent.SetBefore(nil)
			if want := unit + " was started again but did not come up (failed): journalctl -u " + unit; job.Status != store.JobFailed || !strings.Contains(job.Error, want) {
				t.Errorf("%s: %s %s, want %q", comp, job.Status, job.Error, want)
			}
		}
	})
	t.Run("php-fpm on the replaced binary after the reload", func(t *testing.T) {
		f := newSiteFixture(t)
		f.agent.PackageVersions = map[string]string{"php8.4-fpm": "8.4.27-1"}
		f.agent.SetUpgrades(map[string]osprofile.Candidate{"php8.4-fpm": {Version: "8.4.28-1"}})
		f.agent.ReadFile["/etc/php/8.4/fpm/php-fpm.conf"] = fpmConfWithControl("1s")
		f.agent.SetBinaryReplaced(fpm)
		f.agent.ReloadKeepsBinary = map[string]bool{fpm: true}
		f.agent.SetBefore(func(p string, body []byte) {
			var req agent.ApplyConfigSetRequest
			if p == "/v1/config/apply" && json.Unmarshal(body, &req) == nil && slices.Contains(req.Restart, fpm) {
				fails(f, fpm)
			}
		})
		t.Cleanup(func() { f.agent.SetBefore(nil) })
		job := f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{"component": "php"})
		if want := fpm + " was restarted after a failed reload but did not come up (failed)"; job.Status != store.JobFailed || !strings.Contains(job.Error, want) {
			t.Errorf("%s %s, want %q", job.Status, job.Error, want)
		}
	})
	for _, c := range []struct {
		name string
		// down is the request after which apache2.service is down
		down func(p string, body []byte) bool
		want string
	}{
		{"the shared Apache's graceful restart", func(p string, body []byte) bool {
			var req agent.ApplyConfigSetRequest
			return p == "/v1/config/apply" && json.Unmarshal(body, &req) == nil && slices.Contains(req.Reload, "apache2.service")
		}, "apache2.service was restarted but did not come up (failed)"},
		{"the shared Apache started again", func(p string, body []byte) bool {
			var req agent.PkgRequest
			return p == "/v1/pkg" && json.Unmarshal(body, &req) == nil && req.Action == "upgrade"
		}, "apache2.service was started again but did not come up (failed)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newApacheFixture(t)
			f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "mode": "apache"})
			f.unmovedApacheSite("c.example.com")
			f.agent.PackageVersions = map[string]string{"apache2": "2.4.65-2", "apache2-bin": "2.4.65-2"}
			f.agent.SetUpgrades(map[string]osprofile.Candidate{"apache2": {Version: "2.4.65-3"}, "apache2-bin": {Version: "2.4.65-3"}})
			f.agent.SetBefore(func(p string, body []byte) {
				if c.down(p, body) {
					fails(f, "apache2.service")
				}
			})
			t.Cleanup(func() { f.agent.SetBefore(nil) })
			job := f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{"component": "apache"})
			if job.Status != store.JobFailed || !strings.Contains(job.Error, c.want) {
				t.Errorf("%s %s, want %q", job.Status, job.Error, c.want)
			}
		})
	}
}
