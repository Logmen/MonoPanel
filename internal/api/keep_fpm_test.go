package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/agent"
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

	// Both branches, and php-common with the newest.
	f.agent.SetUpgrades(map[string]osprofile.Candidate{"php8.3-fpm": {Version: "8.3.30-1"}, "php8.4-fpm": {Version: "8.4.28-1"}, "php-common": {Version: "2:97"}})
	from = len(f.agent.Calls())
	if job := f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{}); job.Status != store.JobDone {
		t.Fatalf("all: %s %s", job.Status, job.Error)
	}
	if got, want := pkgChanges(f, from), []string{"pkg upgrade php8.3-fpm php8.4-fpm php-common keep-fpm 8.3 8.4"}; !slices.Equal(got, want) {
		t.Fatalf("both branches: %q, want %q", got, want)
	}

	// A run that fails is not settled: the job says that the php-fpm it
	// kept runs on as it was.
	f.agent.SetUpgrades(map[string]osprofile.Candidate{"php8.4-fpm": {Version: "8.4.29-1"}})
	f.agent.UpgradeFails = map[string]string{"php8.4-fpm": "E: Sub-process /usr/bin/dpkg returned an error code (1)"}
	job = f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{"component": "php"})
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "the php-fpm of PHP 8.4 was kept running through the run and runs on as it was") {
		t.Fatalf("a failed run: %s %s", job.Status, job.Error)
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
