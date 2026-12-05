package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/agent/confcheck"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
)

const (
	elRelease     = "ID=almalinux\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.6\n"
	ubuntuRelease = "ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n"
)

// The pools the distributions ship, as their packages install them.
const (
	debianStockPool = "; Start a new pool named 'www'.\n[www]\nuser = www-data\ngroup = www-data\nlisten = /run/php/php8.4-fpm.sock\nlisten.owner = www-data\nlisten.group = www-data\npm = dynamic\npm.max_children = 5\npm.start_servers = 2\npm.min_spare_servers = 1\npm.max_spare_servers = 3\n"
	remiStockPool   = "; Start a new pool named 'www'.\n[www]\nuser = apache\ngroup = apache\nlisten = /var/opt/remi/php84/run/php-fpm/www.sock\nlisten.acl_users = apache,nginx\nlisten.allowed_clients = 127.0.0.1\npm = dynamic\npm.max_children = 50\nslowlog = /var/opt/remi/php84/log/php-fpm/www-slow.log\nphp_admin_value[error_log] = /var/opt/remi/php84/log/php-fpm/www-error.log\nphp_admin_flag[log_errors] = on\n"
)

// remiStockConf is Remi's php-fpm.conf as php84-php-fpm installs it,
// shortened: the comments mention error_log and syslog too.
const remiStockConf = `;;;;;;;;;;;;;;;;;;;;;
; FPM Configuration ;
;;;;;;;;;;;;;;;;;;;;;

; All relative paths in this configuration file are relative to PHP's install
; prefix.

; Include one or more files. If glob(3) exists, it is used to include a bunch of
; files from a glob(3) pattern. This directive can be used everywhere in the
; file.
include=/etc/opt/remi/php84/php-fpm.d/*.conf

;;;;;;;;;;;;;;;;;;
; Global Options ;
;;;;;;;;;;;;;;;;;;

[global]
; Pid file
; Default Value: none
pid = /var/opt/remi/php84/run/php-fpm/php-fpm.pid

; Error log file
; If it's set to "syslog", log is sent to syslogd instead of being written
; in a local file.
; Default Value: /var/opt/remi/php84/log/php-fpm.log
error_log = /var/opt/remi/php84/log/php-fpm/error.log

; syslog_facility is used to specify what type of program is logging the
; message. This lets syslogd specify that messages from different facilities
; will be handled differently.
; Default Value: daemon
;syslog.facility = daemon

; Log level
; Possible Values: alert, error, warning, notice, debug
; Default Value: notice
;log_level = notice

; Send FPM to background. Set to 'no' to keep FPM in foreground for debugging.
; Default Value: yes
daemonize = yes

;;;;;;;;;;;;;;;;;;;;
; Pool Definitions ;
;;;;;;;;;;;;;;;;;;;;

; See /etc/opt/remi/php84/php-fpm.d/*.conf
`

// configureChecks points the agent's checks at the fixture's run directory
// for one test, so that what the API writes is checked as the agent would.
func configureChecks(t *testing.T, f *siteFixture) {
	t.Helper()
	confcheck.Configure(confcheck.Layout{RunDir: f.s.cfg.RunDir})
	t.Cleanup(func() { confcheck.Configure(confcheck.Layout{}) })
}

// applies are the config/apply requests the fake agent received.
func applies(t *testing.T, f *siteFixture) []agent.ApplyConfigSetRequest {
	t.Helper()
	var out []agent.ApplyConfigSetRequest
	for _, c := range f.agent.Calls() {
		if c.Path != "/v1/config/apply" {
			continue
		}
		var req agent.ApplyConfigSetRequest
		if err := json.Unmarshal(c.Body, &req); err != nil {
			t.Fatal(err)
		}
		out = append(out, req)
	}
	return out
}

func applyWriting(t *testing.T, f *siteFixture, p string) *agent.ApplyConfigSetRequest {
	t.Helper()
	for _, req := range applies(t, f) {
		for _, file := range req.Files {
			if file.Path == p {
				return &req
			}
		}
	}
	return nil
}

func installPHP(t *testing.T, f *siteFixture, version string) {
	t.Helper()
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/php/versions", map[string]any{"version": version}, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
		t.Fatalf("php %s install: %s %s", version, job.Status, job.Error)
	}
}

// A branch the panel installs keeps the distribution's pool idle from the
// start, written with the rest of its configuration, checked by php-fpm -t
// and taken up by the reload. On Debian the master's log stays where it is.
func TestPHPInstallMakesTheDistributionPoolIdle(t *testing.T) {
	stubSury(t, true)
	f := newSiteFixture(t)
	configureChecks(t, f)
	installPHP(t, f, "8.3")

	const p = "/etc/php/8.3/fpm/pool.d/www.conf"
	want, _ := confcheck.IdlePool(f.s.cfg.RunDir, p)
	if got, ok := f.agent.File(p); !ok || got != want {
		t.Fatalf("%s:\n%s\nwant:\n%s", p, got, want)
	}
	if err := confcheck.Check(p, []byte(want)); err != nil {
		t.Fatalf("the agent refuses the idle pool: %v", err)
	}
	req := applyWriting(t, f, p)
	if req == nil || !slices.ContainsFunc(req.Validate, func(v []string) bool { return v[0] == "/usr/sbin/php-fpm8.3" }) || !slices.Contains(req.Reload, "php8.3-fpm.service") {
		t.Fatalf("the idle pool went in without php-fpm -t and a reload: %+v", req)
	}
	for _, file := range f.agent.Files() {
		if strings.HasSuffix(file, "php-fpm.conf") {
			t.Errorf("Debian's php-fpm.conf was written: %s", file)
		}
	}
}

// On EL the master's log goes to syslog as well, out of the directory
// apache owns: one line of Remi's php-fpm.conf changes, the rest stays byte
// for byte, and the agent takes it.
func TestPHPInstallOnELSendsTheMasterLogToSyslog(t *testing.T) {
	withOSRelease(t, elRelease)
	f := newSiteFixture(t)
	configureChecks(t, f)
	const conf = "/etc/opt/remi/php83/php-fpm.conf"
	stock := strings.ReplaceAll(remiStockConf, "php84", "php83")
	f.agent.ReadFile[conf] = stock
	installPHP(t, f, "8.3")

	const pool = "/etc/opt/remi/php83/php-fpm.d/www.conf"
	want, _ := confcheck.IdlePool(f.s.cfg.RunDir, pool)
	if got, _ := f.agent.File(pool); got != want || !strings.Contains(got, "\ngroup = nobody\n") {
		t.Fatalf("%s:\n%s", pool, got)
	}
	got, ok := f.agent.File(conf)
	if !ok {
		t.Fatal("php-fpm.conf was not written")
	}
	// With the panel's process_control_timeout after [global] as well.
	got, ok = strings.CutPrefix(got, strings.SplitAfter(stock, "[global]\n")[0]+controlLines)
	if !ok {
		t.Fatalf("no process_control_timeout after [global]:\n%s", got)
	}
	assertOneLineChanged(t, stock, strings.SplitAfter(stock, "[global]\n")[0]+got, "error_log = /var/opt/remi/php83/log/php-fpm/error.log", "error_log = syslog")
	for _, p := range []string{pool, conf} {
		c, _ := f.agent.File(p)
		if err := confcheck.Check(p, []byte(c)); err != nil {
			t.Errorf("the agent refuses %s: %v", p, err)
		}
	}
	if req := applyWriting(t, f, conf); req == nil || !slices.Contains(req.Reload, "php83-php-fpm.service") || len(req.Validate) == 0 {
		t.Fatalf("php-fpm.conf went in without php-fpm -t and a reload: %+v", req)
	}
}

// controlLines are what the panel adds to php-fpm.conf after [global]
// (fpmControl).
const controlLines = "; MonoPanel: a reload lets the requests that run finish, for up to 30s (php-fpm's default 0 cuts them).\nprocess_control_timeout = 30s\n"

// debianStockConf is Debian's php-fpm.conf as php8.4-fpm installs it,
// shortened.
const debianStockConf = `;;;;;;;;;;;;;;;;;;;;;
; FPM Configuration ;
;;;;;;;;;;;;;;;;;;;;;

;;;;;;;;;;;;;;;;;;
; Global Options ;
;;;;;;;;;;;;;;;;;;

[global]
; Pid file
; Note: the default prefix is /var
; Default Value: none
pid = /run/php/php8.4-fpm.pid

; Error log file
error_log = /var/log/php8.4-fpm.log

; Time limit for child processes to wait for a reaction on signals from master.
; Available units: s(econds), m(inutes), h(ours), or d(ays)
; Default Unit: seconds
; Default Value: 0
;process_control_timeout = 0

;;;;;;;;;;;;;;;;;;;;
; Pool Definitions ;
;;;;;;;;;;;;;;;;;;;;

include=/etc/php/8.4/fpm/pool.d/*.conf
`

// A reload of php-fpm lets the requests that run finish: the distributions
// leave process_control_timeout at 0, and every site's apply cut the running
// requests of every site on its branch. A branch the panel installs gets 30 s
// in php-fpm.conf with the rest of its set, checked and taken up by the
// reload; one an older panel installed gets it at the start, checked and not
// reloaded (the sites' re-apply reloads it), once. A value the file sets
// already, the administrator's, stays.
func TestFPMControlTimeout(t *testing.T) {
	withOSRelease(t, ubuntuRelease)
	stubSury(t, true)
	f := newSiteFixture(t)
	configureChecks(t, f)
	const conf83 = "/etc/php/8.3/fpm/php-fpm.conf"
	stock83 := strings.ReplaceAll(debianStockConf, "8.4", "8.3")
	f.agent.ReadFile[conf83] = stock83
	installPHP(t, f, "8.3")
	want := strings.Replace(stock83, "[global]\n", "[global]\n"+controlLines, 1)
	if got, _ := f.agent.File(conf83); got != want {
		t.Fatalf("%s:\n%s", conf83, got)
	}
	if err := confcheck.Check(conf83, []byte(want)); err != nil {
		t.Fatalf("the agent refuses php-fpm.conf with process_control_timeout: %v", err)
	}
	if req := applyWriting(t, f, conf83); req == nil || !slices.Contains(req.Reload, "php8.3-fpm.service") || len(req.Validate) == 0 {
		t.Fatalf("php-fpm.conf went in without php-fpm -t and a reload: %+v", req)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingFPMControl("8.3")); v != "yes" {
		t.Fatalf("not remembered at the install: %q", v)
	}

	// 8.4, installed by an older panel: at the start, without a reload.
	const conf84 = "/etc/php/8.4/fpm/php-fpm.conf"
	f.agent.ReadFile[conf84] = debianStockConf
	before := len(applies(t, f))
	f.s.refreshFPMControl(f.ctx)
	got := applies(t, f)[before:]
	if len(got) != 1 || len(got[0].Files) != 1 || got[0].Files[0].Path != conf84 || len(got[0].Reload) != 0 || len(got[0].Validate) != 1 || got[0].Validate[0][0] != "/usr/sbin/php-fpm8.4" {
		t.Fatalf("at the start: %+v", got)
	}
	if content, _ := f.agent.File(conf84); content != strings.Replace(debianStockConf, "[global]\n", "[global]\n"+controlLines, 1) {
		t.Fatalf("%s:\n%s", conf84, content)
	}
	// Once: the administrator's file afterwards stays as it is.
	f.agent.ReadFile[conf84] = debianStockConf
	f.s.refreshFPMControl(f.ctx)
	if n := len(applies(t, f)); n != before+1 {
		t.Fatalf("written again: %d calls", n-before)
	}

	// A value of the administrator's, set before the panel looked.
	for _, c := range []string{"process_control_timeout = 5s\n", "[global]\nPROCESS_CONTROL_TIMEOUT=0\n"} {
		if out, changed := fpmControl(c); changed || out != c {
			t.Errorf("fpmControl(%q) = %q, %v", c, out, changed)
		}
	}
	// One in a pool is no master's setting; without [global] the line goes first.
	if out, _ := fpmControl("pid = /run/php/x.pid\n[www]\nprocess_control_timeout = 5s\n"); out != controlLines+"pid = /run/php/x.pid\n[www]\nprocess_control_timeout = 5s\n" {
		t.Errorf("fpmControl of a file without [global]: %q", out)
	}
}

// The process_control_timeout a master reads, as php-fpm reads it: the
// master's last line, in seconds or with php-fpm's suffixes; 0 without
// one, and none known for what php-fpm refuses or expands.
func TestFPMControlTimeoutOf(t *testing.T) {
	stock := strings.Replace(debianStockConf, "[global]\n", "[global]\n"+controlLines, 1)
	for _, c := range []struct {
		conf string
		want time.Duration
		ok   bool
	}{
		{stock, 30 * time.Second, true},
		{debianStockConf, 0, true}, // ";process_control_timeout = 0" is a comment
		{"[global]\nprocess_control_timeout = 90\n", 90 * time.Second, true},
		{"process_control_timeout=2m\n[www]\nlisten = /run/x.sock\n", 2 * time.Minute, true},
		{"[global]\nPROCESS_CONTROL_TIMEOUT = 1h ; an hour\n", time.Hour, true},
		{"[global]\nprocess_control_timeout = \"1d\"\n", 24 * time.Hour, true},
		{"[global]\nprocess_control_timeout = '45 s'\n", 45 * time.Second, true},
		{"[global]\nprocess_control_timeout = 10s\nprocess_control_timeout = 60s\n", time.Minute, true},
		// A pool's line is no master's setting.
		{"[global]\npid = /run/x.pid\n[www]\nprocess_control_timeout = 60s\n", 0, true},
		{"[global]\nprocess_control_timeout = 10s\n[global]\nprocess_control_timeout = 20s\n", 20 * time.Second, true},
		{"[global]\nprocess_control_timeout = ${FPM_PCT}\n", 0, false},
		{"[global]\nprocess_control_timeout = 30S\n", 0, false},
		{"[global]\nprocess_control_timeout = -5\n", 0, false},
		{"[global]\nprocess_control_timeout =\n", 0, false},
		{"[global]\nprocess_control_timeout = \"30s\n", 0, false},
	} {
		if got, ok := fpmControlTimeoutOf(c.conf); got != c.want || ok != c.ok {
			t.Errorf("fpmControlTimeoutOf(%q) = %s, %v; want %s, %v", c.conf, got, ok, c.want, c.ok)
		}
	}
}

// assertOneLineChanged wants got to be old with the line from replaced by
// to and nothing else changed.
func assertOneLineChanged(t *testing.T, old, got, from, to string) {
	t.Helper()
	ol, gl := strings.Split(old, "\n"), strings.Split(got, "\n")
	if len(ol) != len(gl) {
		t.Fatalf("%d lines became %d:\n%s", len(ol), len(gl), got)
	}
	changed := 0
	for i := range ol {
		if ol[i] == gl[i] {
			continue
		}
		changed++
		if ol[i] != from || gl[i] != to {
			t.Errorf("line %d: %q became %q", i+1, ol[i], gl[i])
		}
	}
	if changed != 1 {
		t.Errorf("%d lines changed, want 1:\n%s", changed, got)
	}
}

// At its start the API makes the distribution's pool of every installed
// branch idle — the panel up to 0.8.19 left it as shipped — on EL with the
// master's log in syslog. It writes those two files and nothing else, checks
// and reloads that branch's php-fpm, and does so once: an administrator who
// brings the stock pool back afterwards keeps it, and the doctor says so,
// until the file is removed — then the idle pool comes back, and
// php-fpm.conf stays as it is. A branch whose packages are gone, or one that
// is not installed, is left alone.
func TestIdlePHPPoolsAtStart(t *testing.T) {
	for _, c := range []struct {
		name, release, pool, stock, conf, fpmBinary, unit string
	}{
		{"debian", "ID=debian\nVERSION_ID=13\n", "/etc/php/8.4/fpm/pool.d/www.conf", debianStockPool, "", "/usr/sbin/php-fpm8.4", "php8.4-fpm.service"},
		{"ubuntu", ubuntuRelease, "/etc/php/8.4/fpm/pool.d/www.conf", debianStockPool, "", "/usr/sbin/php-fpm8.4", "php8.4-fpm.service"},
		{"el remi", elRelease, "/etc/opt/remi/php84/php-fpm.d/www.conf", remiStockPool, "/etc/opt/remi/php84/php-fpm.conf", "/opt/remi/php84/root/usr/sbin/php-fpm", "php84-php-fpm.service"},
	} {
		t.Run(c.name, func(t *testing.T) {
			withOSRelease(t, c.release)
			f := newSiteFixture(t)
			configureChecks(t, f)
			l := osprofile.PHP(f.s.profile, "8.4")
			if l == nil || phpDistroPool(l) != c.pool {
				t.Fatalf("layout of 8.4: %+v", l)
			}
			// A site's pool in the same directory, and a branch in error
			// whose files are there as well.
			sitePool := l.PoolDir + "/example.com.conf"
			f.agent.ReadFile[sitePool] = "[example.com]\nuser = alex\n"
			if err := f.db.UpsertPHPVersion(f.ctx, &store.PHPVersion{Version: "8.2", Source: l.Source, Status: store.PHPError}); err != nil {
				t.Fatal(err)
			}
			broken := osprofile.PHP(f.s.profile, "8.2")
			f.agent.Stat[broken.PoolDir+"/"] = true

			// The packages are gone: no pool directory, nothing written.
			f.s.refreshIdlePHPPools(f.ctx)
			if got := applies(t, f); len(got) != 0 {
				t.Fatalf("written without a pool directory: %+v", got)
			}

			f.agent.Stat[l.PoolDir+"/"] = true
			f.agent.ReadFile[c.pool] = c.stock
			if c.conf != "" {
				f.agent.ReadFile[c.conf] = remiStockConf
			}
			f.s.refreshIdlePHPPools(f.ctx)
			got := applies(t, f)
			if len(got) != 1 {
				t.Fatalf("%d config/apply calls, want 1: %+v", len(got), got)
			}
			var paths []string
			for _, file := range got[0].Files {
				paths = append(paths, file.Path)
				if err := confcheck.Check(file.Path, []byte(file.Content)); err != nil {
					t.Errorf("the agent refuses %s: %v", file.Path, err)
				}
			}
			want := []string{c.pool}
			if c.conf != "" {
				want = append(want, c.conf)
			}
			if !slices.Equal(paths, want) {
				t.Fatalf("written %v, want %v", paths, want)
			}
			if len(got[0].Validate) != 1 || got[0].Validate[0][0] != c.fpmBinary || !slices.Equal(got[0].Reload, []string{c.unit}) {
				t.Fatalf("validate %v, reload %v", got[0].Validate, got[0].Reload)
			}
			idle, _ := confcheck.IdlePool(f.s.cfg.RunDir, c.pool)
			if content, _ := f.agent.File(c.pool); content != idle {
				t.Fatalf("%s:\n%s", c.pool, content)
			}
			if c.conf != "" {
				content, _ := f.agent.File(c.conf)
				assertOneLineChanged(t, remiStockConf, content, "error_log = /var/opt/remi/php84/log/php-fpm/error.log", "error_log = syslog")
			}
			if _, ok := f.agent.File(sitePool); ok || len(f.agent.Removed()) != 0 {
				t.Fatalf("other files of the pool directory touched: removed %v", f.agent.Removed())
			}

			// Once idle, the next start leaves the branch alone: no php-fpm -t,
			// no reload.
			f.s.refreshIdlePHPPools(f.ctx)
			if n := len(applies(t, f)); n != 1 {
				t.Fatalf("an idle branch was applied again: %d calls", n)
			}

			if v, _ := f.db.GetSetting(f.ctx, settingPHPDistroIdle("8.4")); v != "yes" {
				t.Fatalf("the idle pool is not remembered: %q", v)
			}
			if checks := f.s.phpDistroChecks(f.ctx); len(checks) != 0 {
				t.Fatalf("doctor on an idle branch: %+v", checks)
			}

			// The administrator brings the stock pool back — the maintainer's
			// version at dpkg's prompt, an apt-installed phpMyAdmin that needs
			// it — and on EL the master's log file: the next start leaves both
			// so, the doctor names them.
			f.agent.Reset()
			f.agent.ReadFile[c.pool] = c.stock
			if c.conf != "" {
				f.agent.ReadFile[c.conf] = remiStockConf
			}
			f.s.refreshIdlePHPPools(f.ctx)
			if got := applies(t, f); len(got) != 0 {
				t.Fatalf("the administrator's files were reverted: %+v", got)
			}
			checks := f.s.phpDistroChecks(f.ctx)
			if len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Detail, c.pool+" is not the panel's idle pool") || !strings.Contains(checks[0].Detail, "remove the file and restart monopanel-api") {
				t.Fatalf("doctor: %+v", checks)
			}
			if c.conf != "" && !strings.Contains(checks[0].Detail, c.conf+" has the php-fpm master log into a file") {
				t.Fatalf("doctor on EL: %+v", checks)
			}

			// Removed, the pool is the panel's again: written at the next
			// start, the pool alone.
			delete(f.agent.ReadFile, c.pool)
			f.s.refreshIdlePHPPools(f.ctx)
			got = applies(t, f)
			if len(got) != 1 || len(got[0].Files) != 1 || got[0].Files[0].Path != c.pool {
				t.Fatalf("after the removal: %+v", got)
			}
			if content, _ := f.agent.File(c.pool); content != idle {
				t.Fatalf("%s after the removal:\n%s", c.pool, content)
			}
		})
	}
}

// A branch the panel installs is idle from then on, remembered as such; on
// EL without the syslog line (php-fpm.conf unreadable) it is not, and the
// next start tries again.
func TestPHPInstallRemembersTheIdlePool(t *testing.T) {
	stubSury(t, true)
	f := newSiteFixture(t)
	installPHP(t, f, "8.3")
	if v, _ := f.db.GetSetting(f.ctx, settingPHPDistroIdle("8.3")); v != "yes" {
		t.Fatalf("Debian: %q", v)
	}

	withOSRelease(t, elRelease)
	g := newSiteFixture(t)
	// php-fpm.conf missing: the master keeps its log file for now.
	installPHP(t, g, "8.3")
	if v, _ := g.db.GetSetting(g.ctx, settingPHPDistroIdle("8.3")); v == "yes" {
		t.Fatal("remembered as idle without the master's log in syslog")
	}
	l := osprofile.PHP(g.s.profile, "8.3")
	g.agent.Stat[l.PoolDir+"/"] = true
	g.agent.ReadFile[l.FPMConf] = strings.ReplaceAll(remiStockConf, "php84", "php83")
	g.s.refreshIdlePHPPools(g.ctx)
	if v, _ := g.db.GetSetting(g.ctx, settingPHPDistroIdle("8.3")); v != "yes" {
		t.Fatalf("EL after the next start: %q", v)
	}
	if conf, _ := g.agent.File(l.FPMConf); !strings.Contains(conf, "\nerror_log = syslog\n") {
		t.Fatalf("php-fpm.conf:\n%s", conf)
	}
}

// A pool file the agent does not find is written, with the panel's socket
// directory made first (php-fpm does not start without it); one it cannot
// read is left alone.
func TestIdlePHPPoolMissingOrUnreadable(t *testing.T) {
	f := newSiteFixture(t)
	l := osprofile.PHP(f.s.profile, "8.4")
	f.agent.Stat[l.PoolDir+"/"] = true
	f.agent.Fail["/v1/file/read"] = "open " + phpDistroPool(l) + ": no such file or directory"
	f.agent.FailStatus = map[string]int{"/v1/file/read": http.StatusNotFound}
	f.s.refreshIdlePHPPools(f.ctx)
	if _, ok := f.agent.File(phpDistroPool(l)); !ok {
		t.Fatal("a missing pool file was not written")
	}
	if _, ok := f.agent.DirSpec(f.s.cfg.RunDir + "/php"); !ok {
		t.Error("the socket directory was not made before the idle pool")
	}

	f.agent.Reset()
	f.agent.FailStatus["/v1/file/read"] = http.StatusForbidden
	f.s.refreshIdlePHPPools(f.ctx)
	if got := applies(t, f); len(got) != 0 {
		t.Fatalf("written although the agent could not read the pool: %+v", got)
	}
}

// The idle pool is the panel's whatever its comments say. One that 0.9.0's
// development builds wrote — their comment said the panel writes the file
// again at every start — counts as idle, the doctor says nothing, and the
// next start writes today's words over it once, checked by php-fpm -t, with
// nothing reloaded: the pool is the same. A note an administrator added
// stays as it is, and a changed directive is a changed pool.
func TestIdlePoolInEarlierWords(t *testing.T) {
	f := newSiteFixture(t)
	configureChecks(t, f)
	l := osprofile.PHP(f.s.profile, "8.4")
	p := phpDistroPool(l)
	f.agent.Stat[l.PoolDir+"/"] = true
	if err := f.db.SetSetting(f.ctx, settingPHPDistroIdle("8.4"), "yes"); err != nil {
		t.Fatal(err)
	}
	idle, _ := confcheck.IdlePool(f.s.cfg.RunDir, p)
	earlier := confcheck.EarlierIdlePools(f.s.cfg.RunDir, p)
	if len(earlier) != 1 || !strings.HasPrefix(earlier[0], "; Generated by MonoPanel - do not edit: the panel writes this file again at its start.\n") ||
		!strings.HasSuffix(earlier[0], "[www]\nuser = nobody\ngroup = nogroup\nlisten = "+f.s.cfg.RunDir+"/php/.idle-8.4.sock\nlisten.owner = root\nlisten.group = root\nlisten.mode = 0600\npm = ondemand\npm.max_children = 1\npm.process_idle_timeout = 10s\n") {
		t.Fatalf("the earlier idle pools: %q", earlier)
	}
	if strings.Contains(idle, "writes this file again at its start") || !strings.Contains(idle, "only when it is\n; missing, and leaves your changes as they are (mp doctor names them).\n") {
		t.Fatalf("today's idle pool:\n%s", idle)
	}
	if err := confcheck.Check(p, []byte(earlier[0])); err == nil {
		t.Fatal("the agent takes an earlier text of the idle pool")
	}

	f.agent.ReadFile[p] = earlier[0]
	if checks := f.s.phpDistroChecks(f.ctx); len(checks) != 0 {
		t.Fatalf("doctor on the idle pool in earlier words: %+v", checks)
	}
	f.s.refreshIdlePHPPools(f.ctx)
	got := applies(t, f)
	if len(got) != 1 || len(got[0].Files) != 1 || got[0].Files[0].Path != p || got[0].Files[0].Content != idle {
		t.Fatalf("the earlier words were not brought up to date: %+v", got)
	}
	if len(got[0].Reload) != 0 || len(got[0].Restart) != 0 || len(got[0].Validate) != 1 || got[0].Validate[0][0] != "/usr/sbin/php-fpm8.4" {
		t.Fatalf("validate %v, reload %v, restart %v", got[0].Validate, got[0].Reload, got[0].Restart)
	}
	if err := confcheck.Check(p, []byte(got[0].Files[0].Content)); err != nil {
		t.Fatalf("the agent refuses today's words: %v", err)
	}
	f.s.refreshIdlePHPPools(f.ctx)
	if n := len(applies(t, f)); n != 1 {
		t.Fatalf("written again at the next start: %d config/apply calls", n)
	}

	// A note of the administrator's: idle, and left as it is.
	f.agent.Reset()
	f.agent.Stat[l.PoolDir+"/"] = true
	f.agent.ReadFile[p] = idle + "; phpMyAdmin has a site of its own now (ticket 4711)\n"
	f.s.refreshIdlePHPPools(f.ctx)
	if got := applies(t, f); len(got) != 0 {
		t.Fatalf("the administrator's note was written over: %+v", got)
	}
	if checks := f.s.phpDistroChecks(f.ctx); len(checks) != 0 {
		t.Fatalf("doctor on the idle pool with a note: %+v", checks)
	}
	// A directive changed, under either comment: the administrator's pool.
	for _, text := range []string{idle, earlier[0]} {
		f.agent.ReadFile[p] = strings.Replace(text, "user = nobody\n", "user = www-data\n", 1)
		f.s.refreshIdlePHPPools(f.ctx)
		if got := applies(t, f); len(got) != 0 {
			t.Fatalf("a changed pool was written over: %+v", got)
		}
		if checks := f.s.phpDistroChecks(f.ctx); len(checks) != 1 || !strings.Contains(checks[0].Detail, p+" is not the panel's idle pool") {
			t.Fatalf("doctor on a changed pool: %+v", checks)
		}
	}
}

// fpmSyslog changes the master's error_log lines and nothing else; the
// pools' own settings stay.
func TestFPMSyslog(t *testing.T) {
	for _, c := range []struct {
		name, in, out string
		changed       bool
	}{
		{"in [global]", "[global]\npid = /run/x.pid\nerror_log = /var/log/x.log\n", "[global]\npid = /run/x.pid\nerror_log = syslog\n", true},
		{"syslog already", "[global]\nerror_log = syslog\n", "[global]\nerror_log = syslog\n", false},
		{"syslog quoted", "[global]\nerror_log = \"syslog\" ; ours\n", "[global]\nerror_log = \"syslog\" ; ours\n", false},
		{"before any section", "include=/etc/x/*.conf\nerror_log=/var/log/x.log\n[global]\n", "include=/etc/x/*.conf\nerror_log = syslog\n[global]\n", true},
		{"upper case", "[GLOBAL]\nERROR_LOG = /x\n", "[GLOBAL]\nerror_log = syslog\n", true},
		{"every line of it", "[global]\nerror_log = /a\nerror_log = /b\n", "[global]\nerror_log = syslog\nerror_log = syslog\n", true},
		{"commented out", "[global]\n;error_log = /var/log/x.log\ndaemonize = yes\n", "[global]\nerror_log = syslog\n;error_log = /var/log/x.log\ndaemonize = yes\n", true},
		{"none, no [global]", "; comment\ndaemonize = yes\n", "error_log = syslog\n; comment\ndaemonize = yes\n", true},
		{"a pool's own", "[global]\npid = /run/x.pid\n[www]\nerror_log = /pool.log\n", "[global]\nerror_log = syslog\npid = /run/x.pid\n[www]\nerror_log = /pool.log\n", true},
		{"no trailing line feed", "[global]\nerror_log = /x", "[global]\nerror_log = syslog", true},
	} {
		out, changed := fpmSyslog(c.in)
		if out != c.out || changed != c.changed {
			t.Errorf("%s: %v\n%q\nwant %v\n%q", c.name, changed, out, c.changed, c.out)
		}
	}
	out, _ := fpmSyslog(remiStockConf)
	assertOneLineChanged(t, remiStockConf, out, "error_log = /var/opt/remi/php84/log/php-fpm/error.log", "error_log = syslog")
	if err := confcheck.Check("/etc/opt/remi/php84/php-fpm.conf", []byte(out)); err != nil {
		t.Fatalf("the agent refuses Remi's php-fpm.conf with syslog: %v", err)
	}
	if err := confcheck.Check("/etc/opt/remi/php84/php-fpm.conf", []byte(remiStockConf)); err == nil {
		t.Fatal("the agent takes the master's log in apache's directory")
	}
}
