package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/agent/confcheck"
	"monopanel/internal/apitypes"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
	"monopanel/internal/systemd"
)

// The php-fpm package of every branch ships a pool of the distribution's,
// [www], which runs PHP as the web server's account: www-data on Debian and
// Ubuntu, who owns /run/php, where the root master writes its pid file and
// chowns the pool's socket by path; apache on EL, whose socket nginx may
// connect to (listen.acl_users) and who owns the directory of the root
// master's log. PHP as either account reaches root through those files. The
// sites never used that pool, and nothing else of the panel does (the
// webmail is a site with a pool of its own; there is no phpMyAdmin), so it
// stays idle (confcheck.IdlePool): a php-fpm master does not start without a
// pool. On EL the master's log goes to syslog as well.
//
// The panel makes both so once per branch (settingPHPDistroIdle): when it
// installs the branch, or at the first start of this version for a branch an
// older panel installed. Package upgrades keep them (dpkg's conffile, rpm's
// %config(noreplace)). Afterwards they are the administrator's: one who
// brings the stock pool back — an apt-installed phpMyAdmin or a monitoring
// page needs its socket, or the maintainer's version taken at dpkg's prompt
// — gets a warning in the doctor, not a revert at every start, which would
// break what runs there again each time and keep dpkg prompting about the
// conffile. That leaves the panel's boundaries as they are: nothing the
// panel writes can send a request to that pool — nginx's fastcgi_pass may
// name only the panel's own sockets in <run_dir>/php (confcheck's nginx
// rules), and no Apache's children run as www-data any more, every account's
// own Apache runs as the account (apache.go) — so PHP runs as the web
// server's account only for what the administrator sends there. What the
// panel itself writes at that path stays the idle pool, byte for byte
// (confcheck.IdlePool). A pool file that is missing is written again: the
// master needs a pool, and removing the file is how an administrator hands
// it back to the panel.

// fpmConfMax is the most of php-fpm.conf the panel reads to edit it; the
// distributions' are some 5 KB.
const fpmConfMax = 256 << 10

// phpDistroPool is the pool file the branch's php-fpm package ships.
func phpDistroPool(l *osprofile.PHPLayout) string { return path.Join(l.PoolDir, "www.conf") }

// idlePHPPool is the distribution's pool file of the branch as the panel
// leaves it.
func (s *Server) idlePHPPool(l *osprofile.PHPLayout) (agent.FileSpec, error) {
	p := phpDistroPool(l)
	content, ok := confcheck.IdlePool(s.cfg.RunDir, p)
	if !ok {
		return agent.FileSpec{}, fmt.Errorf("no idle pool for %s with run_dir %q", p, s.cfg.RunDir)
	}
	return agent.FileSpec{Path: p, Content: content, Mode: 0o644}, nil
}

// fpmSyslogConf is the branch's php-fpm.conf with the master's log sent to
// syslog, on EL (Remi), where the log directory is apache's; nil where the
// file says so already, and on other families: Debian's master logs right in
// /var/log.
func (s *Server) fpmSyslogConf(ctx context.Context, l *osprofile.PHPLayout) (*agent.FileSpec, error) {
	if s.profile.Family() != osprofile.FamilyRHEL {
		return nil, nil
	}
	cur, err := s.agent.ReadFile(ctx, l.FPMConf, fpmConfMax)
	switch {
	case err != nil:
		return nil, err
	case cur.Truncated:
		return nil, fmt.Errorf("%s is larger than %d bytes", l.FPMConf, fpmConfMax)
	case cur.Content == "":
		return nil, fmt.Errorf("%s is missing or empty", l.FPMConf)
	}
	conf, changed := fpmSyslog(cur.Content)
	if !changed {
		return nil, nil
	}
	return &agent.FileSpec{Path: l.FPMConf, Content: conf, Mode: 0o644}, nil
}

// fpmSyslog is php-fpm.conf conf with the master's log sent to syslog: every
// error_log line outside the pools (before the first section and in
// [global]; php-fpm takes the last) becomes "error_log = syslog", and when
// there is none, one goes in after [global], or first in the file without
// that section. Everything else stays byte for byte. changed is false when
// the log goes to syslog already.
func fpmSyslog(conf string) (out string, changed bool) {
	const line = "error_log = syslog"
	lines := strings.Split(conf, "\n")
	section, global, found := "", -1, false
	for i, raw := range lines {
		s := strings.Trim(raw, " \t")
		if s == "" || s[0] == ';' || s[0] == '#' {
			continue
		}
		if s[0] == '[' {
			if end := strings.IndexByte(s, ']'); end > 0 {
				section = strings.ToLower(strings.Trim(s[1:end], " \t"))
				if section == "global" && global < 0 {
					global = i
				}
			}
			continue
		}
		if section != "" && section != "global" {
			continue
		}
		// php-fpm matches the names of its settings without regard to case.
		key, val, ok := strings.Cut(s, "=")
		if !ok || !strings.EqualFold(strings.Trim(key, " \t"), "error_log") {
			continue
		}
		found = true
		if fpmValue(val) != "syslog" {
			lines[i], changed = line, true
		}
	}
	switch {
	case found:
	case global >= 0:
		lines, changed = slices.Insert(lines, global+1, line), true
	default:
		lines, changed = slices.Insert(lines, 0, line), true
	}
	return strings.Join(lines, "\n"), changed
}

// A reload of php-fpm (systemctl reload, SIGUSR2) has the master stop every
// worker of the branch and start anew; process_control_timeout is how long
// it lets the workers finish the requests they run before it kills them.
// The distributions leave it at php-fpm's default, 0: every reload — each
// site's apply reloads its branch, mp php ini set every PHP site's — cut the
// running requests of every site on the branch with a 502 (the 1C-Bitrix
// imports of new.qaj.kz, which run for minutes, among them). 30 s is PHP's
// own default max_execution_time: a request within it finishes. A longer
// one is cut as before, and the wait is short enough not to hold up the
// branch's other sites for long: their new requests wait in the sockets'
// backlog while the old workers finish, and are served by the new ones.
// The panel adds the setting to php-fpm.conf once per branch (when it
// installs the branch, or at the first start of this version for a branch
// an older panel installed), only where the file sets none: a value of the
// administrator's stays, and so does a removal of the panel's line. php-fpm
// reads it when its master starts: the first reload after it is written
// still cuts, the following ones do not — which is why every reload of
// php-fpm the panel makes goes through guardFPMReload, and that first one
// waits for the requests that run.

// fpmControlTimeout is the process_control_timeout the panel gives a branch.
const fpmControlTimeout = "30s"

// settingFPMControl is "yes" once the branch's php-fpm.conf has its
// process_control_timeout: the panel's, or one that was there. From the
// panel writing it at a start until the branch's next reload it is
// fpmControlPending: the master still runs with php-fpm's default 0, and
// that first reload cuts the requests that run — whichever reload it is,
// it waits for them first (guardFPMReload), also when it comes after a
// restart of the API, which a mark kept in memory would not outlive.
func settingFPMControl(version string) string { return "php.fpm_control_timeout." + version }

const fpmControlPending = "pending"

// fpmControl is php-fpm.conf conf with the panel's process_control_timeout
// when no line outside the pools sets one: after [global], or first in the
// file without that section. Everything else stays byte for byte; changed
// is false when the file sets one already.
func fpmControl(conf string) (out string, changed bool) {
	lines := strings.Split(conf, "\n")
	found := false
	global := fpmGlobalSettings(lines, func(key, _ string) bool {
		found = strings.EqualFold(key, "process_control_timeout")
		return !found
	})
	if found {
		return conf, false
	}
	add := []string{
		"; MonoPanel: a reload lets the requests that run finish, for up to " + fpmControlTimeout + " (php-fpm's default 0 cuts them).",
		"process_control_timeout = " + fpmControlTimeout,
	}
	return strings.Join(slices.Insert(lines, global+1, add...), "\n"), true
}

// fpmGlobalSettings walks the lines of a php-fpm.conf and calls setting
// with the key and the raw value of every setting of the master's — before
// any section, or in [global], not in a pool's —, in order, for as long as
// it answers true. It answers the line of the first [global] section, -1
// when there is none (or the walk stopped before it).
func fpmGlobalSettings(lines []string, setting func(key, value string) bool) (global int) {
	section := ""
	global = -1
	for i, raw := range lines {
		s := strings.Trim(raw, " \t")
		if s == "" || s[0] == ';' || s[0] == '#' {
			continue
		}
		if s[0] == '[' {
			if end := strings.IndexByte(s, ']'); end > 0 {
				section = strings.ToLower(strings.Trim(s[1:end], " \t"))
				if section == "global" && global < 0 {
					global = i
				}
			}
			continue
		}
		if section != "" && section != "global" {
			continue
		}
		if key, value, ok := strings.Cut(s, "="); ok && !setting(strings.Trim(key, " \t"), value) {
			break
		}
	}
	return global
}

// fpmControlTimeoutOf is the process_control_timeout a php-fpm master
// reads from its php-fpm.conf conf: the last line of the master's that
// sets it (a later line overrides, as in any ini file), in seconds or with
// php-fpm's suffix s, m, h or d; php-fpm's own 0 when no line sets it. ok
// is false for a value php-fpm would refuse or the panel cannot tell (an
// environment variable, which php-fpm expands).
func fpmControlTimeoutOf(conf string) (d time.Duration, ok bool) {
	value, set := "", false
	fpmGlobalSettings(strings.Split(conf, "\n"), func(key, v string) bool {
		if strings.EqualFold(key, "process_control_timeout") {
			value, set = v, true
		}
		return true
	})
	if !set {
		return 0, true
	}
	value = strings.Trim(value, " \t\r")
	if q := value[:min(len(value), 1)]; q == `"` || q == "'" {
		end := strings.Index(value[1:], q)
		if end < 0 {
			return 0, false
		}
		value = value[1 : end+1]
	} else if before, _, cut := strings.Cut(value, ";"); cut {
		value = before
	}
	value = strings.Trim(value, " \t")
	unit := time.Second
	if value != "" {
		switch value[len(value)-1] {
		case 's':
			value = value[:len(value)-1]
		case 'm':
			unit, value = time.Minute, value[:len(value)-1]
		case 'h':
			unit, value = time.Hour, value[:len(value)-1]
		case 'd':
			unit, value = 24*time.Hour, value[:len(value)-1]
		}
	}
	n, err := strconv.Atoi(strings.TrimRight(value, " \t"))
	if err != nil || n < 0 || n > 366*24*3600 {
		return 0, false
	}
	return time.Duration(n) * unit, true
}

// fpmControlConf is the branch's php-fpm.conf with the panel's
// process_control_timeout (fpmControl), nil when it sets one already. base
// is the file as another change of the same set writes it (fpmSyslogConf),
// nil to read it.
func (s *Server) fpmControlConf(ctx context.Context, l *osprofile.PHPLayout, base *agent.FileSpec) (*agent.FileSpec, error) {
	if base == nil {
		cur, err := s.agent.ReadFile(ctx, l.FPMConf, fpmConfMax)
		switch {
		case err != nil:
			return nil, err
		case cur.Truncated:
			return nil, fmt.Errorf("%s is larger than %d bytes", l.FPMConf, fpmConfMax)
		case cur.Content == "":
			return nil, fmt.Errorf("%s is missing or empty", l.FPMConf)
		}
		base = &agent.FileSpec{Path: l.FPMConf, Content: cur.Content, Mode: 0o644}
	}
	conf, changed := fpmControl(base.Content)
	if !changed {
		return nil, nil
	}
	return &agent.FileSpec{Path: l.FPMConf, Content: conf, Mode: 0o644}, nil
}

// refreshFPMControl gives every installed branch the panel's
// process_control_timeout once (fpmControl), without a reload: the branch's
// next one — the idle pool's right after it at the same start
// (refreshIdlePHPPools), the start's re-apply of the sites
// (refreshSiteConfigs), a site's apply — takes it up, and waits for the
// requests that run first (guardFPMReload), the branch being pending.
//
// A branch the panel has not made idle yet (the first start after an
// upgrade from 0.8) still has its distribution's php-fpm.conf, which on EL
// logs into Remi's log directory: the agent writes no php-fpm.conf that
// does (confcheck), so the line goes in on top of the idle step's own change
// of that file (fpmSyslogConf), both in one write here, and the idle step
// right after finds the file done and writes the pool alone. Once the branch
// is idle the file is the administrator's, a log file put back included,
// and the line goes in on top of it as it is.
func (s *Server) refreshFPMControl(ctx context.Context) {
	versions, err := s.db.ListPHPVersions(ctx)
	if err != nil {
		return
	}
	for _, v := range versions {
		l := phpLayout(s, v.Version)
		if v.Status != store.PHPInstalled || l == nil {
			continue
		}
		if done, _ := s.db.GetSetting(ctx, settingFPMControl(v.Version)); done == "yes" || done == fpmControlPending {
			continue
		}
		var base *agent.FileSpec
		if idle, _ := s.db.GetSetting(ctx, settingPHPDistroIdle(v.Version)); idle != "yes" {
			// An unreadable file is said by fpmControlConf's own read below.
			base, _ = s.fpmSyslogConf(ctx, l)
		}
		conf, err := s.fpmControlConf(ctx, l, base)
		if err != nil {
			s.log.Warn("php: process_control_timeout is not set; the next start tries again", "version", v.Version, "err", err)
			continue
		}
		if conf != nil {
			if _, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{*conf}, Validate: [][]string{l.FPMCheckArgv}, Origin: "php:" + v.Version}); err != nil {
				s.log.Warn("php: process_control_timeout is not set; the next start tries again", "version", v.Version, "err", err)
				continue
			}
			attrs := []any{"version", v.Version, "process_control_timeout", fpmControlTimeout, "conf", l.FPMConf}
			if base != nil {
				attrs = append(attrs, "error_log", "syslog")
			}
			s.log.Info("php: a reload of php-fpm lets the requests that run finish from the branch's next reload on", attrs...)
			s.setFPMControl(ctx, v.Version, fpmControlPending)
			continue
		}
		s.markFPMControl(ctx, v.Version)
	}
}

// markFPMControl remembers that the branch's php-fpm.conf has its
// process_control_timeout and its master runs with it: from then on the
// line is the administrator's.
func (s *Server) markFPMControl(ctx context.Context, version string) {
	s.setFPMControl(ctx, version, "yes")
}

// setFPMControl stores the branch's mark (settingFPMControl).
func (s *Server) setFPMControl(ctx context.Context, version, value string) {
	if err := s.db.SetSetting(context.WithoutCancel(ctx), settingFPMControl(version), value); err != nil {
		s.log.Warn("php: process_control_timeout is not remembered; the next start checks it again", "version", version, "err", err)
	}
}

// fpmControlWait is how long the first reload of a branch after its
// process_control_timeout was written waits for the requests that run: as
// long as the reloads after it let them (fpmControlTimeout).
const fpmControlWait = 30 * time.Second

// fpmBranch is a PHP branch by its version, its php-fpm unit and the
// php-fpm.conf its master reads.
type fpmBranch struct{ version, unit, conf string }

// sameUnit tells whether two names are one unit: systemd completes
// php8.4-fpm to php8.4-fpm.service, and a caller may name it either way.
func sameUnit(a, b string) bool { return systemd.UnitName(a) == systemd.UnitName(b) }

// fpmReloadsPending are the branches among the units to reload whose master
// still runs without the panel's process_control_timeout (fpmControlPending).
func (s *Server) fpmReloadsPending(ctx context.Context, units []string) []fpmBranch {
	if len(units) == 0 {
		return nil
	}
	versions, err := s.db.ListPHPVersions(ctx)
	if err != nil {
		return nil
	}
	var out []fpmBranch
	for _, v := range versions {
		l := phpLayout(s, v.Version)
		if l == nil || !slices.ContainsFunc(units, func(u string) bool { return sameUnit(u, l.FPMService) }) {
			continue
		}
		if st, _ := s.db.GetSetting(ctx, settingFPMControl(v.Version)); st == fpmControlPending {
			out = append(out, fpmBranch{v.Version, l.FPMService, l.FPMConf})
		}
	}
	return out
}

// lockFPMFirst takes the turn of each of the branches for its first reload
// (guardFPMReload), in the order of their versions, so that two calls that
// name the same branches never hold one each; the first reloads of other
// branches do not wait for these. It answers the branches it holds and how
// to let them go.
func (s *Server) lockFPMFirst(bs []fpmBranch) (held []string, unlock func()) {
	for _, b := range bs {
		held = append(held, b.version)
	}
	slices.Sort(held)
	held = slices.Compact(held)
	s.fpmFirstMu.Lock()
	if s.fpmFirst == nil {
		s.fpmFirst = map[string]*sync.Mutex{}
	}
	locks := make([]*sync.Mutex, len(held))
	for i, v := range held {
		if s.fpmFirst[v] == nil {
			s.fpmFirst[v] = &sync.Mutex{}
		}
		locks[i] = s.fpmFirst[v]
	}
	s.fpmFirstMu.Unlock()
	for _, m := range locks {
		m.Lock()
	}
	return held, func() {
		for i := len(locks) - 1; i >= 0; i-- {
			locks[i].Unlock()
		}
	}
}

// fpmStartSlack is how long after its php-fpm.conf was last written a
// master must have started for the panel to take it that the master read
// the file: php-fpm reads it before it reports itself started, and the
// agent tells the file's time in whole seconds.
const fpmStartSlack = 5 * time.Second

// fpmMaster is what a pending branch's master tells of the cut its next
// reload would make.
type fpmMaster int

const (
	// fpmMasterOld started before its process_control_timeout went in, or
	// the panel cannot tell: the reload waits.
	fpmMasterOld fpmMaster = iota
	// fpmMasterFresh started after: it runs with the line already — a
	// restart outside the panel's reloads, mp service stop and start, a
	// reboot — and its reload cuts nothing.
	fpmMasterFresh
	// fpmMasterDown does not run: no request runs to be cut, and the
	// master the call starts reads the line.
	fpmMasterDown
)

// fpmMasterOf asks systemd when the branch's master started and the agent
// when its php-fpm.conf was last written (the file's time is a fair
// witness: the agent writes only a file whose content differs, and puts a
// refused one back with its old times, dbConfigPending).
func (s *Server) fpmMasterOf(ctx context.Context, b fpmBranch) fpmMaster {
	svc, err := s.agent.Service(ctx, b.unit, "status")
	if err != nil {
		return fpmMasterOld
	}
	switch svc.Status.ActiveState {
	case "inactive", "failed":
		return fpmMasterDown
	case "active":
	default:
		return fpmMasterOld
	}
	if svc.Status.ActiveSince.IsZero() {
		return fpmMasterOld
	}
	st, err := s.agent.Stat(ctx, b.conf)
	if err != nil || len(st.Entries) == 0 || !st.Entries[0].Exists {
		return fpmMasterOld
	}
	mod, err := time.Parse(time.RFC3339, st.Entries[0].ModTime)
	if err != nil || !svc.Status.ActiveSince.After(mod.Add(fpmStartSlack)) {
		return fpmMasterOld
	}
	return fpmMasterFresh
}

// guardFPMReload runs call — one agent call that reloads the units in
// reload, restarts those in restart, and answers which it did — the way
// every reload of php-fpm goes. The first reload of a branch after the
// panel wrote its process_control_timeout (fpmControlPending) is carried
// out by a master that started with php-fpm's default 0, which cuts the
// requests that run: it waits for the pools to finish them first
// (waitPoolsIdle), for fpmFirstWait at most — under a load that never lets
// up, the reload cuts what runs then, once, and the log says how many. A
// restart cuts them whatever the setting (systemd stops the master and its
// workers), so it waits for nothing; neither does the reload of a master
// that does not run, or of one that started after the line went in
// (fpmMasterOf), which is marked at once. A pending branch that call
// reloaded or restarted runs with the line from then on: its mark becomes
// "yes", and its later reloads let the requests finish by themselves. A
// call that failed leaves the mark: the reload may not have happened. Only
// the branches pending before the call are marked — one whose line was
// written meanwhile may have been reloaded before that. One first reload of
// a branch runs at a time (lockFPMFirst): another of the same branch — a
// site's apply beside the start-up refresh — finds the mark "yes" in its
// turn and waits for nothing, while one of another branch goes its own way.
func (s *Server) guardFPMReload(ctx context.Context, logf func(string, ...any), reload, restart []string, call func() ([]string, error)) error {
	return s.guardFPMReloadUntil(ctx, ctx, logf, reload, restart, call)
}

// guardFPMReloadUntil is guardFPMReload whose wait for the pools ends with
// waitCtx as well, while the rest — the call, the marks — goes on with ctx:
// files already in place (guardedApply) are reloaded whatever ends the wait,
// or a retry would find them unchanged and reload nothing.
func (s *Server) guardFPMReloadUntil(ctx, waitCtx context.Context, logf func(string, ...any), reload, restart []string, call func() ([]string, error)) error {
	units := append(slices.Clone(reload), restart...)
	pending := s.fpmReloadsPending(ctx, units)
	if len(pending) == 0 {
		_, err := call()
		return err
	}
	held, unlock := s.lockFPMFirst(pending)
	defer unlock()
	// Asked again in turn: the first reload before this one may have ended
	// the mark. A branch whose line went in since is not this call's to
	// wait for or mark.
	pending = slices.DeleteFunc(s.fpmReloadsPending(ctx, units), func(b fpmBranch) bool { return !slices.Contains(held, b.version) })
	var wait []string
	for _, b := range pending {
		if !slices.ContainsFunc(reload, func(u string) bool { return sameUnit(u, b.unit) }) {
			continue
		}
		switch s.fpmMasterOf(ctx, b) {
		case fpmMasterFresh:
			logf("php-fpm: the master of %s started after process_control_timeout was written and runs with it; its reload cuts nothing", b.unit)
			s.markFPMControl(ctx, b.version)
		case fpmMasterDown:
		default:
			wait = append(wait, b.unit)
		}
	}
	if len(wait) > 0 {
		s.waitPoolsIdle(waitCtx, logf, wait, s.fpmFirstWait)
		if waitCtx.Err() != nil && ctx.Err() == nil {
			logf("php-fpm: the wait for the requests ended (%v); the files are in place, so %s reloads now and cuts what still runs", context.Cause(waitCtx), strings.Join(wait, ", "))
		}
	}
	done, err := call()
	if err != nil {
		return err
	}
	for _, b := range pending {
		if slices.ContainsFunc(done, func(u string) bool { return sameUnit(u, b.unit) }) {
			s.markFPMControl(ctx, b.version)
		}
	}
	return nil
}

// guardedApply is the agent's config/apply through guardFPMReload: a set
// whose Reload (or TryReload) names a pending branch's php-fpm waits for
// the requests that run, and one that reloaded or restarted it marks it.
// The agent reloads a set that is not forced only when it changed a file:
// such a set goes in two calls then — the files, checked as asked, and the
// reload through the guard only when one of them changed — so that a
// change that changes nothing (a setting given its own value again, an
// install done twice) waits for nothing.
func (s *Server) guardedApply(ctx context.Context, logf func(string, ...any), req *agent.ApplyConfigSetRequest) (*agent.ApplyConfigSetResponse, error) {
	reload := append(slices.Clone(req.Reload), req.TryReload...)
	if !req.Force && (len(req.Files) > 0 || len(req.Validate) > 0) && len(s.fpmReloadsPending(ctx, reload)) > 0 {
		files := *req
		files.Reload, files.Restart, files.TryReload = nil, nil, nil
		res, err := s.agent.ApplyConfigSet(ctx, &files)
		if err != nil || len(res.Written) == 0 {
			return res, err
		}
		// The files are in place: their reload goes out whatever ends the
		// wait before it — a client that leaves, a cancelled job, the API's
		// stop — since a retry would find them unchanged and reload nothing.
		then := &agent.ApplyConfigSetRequest{Validate: req.Validate, Reload: req.Reload, Restart: req.Restart, TryReload: req.TryReload, Force: true, Origin: req.Origin}
		dctx := context.WithoutCancel(ctx)
		var applied *agent.ApplyConfigSetResponse
		err = s.guardFPMReloadUntil(dctx, ctx, logf, reload, req.Restart, func() ([]string, error) {
			var err error
			if applied, err = s.agent.ApplyConfigSet(dctx, then); err != nil {
				return nil, err
			}
			return applied.Reloaded, nil
		})
		if err != nil {
			return nil, err
		}
		res.Reloaded = applied.Reloaded
		return res, nil
	}
	var res *agent.ApplyConfigSetResponse
	err := s.guardFPMReload(ctx, logf, reload, req.Restart, func() ([]string, error) {
		var err error
		if res, err = s.agent.ApplyConfigSet(ctx, req); err != nil {
			return nil, err
		}
		return res.Reloaded, nil
	})
	return res, err
}

// guardedService is a systemd action on a unit through guardFPMReload: a
// reload of a pending branch's php-fpm waits for the requests that run,
// and a reload or a restart marks it; every other action, and every other
// unit, goes as it is.
func (s *Server) guardedService(ctx context.Context, logf func(string, ...any), unit, action string) (*agent.ServiceResponse, error) {
	var reload, restart []string
	switch action {
	case "reload", "reload-or-restart", "try-reload-or-restart":
		reload = []string{unit}
	case "restart":
		restart = []string{unit}
	}
	var res *agent.ServiceResponse
	err := s.guardFPMReload(ctx, logf, reload, restart, func() ([]string, error) {
		var err error
		if res, err = s.agent.Service(ctx, unit, action); err != nil {
			return nil, err
		}
		return append(reload, restart...), nil
	})
	return res, err
}

// guardedRemove is the agent's paths/remove through guardFPMReload. The
// agent reloads only when it removed something: while a unit to reload is
// a pending branch's php-fpm, the paths go first (checked as asked), and
// the units reload one by one through guardedService only when something
// went — no wait for a removal that reloads nothing.
func (s *Server) guardedRemove(ctx context.Context, logf func(string, ...any), req *agent.RemovePathsRequest) (*agent.RemovePathsResponse, error) {
	if len(s.fpmReloadsPending(ctx, req.Reload)) == 0 {
		return s.agent.RemovePaths(ctx, req)
	}
	plain := *req
	plain.Reload = nil
	res, err := s.agent.RemovePaths(ctx, &plain)
	if err != nil || len(res.Removed) == 0 {
		return res, err
	}
	for _, u := range req.Reload {
		if _, err := s.guardedService(ctx, logf, u, "reload-or-restart"); err != nil {
			return nil, fmt.Errorf("paths removed but reload of %s failed: %w", u, err)
		}
	}
	return res, nil
}

// infof is a logf for what runs without a job: the start-up refresh, the
// work of a request.
func (s *Server) infof(format string, args ...any) { s.log.Info(fmt.Sprintf(format, args...)) }

// fpmValue is an ini value without its comment, blanks and quotes.
func fpmValue(v string) string {
	v = strings.Trim(v, " \t")
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		if end := strings.IndexByte(v[1:], v[0]); end >= 0 {
			return v[1 : 1+end]
		}
	}
	if i := strings.IndexByte(v, ';'); i >= 0 {
		v = v[:i]
	}
	return strings.Trim(v, " \t")
}

// settingPHPDistroIdle is "yes" once the panel made the distribution's pool
// of the branch idle and, on EL, sent its master's log to syslog: after that
// the files are left as the administrator keeps them.
func settingPHPDistroIdle(version string) string { return "php.distro_idle." + version }

// refreshIdlePHPPools makes the distribution's pool of every installed branch
// idle at start, and on EL sends its master's log to syslog, for a branch
// that has not been made so yet: one an older panel installed, or one whose
// first attempt failed. A branch made so before keeps what the administrator
// did with the files since; a change is logged here and named by the doctor
// (phpDistroChecks), and only a pool file that is missing is written again —
// or one in an earlier build's words, which gets today's (rewordIdlePool).
// Only the two files of a branch are written, and only when they differ;
// php-fpm -t checks them, and the branch's php-fpm is reloaded then.
func (s *Server) refreshIdlePHPPools(ctx context.Context) {
	versions, err := s.db.ListPHPVersions(ctx)
	if err != nil {
		return
	}
	for _, v := range versions {
		l := phpLayout(s, v.Version)
		if v.Status != store.PHPInstalled || l == nil {
			continue
		}
		if done, _ := s.db.GetSetting(ctx, settingPHPDistroIdle(v.Version)); done == "yes" {
			s.recheckPHPDistro(ctx, l)
			continue
		}
		complete, err := s.idlePHPDistro(ctx, l, true)
		if err != nil {
			s.log.Warn("php: the distribution's pool; the next start tries again", "version", v.Version, "err", err)
			continue
		}
		if complete {
			s.markPHPDistroIdle(ctx, v.Version)
		}
	}
}

// markPHPDistroIdle remembers that the branch's distribution files are the
// panel's way now.
func (s *Server) markPHPDistroIdle(ctx context.Context, version string) {
	if err := s.db.SetSetting(context.WithoutCancel(ctx), settingPHPDistroIdle(version), "yes"); err != nil {
		s.log.Warn("php: the idle pool is not remembered; the next start checks it again", "version", version, "err", err)
	}
}

// phpDistro is what a branch's distribution files are now (phpDistroState).
type phpDistro struct {
	// pool is "idle", "changed" or "missing"; "" without the pool
	// directory (the packages removed by hand). The idle pool is the
	// panel's whatever its comments say: its directives are what php-fpm
	// runs (idlePoolDirectives). earlier: the file is an earlier build's
	// text of it word for word (confcheck.EarlierIdlePools), whose comment
	// recheckPHPDistro brings up to date.
	pool    string
	earlier bool
	// syslog: the master logs to syslog (always so off EL); confErr says
	// why php-fpm.conf could not be read.
	syslog  bool
	confErr error
}

// phpDistroState reads what a branch's distribution files are now.
func (s *Server) phpDistroState(ctx context.Context, l *osprofile.PHPLayout) (phpDistro, error) {
	st, err := s.agent.Stat(ctx, l.PoolDir)
	if err != nil {
		return phpDistro{}, err
	}
	if len(st.Entries) != 1 || !st.Entries[0].Exists || !st.Entries[0].IsDir {
		return phpDistro{syslog: true}, nil
	}
	idle, err := s.idlePHPPool(l)
	if err != nil {
		return phpDistro{}, err
	}
	var d phpDistro
	cur, err := s.agent.ReadFile(ctx, idle.Path, 64<<10)
	var ae *agent.Error
	switch {
	// The agent answers a missing file with nothing, the demo's with 404.
	case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
		d.pool = "missing"
	case err != nil:
		return phpDistro{}, err
	case cur.Content == "" && !cur.Truncated:
		d.pool = "missing"
	case cur.Truncated || !slices.Equal(idlePoolDirectives(cur.Content), idlePoolDirectives(idle.Content)):
		d.pool = "changed"
	default:
		d.pool = "idle"
		d.earlier = slices.Contains(confcheck.EarlierIdlePools(s.cfg.RunDir, idle.Path), cur.Content)
	}
	conf, err := s.fpmSyslogConf(ctx, l)
	d.syslog, d.confErr = err == nil && conf == nil, err
	return d, nil
}

// idlePoolDirectives are the lines of a pool file php-fpm acts on: all but
// the blank ones and the comments (";" first), each as written. A pool that
// differs from the idle pool in its comments alone — an earlier build's
// wording, a note an administrator added — is the idle pool all the same;
// one that differs in anything else is not, spacing included, and so is a
// line with "#" first, which php-fpm since PHP 7 reads as a name rather
// than a comment.
func idlePoolDirectives(content string) []string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		if s := strings.Trim(line, " \t"); s != "" && s[0] != ';' {
			out = append(out, line)
		}
	}
	return out
}

// recheckPHPDistro looks at the distribution's files of a branch the panel
// made idle before: a missing pool is written again, a changed one is the
// administrator's and only logged, and an earlier build's text of the idle
// pool gets today's.
func (s *Server) recheckPHPDistro(ctx context.Context, l *osprofile.PHPLayout) {
	d, err := s.phpDistroState(ctx, l)
	if err != nil {
		s.log.Warn("php: the distribution's pool", "version", l.Version, "err", err)
		return
	}
	switch d.pool {
	case "missing":
		// The pool alone: php-fpm.conf stays as the administrator keeps it.
		if _, err := s.idlePHPDistro(ctx, l, false); err != nil {
			s.log.Warn("php: the distribution's pool is missing and cannot be written", "version", l.Version, "err", err)
		}
	case "idle":
		if d.earlier {
			s.rewordIdlePool(ctx, l)
		}
	case "changed":
		s.log.Warn("php: the distribution's pool is not the panel's idle pool any more; left as it is (mp doctor)", "version", l.Version, "pool", phpDistroPool(l))
	}
	if !d.syslog && d.confErr == nil {
		s.log.Warn("php: the php-fpm master logs into a file again; left as it is (mp doctor)", "version", l.Version, "conf", l.FPMConf)
	}
}

// rewordIdlePool writes today's text of the idle pool over an earlier
// build's (phpDistro.earlier), once: the comment of 0.9.0's development
// builds tells an administrator their changes are reverted at every start,
// which the panel no longer does. The pool stays what it was, so php-fpm -t
// checks the file and nothing is reloaded.
func (s *Server) rewordIdlePool(ctx context.Context, l *osprofile.PHPLayout) {
	pool, err := s.idlePHPPool(l)
	if err != nil {
		return
	}
	res, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{
		Files: []agent.FileSpec{pool}, Validate: [][]string{l.FPMCheckArgv}, Origin: "php:" + l.Version,
	})
	if err != nil {
		s.log.Warn("php: the idle pool keeps its earlier comment; the next start tries again", "version", l.Version, "err", err)
		return
	}
	if len(res.Written) > 0 {
		s.log.Info("php: the idle pool's comment brought up to date", "version", l.Version, "pool", pool.Path)
	}
}

// idlePHPDistro brings one branch's pool — and with conf its php-fpm.conf —
// to what the panel leaves them, and tells whether both are so now.
func (s *Server) idlePHPDistro(ctx context.Context, l *osprofile.PHPLayout, conf bool) (bool, error) {
	// Packages removed by hand take the pool directory along, and
	// config/apply would make it again for a php-fpm that is not there.
	st, err := s.agent.Stat(ctx, l.PoolDir)
	if err != nil {
		return false, err
	}
	if len(st.Entries) != 1 || !st.Entries[0].Exists || !st.Entries[0].IsDir {
		return false, nil
	}
	pool, err := s.idlePHPPool(l)
	if err != nil {
		return false, err
	}
	var files []agent.FileSpec
	// A pool file that is missing (the agent answers with nothing; the
	// demo's with 404) is written: the master needs a pool.
	cur, err := s.agent.ReadFile(ctx, pool.Path, 64<<10)
	var ae *agent.Error
	switch {
	case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
		files = append(files, pool)
	case err != nil:
		return false, err
	case cur.Truncated || cur.Content != pool.Content:
		files = append(files, pool)
	}
	complete := true
	if !conf {
		complete = false
	} else if c, err := s.fpmSyslogConf(ctx, l); err != nil {
		s.log.Warn("php: the php-fpm master keeps its log file", "version", l.Version, "err", err)
		complete = false
	} else if c != nil {
		files = append(files, *c)
	}
	if len(files) == 0 {
		return complete, nil
	}
	// The idle pool listens in the panel's socket directory, which php-fpm
	// needs to start: made as at an installation, should it be missing.
	if _, err := s.agent.EnsureDirs(ctx, &agent.EnsureDirsRequest{Dirs: []agent.DirSpec{{Path: path.Join(s.cfg.RunDir, "php"), Mode: 0o755, Owner: "root", Group: "root"}}}); err != nil {
		return false, err
	}
	// The first start of an upgrade from 0.8 reloads the branch here first,
	// after its process_control_timeout went in (refreshFPMControl): this
	// reload waits for the requests that run (guardFPMReload).
	res, err := s.guardedApply(ctx, s.infof, &agent.ApplyConfigSetRequest{
		Files: files, Validate: [][]string{l.FPMCheckArgv}, Reload: []string{l.FPMService}, Origin: "php:" + l.Version,
	})
	if err != nil {
		return false, err
	}
	if len(res.Written) > 0 {
		s.log.Info("php: the distribution's pool is idle", "version", l.Version, "written", res.Written)
	}
	return complete, nil
}

// phpDistroChecks are the doctor's word on the distribution's pools: one the
// panel has not made idle yet, and one an administrator changed since.
func (s *Server) phpDistroChecks(ctx context.Context) []apitypes.Check {
	versions, err := s.db.ListPHPVersions(ctx)
	if err != nil {
		return nil
	}
	var out []apitypes.Check
	for _, v := range versions {
		l := phpLayout(s, v.Version)
		if v.Status != store.PHPInstalled || l == nil {
			continue
		}
		name := "php " + v.Version + " pool www"
		d, err := s.phpDistroState(ctx, l)
		switch {
		case err != nil:
			out = append(out, check(name, "warn", err.Error()))
			continue
		case d.pool == "":
			continue
		}
		if done, _ := s.db.GetSetting(ctx, settingPHPDistroIdle(v.Version)); done != "yes" {
			out = append(out, check(name, "warn", "the panel has not made the distribution's pool "+phpDistroPool(l)+" idle yet; it tries at every start of the API (journalctl -u monopanel-api)"))
			continue
		}
		var why []string
		if d.pool == "changed" {
			why = append(why, phpDistroPool(l)+" is not the panel's idle pool any more. The distribution's pool there runs PHP as "+s.profile.Web().ApacheUser+", the web server's account, which can reach root through what the root php-fpm master keeps in that account's directories; nothing of the panel sends requests to it, what you send there runs that way. The panel leaves the file as it is; to have the idle pool back, remove the file and restart monopanel-api")
		}
		switch {
		case d.confErr != nil:
			why = append(why, "cannot read "+l.FPMConf+": "+d.confErr.Error())
		case !d.syslog:
			why = append(why, l.FPMConf+" has the php-fpm master log into a file again, in a directory the apache account may write: set error_log = syslog there")
		}
		if len(why) > 0 {
			out = append(out, check(name, "warn", strings.Join(why, "; ")))
		}
	}
	return out
}
