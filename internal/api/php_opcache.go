package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
)

// One php-fpm master runs the pools of every account on a PHP branch, and
// what the master makes at its start they all share: the OPcache segment
// and, where the extension is on, APCu's cache.
//
// OPcache finds a script by its path and by default serves it from the cache
// to any worker, whoever may read the file: the rights of the accounts on
// each other's files end there. opcache.validate_permission has it check
// that the worker may read the file first, and opcache.validate_root keeps
// the same path below different roots apart. Both are settings of the
// master, read when it starts: neither ini_set() nor .user.ini takes them
// back. They go into the panel's ini, 99-monopanel.ini, of which the start of
// the panel brings php-fpm's copy up to date (refreshPHPFPMInis).
// opcache.restrict_api is not set: it would have opcache_reset() and
// opcache_invalidate() of the sites that call them after a deploy fail.
//
// One thing does take them back: PHP_ADMIN_VALUE, a parameter of a FastCGI
// request, which php-fpm applies to the worker whatever the setting. nginx
// sends none, but whoever can open the pool's socket sends what they like. So
// the socket is root's, open to nginx's group alone, and the agent gives one
// that is there to root when the pool's file does (internal/agent,
// poolsockets.go); a site made before that gets such a pool as every change
// of a template reaches it (refreshSiteConfigs). In Apache mode the account's
// Apache has to open the socket, and it runs as the account: there the check
// holds back nobody who means to get past it, and the doctor says so where
// the branch serves other accounts (openPools).
//
// APCu has no such setting. A branch gets it only on request
// (osprofile.SharedCacheExtension), and the doctor names a branch where it is
// on and serves more than one account (phpSharedCacheCheck).

// phpIniMax is the most of a branch's ini file the panel reads.
const phpIniMax = 64 << 10

// panelIni is the panel's ini file in each of a branch's ini directories.
const panelIni = "99-monopanel.ini"

// fpmReadsIni says whether php-fpm reads the ini files of dir, one of the
// branch's IniDirs: all of them but Debian's cli/conf.d; Remi has a single
// php.d for both.
func fpmReadsIni(l *osprofile.PHPLayout, dir string) bool {
	return dir != l.CLIIniDir || len(l.IniDirs) == 1
}

// fpmIniFile is the one of a branch's rendered ini files (phpIniFiles) that
// php-fpm reads; the zero FileSpec when it is not among them.
func fpmIniFile(l *osprofile.PHPLayout, files []agent.FileSpec) agent.FileSpec {
	for _, f := range files {
		if fpmReadsIni(l, path.Dir(f.Path)) {
			return f
		}
	}
	return agent.FileSpec{}
}

// opcacheUnchecked says whether the installed PHP of a branch has an OPcache
// without opcache.validate_permission (5.6 before 5.6.29, 7.0 before 7.0.14):
// its sites run without OPcache. Asked of the package as it is installed now,
// and of the recorded version when the agent cannot tell; not known counts as
// without it. Every later branch has the setting, and nothing is asked.
func (s *Server) opcacheUnchecked(ctx context.Context, l *osprofile.PHPLayout) bool {
	if osprofile.OpcacheChecksPermission(l.Version, "") {
		return false
	}
	return !osprofile.OpcacheChecksPermission(l.Version, s.phpPackageVersion(ctx, l))
}

// phpPackageVersion is the version of the branch's installed FPM package, ""
// when nothing says it.
func (s *Server) phpPackageVersion(ctx context.Context, l *osprofile.PHPLayout) string {
	if q, err := s.agent.Pkg(ctx, "query", l.FPMPackage); err == nil {
		return q.Installed[l.FPMPackage]
	}
	if row, err := s.db.GetPHPVersion(ctx, l.Version); err == nil {
		return row.PackageVersion
	}
	return ""
}

// iniLast is the value a php.ini text gives a key: the last one wins.
func iniLast(text, key string) (value string, ok bool) {
	for _, line := range strings.Split(text, "\n") {
		if k, v, cut := strings.Cut(line, "="); cut && strings.TrimSpace(k) == key {
			value, ok = fpmValue(strings.TrimRight(v, "\r")), true
		}
	}
	return value, ok
}

// settingOpcacheMark is opcacheMarked once the branch's php-fpm runs with an
// ini that has OPcache check who may read a script, or has OPcache off. Any
// other text says why the last start did not get there: the doctor shows it.
// Without the mark a start reloads the branch even when the file is right
// already: the file may have gone in without a reload (a site's apply on
// Remi writes it for the command line), or the API stopped between the two.
func settingOpcacheMark(version string) string { return "php.opcache_permission." + version }

const opcacheMarked = "yes"

// opcacheMarkOf is the mark of a branch whose php-fpm was reloaded with file.
func opcacheMarkOf(file agent.FileSpec) string {
	if v, _ := iniLast(file.Content, "opcache.validate_permission"); iniOn(v) {
		return opcacheMarked
	}
	if v, ok := iniLast(file.Content, "opcache.enable"); ok && !iniOn(v) {
		return opcacheMarked
	}
	return ""
}

func (s *Server) setOpcacheMark(ctx context.Context, version, mark string) {
	if err := s.db.SetSetting(context.WithoutCancel(ctx), settingOpcacheMark(version), mark); err != nil {
		s.log.Warn("php: the state of the branch's OPcache is not remembered; the next start checks it again", "version", version, "err", err)
	}
}

// fpmIniMove is a branch php-fpm was reloaded for with a new text of the
// panel's ini: what the file held before (was; there: it existed), to put
// back should php-fpm not stay up with it. ran: php-fpm ran before.
type fpmIniMove struct {
	layout *osprofile.PHPLayout
	file   agent.FileSpec
	was    string
	there  bool
	ran    bool
}

// refreshPHPFPMInis brings php-fpm's copy of the panel's ini up to date at
// start, for every installed branch: Debian's fpm/conf.d, Remi's php.d that
// the command line shares. A branch is reloaded once, when its file changed —
// php-fpm -t passes it first, and requests that run finish (guardedApply) —,
// or when nothing says php-fpm has read the file since (settingOpcacheMark).
// What the file holds is the template's say, an administrator's override
// included. A branch whose php-fpm does not take the file gets its old one
// back, and the others go on.
func (s *Server) refreshPHPFPMInis(ctx context.Context) {
	versions, err := s.db.ListPHPVersions(ctx)
	if err != nil {
		return
	}
	var moved []*fpmIniMove
	for _, v := range versions {
		l := phpLayout(s, v.Version)
		if v.Status != store.PHPInstalled || l == nil {
			continue
		}
		m, err := s.refreshPHPFPMIni(ctx, l)
		switch {
		case err != nil && ctx.Err() != nil:
			return // the API stops: the next start goes on from here
		case err != nil:
			s.fpmIniNotTaken(ctx, v.Version, err)
		case m != nil:
			moved = append(moved, m)
		}
	}
	s.settleFPMInis(ctx, moved)
}

// fpmIniNotTaken says that a branch did not get the panel's ini at this
// start. One whose php-fpm runs with an earlier text that has the check keeps
// its mark: what the doctor asks about is there.
func (s *Server) fpmIniNotTaken(ctx context.Context, version string, err error) {
	s.log.Warn("php: php-fpm did not get the panel's ini; the next start tries again", "version", version, "err", err)
	if mark, _ := s.db.GetSetting(ctx, settingOpcacheMark(version)); mark != opcacheMarked {
		s.setOpcacheMark(ctx, version, oneLine(err.Error(), 400))
	}
}

// refreshPHPFPMIni is refreshPHPFPMInis for one branch: nil when there was
// nothing to do.
func (s *Server) refreshPHPFPMIni(ctx context.Context, l *osprofile.PHPLayout) (*fpmIniMove, error) {
	// Packages removed by hand: config/apply would make the directory again
	// for a php-fpm that is not there (idlePHPDistro).
	st, err := s.agent.Stat(ctx, l.PoolDir)
	if err != nil {
		return nil, err
	}
	if len(st.Entries) != 1 || !st.Entries[0].Exists || !st.Entries[0].IsDir {
		return nil, nil
	}
	files, err := s.phpIniFiles(ctx, l, false)
	if err != nil {
		return nil, err
	}
	m := &fpmIniMove{layout: l, file: fpmIniFile(l, files), ran: true}
	if m.was, m.there, err = s.readPHPIni(ctx, m.file.Path); err != nil {
		return nil, err
	}
	if s.branchRunsPools(ctx, l.Version) {
		m.file.Content = s.deferShortOpenTag(m.file.Path, m.was, m.file.Content)
	}
	same := m.there && m.was == m.file.Content
	if same {
		if mark, _ := s.db.GetSetting(ctx, settingOpcacheMark(l.Version)); mark == opcacheMarked || opcacheMarkOf(m.file) == "" {
			return nil, nil
		}
	}
	if svc, err := s.agent.Service(ctx, l.FPMService, "status"); err == nil && fpmDown(svc.Status.ActiveState) {
		m.ran = false
	}
	// TryReload: a branch an administrator stopped stays stopped, and reads
	// the file when it starts.
	_, err = s.guardedApply(ctx, s.infof, &agent.ApplyConfigSetRequest{
		Files: []agent.FileSpec{m.file}, Validate: [][]string{l.FPMCheckArgv}, TryReload: []string{l.FPMService}, Force: same, Origin: "php:" + l.Version,
	})
	if err != nil {
		return nil, s.fpmIniBack(ctx, m, err)
	}
	return m, nil
}

// readPHPIni reads an ini file of a branch; there is false when it is not
// there.
func (s *Server) readPHPIni(ctx context.Context, p string) (content string, there bool, err error) {
	cur, err := s.agent.ReadFile(ctx, p, phpIniMax)
	var ae *agent.Error
	switch {
	// The agent answers a missing file with nothing, the demo's with 404.
	case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
		return "", false, nil
	case err != nil:
		return "", false, err
	case cur.Truncated:
		return "", false, fmt.Errorf("%s is larger than %d bytes", p, phpIniMax)
	}
	return cur.Content, !cur.Missing, nil
}

func fpmDown(state string) bool { return state == "inactive" || state == "failed" }

// settleFPMInis watches the branches reloaded with a new ini until each has
// stayed up for a moment (fpmReexecSettle), all of them at once, and marks
// them; one that went down gets its old file back and starts with it.
func (s *Server) settleFPMInis(ctx context.Context, moved []*fpmIniMove) {
	deadline := time.Now().Add(s.fpmReexecSettle)
	for len(moved) > 0 {
		moved = slices.DeleteFunc(moved, func(m *fpmIniMove) bool {
			if !m.ran {
				return false
			}
			svc, err := s.agent.Service(ctx, m.layout.FPMService, "status")
			if err != nil || !fpmDown(svc.Status.ActiveState) {
				return false
			}
			s.fpmIniNotTaken(ctx, m.layout.Version, s.fpmIniBack(ctx, m, fmt.Errorf("%s is %s after its reload with the new %s", m.layout.FPMService, svc.Status.ActiveState, m.file.Path)))
			return true
		})
		left := time.Until(deadline)
		if left <= 0 || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(min(left, 500*time.Millisecond)):
		}
	}
	for _, m := range moved {
		s.setOpcacheMark(ctx, m.layout.Version, opcacheMarkOf(m.file))
		s.log.Info("php: the ini php-fpm reads is up to date", "version", m.layout.Version, "file", m.file.Path)
	}
}

// fpmIniBack puts back what a branch's ini held before a write or a reload
// that failed with cause, and has php-fpm run with it again; it answers cause
// with what came of that. A refusal of php-fpm -t changed nothing: the agent
// put the file back. When the agent gave no answer nothing is put back
// blindly: the next start compares the file again.
func (s *Server) fpmIniBack(ctx context.Context, m *fpmIniMove, cause error) error {
	if agentNoAnswer(cause) {
		return cause
	}
	ctx = context.WithoutCancel(ctx)
	if now, there, err := s.readPHPIni(ctx, m.file.Path); err != nil || (now == m.was && there == m.there) {
		return cause
	}
	l := m.layout
	var reload []string
	if m.ran {
		reload = []string{l.FPMService} // reload-or-restart: it may be down
	}
	var err error
	if m.there {
		old := m.file
		old.Content = m.was
		_, err = s.guardedApply(ctx, s.infof, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{old}, Validate: [][]string{l.FPMCheckArgv}, Reload: reload, Force: true, Origin: "php:" + l.Version + ":restore"})
	} else {
		_, err = s.guardedRemove(ctx, s.infof, &agent.RemovePathsRequest{Paths: []string{m.file.Path}, Validate: [][]string{l.FPMCheckArgv}, Reload: reload})
	}
	if err != nil {
		return fmt.Errorf("%w; putting the previous file back: %w", cause, err)
	}
	return fmt.Errorf("%w; the previous file is back", cause)
}

// fpmIniSetting is what php-fpm of a branch reads for a key from its ini
// files, and the file that says it: the last file of the scan directory
// that sets it, or php.ini. file is "" when none does.
type fpmIniSetting struct{ value, file string }

// fpmIniSettings reads the keys as php-fpm of the branch does: php.ini
// first, then the scan directory's files by name, the last one winning. Read
// from the last back, and no further than it takes: the panel's file sorts
// near the end and sets what the panel asks about.
func (s *Server) fpmIniSettings(ctx context.Context, l *osprofile.PHPLayout, keys ...string) (map[string]fpmIniSetting, error) {
	dir := l.IniDirs[0]
	list, err := s.agent.ListDir(ctx, dir)
	if err != nil {
		return nil, err
	}
	names := []string{panelIni}
	for _, e := range list.Entries {
		if !e.IsDir && strings.HasSuffix(e.Name, ".ini") {
			names = append(names, e.Name)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	slices.Reverse(names)
	files := make([]string, 0, len(names)+1)
	for _, n := range names {
		files = append(files, path.Join(dir, n))
	}
	out := map[string]fpmIniSetting{}
	for _, file := range append(files, path.Join(l.FPMConfDir, "php.ini")) {
		text, _, err := s.readPHPIni(ctx, file)
		if err != nil {
			// Debian's conf.d links to mods-available, and the agent follows
			// no link: the file it names holds the settings.
			_, mod, _ := strings.Cut(path.Base(file), "-")
			if s.profile.Family() != osprofile.FamilyDebian || mod == "" {
				continue
			}
			if text, _, err = s.readPHPIni(ctx, path.Join("/etc/php", l.Version, "mods-available", mod)); err != nil {
				continue
			}
		}
		for _, k := range keys {
			if _, found := out[k]; found {
				continue
			}
			if v, ok := iniLast(text, k); ok {
				out[k] = fpmIniSetting{v, file}
			}
		}
		if len(out) == len(keys) {
			break
		}
	}
	return out, nil
}

// phpOpcacheCheck is the doctor's word on the OPcache the accounts of a
// branch share: whether what php-fpm reads has it check who may read a
// script. A template of the administrator's may lack the setting, a file of
// theirs may take it back, and a branch may not have taken the panel's file
// at the last start. A branch whose PHP has no such check, and therefore runs
// without OPcache, is named as well.
func (s *Server) phpOpcacheCheck(ctx context.Context) *apitypes.Check {
	const perm, enable, tmpl = "opcache.validate_permission", "opcache.enable", "php/monopanel.ini.tmpl"
	versions, err := s.db.ListPHPVersions(ctx)
	if err != nil {
		return nil
	}
	var lacking, off []string
	on := map[string]bool{} // the branches with something to share
	checked := 0
	for _, v := range versions {
		l := phpLayout(s, v.Version)
		if v.Status != store.PHPInstalled || l == nil {
			continue
		}
		got, err := s.fpmIniSettings(ctx, l, perm, enable)
		if err != nil {
			continue
		}
		checked++
		enabled := got[enable].file == "" || iniOn(got[enable].value)
		unchecked := s.opcacheUnchecked(ctx, l)
		mark, _ := s.db.GetSetting(ctx, settingOpcacheMark(v.Version))
		switch {
		case !enabled && unchecked:
			off = append(off, strings.TrimSpace("PHP "+v.Version+" "+s.phpPackageVersion(ctx, l)))
			continue
		case !enabled, !s.opcacheLoaded(ctx, v.Version):
			continue // nothing is cached
		}
		on[v.Version] = true
		if !unchecked && iniOn(got[perm].value) {
			if mark != "" && mark != opcacheMarked {
				lacking = append(lacking, fmt.Sprintf("PHP %s: %s has the setting, php-fpm was not reloaded with it (%s): systemctl restart monopanel-api tries again", v.Version, got[perm].file, mark))
			}
			continue
		}
		lines := perm + " = 1 and opcache.validate_root = 1"
		if unchecked {
			lines = enable + " = 0 (this build of PHP has no " + perm + ")"
		}
		_, override, _ := s.render.Source(tmpl)
		own := path.Join(l.IniDirs[0], panelIni)
		say := got[perm].file
		if unchecked {
			say = got[enable].file
		}
		switch {
		case say != "" && say != own:
			lacking = append(lacking, fmt.Sprintf("PHP %s: %s decides it; set %s there or remove its line, then systemctl reload %s", v.Version, say, lines, l.FPMService))
		case override:
			lacking = append(lacking, fmt.Sprintf("PHP %s: the override %s does not set it; add %s to it, then systemctl restart monopanel-api", v.Version, path.Join(s.cfg.TemplatesDir, tmpl), lines))
		case mark != "" && mark != opcacheMarked:
			lacking = append(lacking, fmt.Sprintf("PHP %s: the panel's last start did not switch it on (%s); systemctl restart monopanel-api tries again", v.Version, mark))
		default:
			lacking = append(lacking, fmt.Sprintf("PHP %s: %s lacks it; systemctl restart monopanel-api writes it (journalctl -u monopanel-api says why it did not)", v.Version, own))
		}
	}
	if checked == 0 {
		return nil
	}
	note := ""
	if len(off) > 0 {
		note = "; OPcache is off for the sites of " + strings.Join(off, ", ") + ": that build of PHP cannot check it (5.6.29 and 7.0.14 can), mp stack upgrade php installs the one of the repository"
	}
	var warn []string
	if len(lacking) > 0 {
		warn = append(warn, "the accounts of a PHP branch share its OPcache, and php-fpm does not check that a site may read a script before it serves the script from there ("+perm+"): "+strings.Join(lacking, "; "))
	}
	if open := s.openPools(ctx, on); len(open) > 0 {
		warn = append(warn, "an account that can open the socket of its pool can switch the check of the shared OPcache off for itself, and read the scripts of the branch's other accounts: "+strings.Join(open, "; "))
	}
	if len(warn) > 0 {
		c := check("php opcache", "warn", strings.Join(warn, "; ")+note)
		return &c
	}
	c := check("php opcache", "ok", "php-fpm serves a script from the shared OPcache only to a site that may read its file"+note)
	return &c
}

// openPools are the sites of the branches given whose pools' sockets their
// accounts can open, a line a branch and cause, for the branches that serve
// more than one account: those in Apache mode, whose account's Apache connects
// as the account, and those in fpm mode whose pool is still one of before —
// an apply that failed, a template of the administrator's.
func (s *Server) openPools(ctx context.Context, branches map[string]bool) []string {
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return nil
	}
	accounts := branchAccounts(sites)
	apache, stale := map[string][]string{}, map[string][]string{}
	for _, site := range sites {
		if !branches[site.PHPVersion] || len(accounts[site.PHPVersion]) < 2 || !runsPool(site) {
			continue
		}
		u, err := s.db.GetUserByID(ctx, site.UserID)
		if err != nil || u.UnixUID == nil {
			continue
		}
		if uid, ok := s.poolSocketUID(s.layoutFor(site, u).socket); !ok || uid != *u.UnixUID {
			continue
		}
		if site.Mode == store.ModeApache {
			apache[site.PHPVersion] = append(apache[site.PHPVersion], site.Domain)
		} else {
			stale[site.PHPVersion] = append(stale[site.PHPVersion], site.Domain)
		}
	}
	var out []string
	for _, v := range slices.Sorted(maps.Keys(branches)) {
		if len(apache[v]) > 0 {
			out = append(out, fmt.Sprintf("PHP %s: %s in Apache mode, where the account's own Apache needs the socket (mp site set <domain> --mode fpm closes it; so does a PHP branch no other account uses)", v, firstFew(apache[v])))
		}
		if len(stale[v]) > 0 {
			fix := "mp site apply <domain>"
			if _, override, _ := s.render.Source("php-fpm/pool.conf.tmpl"); override {
				fix = "the override " + path.Join(s.cfg.TemplatesDir, "php-fpm/pool.conf.tmpl") + " may give it to the account: listen.owner = {{ .ListenOwner }} there, then mp site apply <domain>"
			}
			out = append(out, fmt.Sprintf("PHP %s: %s, whose socket is still the account's (%s)", v, firstFew(stale[v]), fix))
		}
	}
	return out
}

// firstFew names five domains and counts the rest.
func firstFew(domains []string) string {
	if len(domains) <= 5 {
		return strings.Join(domains, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(domains[:5], ", "), len(domains)-5)
}

// socketUID is the owner of the socket at p; ok is false when there is none.
func socketUID(p string) (uid int, ok bool) {
	st, err := os.Lstat(p)
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return 0, false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(sys.Uid), true
}

// runsPool says whether a site has a pool: a proxy site has none, nor has a
// suspended one.
func runsPool(site *store.Site) bool {
	return site.PHPVersion != "" && site.Mode != store.ModeProxy && site.Status != store.SiteDeleting && site.Status != store.SiteSuspended
}

// branchAccounts are the accounts with a pool on each PHP branch.
func branchAccounts(sites []*store.Site) map[string]map[int64]bool {
	out := map[string]map[int64]bool{}
	for _, site := range sites {
		if !runsPool(site) {
			continue
		}
		if out[site.PHPVersion] == nil {
			out[site.PHPVersion] = map[int64]bool{}
		}
		out[site.PHPVersion][site.UserID] = true
	}
	return out
}

// opcacheLoaded says whether php-fpm of the branch loads OPcache; yes when
// the panel cannot tell.
func (s *Server) opcacheLoaded(ctx context.Context, version string) bool {
	mods, err := s.phpModules(ctx, version)
	if err != nil {
		return true
	}
	for _, m := range mods {
		if m.Name == "opcache" {
			return m.Enabled && m.Missing == ""
		}
	}
	return true
}

// phpSharedCacheCheck is the doctor's word on APCu in a branch that serves
// more than one account: its cache is one for all of them, and no setting
// parts it. A panel before this one installed it with every branch, and the
// sites may use it, so it stays on until the administrator switches it off.
func (s *Server) phpSharedCacheCheck(ctx context.Context) *apitypes.Check {
	versions, err := s.db.ListPHPVersions(ctx)
	if err != nil {
		return nil
	}
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return nil
	}
	accounts := branchAccounts(sites)
	var shared []string
	for _, v := range versions {
		n := len(accounts[v.Version])
		if v.Status != store.PHPInstalled || n < 2 {
			continue
		}
		mods, err := s.phpModules(ctx, v.Version)
		if err != nil {
			continue
		}
		for _, m := range mods {
			if m.SharedCache && m.Enabled && m.Missing == "" {
				shared = append(shared, fmt.Sprintf("PHP %s %s, %d accounts (mp php ext disable %s %s)", v.Version, m.Name, n, v.Version, m.Name))
			}
		}
	}
	if len(shared) == 0 {
		return nil
	}
	c := check("php shared cache", "warn", "an extension whose cache is common to every account of its branch is on: "+strings.Join(shared, "; ")+". A site can read and change what the others keep there. Switch it off once no site needs it: a site that asks for the extension without a fallback stops working without it")
	return &c
}
