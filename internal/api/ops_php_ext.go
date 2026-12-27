package api

import (
	"context"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
)

// criticalExtensions are the ones a typical site stops working without. They
// can still be switched off — the administrator is root here — but the panel
// says so first.
var criticalExtensions = map[string]bool{
	"mysqlnd": true, "pdo": true, "pdo_mysql": true, "mysqli": true,
	"mbstring": true, "xml": true, "dom": true, "simplexml": true,
	"session": true, "json": true, "curl": true, "opcache": true,
}

type phpExtInput struct {
	Version string `path:"version" pattern:"^[578]\\.[0-9]$"`
}

type phpExtOutput struct {
	Body apitypes.PHPExtensions
}

type phpExtToggleInput struct {
	Version string `path:"version" pattern:"^[578]\\.[0-9]$"`
	Body    apitypes.PHPExtensionRequest
}

// phpLayoutFor resolves an installed branch and its layout.
func (s *Server) phpLayoutFor(ctx context.Context, version string) (*store.PHPVersion, *osprofile.PHPLayout, error) {
	row, err := s.db.GetPHPVersion(ctx, version)
	if err != nil {
		return nil, nil, huma.Error404NotFound("PHP " + version + " is not installed")
	}
	if row.Status != store.PHPInstalled {
		return nil, nil, huma.Error409Conflict("PHP " + version + ": " + row.Status)
	}
	layout := osprofile.PHP(s.profile, version)
	if layout == nil {
		return nil, nil, huma.Error501NotImplemented("extension management is not supported on this OS")
	}
	return row, layout, nil
}

// phpModules reads what exists and what is switched on. Everything with an ini
// in mods-available can be enabled; what php-fpm actually loads is exactly the
// content of its conf.d — phpquery answers from Debian's own registry and goes
// on listing a module after phpdismod removed it from the SAPI. On EL the
// branch's php.d is the whole story: one ini per extension, on when its
// extension= line is live. Either way an extension is installed when the
// module its ini loads is there (missingModules), not the ini alone.
func (s *Server) phpModules(ctx context.Context, version string) ([]apitypes.PHPExtension, error) {
	if s.profile.Family() == osprofile.FamilyRHEL {
		return s.phpModulesEL(ctx, version)
	}
	dir, err := s.agent.ListDir(ctx, "/etc/php/"+version+"/mods-available")
	if err != nil {
		return nil, huma.Error502BadGateway(err.Error())
	}
	enabled := map[string]bool{}
	if confd, err := s.agent.ListDir(ctx, "/etc/php/"+version+"/fpm/conf.d"); err == nil {
		for _, e := range confd.Entries {
			// Имена вида "20-imagick.ini": приоритет спереди, модуль дальше.
			name := strings.TrimSuffix(e.Name, ".ini")
			if _, rest, ok := strings.Cut(name, "-"); ok {
				name = rest
			}
			enabled[name] = true
		}
	}
	layout := osprofile.PHP(s.profile, version)
	var inis []extIni
	for _, e := range dir.Entries {
		if e.IsDir || !strings.HasSuffix(e.Name, ".ini") {
			continue
		}
		inis = append(inis, extIni{name: strings.TrimSuffix(e.Name, ".ini"), path: "/etc/php/" + version + "/mods-available/" + e.Name})
	}
	missing := s.missingModules(ctx, layout, inis)
	out := make([]apitypes.PHPExtension, 0, len(inis))
	for _, ini := range inis {
		out = append(out, extensionOf(layout, ini.name, enabled[ini.name], missing[ini.name]))
	}
	out = withBuiltInExtensions(out, layout)
	out = s.withOfferedExtensions(out, version)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// extensionOf is an extension that has an ini; missing is the module file
// it loads when that is not there. Such an extension is not installed: a
// package removed without its configuration (apt-get remove, not purge)
// leaves the ini behind, and switching it on would only have php-fpm log
// "Unable to load dynamic library". Its Package is the likeliest package
// that brings the module back (resolveExtPackages asks the repositories).
func extensionOf(layout *osprofile.PHPLayout, name string, enabled bool, missing string) apitypes.PHPExtension {
	e := apitypes.PHPExtension{Name: name, Enabled: enabled, Critical: criticalExtensions[name], Installed: missing == "", SharedCache: osprofile.SharedCacheExtension(name)}
	if missing != "" && layout != nil {
		e.Missing = missing
		if pkgs := layout.ExtensionPackages(name); len(pkgs) > 0 {
			e.Package = pkgs[0]
		}
	}
	return e
}

// extIni is the ini of an extension: name is the extension, values what
// its extension lines load when the file was read already (EL's list), read
// false when it was not — Debian's are named after their module:
// memcache.ini loads memcache.so.
type extIni struct {
	name, path string
	values     []string
	read       bool
}

// missingModules tells, of the extensions whose ini files are given, those
// whose module is not in the branch's extension_dir, and the file PHP would
// look for. One stat of the agent answers for all of them; an ini not read
// yet whose module is not found under its own name is read then for the
// name its extension line gives. Nothing is reported when nothing can be told: the
// layout knows no extension_dir, the agent cannot stat, or no module of the
// branch is found at all — an extension_dir other than the one the layout
// expects, where every extension would pass for missing.
func (s *Server) missingModules(ctx context.Context, layout *osprofile.PHPLayout, inis []extIni) map[string]string {
	if layout == nil || layout.ExtensionDir == "" || len(inis) == 0 {
		return nil
	}
	cands := make(map[string][]string, len(inis))
	shown := map[string]string{}
	var paths []string
	for _, ini := range inis {
		values := ini.values
		if !ini.read {
			values = []string{ini.name + ".so"}
		}
		cands[ini.name] = s.moduleFiles(layout.ExtensionDir, values, ini.name, shown)
		paths = append(paths, cands[ini.name]...)
	}
	exists, ok := s.statExisting(ctx, paths)
	if !ok || len(exists) == 0 {
		return nil
	}
	missing := map[string]string{}
	var reread []extIni
	for _, ini := range inis {
		if len(cands[ini.name]) == 0 || slices.ContainsFunc(cands[ini.name], func(p string) bool { return exists[p] }) {
			continue // no extension line (settings alone), a path nobody here can look at, or there
		}
		if !ini.read {
			reread = append(reread, ini)
			continue
		}
		missing[ini.name] = shown[ini.name]
	}
	if len(reread) == 0 {
		return missing
	}
	// Debian: the ini names its module otherwise, or it is gone.
	cands = map[string][]string{}
	paths = nil
	for _, ini := range reread {
		f, err := s.agent.ReadFile(ctx, ini.path, 64*1024)
		if err != nil || f.Missing {
			continue // not known what it loads
		}
		delete(shown, ini.name)
		cands[ini.name] = s.moduleFiles(layout.ExtensionDir, extLineValues(f.Content), ini.name, shown)
		paths = append(paths, cands[ini.name]...)
	}
	if exists, ok = s.statExisting(ctx, paths); !ok {
		return missing
	}
	for _, ini := range reread {
		if c := cands[ini.name]; len(c) > 0 && !slices.ContainsFunc(c, func(p string) bool { return exists[p] }) {
			missing[ini.name] = shown[ini.name]
		}
	}
	return missing
}

// statExisting asks the agent which of the paths exist.
func (s *Server) statExisting(ctx context.Context, paths []string) (map[string]bool, bool) {
	exists := map[string]bool{}
	if len(paths) == 0 {
		return exists, true
	}
	res, err := s.agent.Stat(ctx, paths...)
	if err != nil {
		s.log.Warn("php: cannot stat the extension modules", "err", err)
		return nil, false
	}
	for _, e := range res.Entries {
		if e.Exists {
			exists[e.Path] = true
		}
	}
	return exists, true
}

// moduleFiles is moduleCandidates for what the agent is asked about, nil
// when one of the files lies where it does not look: an administrator's ini
// may name any path, and of that extension there is nothing to tell.
func (s *Server) moduleFiles(dir string, values []string, name string, shown map[string]string) []string {
	files := moduleCandidates(dir, values, name, shown)
	if slices.ContainsFunc(files, func(p string) bool { return !agent.StatAllowed(s.cfg, p) }) {
		return nil
	}
	return files
}

// moduleCandidates are the files PHP tries for the values of an ini's
// extension lines. shown gets, for the ini's name, the one a missing module
// is told by: the first value's last try, the name with ".so" added — what
// went away with the package, as PHP's own "Unable to load" names it
// (Remi's extension=mysqli loads mysqli.so, not a file called mysqli).
func moduleCandidates(dir string, values []string, name string, shown map[string]string) []string {
	var out []string
	for _, v := range values {
		ps := modulePaths(dir, v)
		if len(ps) == 0 {
			continue
		}
		if _, ok := shown[name]; !ok {
			shown[name] = ps[len(ps)-1]
		}
		out = append(out, ps...)
	}
	return out
}

// modulePaths are the files PHP tries for an extension line's value: a
// name is looked up in extension_dir as it is and with ".so" added, an
// absolute path taken as it is. A relative path is resolved against the
// working directory of whatever loads it: nothing to tell.
func modulePaths(dir, value string) []string {
	switch {
	case value == "":
		return nil
	case strings.HasPrefix(value, "/"):
		return []string{path.Clean(value)}
	case strings.Contains(value, "/"):
		return nil
	}
	p := path.Join(dir, value)
	if strings.HasSuffix(value, ".so") {
		return []string{p}
	}
	return []string{p, p + ".so"}
}

// extLineValues are what an ini's extension lines load: the live ones, or,
// in an ini switched off (each line commented out, as EL's toggle does), the
// ones that would.
func extLineValues(content string) []string {
	var live, off []string
	for _, line := range strings.Split(content, "\n") {
		m := extLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		v := extDirectiveValue(m[3])
		if v == "" {
			continue
		}
		if m[2] == "" {
			live = append(live, v)
		} else {
			off = append(off, v)
		}
	}
	if len(live) > 0 {
		return live
	}
	return off
}

// extDirectiveValue is the value of "extension = memcache.so ; a comment":
// quoted, or up to the comment.
func extDirectiveValue(directive string) string {
	_, v, ok := strings.Cut(directive, "=")
	if !ok {
		return ""
	}
	v = strings.TrimSpace(v)
	if v != "" && (v[0] == '"' || v[0] == '\'') {
		if end := strings.IndexByte(v[1:], v[0]); end >= 0 {
			return v[1 : 1+end]
		}
		return ""
	}
	if i := strings.IndexByte(v, ';'); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// resolveExtPackages settles which package brings back the module of each
// extension whose module is missing: the first of ExtensionPackages that the
// repositories carry, none when they carry none of them — then switching it
// on is refused. Unasked (the repositories did not answer), the likeliest
// name stays: the install says.
func (s *Server) resolveExtPackages(ctx context.Context, layout *osprofile.PHPLayout, list []apitypes.PHPExtension) {
	var ask []string
	for _, e := range list {
		if e.Missing != "" && !e.BuiltIn {
			for _, pkg := range layout.ExtensionPackages(e.Name) {
				if !slices.Contains(ask, pkg) {
					ask = append(ask, pkg)
				}
			}
		}
	}
	if len(ask) == 0 {
		return
	}
	res, err := s.agent.Pkg(ctx, "available", ask...)
	if err != nil {
		s.log.Warn("php: cannot ask the repositories for the packages of missing extension modules", "err", err)
		return
	}
	for i, e := range list {
		if e.Missing == "" || e.BuiltIn {
			continue
		}
		list[i].Package = ""
		for _, pkg := range layout.ExtensionPackages(e.Name) {
			if _, ok := res.Available[pkg]; ok {
				list[i].Package = pkg
				break
			}
		}
	}
}

// withBuiltInExtensions marks what the branch has compiled in
// (PHPLayout.BuiltInExtensions) as built in and on, and lists it where no
// ini names it. Which ones those are depends on where the branch comes from:
// from PHP 8.5 opcache is part of PHP itself, always loaded, and its ini
// holds settings only (no zend_extension line on Remi), so the ini alone
// would show it switched off and a toggle would only restart FPM; Debian's
// packaging has sodium in php<v>-common from 7.3, with neither an ini nor a
// php<v>-sodium package to install, and Remi has sockets in its php-common
// from 8.5, while Debian's 8.5 still loads it from sockets.ini.
func withBuiltInExtensions(list []apitypes.PHPExtension, layout *osprofile.PHPLayout) []apitypes.PHPExtension {
	if layout == nil {
		return list
	}
	for _, name := range layout.BuiltInExtensions {
		found := false
		for i := range list {
			if list[i].Name == name {
				list[i] = apitypes.PHPExtension{Name: name, Enabled: true, Installed: true, BuiltIn: true}
				found = true
			}
		}
		if !found {
			list = append(list, apitypes.PHPExtension{Name: name, Enabled: true, Installed: true, BuiltIn: true})
		}
	}
	return list
}

// withOfferedExtensions adds the branch's optional packages nobody installed
// yet (memcache, redis, imagick …) and the ones it installs only on request
// (apcu), so they can be switched on from the same list: enabling one
// installs its package first.
func (s *Server) withOfferedExtensions(list []apitypes.PHPExtension, version string) []apitypes.PHPExtension {
	layout := osprofile.PHP(s.profile, version)
	if layout == nil {
		return list
	}
	have := map[string]bool{}
	for _, e := range list {
		have[e.Name] = true
	}
	for _, pkg := range slices.Concat(layout.ExtraPackages, layout.OnRequestPackages) {
		name := extensionName(pkg, version)
		if name == "" || have[name] {
			continue
		}
		have[name] = true
		list = append(list, apitypes.PHPExtension{Name: name, Package: pkg, SharedCache: osprofile.SharedCacheExtension(name)})
	}
	return list
}

func (s *Server) registerPHPExtensions() {
	huma.Register(s.api, huma.Operation{
		OperationID: "php-extensions", Method: http.MethodGet, Path: "/php/versions/{version}/extensions",
		Summary: "Extensions of a branch and whether each is switched on", Tags: []string{"php"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *phpExtInput) (*phpExtOutput, error) {
		row, _, err := s.phpLayoutFor(ctx, in.Version)
		if err != nil {
			return nil, err
		}
		mods, err := s.phpModules(ctx, in.Version)
		if err != nil {
			return nil, err
		}
		s.resolveExtPackages(ctx, osprofile.PHP(s.profile, in.Version), mods)
		return &phpExtOutput{Body: apitypes.PHPExtensions{Version: row.Version, Extensions: mods}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "php-extension-toggle", Method: http.MethodPost, Path: "/php/versions/{version}/extensions",
		Summary: "Switch an extension on or off for the whole branch", Tags: []string{"php"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *phpExtToggleInput) (*phpExtOutput, error) {
		p := principalFrom(ctx)
		_, layout, err := s.phpLayoutFor(ctx, in.Version)
		if err != nil {
			return nil, err
		}
		mods, err := s.phpModules(ctx, in.Version)
		if err != nil {
			return nil, err
		}
		var ext *apitypes.PHPExtension
		for i := range mods {
			if mods[i].Name == in.Body.Name {
				ext = &mods[i]
			}
		}
		if ext == nil {
			return nil, huma.Error422UnprocessableEntity("PHP " + in.Version + " has no such extension: " + in.Body.Name)
		}
		if ext.BuiltIn {
			// Nothing in php.d loads it: a toggle would change no file and
			// only restart every pool of the branch.
			msg := in.Body.Name + " is built into PHP " + in.Version + " and always on: there is nothing to switch"
			if in.Body.Name == "opcache" {
				msg += "; a site turns its cache off with mp site set <domain> --ini opcache.enable=0"
			}
			return nil, huma.Error422UnprocessableEntity(msg)
		}
		if in.Body.Name == "redis" && !in.Body.Enabled {
			// Без него session_start() на сайтах с сессиями в Valkey падает.
			sites, err := s.db.ListSites(ctx, 0)
			if err != nil {
				return nil, err
			}
			var using []string
			for _, site := range sites {
				if site.SessionStore == store.SessionStoreValkey && site.PHPVersion == in.Version {
					using = append(using, site.Domain)
				}
			}
			if len(using) > 0 {
				return nil, huma.Error409Conflict("PHP sessions of " + strings.Join(using, ", ") + " depend on redis: switch them to files first (mp site set <domain> --sessions files)")
			}
		}
		// The run that installs the extension's package, when it keeps the
		// branch's php-fpm running (settingFPMKept): cleared once the
		// reload below has loaded what it put in place.
		var keptRun string
		switch {
		case ext.Installed:
		case !in.Body.Enabled && ext.Enabled:
			// Switched on with its module gone: switching it off is what
			// stops php-fpm from looking for the module.
		case !in.Body.Enabled:
			return nil, huma.Error422UnprocessableEntity(in.Body.Name + " is not installed, nothing to switch off")
		default:
			if ext.Missing != "" {
				// Its ini is there and its module is not: the package that
				// brings the module goes in first, the way an extension
				// nobody installed does. None of the repositories': switching
				// on an ini that cannot load would pass for an extension on.
				s.resolveExtPackages(ctx, layout, mods)
				if ext.Package == "" {
					return nil, huma.Error422UnprocessableEntity(missingModuleRefusal(layout, ext))
				}
			}
			// The package brings the ini along (and on Debian enables it).
			// Its scripts do not restart the branch's php-fpm on Debian
			// and Ubuntu, which cut the requests that ran: the reload
			// below loads the extension. So the run, and the switch and the
			// reload after it, go on when the client stops waiting
			// meanwhile — apt may wait minutes for the lock of an
			// unattended upgrade —: an extension its package enabled and
			// nothing loaded would pass for one that is on.
			// The branch is recorded before the run: should its answer be
			// lost — the agent or the API restarted in the middle —, the
			// panel reloads the branch once the run is over
			// (settleKeptFPM). Until this request is through with the
			// run, its reload below included, no settle reloads the
			// branch.
			ctx = context.WithoutCancel(ctx)
			keep := s.keepFPM(in.Version)
			run := agent.NewPkgRun()
			release := s.fpmKeptBegin(ctx, run, keep)
			defer release()
			if _, err := s.agent.PkgKeepingFPMAs(ctx, run, "install", keep, ext.Package); err != nil {
				return nil, huma.Error502BadGateway(s.extInstallFailed(ctx, layout, ext.Package, keep, run, err))
			}
			if len(keep) > 0 {
				keptRun = run
			}
			s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "php.extension.install", Target: in.Version + ":" + in.Body.Name, IP: requestInfo(ctx).IP, Details: map[string]any{"package": ext.Package}})
			if ext.Missing != "" {
				if msg := s.moduleStillMissing(ctx, layout, ext, keptRun); msg != "" {
					return nil, huma.Error422UnprocessableEntity(msg)
				}
			}
		}

		if s.profile.Family() == osprofile.FamilyRHEL {
			if err := s.phpToggleEL(ctx, layout, in.Body.Name, in.Body.Enabled); err != nil {
				return nil, err
			}
		} else {
			// phpenmod/phpdismod правят символические ссылки в conf.d обоих SAPI;
			// изменения подхватываются только после перезапуска php-fpm.
			tool := "phpdismod"
			if in.Body.Enabled {
				tool = "phpenmod"
			}
			res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: tool, Args: []string{"-v", in.Version, in.Body.Name}, TimeoutSeconds: 60})
			if err != nil {
				return nil, huma.Error502BadGateway(err.Error())
			}
			if res.ExitCode != 0 {
				return nil, huma.Error422UnprocessableEntity(strings.TrimSpace(res.Output))
			}
		}
		// The extension is switched: the reload — the branch's first since
		// process_control_timeout went in waits for the requests that run
		// (guardFPMReload) — and its audit entry go on when the client stops
		// waiting meanwhile.
		ctx = context.WithoutCancel(ctx)
		if _, err := s.guardedService(ctx, s.infof, layout.FPMService, "reload-or-restart"); err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
		s.fpmKeptDone(ctx, keptRun, in.Version)
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "php.extension", Target: in.Version + ":" + in.Body.Name,
			IP: requestInfo(ctx).IP, Details: map[string]any{"enabled": in.Body.Enabled}})

		mods, err = s.phpModules(ctx, in.Version)
		if err != nil {
			return nil, err
		}
		s.resolveExtPackages(ctx, layout, mods)
		return &phpExtOutput{Body: apitypes.PHPExtensions{Version: in.Version, Extensions: mods}}, nil
	})
}

// missingModuleRefusal says why an extension whose module is gone is not
// switched on: no package of the repositories brings the module back.
func missingModuleRefusal(layout *osprofile.PHPLayout, ext *apitypes.PHPExtension) string {
	msg := fmt.Sprintf("%s: its module %s is not there, and no package of the repositories brings it for PHP %s (none of %s): switched on, its ini would only have php-fpm log \"Unable to load dynamic library\"; put the module back first", ext.Name, ext.Missing, layout.Version, strings.Join(layout.ExtensionPackages(ext.Name), ", "))
	if ext.Enabled {
		msg += fmt.Sprintf(", or switch the extension off: mp php ext disable %s %s", layout.Version, ext.Name)
	}
	return msg
}

// moduleStillMissing tells, after the package of an extension whose module
// was gone went in, whether the module is there now; when it is not —
// the package was installed already and its file removed since, or it does
// not ship that module — the extension is not switched on, and the message
// says how to put the file back. The branch is reloaded all the same: the
// run kept its php-fpm running (keepFPM), and what else the package brought
// and enabled loads with the reload, as with its restart before; the
// branch's record of that run (keptRun, settingFPMKept) goes with it.
func (s *Server) moduleStillMissing(ctx context.Context, layout *osprofile.PHPLayout, ext *apitypes.PHPExtension, keptRun string) string {
	mods, err := s.phpModules(ctx, layout.Version)
	if err != nil {
		return ""
	}
	for _, m := range mods {
		if m.Name != ext.Name || m.Missing == "" {
			continue
		}
		reinstall := "apt-get install --reinstall " + ext.Package
		if s.profile.Family() == osprofile.FamilyRHEL {
			reinstall = "dnf reinstall " + ext.Package
		}
		msg := fmt.Sprintf("%s is installed, and the module of %s, %s, is still not there: the extension stays as it was. When the package was installed before, its files were removed since: %s puts them back", ext.Package, ext.Name, m.Missing, reinstall)
		if _, rerr := s.guardedService(ctx, s.infof, layout.FPMService, "reload-or-restart"); rerr != nil {
			msg += fmt.Sprintf("; the reload of %s after the install failed: %v", layout.FPMService, rerr)
		} else {
			s.fpmKeptDone(ctx, keptRun, layout.Version)
		}
		return msg
	}
	return ""
}

// extInstallFailed says why an extension's package did not install. A run
// that kept the branch's php-fpm running (keepFPM) and failed after the
// package went in — on another package it brought, in a trigger — leaves
// the extension enabled by the package's scripts and loaded by nothing: the
// branch is reloaded all the same, as the package's restart did before.
// Whether the run is over the agent's answer tells (pkgRunOver): one the
// agent did not answer may go on still, and the branch, recorded before
// the run (settingFPMKept), is reloaded once it is over (settleKeptFPM).
func (s *Server) extInstallFailed(ctx context.Context, layout *osprofile.PHPLayout, pkg string, keep []string, run string, err error) string {
	msg := fmt.Sprintf("install %s: %v", pkg, err)
	switch {
	case len(keep) == 0:
		return msg
	case !pkgRunOver(err):
		return fmt.Sprintf("%s; the run may go on still (journalctl -u %s): PHP %s's php-fpm, which it keeps running, is reloaded once it is over (within the hour, or at the panel's next start)", msg, agent.PkgRunUnit(run), layout.Version)
	}
	q, qerr := s.agent.Pkg(ctx, "query", pkg)
	switch {
	case qerr != nil:
		// Whether it went in is not known: the record stays, and the
		// branch is reloaded later, which lets the requests finish.
		return msg
	case q.Installed[pkg] == "":
		s.fpmKeptDone(ctx, run, layout.Version)
		return msg
	}
	if _, rerr := s.guardedService(ctx, s.infof, layout.FPMService, "reload-or-restart"); rerr != nil {
		return fmt.Sprintf("%s; %s is installed all the same, and the reload of %s that loads it failed: %v", msg, pkg, layout.FPMService, rerr)
	}
	s.fpmKeptDone(ctx, run, layout.Version)
	return fmt.Sprintf("%s; %s is installed all the same: %s was reloaded, which loads it", msg, pkg, layout.FPMService)
}

// extLineRe matches the line that loads an extension, live or commented out.
var extLineRe = regexp.MustCompile(`^(\s*)(;\s*)?((?:zend_)?extension\s*=.*)$`)

// phpModulesEL lists the branch's php.d (Remi: /etc/opt/remi/phpXY/php.d):
// "20-imagick.ini" is the extension imagick, enabled while its extension=
// line is not commented out. An ini without any extension line, live or
// commented, holds settings only: switching it on would change nothing and
// restart FPM, so it is no extension of the list (opcache from 8.5, whose
// ini is such, is listed as built in).
func (s *Server) phpModulesEL(ctx context.Context, version string) ([]apitypes.PHPExtension, error) {
	layout := osprofile.PHP(s.profile, version)
	if layout == nil || len(layout.IniDirs) == 0 {
		return nil, huma.Error501NotImplemented("extension management is not supported on this OS")
	}
	dir, err := s.agent.ListDir(ctx, layout.IniDirs[0])
	if err != nil {
		return nil, huma.Error502BadGateway(err.Error())
	}
	out := make([]apitypes.PHPExtension, 0, len(dir.Entries))
	var inis []extIni
	on := map[string]bool{}
	for _, e := range dir.Entries {
		if e.IsDir || !strings.HasSuffix(e.Name, ".ini") {
			continue
		}
		name := strings.TrimSuffix(e.Name, ".ini")
		if _, rest, ok := strings.Cut(name, "-"); ok {
			name = rest
		}
		if name == "monopanel" || strings.HasPrefix(name, "monopanel") {
			continue // the panel's own settings, not an extension
		}
		// A file that cannot be read stays in the list, switched off: what
		// it holds is not known.
		file := path.Join(layout.IniDirs[0], e.Name)
		enabled, lines := false, true
		ini := extIni{name: name, path: file}
		if f, err := s.agent.ReadFile(ctx, file, 64*1024); err == nil {
			lines = false
			for _, line := range strings.Split(f.Content, "\n") {
				if m := extLineRe.FindStringSubmatch(line); m != nil {
					lines = true
					enabled = enabled || m[2] == ""
				}
			}
			ini.values, ini.read = extLineValues(f.Content), true
		}
		if !lines {
			continue
		}
		inis = append(inis, ini)
		on[name] = enabled
	}
	missing := s.missingModules(ctx, layout, inis)
	for _, ini := range inis {
		out = append(out, extensionOf(layout, ini.name, on[ini.name], missing[ini.name]))
	}
	out = withBuiltInExtensions(out, layout)
	out = s.withOfferedExtensions(out, version)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// phpToggleEL comments the extension= line out (or back in) in the
// extension's ini; the rest of the file, its settings, stays as it is.
func (s *Server) phpToggleEL(ctx context.Context, layout *osprofile.PHPLayout, name string, enabled bool) error {
	dir, err := s.agent.ListDir(ctx, layout.IniDirs[0])
	if err != nil {
		return huma.Error502BadGateway(err.Error())
	}
	file := ""
	for _, e := range dir.Entries {
		n := strings.TrimSuffix(e.Name, ".ini")
		if _, rest, ok := strings.Cut(n, "-"); ok {
			n = rest
		}
		if n == name && strings.HasSuffix(e.Name, ".ini") {
			file = path.Join(layout.IniDirs[0], e.Name)
		}
	}
	if file == "" {
		return huma.Error422UnprocessableEntity("no such extension: " + name)
	}
	f, err := s.agent.ReadFile(ctx, file, 64*1024)
	if err != nil {
		return huma.Error502BadGateway(err.Error())
	}
	const marker = " ; switched off in MonoPanel"
	lines := strings.Split(f.Content, "\n")
	for i, line := range lines {
		m := extLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		directive := strings.TrimSuffix(strings.TrimRight(m[3], " \t"), marker)
		if enabled {
			lines[i] = m[1] + directive
		} else {
			lines[i] = m[1] + "; " + directive + marker
		}
	}
	_, err = s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: file, Content: strings.Join(lines, "\n"), Mode: 0o644}}, Origin: "php:ext"})
	if err != nil {
		return huma.Error502BadGateway(err.Error())
	}
	return nil
}

// phpExtModulesCheck is the doctor's word on the extensions switched on
// whose module is not there, per branch: php-fpm logs "Unable to load
// dynamic library" for each at every start and runs the sites without it.
// What it reads is what the extension list reads — the branch's inis, and
// one stat of the agent for the modules —, no PHP is started for it. One a
// typical site cannot do without fails the check.
func (s *Server) phpExtModulesCheck(ctx context.Context) *apitypes.Check {
	versions, err := s.db.ListPHPVersions(ctx)
	if err != nil {
		return nil
	}
	var gone []string
	checked, status := 0, "warn"
	for _, v := range versions {
		l := phpLayout(s, v.Version)
		if v.Status != store.PHPInstalled || l == nil {
			continue
		}
		mods, err := s.phpModules(ctx, v.Version)
		if err != nil {
			continue
		}
		checked++
		var broken []apitypes.PHPExtension
		for _, m := range mods {
			if m.Enabled && m.Missing != "" && !m.BuiltIn {
				broken = append(broken, m)
			}
		}
		s.resolveExtPackages(ctx, l, broken)
		for _, m := range broken {
			fix := fmt.Sprintf("mp php ext enable %s %s installs %s", v.Version, m.Name, m.Package)
			if m.Package == "" {
				fix = fmt.Sprintf("no package of the repositories brings it: put the module back, or mp php ext disable %s %s", v.Version, m.Name)
			}
			if m.Critical {
				status = "fail"
			}
			gone = append(gone, fmt.Sprintf("PHP %s %s (%s is not there; %s)", v.Version, m.Name, m.Missing, fix))
		}
	}
	if checked == 0 {
		return nil
	}
	if len(gone) > 0 {
		c := check("php extensions", status, "switched on without their module, php-fpm cannot load them and logs \"Unable to load dynamic library\" at every start: "+strings.Join(gone, "; "))
		return &c
	}
	c := check("php extensions", "ok", "the module of every extension switched on is there")
	return &c
}
