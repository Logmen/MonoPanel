package api

import (
	"context"
	"fmt"
	"net/http"
	"path"
	"regexp"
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
// extension= line is live.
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
	out := make([]apitypes.PHPExtension, 0, len(dir.Entries))
	for _, e := range dir.Entries {
		if e.IsDir || !strings.HasSuffix(e.Name, ".ini") {
			continue
		}
		name := strings.TrimSuffix(e.Name, ".ini")
		out = append(out, apitypes.PHPExtension{Name: name, Enabled: enabled[name], Critical: criticalExtensions[name], Installed: true})
	}
	out = withBuiltInExtensions(out, osprofile.PHP(s.profile, version))
	out = s.withOfferedExtensions(out, version)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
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
// yet (memcache, redis, imagick …), so they can be switched on from the
// same list: enabling one installs its package first.
func (s *Server) withOfferedExtensions(list []apitypes.PHPExtension, version string) []apitypes.PHPExtension {
	layout := osprofile.PHP(s.profile, version)
	if layout == nil {
		return list
	}
	have := map[string]bool{}
	for _, e := range list {
		have[e.Name] = true
	}
	for _, pkg := range layout.ExtraPackages {
		name := extensionName(pkg, version)
		if name == "" || have[name] {
			continue
		}
		have[name] = true
		list = append(list, apitypes.PHPExtension{Name: name, Package: pkg})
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
		if !ext.Installed {
			if !in.Body.Enabled {
				return nil, huma.Error422UnprocessableEntity(in.Body.Name + " is not installed, nothing to switch off")
			}
			// The package brings the ini along (and on Debian enables it).
			// Its scripts do not restart the branch's php-fpm on Debian
			// and Ubuntu, which cut the requests that ran: the reload
			// below loads the extension. So the run, and the switch and the
			// reload after it, go on when the client stops waiting
			// meanwhile — apt may wait minutes for the lock of an
			// unattended upgrade —: an extension its package enabled and
			// nothing loaded would pass for one that is on.
			ctx = context.WithoutCancel(ctx)
			keep := s.keepFPM(in.Version)
			if _, err := s.agent.PkgKeepingFPM(ctx, "install", keep, ext.Package); err != nil {
				return nil, huma.Error502BadGateway(s.extInstallFailed(ctx, layout, ext.Package, keep, err))
			}
			s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "php.extension.install", Target: in.Version + ":" + in.Body.Name, IP: requestInfo(ctx).IP, Details: map[string]any{"package": ext.Package}})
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
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "php.extension", Target: in.Version + ":" + in.Body.Name,
			IP: requestInfo(ctx).IP, Details: map[string]any{"enabled": in.Body.Enabled}})

		mods, err = s.phpModules(ctx, in.Version)
		if err != nil {
			return nil, err
		}
		return &phpExtOutput{Body: apitypes.PHPExtensions{Version: in.Version, Extensions: mods}}, nil
	})
}

// extInstallFailed says why an extension's package did not install. A run
// that kept the branch's php-fpm running (keepFPM) and failed after the
// package went in — on another package it brought, in a trigger — leaves
// the extension enabled by the package's scripts and loaded by nothing: the
// branch is reloaded all the same, as the package's restart did before.
// Whether the run is over the agent's answer tells (pkgRunOver).
func (s *Server) extInstallFailed(ctx context.Context, layout *osprofile.PHPLayout, pkg string, keep []string, err error) string {
	msg := fmt.Sprintf("install %s: %v", pkg, err)
	if len(keep) == 0 || !pkgRunOver(err) {
		return msg
	}
	if q, qerr := s.agent.Pkg(ctx, "query", pkg); qerr != nil || q.Installed[pkg] == "" {
		return msg
	}
	if _, rerr := s.guardedService(ctx, s.infof, layout.FPMService, "reload-or-restart"); rerr != nil {
		return fmt.Sprintf("%s; %s is installed all the same, and the reload of %s that loads it failed: %v", msg, pkg, layout.FPMService, rerr)
	}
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
		enabled, lines := false, true
		if f, err := s.agent.ReadFile(ctx, path.Join(layout.IniDirs[0], e.Name), 64*1024); err == nil {
			lines = false
			for _, line := range strings.Split(f.Content, "\n") {
				if m := extLineRe.FindStringSubmatch(line); m != nil {
					lines = true
					enabled = enabled || m[2] == ""
				}
			}
		}
		if !lines {
			continue
		}
		out = append(out, apitypes.PHPExtension{Name: name, Enabled: enabled, Critical: criticalExtensions[name], Installed: true})
	}
	out = withBuiltInExtensions(out, osprofile.PHP(s.profile, version))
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
