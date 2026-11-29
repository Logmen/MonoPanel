package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
	"monopanel/internal/updater"
)

// Up to 0.9.13 an app's command went into ExecStart= as typed, and systemd
// read every % there as one of its specifiers: %% was the only way to write a
// % (date +%%F), and %h, %n … were expanded. Since 0.9.14 a command runs as
// typed (render.AppUnit.ExecCommand writes each % as %%). A command of 0.9.13
// is moved to that reading once: on this server at the first start of 0.9.14
// (MoveAppCommands), and as it arrives from an older MonoPanel (the import).

// systemdSpecifiers are the letters systemd reads after a % in ExecStart=
// (systemd.unit(5), "Specifiers"); %% is the % itself.
const systemdSpecifiers = "aAbBCdDEfgGhHiIjJlLmMnNopPqsStTuUvVwWyY"

// unescapeAppCommand reads a command as 0.9.13 and older stored it the way a
// command reads now. Left to right, as systemd read it, each %% is the % it
// gave (date +%%F is date +%F); a specifier systemd expanded stays as written
// and is listed (%h, %n …), since it reaches the program as typed now.
func unescapeAppCommand(command string) (string, []string) {
	var b strings.Builder
	var specs []string
	for i := 0; i < len(command); i++ {
		c := command[i]
		if c != '%' || i+1 == len(command) {
			b.WriteByte(c)
			continue
		}
		switch next := command[i+1]; {
		case next == '%':
			b.WriteByte('%')
			i++
		case strings.IndexByte(systemdSpecifiers, next) >= 0:
			spec := command[i : i+2]
			if !slices.Contains(specs, spec) {
				specs = append(specs, spec)
			}
			b.WriteString(spec)
			i++
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), specs
}

// specifierHint is a specifier with what systemd gave for it in the app's
// unit where that is a fixed value: "%h = /root". The unit is a system service
// run as the account (User=, Group=), and systemd.unit(5) resolves the
// specifiers of a user (%u, %U, %g, %G, %h, %s) to the user running the
// service manager, not to User=: for the system manager that is root, so a
// command of 0.9.13 that said %h got /root, not the account's home (the
// testbed's upgrade from 0.9.13 shows it). The others (the boot id, the
// kernel, os-release fields …) are named alone.
func (s *Server) specifierHint(a *store.App, spec string) string {
	unit := a.Unit()
	values := map[string]string{
		"%n": unit, "%N": strings.TrimSuffix(unit, ".service"), "%p": strings.TrimSuffix(unit, ".service"),
		"%u": "root", "%g": "root", "%U": "0", "%G": "0", "%h": "/root", "%s": "/bin/sh",
		"%i": "", "%I": "",
		"%t": "/run", "%S": "/var/lib", "%C": "/var/cache", "%L": "/var/log", "%E": "/etc",
		"%T": "/tmp", "%V": "/var/tmp", "%D": "/usr/share",
	}
	if s.machineName != nil {
		if host, err := s.machineName(); err == nil {
			values["%H"] = host
			values["%l"], _, _ = strings.Cut(host, ".")
		}
	}
	v, ok := values[spec]
	switch {
	case !ok:
		return spec
	case v == "":
		return spec + " = (empty)"
	}
	return spec + " = " + v
}

// appCommandMove is a stored command of 0.9.13 or older read the way a
// command reads now (unescapeAppCommand).
type appCommandMove struct {
	was, command string
	// specifiers systemd expanded in it, with what they stood for
	// (specifierHint): they reach the program as typed now.
	specifiers []string
}

func (s *Server) appCommandMove(a *store.App) (appCommandMove, bool) {
	m := appCommandMove{was: a.Command}
	var specs []string
	m.command, specs = unescapeAppCommand(a.Command)
	for _, spec := range specs {
		m.specifiers = append(m.specifiers, s.specifierHint(a, spec))
	}
	return m, m.command != m.was || len(m.specifiers) > 0
}

// audit records a move by the system: the command the app has now, the one
// it had, and the specifiers that no longer expand.
func (m appCommandMove) audit(ctx context.Context, db *store.DB, a *store.App) {
	d := map[string]any{"command": m.command, "reason": "the command runs as typed since 0.9.14: a % is written as itself, not as systemd's %%, and systemd's specifiers are not expanded"}
	if m.was != m.command {
		d["was"] = m.was
	}
	if len(m.specifiers) > 0 {
		d["specifiers"] = m.specifiers
	}
	db.Audit(ctx, store.AuditEntry{Actor: "system", Action: "app.update", Target: a.Login + "/" + a.Name, Details: d}) //nolint:errcheck // the log line says it as well
}

// settingAppPercents is "yes" once the stored app commands were moved to
// 0.9.14's reading of a % (MoveAppCommands), on a new install too, with no
// app to move.
const settingAppPercents = "apps.command_percent"

// MoveAppCommands moves, once, the stored commands of 0.9.13 and older to the
// way a command reads now (unescapeAppCommand), and says which ones had a
// specifier that systemd expanded. It runs as the API starts, before its job
// workers and its servers: a command typed through the API, or an app an
// import makes, is 0.9.14's own and stays as it is. Each app moved is in the
// log and in the audit log (app.update by system); its unit is written anew
// by the start-up refresh (refreshAppUnits).
func (s *Server) MoveAppCommands(ctx context.Context) {
	if v, err := s.db.GetSetting(ctx, settingAppPercents); v == "yes" || err != nil && !errors.Is(err, store.ErrNotFound) {
		return
	}
	apps, err := s.db.ListApps(ctx, 0)
	if err != nil {
		s.log.Warn("apps: cannot list them to move their commands to a single %, left for the next start", "err", err)
		return
	}
	// Recorded first: this runs at most once — a second pass would halve
	// what the first one gave (%%%% is %% now).
	if err := s.db.SetSetting(ctx, settingAppPercents, "yes"); err != nil {
		s.log.Warn("apps: cannot record the move of the commands to a single %, left for the next start", "err", err)
		return
	}
	for _, a := range apps {
		m, moved := s.appCommandMove(a)
		if !moved {
			continue
		}
		if m.command != m.was {
			if err := s.db.SetAppCommand(ctx, a.ID, m.command); err != nil {
				s.log.Error("apps: cannot write the command with a single % for each %% (0.9.13's way of writing a %): it reaches the program with %% now", "unit", a.Unit(), "fix", appSetCommand(a), "err", err)
				continue
			}
			a.Command = m.command
			s.log.Warn("apps: the command wrote a % as %%, as systemd needed up to 0.9.13; it runs as typed now, so it is stored with a single %", "unit", a.Unit(), "was", m.was, "command", m.command)
		}
		if len(m.specifiers) > 0 {
			s.log.Warn("apps: the command has systemd specifiers, which systemd expanded up to 0.9.13; it runs as typed now, so they reach the program as written: put what they stood for in their place", "unit", a.Unit(), "specifiers", strings.Join(m.specifiers, ", "), "command", m.command, "fix", appSetCommand(a))
		}
		m.audit(ctx, s.db, a)
	}
}

// appSetCommand is the command that gives an app another command.
func appSetCommand(a *store.App) string {
	return "mp app set " + a.Name + " --user " + a.Login + " --command '…'"
}

// bundleAppsForSystemd says whether the app commands of a bundle were written
// for systemd's specifiers: a MonoPanel source of 0.9.13 or older (a build of
// one included, as updater.Predates counts it). A source of 0.9.14 sends them
// as they run; FASTPANEL and BitrixVM have no apps.
func bundleAppsForSystemd(b *apitypes.MigrationBundle) bool {
	v, ok := strings.CutPrefix(b.Panel, "MonoPanel ")
	return ok && updater.Predates(v, "0.9.14")
}

// importAppCommand moves the command of an app that comes from MonoPanel 0.9.13
// or older (bundleAppsForSystemd) as MoveAppCommands moves a stored one, before
// the app is made here: the lines say what changed and what to check.
func (s *Server) importAppCommand(app *store.App, logf func(string, ...any)) (appCommandMove, bool) {
	m, moved := s.appCommandMove(app)
	if !moved {
		return m, false
	}
	if m.command != m.was {
		app.Command = m.command
		logf("app %s: the command wrote a %% as %%%%, as systemd needed up to MonoPanel 0.9.13; it runs as typed here, so it arrives with a single %%: %s", app.Name, m.command)
	}
	if len(m.specifiers) > 0 {
		logf("warning: app %s: the command has systemd specifiers, which the source's systemd expanded; here it runs as typed, so they reach the program as written: put what they stand for here in their place (%s): %s", app.Name, strings.Join(m.specifiers, ", "), appSetCommand(app))
	}
	return m, true
}

// appCommandPlanWarning is the plan's word on an app of an older MonoPanel
// whose command importAppCommand will move ("" for one it leaves alone).
func appCommandPlanWarning(a *store.App) string {
	command, specs := unescapeAppCommand(a.Command)
	var parts []string
	if command != a.Command {
		parts = append(parts, "a % written as %% for systemd arrives as a single %")
	}
	if len(specs) > 0 {
		parts = append(parts, fmt.Sprintf("the systemd specifiers %s are no longer expanded: put what they stand for in their place", strings.Join(specs, ", ")))
	}
	if len(parts) == 0 {
		return ""
	}
	return "app service " + a.Name + ": the command runs as typed here: " + strings.Join(parts, "; ")
}
