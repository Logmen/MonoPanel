package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

const appUnit = "monopanel-app-alex-bot.service"

// A command that exits right after its start (/bin/false, a script that
// dies at once, a command mp app-exec cannot exec) passed for "active
// (running)", the state in the moment after the start, and the app kept
// "active" while systemd said failed. The panel looks again a moment later
// now and keeps "failed" with why; a start that lasts clears it.
func TestAppStartThatDoesNotLastIsFailed(t *testing.T) {
	f := appFixture(t)
	f.s.appSettle, f.s.appSettlePoll = 300*time.Millisecond, 20*time.Millisecond
	f.agent.ActiveState = map[string]string{appUnit: "failed"}
	var out apitypes.AppStatus
	f.call(http.MethodPost, "/users/alex/apps", map[string]any{"name": "bot", "command": "/usr/bin/python3 -m http.server", "restart": "no"}, http.StatusCreated, &out)
	if out.App.Status != "failed" || !strings.Contains(out.App.LastError, "stopped right after its start") || out.Service == nil || out.Service.ActiveState != "failed" {
		t.Fatalf("create of a command that does not stay up: %+v %+v", out.App, out.Service)
	}
	a, err := f.db.GetAppByName(f.ctx, out.App.UserID, "bot")
	if err != nil || a.Status != "failed" || a.LastError == "" {
		t.Fatalf("saved: %+v %v", a, err)
	}
	action := func(name string) *apitypes.AppStatus {
		var out apitypes.AppStatus
		f.call(http.MethodPost, "/users/alex/apps/bot/"+name, nil, http.StatusOK, &out)
		return &out
	}
	if out := action("restart"); out.App.Status != "failed" {
		t.Errorf("restart: %+v", out.App)
	}
	delete(f.agent.ActiveState, appUnit)
	if out := action("start"); out.App.Status != "active" || out.App.LastError != "" {
		t.Errorf("a start that lasts: %+v", out.App)
	}
	f.agent.ActiveState[appUnit] = "inactive"
	if out := action("stop"); out.App.Status != "inactive" || out.App.LastError != "" {
		t.Errorf("a stop is no failure: %+v", out.App)
	}
}

// Removing an app resets its unit's failed state last: systemd keeps a
// failed unit's record after its file is gone (not-found, failed) and calls
// the system degraded until someone resets it. Deleting the account with
// --purge goes through the same removal.
func TestAppRemovalResetsTheFailedState(t *testing.T) {
	f := appFixture(t)
	f.call(http.MethodPost, "/users/alex/apps", map[string]any{"name": "bot", "command": "/usr/bin/python3 -m http.server"}, http.StatusCreated, nil)
	f.call(http.MethodDelete, "/users/alex/apps/bot", nil, http.StatusNoContent, nil)
	acts := f.agent.ServiceActions()
	i := slices.Index(acts, appUnit+" reset-failed")
	if i < 0 || slices.Index(acts, appUnit+" stop") > i {
		t.Errorf("no reset-failed after the stop: %q", acts)
	}
}

// The command runs as typed: systemd read % as specifiers (date +%F made
// the unit fail to load, %s became the account's shell), so the unit writes
// %%; with an env file a ${VAR} of the file came out empty, systemd having
// expanded it before mp app-exec read the file, so the unit writes $$ and
// mp app-exec --expand expands it.
func TestAppCommandRunsAsTyped(t *testing.T) {
	f := appFixture(t)
	f.call(http.MethodPost, "/users/alex/apps", map[string]any{"name": "bot", "command": "/usr/bin/python3 -m http.server ${PORT} --stamp %F", "env_file": "/var/www/alex/data/.env"}, http.StatusCreated, nil)
	unit, _ := f.agent.File(appUnitPath)
	for _, want := range []string{"\nType=exec\n", "\nExecStart=/usr/bin/monopanel app-exec --env-file /var/www/alex/data/.env --expand -- /usr/bin/python3 -m http.server $${PORT} --stamp %%F\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit misses %q:\n%s", want, unit)
		}
	}
	// Without an env file the $ stay systemd's, with the app's variables.
	f.call(http.MethodPatch, "/users/alex/apps/bot", map[string]any{"env_file": "", "env": []string{"PORT=3000"}}, http.StatusOK, nil)
	unit, _ = f.agent.File(appUnitPath)
	if !strings.Contains(unit, "\nExecStart=/usr/bin/python3 -m http.server ${PORT} --stamp %%F\n") {
		t.Errorf("unit without an env file:\n%s", unit)
	}
}

// After an upgrade the API rewrites every app's unit the way the template
// writes it now, those without variables or env file too (Type=exec, the
// escaped command), and leaves the service running as it is.
func TestRefreshAppUnitsRewritesEveryApp(t *testing.T) {
	f := appFixture(t)
	f.call(http.MethodPost, "/users/alex/apps", map[string]any{"name": "bot", "command": "/usr/bin/python3 -m http.server"}, http.StatusCreated, nil)
	u, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	a, err := f.db.GetAppByName(f.ctx, u.ID, "bot")
	if err != nil {
		t.Fatal(err)
	}
	// The unit of 0.9.13 for this command said Type=simple and %F.
	a.Command = "/usr/bin/python3 -m http.server --stamp %F"
	if err := f.db.UpdateApp(f.ctx, a); err != nil {
		t.Fatal(err)
	}
	f.s.refreshAppUnits(context.Background())
	if unit, _ := f.agent.File(appUnitPath); !strings.Contains(unit, "\nExecStart=/usr/bin/python3 -m http.server --stamp %%F\n") || !strings.Contains(unit, "\nType=exec\n") {
		t.Errorf("the unit after the refresh:\n%s", unit)
	}
	if act := f.agent.UnitAction(appUnit); act != "restart" {
		t.Errorf("the refresh acted on the service: %q", act)
	}
}

// Up to 0.9.13 a % in a command was systemd's, and %% the only way to write
// one (date +%%F). Now that a command runs as typed, the API's first start of
// 0.9.14 — before it serves — writes each stored %% as the % it gave, once,
// with the log and the audit log saying so and naming the specifiers systemd
// expanded, which reach the program as typed now; the unit is written anew by
// the start-up refresh, and a %% typed afterwards stays as typed.
func TestMoveAppCommandsUnescapesPercentsOnce(t *testing.T) {
	f := appFixture(t)
	f.s.machineName = func() (string, error) { return "panel.example.net", nil }
	for _, name := range []string{"bot", "plain", "spec"} {
		f.call(http.MethodPost, "/users/alex/apps", map[string]any{"name": name, "command": "/usr/bin/python3 -m http.server"}, http.StatusCreated, nil)
	}
	u, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	// As 0.9.13 stored them: %% for a %, %%%% for two, %h and %n for
	// systemd to expand.
	const (
		bot0913  = "/usr/bin/python3 -m http.server --stamp +%%F --rate 50%%%% --data %h/data --name %n --cut 5%"
		botMoved = "/usr/bin/python3 -m http.server --stamp +%F --rate 50%% --data %h/data --name %n --cut 5%"
		spec0913 = "/usr/bin/python3 -m http.server --as %u"
	)
	for name, command := range map[string]string{"bot": bot0913, "spec": spec0913} {
		a, err := f.db.GetAppByName(f.ctx, u.ID, name)
		if err != nil {
			t.Fatal(err)
		}
		a.Command = command
		if err := f.db.UpdateApp(f.ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	f.db.DeleteSetting(f.ctx, settingAppPercents)
	f.s.MoveAppCommands(context.Background())
	if got, _ := f.db.GetAppByName(f.ctx, u.ID, "bot"); got == nil || got.Command != botMoved {
		t.Fatalf("the stored command after the first start: %+v", got)
	}
	if got, _ := f.db.GetAppByName(f.ctx, u.ID, "spec"); got == nil || got.Command != spec0913 {
		t.Fatalf("a command with no %%%% changed: %+v", got)
	}
	f.s.refreshAppUnits(context.Background())
	if unit, _ := f.agent.File(appUnitPath); !strings.Contains(unit, "\nExecStart=/usr/bin/python3 -m http.server --stamp +%%F --rate 50%%%% --data %%h/data --name %%n --cut 5%%\n") {
		t.Errorf("the unit after the first start:\n%s", unit)
	}
	entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "app.update"})
	byTarget := map[string]store.AuditEntry{}
	for _, e := range entries {
		if e.Actor != "system" {
			t.Fatalf("audit by %s: %+v", e.Actor, e)
		}
		byTarget[e.Target] = e
	}
	bot, spec := byTarget["alex/bot"], byTarget["alex/spec"]
	if len(entries) != 2 || bot.Details["was"] != bot0913 || bot.Details["command"] != botMoved || spec.Details["command"] != spec0913 || spec.Details["was"] != nil {
		t.Fatalf("audit: %+v", entries)
	}
	// What systemd gave them in the app's unit, a system service: %h and %u
	// are those of the service manager's user, root, whatever User= says
	// (systemd.unit(5)), not the account's home and login.
	if got := fmt.Sprint(bot.Details["specifiers"]); got != "[%h = /root %n = monopanel-app-alex-bot.service]" {
		t.Errorf("the specifiers of bot: %s", got)
	}
	if got := fmt.Sprint(spec.Details["specifiers"]); got != "[%u = root]" {
		t.Errorf("the specifiers of spec: %s", got)
	}
	// Once: the %% left now is a % 0.9.13 wrote as %%%%, and one typed since
	// is the user's.
	f.call(http.MethodPatch, "/users/alex/apps/bot", map[string]any{"command": "/usr/bin/python3 -m http.server --sep %%"}, http.StatusOK, nil)
	f.s.MoveAppCommands(context.Background())
	if got, _ := f.db.GetAppByName(f.ctx, u.ID, "bot"); got == nil || got.Command != "/usr/bin/python3 -m http.server --sep %%" {
		t.Fatalf("the second start changed the command: %+v", got)
	}
	if entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "app.update", Limit: 10}); len(entries) != 3 || entries[0].Actor == "system" {
		t.Fatalf("audit after the second start: %+v", entries)
	}
}

// A command of 0.9.13 is read left to right as systemd read it: %% is a %,
// a specifier is listed once, a % before anything else stays.
func TestUnescapeAppCommand(t *testing.T) {
	for _, c := range []struct {
		in, out string
		specs   []string
	}{
		{"/bin/date +%%F", "/bin/date +%F", nil},
		{"/bin/echo 50%%%%", "/bin/echo 50%%", nil},
		{"/bin/echo %%%h %%h %h", "/bin/echo %%h %h %h", []string{"%h"}},
		{"/bin/echo %n %u %n", "/bin/echo %n %u %n", []string{"%n", "%u"}},
		{"/bin/echo 5% %F %", "/bin/echo 5% %F %", nil},
		{"/bin/echo %", "/bin/echo %", nil},
	} {
		out, specs := unescapeAppCommand(c.in)
		if out != c.out || !slices.Equal(specs, c.specs) {
			t.Errorf("%q: %q %v, want %q %v", c.in, out, specs, c.out, c.specs)
		}
	}
}
