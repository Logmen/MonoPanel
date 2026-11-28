package api

import (
	"context"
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
// one (date +%%F). Now that a command runs as typed, the first start of
// 0.9.14 writes each stored %% as the % it gave, once — with the audit log
// saying so — and a %% typed afterwards stays as typed.
func TestRefreshAppUnitsUnescapesPercentsOnce(t *testing.T) {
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
	// As 0.9.13 stored it: %% for a %, %%%% for two.
	a.Command = "/usr/bin/python3 -m http.server --stamp +%%F --rate 50%%%% --as %s"
	if err := f.db.UpdateApp(f.ctx, a); err != nil {
		t.Fatal(err)
	}
	f.db.DeleteSetting(f.ctx, settingAppPercents)
	f.s.refreshAppUnits(context.Background())
	const moved = "/usr/bin/python3 -m http.server --stamp +%F --rate 50%% --as %s"
	if got, _ := f.db.GetAppByName(f.ctx, u.ID, "bot"); got == nil || got.Command != moved {
		t.Fatalf("the stored command after the first start: %+v", got)
	}
	if unit, _ := f.agent.File(appUnitPath); !strings.Contains(unit, "\nExecStart=/usr/bin/python3 -m http.server --stamp +%%F --rate 50%%%% --as %%s\n") {
		t.Errorf("the unit after the first start:\n%s", unit)
	}
	entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "app.update"})
	if len(entries) != 1 || entries[0].Actor != "system" || entries[0].Target != "alex/bot" || entries[0].Details["was"] != a.Command || entries[0].Details["command"] != moved {
		t.Fatalf("audit: %+v", entries)
	}
	// Once: the %% left now is a % 0.9.13 wrote as %%%%, and one typed since
	// is the user's.
	f.call(http.MethodPatch, "/users/alex/apps/bot", map[string]any{"command": "/usr/bin/python3 -m http.server --sep %%"}, http.StatusOK, nil)
	f.s.refreshAppUnits(context.Background())
	if got, _ := f.db.GetAppByName(f.ctx, u.ID, "bot"); got == nil || got.Command != "/usr/bin/python3 -m http.server --sep %%" {
		t.Fatalf("the second start changed the command: %+v", got)
	}
	if entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "app.update", Limit: 10}); len(entries) != 2 || entries[0].Actor == "system" {
		t.Fatalf("audit after the second start: %+v", entries)
	}
}
