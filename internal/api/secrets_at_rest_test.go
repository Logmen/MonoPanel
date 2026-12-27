package api

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"monopanel/internal/apitypes"
	"monopanel/internal/secrets"
	"monopanel/internal/store"
)

// What an account and an administrator entrust to the panel works as before
// and is in the files of its database nowhere in the clear: the variables of
// apps, the password in a repository's address, the token of a migration.
func TestSecretsAreNotInTheDatabaseFile(t *testing.T) {
	f := appFixture(t)
	f.login()
	f.s.keepDB(f.ctx, time.Now())     // the start of a server
	r := &resticCalls{configExit: 10} // its first run makes the repository
	f.agent.ToolHook = r.hook

	var app apitypes.AppStatus
	f.call(http.MethodPost, "/users/alex/apps", map[string]any{"name": "bot", "command": "/usr/bin/python3 -m http.server", "env": []string{"KEY=at-rest-env"}}, http.StatusCreated, &app)
	if len(app.App.Env) != 1 || app.App.Env[0] != "KEY=at-rest-env" {
		t.Fatalf("its owner does not see the variables any more: %+v", app.App)
	}
	if env, _ := f.agent.File(appEnvPath(appUnit)); !strings.Contains(env, `KEY="at-rest-env"`) {
		t.Fatalf("the app runs without its variables: %s", env)
	}

	const repo = "rest:https://alex:at-rest-repo@backup.example.com/alex"
	var made apitypes.BackupTargetResponse
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "far", "type": "rest", "repository": repo}, http.StatusCreated, &made)
	var targets []*store.BackupTarget
	f.call(http.MethodGet, "/backups/targets", nil, http.StatusOK, &targets)
	if shown := secrets.ShowURL(repo); made.Target.Repository != shown || len(targets) != 1 || targets[0].Repository != shown {
		t.Fatalf("shown as %s and %s", made.Target.Repository, targets[0].Repository)
	}
	f.call(http.MethodPatch, "/backups/targets/far", map[string]any{"keep_daily": 5}, http.StatusOK, &made)
	if made.Target.Repository != secrets.ShowURL(repo) {
		t.Fatalf("shown after a change as %s", made.Target.Repository)
	}
	job := f.runBackup("far", "server")
	if job.Status != store.JobDone || strings.Contains(job.Log+job.Error, "at-rest-repo") || !strings.Contains(job.Log, "initialising repository rest:https://alex:***@backup.example.com/alex") {
		t.Fatalf("the backup: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	for _, call := range r.list() {
		if !strings.HasPrefix(call, repo+" ") {
			t.Fatalf("restic was run with %s", call)
		}
	}
	if len(r.list()) == 0 {
		t.Fatal("restic was not run")
	}

	p, err := f.s.sealMigratePayload(f.ctx, apitypes.MigrationSourceRequest{Source: "https://old.example.com:8443", Token: "mp_at-rest-token", Scope: "user:bob"}, "bob", "")
	if err != nil || p.Token != "" || p.TokenEnc == "" {
		t.Fatalf("the payload of a migration: %+v %v", p, err)
	}
	if err := f.s.unsealMigratePayload(&p); err != nil || p.Token != "mp_at-rest-token" {
		t.Fatalf("its job reads %+v %v", p, err)
	}
	// One queued before the update.
	old := migratePayload{MigrationSourceRequest: apitypes.MigrationSourceRequest{Token: "mp_older"}}
	if err := f.s.unsealMigratePayload(&old); err != nil || old.Token != "mp_older" {
		t.Fatalf("a job of the version before: %+v %v", old, err)
	}
	if found := f.inPanelDB("at-rest-env", "at-rest-repo"); len(found) > 0 {
		t.Fatalf("in the clear: %v", found)
	}
}

// With the key replaced, an app is not written as one without variables: the
// panel says what is wrong, leaves its unit alone, does not hand it over in a
// migration, and takes new variables.
func TestAppWithUnreadableVariables(t *testing.T) {
	f := appFixture(t)
	f.login()
	f.s.keepDB(f.ctx, time.Now())
	f.call(http.MethodPost, "/users/alex/apps", map[string]any{"name": "bot", "command": "/usr/bin/python3 -m http.server", "env": []string{"KEY=first"}}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "far", "type": "rest", "repository": "rest:https://alex:pw@backup.example.com/alex"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/webhooks", map[string]any{"url": "https://h.example.com/x"}, http.StatusCreated, nil)
	if err := os.WriteFile(f.s.cfg.SecretKeyFile, []byte(strings.Repeat("z", 48)), 0o600); err != nil {
		t.Fatal(err)
	}
	box, err := secrets.Open(f.s.cfg.SecretKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	f.db.UseKey(box)
	f.s.secrets = box

	var apps []apitypes.AppStatus
	f.call(http.MethodGet, "/users/alex/apps", nil, http.StatusOK, &apps)
	if len(apps) != 1 || !strings.Contains(apps[0].App.LastError, "cannot be read") || !strings.Contains(apps[0].App.LastError, "mp app set bot --user alex --env") {
		t.Fatalf("the list: %+v", apps[0].App)
	}
	f.agent.Reset()
	f.s.refreshAppUnits(f.ctx)
	if code, detail := fwCall(f, http.MethodPatch, "/users/alex/apps/bot", map[string]any{"description": "x"}); code != http.StatusConflict || !strings.Contains(detail, "cannot be read") {
		t.Fatalf("a change: %d %s", code, detail)
	}
	if files := f.agent.Files(); len(files) != 0 || f.agent.Called("/v1/units/apply") {
		t.Fatalf("the app was written without its variables: %v", files)
	}
	u, _ := f.db.GetUserByLogin(f.ctx, "alex")
	if _, err := f.s.buildMigrationBundle(f.ctx, u, true); err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Fatalf("a migration takes the app without its variables: %v", err)
	}
	f.call(http.MethodPatch, "/users/alex/apps/bot", map[string]any{"env": []string{"KEY=second"}}, http.StatusOK, nil)
	apps = nil
	f.call(http.MethodGet, "/users/alex/apps", nil, http.StatusOK, &apps)
	if a := apps[0].App; a.LastError != "" || len(a.Env) != 1 || a.Env[0] != "KEY=second" {
		t.Fatalf("after new variables: %+v", a)
	}

	var targets []*store.BackupTarget
	f.call(http.MethodGet, "/backups/targets", nil, http.StatusOK, &targets)
	if len(targets) != 1 || !strings.Contains(targets[0].Repository, "another secret key") {
		t.Fatalf("the target: %+v", targets)
	}
	if job := f.runBackup("far", "server"); job.Status != store.JobFailed || !strings.Contains(job.Error, "the repository of far cannot be read") {
		t.Fatalf("a backup to it: %s %s", job.Status, job.Error)
	}
	var hooks []apitypes.Webhook
	f.call(http.MethodGet, "/webhooks", nil, http.StatusOK, &hooks)
	if len(hooks) != 1 || !strings.Contains(hooks[0].URL, "another secret key") {
		t.Fatalf("the webhook: %+v", hooks)
	}
	if code, detail := fwCall(f, http.MethodPost, "/webhooks/"+hooks[0].ID+"/test", nil); code != http.StatusBadGateway || !strings.Contains(detail, "add it again") {
		t.Fatalf("a delivery: %d %s", code, detail)
	}
	// The one that cannot be read stays when another is added or removed.
	var second apitypes.Webhook
	f.call(http.MethodPost, "/webhooks", map[string]any{"url": "https://h.example.com/y"}, http.StatusCreated, &second)
	if list := f.s.loadWebhooks(f.ctx); len(list) != 2 || list[0].URLEnc == "" || list[0].SecretEnc == "" {
		t.Fatalf("after another one: %+v", list)
	}
	f.call(http.MethodDelete, "/webhooks/"+hooks[0].ID, nil, http.StatusNoContent, nil)
}
