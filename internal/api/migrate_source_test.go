package api

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// The plan a source hands over holds no secrets: of an app service's
// variables it has the names alone, and the audit log says who read it. The
// receiving panel plans with that — each stays a KEY=value pair, the form a
// panel of 0.9.16 wants too — and its job takes the values from the state.
func TestMigrationPlanHasNoAppValues(t *testing.T) {
	fakeUnixAccounts(t)
	source := newSiteFixture(t)
	alex, err := source.db.GetUserByLogin(source.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	env := []string{"API_KEY=Made-Up-Secret", "DSN=mysql://u:Made-Up-Secret@localhost/db?a=b", "EMPTY="}
	if err := source.db.CreateApp(source.ctx, &store.App{UserID: alex.ID, Name: "bot", Command: "/usr/bin/node bot.js", WorkDir: "/var/www/alex/data", Env: env, Restart: "always", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	var grant struct {
		Token string `json:"token"`
	}
	source.call(http.MethodPost, "/migrate/grant", map[string]any{"scope": "user:alex", "hours": 1, "current_password": "secret-password"}, http.StatusCreated, &grant)

	status, raw := source.do(http.MethodGet, "/migrate/plan?scope=user:alex", nil)
	if status != http.StatusOK || strings.Contains(string(raw), "Made-Up-Secret") {
		t.Fatalf("the source's plan: %d %s", status, raw)
	}
	names := []string{"API_KEY=", "DSN=", "EMPTY="}
	entries, _ := source.db.ListAudit(source.ctx, store.AuditFilter{Action: "migrate.plan", Limit: 10})
	if len(entries) != 1 || entries[0].Actor != "admin" || entries[0].Target != "alex" {
		t.Errorf("audit of the plan: %+v", entries)
	}

	target := newSiteFixture(t)
	body := map[string]any{"source": source.ts.URL, "token": grant.Token, "scope": "user:alex", "as": "alex2"}
	var plan apitypes.MigrationPlan
	target.call(http.MethodPost, "/migrate/plan", body, http.StatusOK, &plan)
	if !plan.OK || len(plan.Bundle.Apps) != 1 || !slices.Equal(plan.Bundle.Apps[0].Env, names) {
		t.Fatalf("the receiving panel's plan: %+v, apps %+v", plan.Conflicts, plan.Bundle.Apps)
	}
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	target.call(http.MethodPost, "/migrate/run", body, http.StatusAccepted, &ref)
	job := target.waitJob(ref.JobID)
	if job.Status != store.JobDone {
		t.Fatalf("job: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	moved, err := target.db.GetUserByLogin(target.ctx, "alex2")
	if err != nil {
		t.Fatal(err)
	}
	apps, err := target.db.ListApps(target.ctx, moved.ID)
	if err != nil || len(apps) != 1 || !slices.Equal(apps[0].Env, env) {
		t.Fatalf("the app here: %+v %v\n%s", apps, err, job.Log)
	}
}

// The grant's token and the account's data travel inside TLS alone; plain
// http is for this machine's own loopback.
func TestMigrationSourceWantsHTTPS(t *testing.T) {
	f := newSiteFixture(t)
	for _, src := range []string{"http://old.example.com:8443", "HTTP://203.0.113.5", "http://localhost.example.com", "http://127.0.0.1.example.com", "http://[2001:db8::1]:8443", "http://0.0.0.0:8443", "ftp://old.example.com", "ws://127.0.0.1"} {
		// Asked directly first: what is taken wrongly must not be connected to.
		if m, err := newMigrateHTTP(apitypes.MigrationSourceRequest{Source: src, Token: "t", Scope: "user:alex"}); err == nil {
			t.Errorf("%s is taken: %s", src, m.base)
			continue
		}
		for _, path := range []string{"/migrate/plan", "/migrate/run"} {
			status, body := f.do(http.MethodPost, path, map[string]any{"source": src, "token": "made-up-grant-token", "scope": "user:alex"})
			if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), "https://") {
				t.Errorf("%s %s: %d %s", path, src, status, body)
			}
		}
	}
	for src, base := range map[string]string{
		"old.example.com:8443":         "https://old.example.com:8443/api/v1",
		"https://old.example.com:8443": "https://old.example.com:8443/api/v1",
		"http://127.0.0.1:8080":        "http://127.0.0.1:8080/api/v1",
		"http://127.8.9.10":            "http://127.8.9.10/api/v1",
		"http://[::1]:8080/":           "http://[::1]:8080/api/v1",
		"http://localhost:8080":        "http://localhost:8080/api/v1",
	} {
		m, err := newMigrateHTTP(apitypes.MigrationSourceRequest{Source: src, Token: "t", Scope: "user:alex"})
		if err != nil || m.base != base {
			t.Errorf("%s: %+v %v", src, m, err)
		}
	}
}

// A source that redirects is refused with the address it names, and nothing
// is asked there: the token is the source's alone.
func TestMigrationSourceRedirectIsRefused(t *testing.T) {
	f := newSiteFixture(t)
	var asked atomic.Int32
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(elsewhere.Close)
	var token, to atomic.Value
	to.Store(elsewhere.URL + "/api/v1/migrate/plan")
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token.Store(r.Header.Get("Authorization"))
		http.Redirect(w, r, to.Load().(string), http.StatusTemporaryRedirect)
	}))
	t.Cleanup(source.Close)
	body := map[string]any{"source": source.URL, "token": "made-up-grant-token", "scope": "user:alex", "insecure": true}
	status, raw := f.do(http.MethodPost, "/migrate/plan", body)
	if status != http.StatusBadGateway || !strings.Contains(string(raw), "redirects") || !strings.Contains(string(raw), to.Load().(string)) {
		t.Errorf("a source that redirects: %d %s", status, raw)
	}
	if token.Load() != "Bearer made-up-grant-token" || asked.Load() != 0 {
		t.Errorf("the source got %v, the address it named %d requests", token.Load(), asked.Load())
	}
	// To its own address as well: the target is named whole.
	to.Store("/login")
	if status, raw = f.do(http.MethodPost, "/migrate/plan", body); status != http.StatusBadGateway || !strings.Contains(string(raw), source.URL+"/login") {
		t.Errorf("a redirect on the source itself: %d %s", status, raw)
	}
}
