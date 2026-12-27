package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// An answer about a wrong request does not repeat what was in it: a
// password, a key, the whole body when it is no JSON. It still says where the
// mistake is.
func TestErrorsDoNotRepeatTheRequest(t *testing.T) {
	f := newSiteFixture(t)
	me := caller{addr: "198.51.100.7", cookie: f.cookie}
	for _, c := range []struct {
		method, path string
		body         any
		status       int
		location     string
	}{
		{http.MethodPatch, "/users/alex", map[string]any{"password": "S3cret!"}, http.StatusUnprocessableEntity, "body.password"},
		{http.MethodPost, "/users", map[string]any{"login": "bob", "password": "S3cret!"}, http.StatusUnprocessableEntity, "body.password"},
		{http.MethodPost, "/auth/totp/enable", map[string]any{"code": "S3cret!!!"}, http.StatusUnprocessableEntity, "body.code"},
		{http.MethodPost, "/tokens", map[string]any{"name": "x", "S3cret!": "S3cret!"}, http.StatusUnprocessableEntity, "body"},
		{http.MethodPost, "/users", json.RawMessage(`["S3cret!"]`), http.StatusUnprocessableEntity, "body"},
		{http.MethodGet, "/jobs?limit=S3cret!", nil, http.StatusUnprocessableEntity, "query.limit"},
	} {
		a := f.as(me, c.method, c.path, c.body)
		text := a.Body.String()
		if a.Code != c.status || !strings.Contains(text, `"location":"`+c.location) {
			t.Errorf("%s %s: %d %s", c.method, c.path, a.Code, text)
		}
		// The name of a field nobody asked for is part of its location.
		if strings.Contains(text, `"value"`) || strings.Contains(strings.ReplaceAll(text, `"location":"body.S3cret!"`, ""), "S3cret!") {
			t.Errorf("%s %s repeats what was sent: %s", c.method, c.path, text)
		}
	}
	req := httptest.NewRequestWithContext(f.ctx, http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"login":"admin","password":"S3cret!",}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "S3cret!") || !strings.Contains(rec.Body.String(), `"location":"body"`) {
		t.Errorf("a body that is no JSON: %d %s", rec.Code, rec.Body)
	}
}

// What the API answers is not for a cache; the API reference's own files,
// which name nobody, say for themselves how long they may be kept.
func TestAnswersAreNotCached(t *testing.T) {
	f := newSiteFixture(t)
	me := caller{addr: "198.51.100.7", cookie: f.cookie}
	for _, path := range []string{"/auth/me", "/users", "/health", "/no-such-path", "/jobs/77777"} {
		if got := f.as(me, http.MethodGet, path, nil).Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control %q", path, got)
		}
	}
	if got := f.as(caller{addr: "198.51.100.7"}, http.MethodGet, "/users", nil).Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("a refusal: Cache-Control %q", got)
	}
}

// An ordinary account's counters are of what it can see: its own jobs and
// databases, and nothing about the accounts of the server.
func TestCountersOfAnAccount(t *testing.T) {
	f := newSiteFixture(t)
	alex := f.alexWithPassword()
	admin, err := f.db.GetUserByLogin(f.ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range []struct{ by, status string }{{"alex", store.JobDone}, {"alex", store.JobDone}, {"alex", store.JobFailed}, {"admin", store.JobDone}, {"admin", store.JobFailed}, {"system", store.JobDone}, {"alex#7", store.JobFailed}} {
		if _, err := f.db.SQL().ExecContext(f.ctx, `INSERT INTO jobs(type, status, requested_by, created_at) VALUES('test.none', ?, ?, '2026-01-01T00:00:00Z')`, j.status, j.by); err != nil {
			t.Fatal(err)
		}
	}
	for i, owner := range []int64{alex.ID, admin.ID, admin.ID} {
		if err := f.db.CreateDatabase(f.ctx, &store.Database{UserID: owner, Name: "db" + itoa(int64(i))}); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string, out any) {
		t.Helper()
		f.call(http.MethodGet, path, nil, http.StatusOK, out)
	}
	var st apitypes.SystemStatus
	var db apitypes.DBEngineStatus
	read("/system/status", &st)
	read("/db/engine", &db)
	if st.Panel.Users["admin"] != 1 || st.Panel.Users["user"] != 1 || st.Panel.Jobs[store.JobFailed] != 3 || db.Databases != 3 {
		t.Fatalf("the administrator's: %+v, %d databases", st.Panel, db.Databases)
	}

	f.loginAs("alex", "alex-password")
	st, db = apitypes.SystemStatus{}, apitypes.DBEngineStatus{}
	read("/system/status", &st)
	read("/db/engine", &db)
	var mine []*store.Job
	read("/jobs?limit=100", &mine)
	listed := map[string]int{}
	for _, j := range mine {
		listed[j.Status]++
	}
	if len(st.Panel.Users) != 0 || len(st.Panel.Jobs) != 2 || st.Panel.Jobs[store.JobDone] != 2 || st.Panel.Jobs[store.JobFailed] != 1 || db.Databases != 1 {
		t.Fatalf("alex's: %+v, %d databases", st.Panel, db.Databases)
	}
	for status, n := range st.Panel.Jobs {
		if listed[status] != n {
			t.Errorf("%s: %d counted, %d listed", status, n, listed[status])
		}
	}
	f.agent.SetFail("/v1/ping", "something about the agent")
	st = apitypes.SystemStatus{}
	read("/system/status", &st)
	if st.Panel.AgentOK || st.Panel.AgentError != "the panel's agent does not answer" {
		t.Errorf("alex reads of the agent: %+v", st.Panel)
	}
}

// Whose object it is comes before what the server lacks: an account asking
// about somebody else's gets the same refusal everywhere.
func TestAnotherAccountIsRefusedFirst(t *testing.T) {
	f := newSiteFixture(t)
	f.userWithPassword("bob", "bob-password", 1002)
	f.loginAs("bob", "bob-password")
	f.call(http.MethodPut, "/users/alex/valkey/cache", map[string]any{}, http.StatusForbidden, nil)
	f.call(http.MethodPut, "/users/bob/valkey/cache", map[string]any{}, http.StatusUnprocessableEntity, nil)
}

// A reset of 2FA that was not on says so and leaves no entry behind; the
// secret of a setup nobody confirmed goes all the same.
func TestResetOfTOTPThatWasOff(t *testing.T) {
	f := newSiteFixture(t)
	alex := f.alexWithPassword()
	entries := func() int {
		t.Helper()
		list, err := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "totp.reset", Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	for _, c := range []struct {
		what, secret string
		on           bool
		entries      int
	}{
		{"no 2FA", "", false, 0},
		{"a setup nobody confirmed", "made-up", false, 0},
		{"2FA that is on", "made-up", true, 1},
	} {
		if err := f.db.SetTOTP(f.ctx, alex.ID, c.secret, c.on); err != nil {
			t.Fatal(err)
		}
		var st apitypes.TOTPStatus
		f.call(http.MethodPost, "/users/alex/totp/reset", nil, http.StatusOK, &st)
		secret, on, err := f.db.TOTP(f.ctx, alex.ID)
		if err != nil || st.Enabled || st.WasOff == c.on || secret != "" || on || entries() != c.entries {
			t.Errorf("%s: %+v, afterwards secret %q on %v, %d entries (%v)", c.what, st, secret, on, entries(), err)
		}
	}
}
