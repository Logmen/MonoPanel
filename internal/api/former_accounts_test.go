package api

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"monopanel/internal/store"
)

// The next account of a removed one's login finds nothing of it: neither in
// the audit log nor among the jobs, by their numbers either. Administrators
// find it under the login, and under the name it has now.
func TestTracesOfARemovedAccount(t *testing.T) {
	f := newSiteFixture(t)
	alex := f.alexWithPassword()
	id := func(login string) (id int64) {
		t.Helper()
		if err := f.db.SQL().QueryRowContext(f.ctx, `INSERT INTO jobs(type, status, requested_by, log, created_at) VALUES('test.none', 'done', ?, 'what alex did', '2026-01-01T00:00:00Z') RETURNING id`, login).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	old := id("alex")
	f.db.Audit(f.ctx, store.AuditEntry{Actor: "alex", Action: "site.create", Target: "old.example.com", IP: "203.0.113.5"})
	if _, err := f.db.DeleteUser(f.ctx, alex.ID); err != nil {
		t.Fatal(err)
	}
	// Somebody tries the login while nobody has it.
	f.signIn(caller{addr: "203.0.113.9"}, "alex", "alex-password", "").wants(t, "a removed account", http.StatusUnauthorized, "")

	f.userWithPassword("alex", "new-password", 1007)
	own := id("alex")
	admin := f.cookie
	f.loginAs("alex", "new-password")
	var audit []store.AuditEntry
	f.call(http.MethodGet, "/system/audit?limit=1000&actor=admin", nil, http.StatusOK, &audit)
	for _, e := range audit {
		if e.Actor != "alex" || e.Action != "auth.login" || e.Result != "ok" {
			t.Errorf("the new account reads %+v", e)
		}
	}
	if len(audit) != 1 {
		t.Errorf("%d entries of its own", len(audit))
	}
	var jobs []*store.Job
	f.call(http.MethodGet, "/jobs?limit=100", nil, http.StatusOK, &jobs)
	if len(jobs) != 1 || jobs[0].ID != own {
		t.Errorf("the new account's jobs: %+v", jobs)
	}
	f.call(http.MethodGet, "/jobs/"+itoa(old), nil, http.StatusNotFound, nil)

	f.cookie = admin
	former := store.FormerLogin("alex", alex.ID)
	find := func(actor string) (out []string) {
		t.Helper()
		var list []store.AuditEntry
		f.call(http.MethodGet, "/system/audit?limit=1000&actor="+url.QueryEscape(actor), nil, http.StatusOK, &list)
		for _, e := range list {
			out = append(out, e.Actor+" "+e.Action+" "+e.Result)
		}
		return out
	}
	if got := strings.Join(find("alex"), ", "); got != "alex auth.login ok, alex#0 auth.login denied, "+former+" site.create ok" {
		t.Errorf("an administrator finds under alex: %s", got)
	}
	if got := strings.Join(find(former), ", "); got != former+" site.create ok" {
		t.Errorf("an administrator finds under %s: %s", former, got)
	}
	var j store.Job
	f.call(http.MethodGet, "/jobs/"+itoa(old), nil, http.StatusOK, &j)
	if j.RequestedBy != former || j.Log != "what alex did" {
		t.Errorf("the job of the removed account: %q %q", j.RequestedBy, j.Log)
	}
}
