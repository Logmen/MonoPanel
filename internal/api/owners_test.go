package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"monopanel/internal/peercred"
	"monopanel/internal/store"
)

// An ordinary account that names another one (user, mp's --user) is refused
// alike everywhere: 403 "only administrators can act for another account",
// whether the account named exists or not. Up to 0.9.13 site add, db create
// and mail domain add made the object for the caller without a word, cron
// and Valkey answered 404, files 403 "not your account", and tokens refused
// even the caller's own login. Its own login is as good as none.
func TestAnotherAccountIsRefusedAlike(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	uid, gid := 1600, 1600
	if err := f.db.CreateUser(f.ctx, &store.User{Login: "bob", Role: store.RoleUser, Status: store.UserActive, UnixUID: &uid, UnixGID: &gid, Home: "/var/www/bob"}); err != nil {
		t.Fatal(err)
	}
	f.loginAs("alex", "alex-password")
	for _, c := range []struct {
		method, path string
		body         map[string]any
	}{
		{http.MethodPost, "/sites", map[string]any{"domain": "b.example.net", "user": "bob", "php_version": "8.4", "ssl": "none"}},
		{http.MethodPost, "/sites", map[string]any{"domain": "c.example.net", "user": "nosuchlogin", "php_version": "8.4", "ssl": "none"}},
		{http.MethodPost, "/databases", map[string]any{"name": "mine", "user": "bob"}},
		{http.MethodPost, "/mail/domains", map[string]any{"name": "z.example.net", "user": "bob"}},
		{http.MethodPost, "/tokens", map[string]any{"name": "x", "user": "bob"}},
		{http.MethodGet, "/tokens?user=bob", nil},
		{http.MethodGet, "/files?user=bob", nil},
		{http.MethodGet, "/users/bob/cron", nil},
		{http.MethodGet, "/users/nosuchlogin/cron", nil},
		{http.MethodGet, "/users/bob/valkey", nil},
		{http.MethodGet, "/users/bob", nil},
	} {
		status, body := f.raw(c.method, c.path, c.body)
		if status != http.StatusForbidden || !strings.Contains(body, "only administrators can act for another account") {
			t.Errorf("%s %s as alex: %d %s", c.method, c.path, status, body)
		}
	}
	if sites, _ := f.db.ListSites(f.ctx, 0); len(sites) != 0 {
		t.Errorf("a site was made: %+v", sites)
	}
	// Its own login is accepted as none would be.
	f.call(http.MethodPost, "/tokens", map[string]any{"name": "mine", "user": "alex"}, http.StatusCreated, nil)
	f.call(http.MethodGet, "/tokens?user=alex", nil, http.StatusOK, nil)
	f.call(http.MethodGet, "/users/alex/cron", nil, http.StatusOK, nil)
}

// raw is call that returns the status and the body instead of checking them.
func (f *siteFixture) raw(method, path string, body any) (int, string) {
	f.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			f.t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(f.ctx, method, f.ts.URL+"/api/v1"+path, rdr)
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if f.cookie != nil {
		req.AddCookie(f.cookie)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// Over the local socket the panel knows the caller by its uid: a suspended
// account is told it is suspended, and how that is lifted, not that it must
// authenticate (it has no credentials to give there). A web worker of an
// active account, and anybody without an account, still get the plain 401.
func TestSocketTellsASuspendedAccountWhy(t *testing.T) {
	f := newSiteFixture(t)
	alex := f.alexWithPassword()
	f.call(http.MethodPatch, "/users/alex", map[string]any{"status": "suspended"}, http.StatusOK, nil)
	local := peercred.WithCred(f.ctx, &peercred.Cred{UID: uint32(*alex.UnixUID)})
	if p := f.s.authenticateWith(local, "", func() string { return "" }); p != nil {
		t.Fatalf("the suspended alex is let in: %+v", p.Principal)
	}
	if msg := f.s.socketRefusal(local); !strings.Contains(msg, "the account alex is suspended") || !strings.Contains(msg, "mp user set alex --status active") {
		t.Errorf("the refusal: %q", msg)
	}
	for _, ctx := range []struct {
		name string
		cred *peercred.Cred
	}{{"root", &peercred.Cred{UID: 0}}, {"no account", &peercred.Cred{UID: 4242}}} {
		if msg := f.s.socketRefusal(peercred.WithCred(f.ctx, ctx.cred)); msg != "" {
			t.Errorf("%s: %q", ctx.name, msg)
		}
	}
	if msg := f.s.socketRefusal(f.ctx); msg != "" {
		t.Errorf("no socket at all: %q", msg)
	}
	f.call(http.MethodPatch, "/users/alex", map[string]any{"status": "active"}, http.StatusOK, nil)
	if msg := f.s.socketRefusal(local); msg != "" {
		t.Errorf("an active account: %q", msg)
	}
}
