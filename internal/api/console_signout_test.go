package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"monopanel/internal/auth"
	"monopanel/internal/store"
)

// waitingConsole makes the console run a command that says the token it was
// given and then waits far longer than any test.
func waitingConsole(t *testing.T) {
	t.Helper()
	script := filepath.Join(t.TempDir(), "mp")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"token: $MP_TOKEN\"\nexec sleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	prev := consoleBinary
	consoleBinary = func() string { return script }
	t.Cleanup(func() { consoleBinary = prev })
}

// runningConsole is a console command under way: the token it was given and
// its output, whole once the command ended.
type runningConsole struct {
	token string
	rest  chan string
}

// startConsole starts a command as the fixture's session, or with an API
// token when bearer is given, and returns once the command runs.
func (f *siteFixture) startConsole(bearer string) *runningConsole {
	f.t.Helper()
	raw, _ := json.Marshal(map[string]any{"args": []string{"doctor"}})
	req, err := http.NewRequestWithContext(f.ctx, http.MethodPost, f.ts.URL+"/api/v1/system/console", bytes.NewReader(raw))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	} else {
		req.AddCookie(f.cookie)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { res.Body.Close() })
	if res.StatusCode != http.StatusOK {
		f.t.Fatalf("console: %d", res.StatusCode)
	}
	c := &runningConsole{rest: make(chan string, 1)}
	out := bufio.NewReader(res.Body)
	for c.token == "" {
		line, err := out.ReadString('\n')
		if err != nil {
			f.t.Fatalf("console output: %v", err)
		}
		c.token, _ = strings.CutPrefix(strings.TrimSpace(line), "token: ")
		if !strings.HasPrefix(line, "token: ") {
			c.token = ""
		}
	}
	go func() {
		b, _ := io.ReadAll(out)
		c.rest <- string(b)
	}()
	if got := f.bearerGet(c.token, "/auth/me"); got != http.StatusOK {
		f.t.Fatalf("the running command's token: %d", got)
	}
	return c
}

// stopped wants the command's token refused at once and the command stopped
// soon after.
func (c *runningConsole) stopped(f *siteFixture, how string) {
	f.t.Helper()
	if got := f.bearerGet(c.token, "/auth/me"); got != http.StatusUnauthorized {
		f.t.Errorf("%s: the command's token answers %d, want 401", how, got)
	}
	select {
	case out := <-c.rest:
		if !strings.Contains(out, errSignedOut.Error()) || !strings.Contains(out, "[exit -1]") {
			f.t.Errorf("%s: the command's output ends with:\n%s", how, out)
		}
	case <-time.After(20 * time.Second):
		f.t.Fatalf("%s: the command still runs", how)
	}
}

// runs wants the command and its token as they were.
func (c *runningConsole) runs(f *siteFixture, how string) {
	f.t.Helper()
	select {
	case out := <-c.rest:
		f.t.Fatalf("%s: the command ended:\n%s", how, out)
	case <-time.After(10 * f.s.consoleCheck):
	}
	if got := f.bearerGet(c.token, "/auth/me"); got != http.StatusOK {
		f.t.Fatalf("%s: the command's token answers %d", how, got)
	}
}

// secondAdmin adds an administrator with a password, for what one may do to
// another's session.
func (f *siteFixture) secondAdmin(login, password string) *store.User {
	f.t.Helper()
	h, _ := auth.HashPassword(password)
	u := &store.User{Login: login, Role: store.RoleAdmin, PasswordHash: h}
	if err := f.db.CreateUser(f.ctx, u); err != nil {
		f.t.Fatal(err)
	}
	return u
}

// A console command acts for whoever is signed in: once the session it was
// started in ends — a sign-out, a password reset, a suspension, the
// account's removal — its token answers 401 and the command is stopped. A
// command of another session goes on.
func TestConsoleEndsWithItsSession(t *testing.T) {
	waitingConsole(t)
	for _, c := range []struct {
		how string
		end func(f *siteFixture, root *store.User, own, other *http.Cookie)
	}{
		{"sign-out", func(f *siteFixture, _ *store.User, own, _ *http.Cookie) {
			f.cookie = own
			f.call(http.MethodPost, "/auth/logout", nil, http.StatusNoContent, nil)
		}},
		{"password reset", func(f *siteFixture, _ *store.User, _, other *http.Cookie) {
			f.cookie = other
			f.call(http.MethodPatch, "/users/root2", map[string]any{"password": "reset-by-admin-1"}, http.StatusOK, nil)
		}},
		{"suspension", func(f *siteFixture, _ *store.User, _, other *http.Cookie) {
			f.cookie = other
			f.call(http.MethodPatch, "/users/root2", map[string]any{"status": "suspended"}, http.StatusOK, nil)
		}},
		{"account deleted", func(f *siteFixture, u *store.User, _, _ *http.Cookie) {
			if _, err := f.db.DeleteUser(f.ctx, u.ID); err != nil {
				f.t.Fatal(err)
			}
		}},
	} {
		t.Run(c.how, func(t *testing.T) {
			f := newSiteFixture(t)
			f.s.consoleCheck = 20 * time.Millisecond
			root := f.secondAdmin("root2", "root2-password")
			other := f.cookie
			bystander := f.startConsole("")
			f.loginAs("root2", "root2-password")
			own := f.cookie
			run := f.startConsole("")
			run.runs(f, "before")
			c.end(f, root, own, other)
			run.stopped(f, c.how)
			bystander.runs(f, "another account's command, "+c.how)
		})
	}
}

// Changing your own password keeps the session you did it from, and ends the
// others: the commands follow their sessions. A change made by a command of
// the console itself (mp user set) counts as made from its session.
func TestConsoleAndTheOwnPassword(t *testing.T) {
	waitingConsole(t)
	f := newSiteFixture(t)
	f.s.consoleCheck = 20 * time.Millisecond
	first := f.cookie
	inFirst := f.startConsole("")
	f.login()
	second := f.cookie
	inSecond := f.startConsole("")

	body := strings.NewReader(`{"password":"admin-password-2","current_password":"secret-password"}`)
	req, _ := http.NewRequestWithContext(f.ctx, http.MethodPatch, f.ts.URL+"/api/v1/users/admin", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+inSecond.token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("the password changed from the console: %d", res.StatusCode)
	}
	inFirst.stopped(f, "the password changed in another session")
	inSecond.runs(f, "the password changed by this very command")
	f.cookie = first
	f.call(http.MethodGet, "/auth/me", nil, http.StatusUnauthorized, nil)
	f.cookie = second
	f.call(http.MethodGet, "/auth/me", nil, http.StatusOK, nil)
}

// A command started with an API token goes with that token, not with a
// session or a password, which leave API tokens alone.
func TestConsoleEndsWithItsAPIToken(t *testing.T) {
	waitingConsole(t)
	f := newSiteFixture(t)
	f.s.consoleCheck = 20 * time.Millisecond
	var script struct {
		Token  string          `json:"token"`
		Record *store.APIToken `json:"record"`
	}
	f.call(http.MethodPost, "/tokens", map[string]any{"name": "script", "current_password": "secret-password"}, http.StatusCreated, &script)
	run := f.startConsole(script.Token)
	// The console's own token may start one too: the chain goes together.
	nested := f.startConsole(run.token)
	f.call(http.MethodPatch, "/users/admin", map[string]any{"password": "admin-password-2", "current_password": "secret-password"}, http.StatusOK, nil)
	run.runs(f, "the password changed")
	f.call(http.MethodDelete, "/tokens/"+itoa(script.Record.ID), nil, http.StatusNoContent, nil)
	run.stopped(f, "the API token revoked")
	nested.stopped(f, "the API token revoked, a command of the command")
}

// A console token does not outlive a session or an API token that is about
// to expire: it takes the earlier end.
func TestConsoleTokenEndsNoLaterThanItsCaller(t *testing.T) {
	waitingConsole(t)
	f := newSiteFixture(t)
	f.s.consoleCheck = 20 * time.Millisecond
	soon := time.Now().Add(2 * time.Second)
	admin, err := f.db.GetUserByLogin(f.ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateSession(f.ctx, &store.Session{ID: auth.HashToken("ends-soon"), UserID: admin.ID, ExpiresAt: soon}); err != nil {
		t.Fatal(err)
	}
	f.cookie = &http.Cookie{Name: sessionCookieName, Value: "ends-soon"}
	run := f.startConsole("")
	tok, err := f.db.GetAPITokenByHash(f.ctx, auth.HashToken(run.token))
	if err != nil || tok.ExpiresAt == nil || tok.ExpiresAt.After(soon.Add(time.Second)) {
		t.Fatalf("the token's term: %+v %v", tok, err)
	}
	select {
	case <-run.rest:
	case <-time.After(20 * time.Second):
		t.Fatal("the command outlived the session")
	}
	if got := f.bearerGet(run.token, "/auth/me"); got != http.StatusUnauthorized {
		t.Fatalf("the token after the session's end: %d", got)
	}
}

// A process killed during a console command leaves its token in the database,
// with a session that may last for days: the next start removes it, with the
// tokens whose term is over, before it answers anybody. The rest stay.
func TestStartRemovesLeftoverTokens(t *testing.T) {
	f := newSiteFixture(t)
	admin, err := f.db.GetUserByLogin(f.ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	past, future := time.Now().Add(-time.Minute), time.Now().Add(20*time.Minute)
	for _, tok := range []*store.APIToken{
		{Name: "console 10:11:12", Console: true, SessionID: auth.HashToken(f.cookie.Value), ExpiresAt: &future},
		{Name: "expired", ExpiresAt: &past},
		{Name: "with a term", ExpiresAt: &future},
		{Name: "billing"},
	} {
		tok.UserID, tok.Hash = admin.ID, auth.HashToken("made-up "+tok.Name)
		if err := f.db.CreateAPIToken(f.ctx, tok); err != nil {
			t.Fatal(err)
		}
	}
	f.s.cfg.Web.Listen = "127.0.0.1:0"
	f.s.tls = newCertHolder(f.s.cfg, f.s.log)
	f.s.activation = func() ([]net.Listener, error) { return nil, nil }
	ln, err := f.s.Listen(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- f.s.Serve(ctx, ln) }()
	// The local socket answers: what precedes the first request is done.
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", f.s.cfg.APISocket())
	}}, Timeout: 20 * time.Second}
	res, err := hc.Get("http://panel/api/v1/auth/me")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	list, err := f.db.ListAPITokens(f.ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, tok := range list {
		left = append(left, tok.Name)
	}
	if strings.Join(left, ", ") != "with a term, billing" {
		t.Errorf("tokens after the start: %v", left)
	}
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Serve did not return")
	}
}

// Signed out while the command is being started: nothing starts.
func TestConsoleStartAfterASignOut(t *testing.T) {
	f := newSiteFixture(t)
	waitingConsole(t)
	f.s.beforeSession = func() {
		if err := f.db.DeleteSession(f.ctx, auth.HashToken(f.cookie.Value)); err != nil {
			t.Error(err)
		}
	}
	defer func() { f.s.beforeSession = nil }()
	f.call(http.MethodPost, "/system/console", map[string]any{"args": []string{"doctor"}}, http.StatusUnauthorized, nil)
}

// The hourly round takes the tokens and the sessions whose term is over.
func TestExpiredTokensAndSessionsGo(t *testing.T) {
	f := newSiteFixture(t)
	admin, err := f.db.GetUserByLogin(f.ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	past, future := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	for name, exp := range map[string]*time.Time{"over": &past, "on": &future, "for good": nil} {
		if err := f.db.CreateAPIToken(f.ctx, &store.APIToken{UserID: admin.ID, Name: name, Hash: auth.HashToken("made-up " + name), ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.db.CreateSession(f.ctx, &store.Session{ID: "over", UserID: admin.ID, ExpiresAt: past}); err != nil {
		t.Fatal(err)
	}
	f.s.dropExpired(f.ctx)
	for table, want := range map[string]int{"api_tokens": 2, "sessions": 1} {
		var n int
		if err := f.db.SQL().QueryRowContext(f.ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil || n != want {
			t.Errorf("%s: %d left, want %d (%v)", table, n, want, err)
		}
	}
}
