package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// An address without TLS is refused before anything goes there: the token and
// the passwords in the requests would be for whoever is on the way. This very
// machine is no way.
func TestServerWithoutTLS(t *testing.T) {
	t.Setenv("MP_TOKEN", "made-up-token")
	for _, server := range []string{"http://panel.example.com:8443", "http://203.0.113.10", "HTTP://panel.example.com", "http://localhost.example.com:8443", "http://127.0.0.1.example.com", "http://[2001:db8::1]:8443", "ftp://panel.example.com", "https://"} {
		for _, args := range [][]string{{"--server", server, "status"}, {"status"}} {
			t.Setenv("MP_SERVER", server)
			_, err := mp(t, "", args...)
			if exitCode(err) != 2 {
				t.Errorf("mp %s with MP_SERVER=%s: %v", strings.Join(args, " "), server, err)
			}
		}
	}
	f := newFakeAPI(t, map[string]fakeResp{"GET /auth/me": {body: account}})
	if _, err := mp(t, "", "whoami"); err != nil {
		t.Errorf("a panel on this machine: %v", err)
	}
	f.call(t, http.MethodGet, "/auth/me")
}

// Nor does mp follow the panel's redirect to such an address: Go's client
// would take the token along to another port of the host.
func TestRedirectWithoutTLS(t *testing.T) {
	var asked atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.Redirect(w, r, "http://panel.example.com:8080"+r.URL.Path, http.StatusPermanentRedirect)
	}))
	defer srv.Close()
	t.Setenv("MP_SERVER", srv.URL)
	t.Setenv("MP_TOKEN", "made-up-token")
	_, err := mp(t, "", "--insecure", "whoami")
	if err == nil || !strings.Contains(err.Error(), "not encrypted") || asked.Load() != 1 {
		t.Errorf("after %d requests: %v", asked.Load(), err)
	}
}

// --token goes on working and says on stderr, where no script looks for the
// answer, what is wrong with it; $MP_TOKEN says nothing.
func TestTokenFlagWarns(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{"GET /auth/me": {body: account}})
	out, errOut, err := mpBoth(t, "", "whoami")
	if err != nil || errOut != "" {
		t.Fatalf("$MP_TOKEN: %v %q", err, errOut)
	}
	withFlag, errOut, err := mpBoth(t, "", "--token", "test-token", "whoami")
	if err != nil || withFlag != out || strings.Count(errOut, "warning: ") != 1 || !strings.Contains(errOut, "$MP_TOKEN") || strings.Contains(errOut, "test-token") {
		t.Errorf("--token: %v, stdout %q, stderr %q", err, withFlag, errOut)
	}
	// Without --server the token is not used, and mp says so.
	t.Setenv("MP_SERVER", "")
	t.Setenv("MONOPANEL_CONFIG", t.TempDir()+"/none.yaml")
	if _, errOut, _ = mpBoth(t, "", "--token", "test-token", "whoami"); !strings.Contains(errOut, "--token goes with --server") {
		t.Errorf("--token alone: stderr %q", errOut)
	}
}

// The grant's command has no token in it, and a source token typed on the
// command line gets a warning.
func TestSourceTokenOffTheCommandLine(t *testing.T) {
	const command = "mp migrate plan --source https://old.example.com:8443 --scope user:alex --token-stdin"
	plan := map[string]any{"ok": true, "login": "alex", "bundle": map[string]any{"user": map[string]any{"login": "alex"}}}
	f := newFakeAPI(t, map[string]fakeResp{
		"POST /migrate/grant": {body: map[string]any{"token": "made-up-grant", "scope": "user:alex", "expires_at": "2027-01-01T00:00:00Z", "command": command}},
		"POST /migrate/plan":  {body: plan},
	})
	out, err := mp(t, "", "migrate", "grant", "user:alex")
	if err != nil || !strings.Contains(out, "\n  "+command+"\n") || strings.Count(out, "made-up-grant") != 1 {
		t.Errorf("grant: %v\n%s", err, out)
	}
	line := strings.Fields(command)[1:]
	if _, errOut, err := mpBoth(t, "made-up-grant\n", line...); err != nil || errOut != "" {
		t.Errorf("the command with the token on stdin: %v %q", err, errOut)
	}
	if got := f.call(t, "POST", "/migrate/plan").body(t); got["token"] != "made-up-grant" || got["scope"] != "user:alex" {
		t.Errorf("the plan was asked with %v", got)
	}
	_, errOut, err := mpBoth(t, "", "migrate", "plan", "--source", "https://old.example.com:8443", "--scope", "user:alex", "--token", "made-up-grant")
	if err != nil || !strings.Contains(errOut, "--token-stdin") || strings.Contains(errOut, "made-up-grant") {
		t.Errorf("--token: %v %q", err, errOut)
	}
}

// What there is to say about a new token goes to stderr: that it ends with
// the one mp was called with, that its account is suspended. The current
// password goes along where the panel asks for it, and mp names the flag.
func TestTokenCreateNotes(t *testing.T) {
	end := time.Now().Add(20 * time.Hour).UTC().Format(time.RFC3339)
	capped := fakeResp{status: 201, body: map[string]any{"token": "made-up-token-value", "record": map[string]any{"id": 3, "expires_at": end}}}
	routes := map[string]fakeResp{
		"POST /tokens":    capped,
		"GET /users/alex": {body: map[string]any{"login": "alex", "status": "suspended"}},
		"GET /users/bob":  {body: map[string]any{"login": "bob", "status": "active"}},
	}
	newFakeAPI(t, routes)
	for _, c := range []struct {
		args []string
		says []string
	}{
		{nil, []string{"cannot outlive"}},
		{[]string{"--expires", "30"}, []string{"cannot outlive"}},
		{[]string{"--expires", "1", "--user", "alex"}, []string{"cannot outlive", "suspended"}},
		{[]string{"--user", "bob"}, []string{"cannot outlive"}},
	} {
		out, errOut, err := mpBoth(t, "", append([]string{"token", "create"}, c.args...)...)
		if err != nil || out != "made-up-token-value\n" || strings.Count(errOut, "\n") != len(c.says) {
			t.Errorf("%v: %v, stdout %q, stderr %q", c.args, err, out, errOut)
		}
		for _, want := range c.says {
			if !strings.Contains(errOut, want) {
				t.Errorf("%v: no %q in %q", c.args, want, errOut)
			}
		}
	}
	routes["POST /tokens"] = fakeResp{status: 201, body: map[string]any{"token": "made-up-token-value", "record": map[string]any{"id": 3, "expires_at": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}}}
	f := newFakeAPI(t, routes)
	if _, errOut, err := mpBoth(t, "my password\n", "token", "create", "--expires", "1", "--current-password-stdin"); err != nil || errOut != "" {
		t.Errorf("a term of its own: %v %q", err, errOut)
	}
	wantBody(t, f.call(t, "POST", "/tokens"), map[string]any{"name": "cli", "expires_in_days": float64(1), "current_password": "my password"})

	newFakeAPI(t, map[string]fakeResp{
		"POST /tokens":        {status: 403, body: map[string]any{"status": 403, "detail": "making a token from a browser session needs your current password (current_password)"}},
		"POST /migrate/grant": {status: 403, body: map[string]any{"status": 403, "detail": "making a token from a browser session needs your current password (current_password)"}},
	})
	for _, args := range [][]string{{"token", "create"}, {"migrate", "grant", "user:alex"}} {
		if _, err := mp(t, "", args...); exitCode(err) != 4 || !strings.Contains(err.Error(), "--current-password") {
			t.Errorf("mp %s: %v", strings.Join(args, " "), err)
		}
	}
}

// An account made without a password says so: the job alone reads as if it
// could sign in.
func TestUserAddWithoutAPassword(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{"POST /users": {status: 202, body: map[string]any{"user": map[string]any{"id": 7, "login": "alex"}, "job_id": 9}}})
	out, err := mp(t, "", "--no-wait", "user", "add", "alex")
	if err != nil || !strings.Contains(out, "it has no password") || !strings.Contains(out, "mp user set alex --password-stdin") {
		t.Errorf("without: %v %q", err, out)
	}
	if out, err = mp(t, "made-up-pass\n", "--no-wait", "user", "add", "alex", "--password-stdin"); err != nil || strings.Contains(out, "no password") {
		t.Errorf("with: %v %q", err, out)
	}
}

// A reset with nothing to reset does not read like one.
func TestTOTPResetOfAnAccountWithoutIt(t *testing.T) {
	routes := map[string]fakeResp{"POST /users/alex/totp/reset": {body: map[string]any{"enabled": false, "was_off": true}}}
	newFakeAPI(t, routes)
	if out, err := mp(t, "", "user", "totp-reset", "alex"); err != nil || !strings.Contains(out, "had no 2FA") {
		t.Errorf("without: %v %q", err, out)
	}
	routes["POST /users/alex/totp/reset"] = fakeResp{body: map[string]any{"enabled": false}}
	newFakeAPI(t, routes)
	if out, err := mp(t, "", "user", "totp-reset", "alex"); err != nil || !strings.Contains(out, "2FA of alex is reset") {
		t.Errorf("with: %v %q", err, out)
	}
}
