package cli

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

// mp mail webmail names an account only when it is given one: left out, the
// panel makes one for the webmail. --own-account moves the webmail there.
// What else the account has is said before the job starts, on stderr, and in
// mp mail status; with --json --no-wait the answer has it.
func TestWebmailAccount(t *testing.T) {
	const domain = "webmail.example.com"
	shared := map[string]any{"sites": []any{"a.example.com", "b.example.com"}, "apps": []any{"bot"}, "shell": true}
	const what = "sites a.example.com, b.example.com; apps bot; shell"
	const move = "mp mail webmail webmail.example.com --own-account"
	for _, c := range []struct {
		name   string
		args   []string
		answer map[string]any
		body   map[string]any
		says   []string // on stderr
		not    string
	}{
		{name: "by itself", answer: map[string]any{"job_id": 9, "own": true}, body: map[string]any{"domain": domain}, not: "!"},
		{name: "an account named", args: []string{"--user", "alex", "--port", "2096", "--php", "8.4"}, answer: map[string]any{"job_id": 9, "user": "alex"},
			body: map[string]any{"domain": domain, "user": "alex", "port": 2096.0, "php_version": "8.4"}, not: "!"},
		{name: "an account with other things", args: []string{"--user", "alex"}, answer: map[string]any{"job_id": 9, "user": "alex", "shared": shared},
			body: map[string]any{"domain": domain, "user": "alex"}, says: []string{"account alex", what, move}},
		{name: "its own with other things", answer: map[string]any{"job_id": 9, "user": "webmail", "own": true, "shared": shared},
			body: map[string]any{"domain": domain}, says: []string{"account webmail", what}, not: move},
		{name: "the move", args: []string{"--own-account"}, answer: map[string]any{"job_id": 9, "own": true}, body: map[string]any{"domain": domain, "own_account": true}, not: "!"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeAPI(t, map[string]fakeResp{"POST /mail/webmail": {status: http.StatusAccepted, body: c.answer}})
			code, stderr := mainRun(t, append([]string{"mail", "webmail", domain, "--no-wait"}, c.args...)...)
			if code != 0 {
				t.Fatalf("exit code %d: %s", code, stderr)
			}
			wantBody(t, f.call(t, http.MethodPost, "/mail/webmail"), c.body)
			for _, want := range c.says {
				if !strings.Contains(stderr, want) {
					t.Errorf("it does not say %q: %q", want, stderr)
				}
			}
			if c.not != "" && strings.Contains(stderr, c.not) {
				t.Errorf("it says %q: %q", c.not, stderr)
			}
			out, err := mp(t, "", append([]string{"--json", "mail", "webmail", domain, "--no-wait"}, c.args...)...)
			if err != nil || !strings.Contains(out, `"job_id": 9`) || strings.Contains(out, `"sites"`) != slices.Contains(c.says, what) {
				t.Errorf("--json: %v\n%s", err, out)
			}
		})
	}

	for name, c := range map[string]struct {
		status map[string]any
		want   []string
	}{
		"shared":  {map[string]any{"webmail_user": "alex", "webmail_shared": shared}, []string{"! ", "account alex", what, move}},
		"its own": {map[string]any{"webmail_user": "webmail", "webmail_own": true}, []string{"account webmail, made for it alone\n"}},
		"named":   {map[string]any{"webmail_user": "alex"}, []string{"account alex\n"}},
	} {
		st := map[string]any{"installed": true, "hostname": "mail.example.com", "webmail": domain, "webmail_url": "https://webmail.example.com/", "versions": map[string]any{"roundcube": "1.7.7"}}
		for k, v := range c.status {
			st[k] = v
		}
		newFakeAPI(t, map[string]fakeResp{"GET /mail": {body: st}})
		out, err := mp(t, "", "mail", "status")
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range c.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: mp mail status does not say %q:\n%s", name, want, out)
			}
		}
	}
}
