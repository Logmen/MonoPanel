package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/agent/agenttest"
	"monopanel/internal/auth"
)

// browser is a caller over HTTPS with these cookies.
func browser(cookies ...string) caller {
	return caller{addr: "198.51.100.7", tls: true, header: map[string]string{"Cookie": strings.Join(cookies, "; ")}}
}

func (f *siteFixture) whoAmI(c caller) int {
	f.t.Helper()
	return f.as(c, http.MethodGet, "/auth/me", nil).Code
}

func (f *siteFixture) sessions() int {
	f.t.Helper()
	var n int
	if err := f.db.SQL().QueryRowContext(f.ctx, `SELECT count(*) FROM sessions`).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// Over HTTPS the session's cookie has the name that a browser takes from the
// panel's own host alone; the plain one is for the sessions from before it.
// Of several cookies the panel picks none, and the next sign-in is the way
// out.
func TestSessionCookieOverHTTPS(t *testing.T) {
	f := newSiteFixture(t)
	signIn := func(c caller) (value string) {
		t.Helper()
		a := f.signIn(c, "admin", "secret-password", "")
		a.wants(t, "a sign-in", http.StatusOK, "")
		cookies := a.Result().Cookies()
		if len(cookies) != 2 {
			t.Fatalf("cookies: %v", cookies)
		}
		own, old := cookies[0], cookies[1]
		if own.Name != "__Host-mp_session" || own.Value == "" || !own.Secure || !own.HttpOnly || own.Path != "/" || own.Domain != "" || own.SameSite != http.SameSiteStrictMode || own.Expires.IsZero() {
			t.Fatalf("the session's cookie: %+v", own)
		}
		if old.Name != "mp_session" || old.Value != "" || old.MaxAge >= 0 || old.Path != "/" || old.Domain != "" {
			t.Fatalf("the cookie of a session from before: %+v", old)
		}
		return own.Value
	}
	value := signIn(browser())
	if sess, err := f.db.GetSession(f.ctx, auth.HashToken(value)); err != nil || sess.OldCookie {
		t.Fatalf("the session: %+v %v", sess, err)
	}
	if _, err := f.db.GetSession(f.ctx, value); err == nil {
		t.Fatal("the database holds the cookie's value itself")
	}
	other := signIn(browser())
	// A session of the version before: its cookie has the plain name.
	before := signIn(browser())
	if _, err := f.db.SQL().ExecContext(f.ctx, `UPDATE sessions SET old_cookie = 1 WHERE id = ?`, auth.HashToken(before)); err != nil {
		t.Fatal(err)
	}
	const own, plain = "__Host-mp_session=", "mp_session="
	for _, c := range []struct {
		what string
		from caller
		want int
	}{
		{"its own cookie", browser(own + value), http.StatusOK},
		{"the same one twice", browser(own+value, own+value), http.StatusOK},
		{"with a plain one put beside it", browser(plain+other, own+value, plain+"x"), http.StatusOK},
		{"the session under the plain name", browser(plain + value), http.StatusUnauthorized},
		{"a session from before", browser(plain + before), http.StatusOK},
		{"a session from before, twice", browser(plain+before, plain+before), http.StatusOK},
		{"with another put beside it", browser(plain+before, plain+other), http.StatusUnauthorized},
		{"with nonsense put before it", browser(plain+"x", plain+before), http.StatusUnauthorized},
		{"two of its own", browser(own+value, own+other), http.StatusUnauthorized},
		{"none", browser("a=1"), http.StatusUnauthorized},
	} {
		if got := f.whoAmI(c.from); got != c.want {
			t.Errorf("%s: %d, want %d", c.what, got, c.want)
		}
	}
	if n := f.sessions(); n != 4 { // the fixture's own among them
		t.Fatalf("%d sessions left", n)
	}
	// Refused for two cookies, the browser signs in, and the new session
	// holds beside whatever was put there.
	again := signIn(browser(plain+before, plain+other))
	if got := f.whoAmI(browser(plain+before, plain+other, own+again)); got != http.StatusOK {
		t.Fatalf("after signing in again: %d", got)
	}

	out := f.as(browser(plain+other, own+again), http.MethodPost, "/auth/logout", nil)
	out.wants(t, "a sign-out", http.StatusNoContent, "")
	gone := map[string]bool{}
	for _, c := range out.Result().Cookies() {
		gone[c.Name] = c.Value == "" && c.MaxAge < 0
	}
	if !gone["__Host-mp_session"] || !gone["mp_session"] || f.whoAmI(browser(own+again)) != http.StatusUnauthorized {
		t.Fatalf("after the sign-out: %v", out.Result().Cookies())
	}
}

// Where the panel answers plain HTTP (behind a proxy) the browser has the
// plain name only, and a cookie put beside its own stays there: one that
// names no session does no harm, and of two sessions neither stays.
func TestSessionCookieOverHTTP(t *testing.T) {
	f := newSiteFixture(t)
	http1 := func(cookies ...string) caller {
		c := browser(cookies...)
		c.tls = false
		return c
	}
	signIn := func(c caller) string {
		t.Helper()
		a := f.signIn(c, "admin", "secret-password", "")
		a.wants(t, "a sign-in", http.StatusOK, "")
		cookies := a.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != "mp_session" || cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
			t.Fatalf("cookies: %+v", cookies)
		}
		return "mp_session=" + cookies[0].Value
	}
	mine, theirs := signIn(http1()), signIn(http1())
	for _, c := range [][]string{{mine}, {"mp_session=x", mine}, {mine, "mp_session=x", "mp_session=y"}, {"__Host-mp_session=x", mine}} {
		if got := f.whoAmI(http1(c...)); got != http.StatusOK {
			t.Errorf("%q: %d", c, got)
		}
	}
	n := f.sessions()
	if got := f.whoAmI(http1(theirs, mine)); got != http.StatusUnauthorized {
		t.Fatalf("two sessions: %d", got)
	}
	if left := f.sessions(); left != n-2 {
		t.Fatalf("%d sessions, were %d", left, n)
	}
	mine = signIn(http1(theirs, mine))
	if got := f.whoAmI(http1(theirs, mine)); got != http.StatusOK {
		t.Fatalf("after signing in again: %d", got)
	}
}

// A page elsewhere cannot sign the browser in to an account of its author's:
// the sign-in is taken from the panel's own pages, from a proxy's that
// renames the host, and from programs, which say nothing of a page.
func TestSignInFromAnotherPage(t *testing.T) {
	f := newSiteFixture(t)
	n := f.sessions()
	for _, tls := range []bool{true, false} {
		scheme := map[bool]string{true: "https", false: "http"}[tls]
		for _, c := range []struct {
			what   string
			header map[string]string
			taken  bool
		}{
			{"the panel's page", map[string]string{"Origin": scheme + "://panel.example.com", "Sec-Fetch-Site": "same-origin"}, true},
			{"an older browser", map[string]string{"Origin": scheme + "://panel.example.com"}, true},
			{"behind a proxy that renames the host", map[string]string{"Origin": "https://panel.example.net", "Sec-Fetch-Site": "same-origin"}, true},
			{"curl", nil, true},
			{"a site of the same domain", map[string]string{"Origin": "https://shop.example.com", "Sec-Fetch-Site": "same-site"}, false},
			{"another port of the host", map[string]string{"Origin": scheme + "://panel.example.com:2096", "Sec-Fetch-Site": "same-site"}, false},
			{"another site", map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}, false},
			{"an older browser on another site", map[string]string{"Origin": "https://evil.example"}, false},
			{"a page without an origin", map[string]string{"Origin": "null"}, false},
			{"no origin named", map[string]string{"Sec-Fetch-Site": "cross-site"}, false},
		} {
			f.s.limiter.forget("198.51.100.7")
			a := f.signIn(caller{addr: "198.51.100.7", tls: tls, header: c.header}, "admin", "secret-password", "")
			if c.taken {
				a.wants(t, c.what, http.StatusOK, "")
				n++
				continue
			}
			a.wants(t, c.what, http.StatusForbidden, "cross-site request rejected")
			if len(a.Result().Cookies()) != 0 {
				t.Errorf("%s: cookies %v", c.what, a.Result().Cookies())
			}
		}
	}
	if got := f.sessions(); got != n {
		t.Errorf("%d sessions, want %d", got, n)
	}
}

// The blocks on other ports of the panel's host that an older version wrote
// take only the plain name out of what PHP gets: the start writes them
// again, an override's copy of the older lines among them, and the doctor
// names one that is still so.
func TestPortBlocksOfAnOlderVersion(t *testing.T) {
	const old, now = `;\s*)mp_session=`, `;\s*)(?:__Host-)?mp_session=`
	olden := func(block string) string {
		t.Helper()
		if strings.Contains(block, now) {
			block = strings.ReplaceAll(block, "(?:__Host-)?mp_session=", "mp_session=")
		}
		if !strings.Contains(block, old) {
			t.Fatalf("no line about the session's cookie:\n%s", block)
		}
		return block
	}
	hides := func(file string) func(c agenttest.Call) bool {
		return func(c agenttest.Call) bool {
			req, ok := applyOf(c)
			return ok && slices.ContainsFunc(req.Files, func(f agent.FileSpec) bool {
				return f.Path == file && strings.Contains(f.Content, now) && !strings.Contains(f.Content, old)
			})
		}
	}
	doctor := func(f *siteFixture) string {
		var out []string
		for _, c := range f.checks("session cookie") {
			out = append(out, c.Status+": "+c.Detail)
		}
		return strings.Join(out, "\n")
	}

	f, _ := newPMAFixture(t)
	f.pmaInstalled(map[string]any{})
	conf := f.s.pmaNginxConf()
	block, _ := f.agent.File(conf)
	if !strings.Contains(block, now) {
		t.Fatalf("phpMyAdmin's block:\n%s", block)
	}
	f.hostFiles(map[string][]byte{conf: []byte(olden(block))})
	if got := doctor(f); !strings.HasPrefix(got, "warn: the server block of phpMyAdmin ("+conf+")") || !strings.HasSuffix(got, "mp db phpmyadmin install writes it again") {
		t.Errorf("the doctor: %q", got)
	}
	f.agent.Fail["/v1/config/apply"] = "nginx -t: another site's file"
	f.s.hideSessionOnPorts(f.ctx)
	delete(f.agent.Fail, "/v1/config/apply")
	n := len(f.agent.Calls())
	f.s.hideSessionOnPorts(f.ctx)
	if at := f.callAt(n, hides(conf)); at < 0 {
		t.Error("phpMyAdmin's block is not written again")
	}
	f.hostFiles(map[string][]byte{conf: []byte(block)})
	n = len(f.agent.Calls())
	f.s.hideSessionOnPorts(f.ctx)
	if got := doctor(f); got != "" || f.callAt(n, hides(conf)) >= 0 {
		t.Errorf("a block of this version is written again; the doctor: %q", got)
	}

	w, _, home := newWebmailFixture(t)
	installedWebmail(t, w, home, map[string]any{"port": 2096})
	conf = w.s.webmailConfPath()
	block, _ = w.agent.File(conf)
	if strings.Contains(block, old) {
		t.Fatalf("the webmail's block:\n%s", block)
	}
	if !strings.Contains(block, now) {
		return // the block names the cookies it lets through
	}
	w.hostFiles(map[string][]byte{conf: []byte(olden(block))})
	if got := doctor(w); !strings.HasPrefix(got, "warn: the server block of the webmail ("+conf+")") || !strings.HasSuffix(got, "mp mail apply writes it again") {
		t.Errorf("the doctor: %q", got)
	}
	n = len(w.agent.Calls())
	w.s.hideSessionOnPorts(w.ctx)
	if at := w.callAt(n, hides(conf)); at < 0 {
		t.Error("the webmail's block is not written again")
	}
}
