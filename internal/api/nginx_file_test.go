package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// nginxKept is the agent's answer to a reload nginx's master did not take.
const nginxKept = agent.NginxKeptConfig + ": no new worker within 15s of the reload; nginx's error log says why"

// refuseNginx has the master refuse the reload of every config/apply and
// paths/remove that refused matches, and take the others.
func (f *siteFixture) refuseNginx(refused func(p string, body []byte) bool) {
	f.t.Helper()
	f.agent.SetBefore(f.refusing(refused))
	f.t.Cleanup(func() { f.agent.SetBefore(nil) })
}

// refusing is refuseNginx's hook of the fake agent.
func (f *siteFixture) refusing(refused func(p string, body []byte) bool) func(string, []byte) {
	return func(p string, body []byte) {
		if p != "/v1/config/apply" && p != "/v1/paths/remove" {
			return
		}
		f.agent.SetRestartFails("nginx.service", "")
		if refused != nil && refused(p, body) {
			f.agent.SetRestartFails("nginx.service", nginxKept)
		}
	}
}

// applying matches a config/apply whose body holds s.
func applying(s string) func(string, []byte) bool {
	return func(p string, body []byte) bool {
		return p == "/v1/config/apply" && strings.Contains(string(body), s)
	}
}

// removing matches a paths/remove.
func removing(p string, _ []byte) bool { return p == "/v1/paths/remove" }

// every matches every call.
func every(string, []byte) bool { return true }

// detail sends a request and answers the detail of its error, which must
// come with want.
func (f *siteFixture) detail(method, path string, body any, want int) string {
	f.t.Helper()
	var msg struct {
		Detail string `json:"detail"`
	}
	f.call(method, path, body, want, &msg)
	return msg.Detail
}

// sendAndLeave sends a request and leaves it — a page reloaded, a tab
// closed, Ctrl-C — inside the agent's call that leave matches: the client's
// context is cancelled there, and the call goes on a moment after. The
// master refuses the reloads refused matches (refuseNginx; nil: none).
func (f *siteFixture) sendAndLeave(method, path string, body any, refused, leave func(p string, body []byte) bool) {
	f.t.Helper()
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	var once sync.Once
	refuse := f.refusing(refused)
	f.agent.SetBefore(func(p string, b []byte) {
		refuse(p, b)
		if leave(p, b) {
			once.Do(func() {
				cancel()
				time.Sleep(200 * time.Millisecond)
			})
		}
	})
	f.t.Cleanup(func() { f.agent.SetBefore(nil) })
	raw, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, method, f.ts.URL+"/api/v1"+path, bytes.NewReader(raw))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(f.cookie)
	if res, err := http.DefaultClient.Do(req); err == nil {
		res.Body.Close()
	}
}

// eventually waits up to 10 s for ok.
func (f *siteFixture) eventually(what string, ok func() bool) {
	f.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			f.t.Fatal(what)
		}
	}
}

// The trusted proxies that nginx -t passes and the master does not take on
// the reload leave no file behind that it refuses — it would refuse every
// later reload, and nginx's next start would fail: the previous file goes
// back, with a reload of its own (none before: it goes again), the stored
// setting stays the previous one, and the answer says what came of it.
func TestRealIPReloadRefused(t *testing.T) {
	f := newSiteFixture(t)
	conf := f.s.realIPConf()
	stored := func() []string {
		var got apitypes.RealIPSettings
		f.call(http.MethodGet, "/stack/nginx/real-ip", nil, http.StatusOK, &got)
		return got.From
	}
	file := func() string {
		got, _ := f.agent.File(conf)
		return got
	}
	var set apitypes.RealIPSettings
	f.call(http.MethodPut, "/stack/nginx/real-ip", map[string]any{"cloudflare": false, "from": []string{"10.1.0.0/16"}}, http.StatusOK, &set)
	old := file()
	if !strings.Contains(old, "set_real_ip_from 10.1.0.0/16;") {
		t.Fatalf("the trusted proxies were not written:\n%s", old)
	}
	f.hostFiles(map[string][]byte{conf: []byte(old)})
	put := map[string]any{"cloudflare": false, "from": []string{"10.2.0.0/16"}}

	f.refuseNginx(applying("10.2.0.0/16"))
	got := f.detail(http.MethodPut, "/stack/nginx/real-ip", put, http.StatusUnprocessableEntity)
	if !strings.HasPrefix(got, "nginx did not take the trusted proxies on reload, although nginx -t passed (previous version restored") || !strings.Contains(got, agent.NginxKeptConfig) {
		t.Errorf("answer: %q", got)
	}
	if file() != old || !slices.Equal(stored(), []string{"10.1.0.0/16"}) {
		t.Errorf("after the refusal: file\n%s\nsetting %v", file(), stored())
	}

	// The master refuses the previous file as well: what it refuses is
	// elsewhere, and a restart would read the same.
	f.refuseNginx(every)
	got = f.detail(http.MethodPut, "/stack/nginx/real-ip", put, http.StatusUnprocessableEntity)
	if !strings.Contains(got, "; the previous version is back in place, but nginx did not take that reload either: what the master refuses is elsewhere") ||
		!strings.Contains(got, "do not restart nginx before that is fixed") || strings.Contains(got, "restored") {
		t.Errorf("answer: %q", got)
	}
	if file() != old || !slices.Equal(stored(), []string{"10.1.0.0/16"}) {
		t.Errorf("after the second refusal: file\n%s\nsetting %v", file(), stored())
	}

	// No file before: the new one goes again.
	f.hostFiles(map[string][]byte{})
	f.refuseNginx(applying("10.2.0.0/16"))
	removed := len(f.agent.Removed())
	if got := f.detail(http.MethodPut, "/stack/nginx/real-ip", put, http.StatusUnprocessableEntity); !strings.Contains(got, "(previous version restored") {
		t.Errorf("answer: %q", got)
	}
	if _, ok := f.agent.File(conf); ok || !slices.Contains(f.agent.Removed()[removed:], conf) {
		t.Errorf("the refused file stays:\n%s", file())
	}

	// It cannot go: the answer says the new one is in the file.
	f.agent.Fail["/v1/paths/remove"] = "remove: input/output error"
	if got := f.detail(http.MethodPut, "/stack/nginx/real-ip", put, http.StatusUnprocessableEntity); !strings.Contains(got, ", and putting the previous version back failed: the new trusted proxies are still in place, and the stored setting says so") || strings.Contains(got, "restored") {
		t.Errorf("answer: %q", got)
	}
	delete(f.agent.Fail, "/v1/paths/remove")
	if !strings.Contains(file(), "10.2.0.0/16") || !slices.Equal(stored(), []string{"10.2.0.0/16"}) {
		t.Errorf("the file and the setting disagree: file\n%s\nsetting %v", file(), stored())
	}
	f.agent.SetBefore(nil)
	f.call(http.MethodPut, "/stack/nginx/real-ip", map[string]any{"cloudflare": false, "from": []string{"10.1.0.0/16"}}, http.StatusOK, nil)

	// nginx -t refuses them, or the agent itself: nothing changed.
	f.agent.SetBefore(nil)
	f.agent.Fail["/v1/config/apply"] = "nginx: [emerg] invalid parameter"
	if got := f.detail(http.MethodPut, "/stack/nginx/real-ip", put, http.StatusUnprocessableEntity); got != "nginx rejected the trusted proxies (previous version restored): nginx: [emerg] invalid parameter: nginx: [emerg] invalid parameter" {
		t.Errorf("nginx -t's refusal: %q", got)
	}
	f.agent.FailStatus = map[string]int{"/v1/config/apply": http.StatusForbidden}
	if got := f.detail(http.MethodPut, "/stack/nginx/real-ip", put, http.StatusUnprocessableEntity); !strings.HasPrefix(got, "the agent refused the change (nothing was changed): ") {
		t.Errorf("the agent's refusal: %q", got)
	}
	delete(f.agent.Fail, "/v1/config/apply")
	delete(f.agent.FailStatus, "/v1/config/apply")
	if !slices.Equal(stored(), []string{"10.1.0.0/16"}) {
		t.Errorf("setting: %v", stored())
	}

	// A file the panel cannot read could not go back: nothing is written.
	f.hostFiles(map[string][]byte{conf + "/x": []byte("x")})
	writes := len(f.agent.ConfigSets())
	if got := f.detail(http.MethodPut, "/stack/nginx/real-ip", put, http.StatusBadGateway); !strings.HasPrefix(got, "the trusted proxies were not changed: the panel cannot read "+conf) {
		t.Errorf("an unreadable file: %q", got)
	}
	if len(f.agent.ConfigSets()) != writes || !slices.Equal(stored(), []string{"10.1.0.0/16"}) {
		t.Errorf("written regardless: %v, %v", f.agent.ConfigSets()[writes:], stored())
	}
}

// A client that leaves while nginx is waited for leaves no trusted proxies
// behind that the master refuses: the change and the putting back run to
// their end on a context of their own. One the agent gives no answer to
// may have changed the file or not: the answer (502) says that, nothing is
// put back blindly, and the setting stays.
func TestRealIPClientGoneAndNoAnswer(t *testing.T) {
	f := newSiteFixture(t)
	conf := f.s.realIPConf()
	f.call(http.MethodPut, "/stack/nginx/real-ip", map[string]any{"cloudflare": false, "from": []string{"10.1.0.0/16"}}, http.StatusOK, nil)
	old, _ := f.agent.File(conf)
	f.hostFiles(map[string][]byte{conf: []byte(old)})

	f.sendAndLeave(http.MethodPut, "/stack/nginx/real-ip", map[string]any{"cloudflare": false, "from": []string{"10.2.0.0/16"}}, applying("10.2.0.0/16"), applying("10.2.0.0/16"))
	f.eventually("the previous trusted proxies were not put back", func() bool {
		for _, set := range f.agent.ConfigSets() {
			if set.Origin == "stack:real-ip:restore" {
				return true
			}
		}
		return false
	})
	if got, _ := f.agent.File(conf); got != old {
		t.Errorf("the file after the client left:\n%s", got)
	}

	shortenNginxRequest(t, 300*time.Millisecond)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.agent.SetBefore(func(p string, body []byte) {
		if applying("10.3.0.0/16")(p, body) {
			select {
			case <-release:
			case <-time.After(5 * time.Second):
			}
		}
	})
	removed := len(f.agent.Removed())
	got := f.detail(http.MethodPut, "/stack/nginx/real-ip", map[string]any{"cloudflare": false, "from": []string{"10.3.0.0/16"}}, http.StatusBadGateway)
	if !strings.HasPrefix(got, "the agent gave no answer to the write of the trusted proxies (agent call /v1/config/apply timed out") || strings.Contains(got, "restored") {
		t.Errorf("answer: %q", got)
	}
	var set apitypes.RealIPSettings
	f.call(http.MethodGet, "/stack/nginx/real-ip", nil, http.StatusOK, &set)
	if len(f.agent.Removed()) != removed || !slices.Equal(set.From, []string{"10.1.0.0/16"}) {
		t.Errorf("put back blindly, or saved: %v, %v", f.agent.Removed()[removed:], set.From)
	}
}

// An answer of the agent that the call ended before nginx showed whether
// it took the reload (agent.NginxReloadUnknown) is no answer: nothing is
// put back blindly, and the answer never says "restored".
func TestNginxReloadUnknownIsNoAnswer(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "custom.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	customPath := "/etc/nginx/monopanel/sites/custom.example.com.d/custom.conf"
	f.agent.SetBefore(func(p string, body []byte) {
		f.agent.SetRestartFails("nginx.service", "")
		if applying("listen 3000;")(p, body) {
			f.agent.SetRestartFails("nginx.service", agent.NginxReloadUnknown+" (context canceled); nginx's error log and its workers say what came of it")
		}
	})
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	got := f.detail(http.MethodPut, "/sites/"+site.Domain+"/nginx", map[string]any{"custom": "listen 3000;"}, http.StatusBadGateway)
	if !strings.HasPrefix(got, "the agent gave no answer to the write of the directives (files applied but restart failed: "+agent.NginxReloadUnknown) || strings.Contains(got, "restored") {
		t.Errorf("answer: %q", got)
	}
	if slices.Contains(f.agent.Removed(), customPath) {
		t.Errorf("put back blindly: %v", f.agent.Removed())
	}
}

// The webmail's block on a port the master does not take on the reload — a
// port another program holds passes nginx -t, which binds none — leaves no
// block behind that it refuses: the previous block goes back (none before:
// the new one goes again), and the mail settings name the port the webmail
// is on, not the one nginx did not take, so that the status, the doctor and
// the firewall tell the truth. The same for the port switched off.
func TestWebmailPortReloadRefused(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	block := f.s.webmailConfPath()
	old, ok := f.agent.File(block)
	if !ok || !strings.Contains(old, ":2096 ssl") {
		t.Fatalf("the webmail is not on port 2096:\n%s", old)
	}
	f.hostFiles(map[string][]byte{block: []byte(old)})
	file := func() string {
		got, _ := f.agent.File(block)
		return got
	}
	port := func() int { return f.s.loadMailConfig(f.ctx).WebmailPort }

	f.refuseNginx(applying(":8444 ssl"))
	got := f.detail(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 8444}, http.StatusUnprocessableEntity)
	if !strings.HasPrefix(got, "nginx did not take the webmail's server block on port 8444 on reload, although nginx -t passed (previous version restored") ||
		!strings.Contains(got, agent.NginxKeptConfig) || !strings.HasSuffix(got, "; the mail settings name port 2096 again, the port the webmail is on") {
		t.Errorf("answer: %q", got)
	}
	if file() != old || port() != 2096 {
		t.Errorf("after the refusal: port %d, block\n%s", port(), file())
	}
	var st apitypes.MailStatus
	f.call(http.MethodGet, "/mail", nil, http.StatusOK, &st)
	if !strings.HasSuffix(st.WebmailURL, ":2096/") {
		t.Errorf("the status links to %s", st.WebmailURL)
	}

	// The master refuses the previous block as well.
	f.refuseNginx(every)
	got = f.detail(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 8444}, http.StatusUnprocessableEntity)
	if !strings.Contains(got, "; the previous version is back in place, but nginx did not take that reload either") || !strings.HasSuffix(got, "port 2096 again, the port the webmail is on") || strings.Contains(got, "restored") {
		t.Errorf("answer: %q", got)
	}
	if file() != old || port() != 2096 {
		t.Errorf("after the second refusal: port %d, block\n%s", port(), file())
	}

	// The port switched off, and the master does not take the configuration
	// without the block: it goes back, and so does its port.
	f.refuseNginx(removing)
	got = f.detail(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 0}, http.StatusUnprocessableEntity)
	if !strings.HasPrefix(got, "nginx did not take the configuration without the webmail's server block (previous version restored") || !strings.HasSuffix(got, "port 2096 again, the port the webmail is on") {
		t.Errorf("answer: %q", got)
	}
	if file() != old || port() != 2096 {
		t.Errorf("after the refused removal: port %d, block\n%s", port(), file())
	}

	// A change of the port saved while nginx was waited for is the next
	// render's to write: the refusal does not take it back.
	f.refuseNginx(func(p string, body []byte) bool {
		if !applying(":2098 ssl")(p, body) {
			return false
		}
		c := f.s.loadMailConfig(f.ctx)
		c.WebmailPort = 2099
		if err := f.s.saveMailConfig(f.ctx, c); err != nil {
			t.Error(err)
		}
		return true
	})
	got = f.detail(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 2098}, http.StatusUnprocessableEntity)
	if !strings.Contains(got, "(previous version restored") || strings.Contains(got, "again") {
		t.Errorf("answer: %q", got)
	}
	if file() != old || port() != 2099 {
		t.Errorf("after a change saved meanwhile: port %d, block\n%s", port(), file())
	}
	f.agent.SetBefore(nil)
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 2096}, http.StatusOK, nil)

	// No block before: the new one goes again, and the settings name no port.
	f.agent.SetBefore(nil)
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 0}, http.StatusOK, nil)
	f.hostFiles(map[string][]byte{})
	f.refuseNginx(applying(":2097 ssl"))
	got = f.detail(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 2097}, http.StatusUnprocessableEntity)
	if !strings.Contains(got, "(previous version restored") || !strings.HasSuffix(got, "; the mail settings name no webmail port again: the webmail is on none") {
		t.Errorf("answer: %q", got)
	}
	if _, ok := f.agent.File(block); ok || port() != 0 {
		t.Errorf("after the refusal of a first block: port %d, block\n%s", port(), file())
	}

	// It cannot go: the settings name the port of the block in the file.
	f.agent.Fail["/v1/paths/remove"] = "remove: input/output error"
	got = f.detail(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 2097}, http.StatusUnprocessableEntity)
	delete(f.agent.Fail, "/v1/paths/remove")
	if !strings.Contains(got, ", and putting the previous version back failed: the new server block (port 2097) is still in place") || strings.Contains(got, "restored") || strings.Contains(got, "again") {
		t.Errorf("answer: %q", got)
	}
	if !strings.Contains(file(), ":2097 ssl") || port() != 2097 {
		t.Errorf("port %d, block\n%s", port(), file())
	}
}

// shortenNginxRequest bounds a request's change of nginx's configuration
// to d for one test.
func shortenNginxRequest(t *testing.T, d time.Duration) {
	t.Helper()
	was := nginxRequestTimeout.Swap(int64(d))
	t.Cleanup(func() { nginxRequestTimeout.Store(was) })
}

// A client that leaves PUT /mail/settings while nginx is waited for leaves
// no block behind that the master refuses, nor settings that name its port.
func TestWebmailPortClientGone(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	block := f.s.webmailConfPath()
	old, _ := f.agent.File(block)
	f.hostFiles(map[string][]byte{block: []byte(old)})
	f.sendAndLeave(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 8444}, applying(":8444 ssl"), applying(":8444 ssl"))
	f.eventually("the webmail's previous block and port did not come back", func() bool {
		got, _ := f.agent.File(block)
		return got == old && f.s.loadMailConfig(f.ctx).WebmailPort == 2096
	})

	// A write the agent gives no answer to is the agent's (502), not a
	// refusal whose outcome is known (422), and nothing goes back blindly.
	// Long enough for the calls before that write on a busy machine.
	shortenNginxRequest(t, 2*time.Second)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.agent.SetBefore(func(p string, body []byte) {
		if applying(":2097 ssl")(p, body) {
			select {
			case <-release:
			case <-time.After(5 * time.Second):
			}
		}
	})
	sets := len(f.agent.ConfigSets())
	got := f.detail(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 2097}, http.StatusBadGateway)
	if !strings.HasPrefix(got, "the agent gave no answer to the write of the webmail's server block (") || strings.Contains(got, "restored") || strings.Contains(got, "again") {
		t.Errorf("answer: %q", got)
	}
	for _, set := range f.agent.ConfigSets()[sets:] {
		if set.Origin == "mail:webmail:restore" {
			t.Errorf("put back blindly: %+v", set)
		}
	}
}

// A mail change of a request runs to its end once the client left — the
// render, the audit entry — in every mail handler that renders, and what
// follows the render gets its time from the render's end: a render the
// request waited for its turn behind does not eat it, nor the render's own.
func TestMailRequestRunsToItsEnd(t *testing.T) {
	f := newMailFixture(t)
	f.settle()
	shortenNginxRequest(t, time.Second)
	t.Cleanup(func() { f.s.beforeMailRender = nil })
	audited := func(action string) int {
		list, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: action})
		n := 0
		for _, e := range list {
			if e.Action == action {
				n++
			}
		}
		return n
	}
	// hold has another render hold the turn for longer than the bound once
	// the request waits for it; leave makes the request's client leave
	// there (a page reloaded, a tab closed, Ctrl-C).
	hold := func(leave context.CancelFunc) (waited chan struct{}) {
		waited = make(chan struct{})
		var once sync.Once
		f.s.mailRenderMu.Lock()
		f.s.beforeMailRender = func() {
			once.Do(func() {
				if leave != nil {
					leave()
				}
				close(waited)
			})
		}
		return waited
	}
	release := func(waited chan struct{}) {
		select {
		case <-waited:
			time.Sleep(time.Duration(nginxRequestTimeout.Load()) + 300*time.Millisecond)
		case <-time.After(10 * time.Second):
			t.Error("the request did not reach the render")
		}
		f.s.mailRenderMu.Unlock()
	}
	for _, step := range []struct {
		method, path string
		body         any
		action       string
	}{
		{http.MethodPost, "/mail/domains", map[string]any{"name": "gone.example.com", "user": "alex"}, "mail.domain.create"},
		{http.MethodPatch, "/mail/domains/gone.example.com", map[string]any{"lenient": true}, "mail.domain.update"},
		{http.MethodPost, "/mail/domains/gone.example.com/dkim", nil, "mail.domain.dkim"},
		{http.MethodPost, "/mail/mailboxes", map[string]any{"address": "box@gone.example.com"}, "mail.mailbox.create"},
		{http.MethodPatch, "/mail/mailboxes/box@gone.example.com", map[string]any{"quota_mb": 10}, "mail.mailbox.update"},
		{http.MethodPost, "/mail/aliases", map[string]any{"address": "info@gone.example.com", "destinations": []string{"box@gone.example.com"}}, "mail.alias.create"},
		{http.MethodDelete, "/mail/aliases/info@gone.example.com", nil, "mail.alias.delete"},
		{http.MethodDelete, "/mail/mailboxes/box@gone.example.com", nil, "mail.mailbox.delete"},
		{http.MethodDelete, "/mail/domains/gone.example.com", nil, "mail.domain.delete"},
		{http.MethodPut, "/mail/settings", map[string]any{"max_size_mb": 61}, "mail.settings"},
	} {
		ctx, cancel := context.WithCancel(f.ctx)
		waited := hold(cancel)
		go release(waited)
		// No body where the request takes none: the server notices a
		// client that left only once it has read the body to its end.
		var body io.Reader = http.NoBody
		if step.body != nil {
			raw, err := json.Marshal(step.body)
			if err != nil {
				t.Fatal(err)
			}
			body = bytes.NewReader(raw)
		}
		req, err := http.NewRequestWithContext(ctx, step.method, f.ts.URL+"/api/v1"+step.path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(f.cookie)
		if res, err := http.DefaultClient.Do(req); err == nil {
			res.Body.Close()
			t.Errorf("%s %s: answered %d to a client that left", step.method, step.path, res.StatusCode)
		}
		cancel()
		f.eventually(step.action+": the change of a client that left was not audited", func() bool { return audited(step.action) == 1 })
		// The turn is free again before the next step holds it.
		f.s.mailRenderMu.Lock()
		f.s.mailRenderMu.Unlock() //nolint:staticcheck // waits for release
	}
	if domains, _ := f.agent.File("/etc/postfix/monopanel/domains"); strings.Contains(domains, "gone.example.com") {
		t.Errorf("the removed domain is still rendered:\n%s", domains)
	}
	if line := f.messageSizeLine(); line != "message_size_limit = 63963136" {
		t.Errorf("main.cf: %q", line)
	}

	// A client that stays gets the answer of a change whose turn came late.
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "late.example.com", "user": "alex"}, http.StatusCreated, nil)
	waited := hold(nil)
	go release(waited)
	var box apitypes.MailboxResponse
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "late@late.example.com"}, http.StatusCreated, &box)
	if box.IMAP != "mail.example.com:993 (SSL/TLS), username late@late.example.com" || audited("mail.mailbox.create") != 2 {
		t.Errorf("answer %+v, %d audit entries", box, audited("mail.mailbox.create"))
	}
	if boxes, _ := f.agent.File("/etc/postfix/monopanel/mailboxes"); !strings.Contains(boxes, "late@late.example.com") {
		t.Errorf("not rendered:\n%s", boxes)
	}
	f.s.mailRenderMu.Lock()
	f.s.mailRenderMu.Unlock() //nolint:staticcheck // waits for release
}

// phpMyAdmin's block on a port the master does not take on the reload goes
// back, and the settings name the port it is on; a first install whose
// block nginx did not take stays not installed.
func TestPMAPortReloadRefused(t *testing.T) {
	f, _ := newPMAFixture(t)
	f.pmaInstalled(map[string]any{})
	file := f.s.pmaNginxConf()
	old, _ := f.agent.File(file)
	f.hostFiles(map[string][]byte{file: []byte(old)})
	f.refuseNginx(applying("listen 2090 ssl;"))
	job := f.pmaJob(http.MethodPost, map[string]any{"port": 2090})
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "nginx did not take phpMyAdmin's server block on port 2090 on reload, although nginx -t passed (previous version restored") ||
		!strings.HasSuffix(job.Error, "; phpMyAdmin stays on port 2083, and its settings name that port again") {
		t.Fatalf("the move: %s %s", job.Status, job.Error)
	}
	if got, _ := f.agent.File(file); got != old {
		t.Errorf("the block after the refusal:\n%s", got)
	}
	var st apitypes.PhpMyAdminStatus
	f.call(http.MethodGet, "/db/phpmyadmin", nil, http.StatusOK, &st)
	if !st.Installed || st.Port != 2083 {
		t.Errorf("status: %+v", st)
	}

	g, _ := newPMAFixture(t)
	g.refuseNginx(applying("listen 2083 ssl;"))
	job = g.pmaJob(http.MethodPost, map[string]any{})
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "(previous version restored") || !strings.HasSuffix(job.Error, "; phpMyAdmin has no server block, and stays not installed: run the install again once nginx takes it") {
		t.Fatalf("the first install: %s %s", job.Status, job.Error)
	}
	if _, ok := g.agent.File(g.s.pmaNginxConf()); ok {
		t.Error("the refused block stays")
	}
	g.call(http.MethodGet, "/db/phpmyadmin", nil, http.StatusOK, &st)
	if st.Installed {
		t.Errorf("status: %+v", st)
	}
}

// The webmail job's port whose block nginx does not take — the block is
// written by the apply of the webmail's site — is taken back as well: the
// settings name no port, and the panel's firewall, which the job opened for
// it, closes it again.
func TestWebmailJobPortRefused(t *testing.T) {
	f, _, _ := newWebmailFixture(t)
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	open := func() bool {
		text, _ := f.agent.File(nftRulesPath)
		return strings.Contains(text, " 2097,") || strings.Contains(text, " 2097 }")
	}
	f.refuseNginx(applying(":2097 ssl"))
	if job := f.webmailJob(map[string]any{"domain": "webmail.example.com", "user": "alex", "port": 2097}); job.Status != store.JobDone {
		t.Fatalf("webmail install: %s %s", job.Status, job.Error)
	}
	f.settle()
	if _, ok := f.agent.File(f.s.webmailConfPath()); ok {
		t.Error("the refused block stays")
	}
	if c := f.s.loadMailConfig(f.ctx); c.WebmailPort != 0 || c.Webmail != "webmail.example.com" {
		t.Errorf("mail settings: webmail %q, port %d", c.Webmail, c.WebmailPort)
	}
	if open() {
		text, _ := f.agent.File(nftRulesPath)
		t.Errorf("the firewall keeps port 2097 open:\n%s", text)
	}
}

// A webmail block the panel cannot read — what it would put back — stays
// as it is, and the rest of the mail change goes through; a move of the
// webmail's port, which the block cannot follow then, is taken back (502):
// the settings name the port of the block on disk, and the panel's
// firewall opens that one, not the one the block is not on.
func TestWebmailBlockUnreadableStays(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	open := func(port string) bool {
		text, _ := f.agent.File(nftRulesPath)
		return strings.Contains(text, " "+port+",") || strings.Contains(text, " "+port+" }")
	}
	block := f.s.webmailConfPath()
	old, _ := f.agent.File(block)
	port := func() int { return f.s.loadMailConfig(f.ctx).WebmailPort }
	// A directory where the file is: it cannot be read.
	f.hostFiles(map[string][]byte{block + "/x": []byte("x")})
	f.call(http.MethodPut, "/mail/settings", map[string]any{"max_size_mb": 70}, http.StatusOK, nil)
	if got, _ := f.agent.File(block); got != old {
		t.Errorf("the block changed:\n%s", got)
	}
	if line := f.messageSizeLine(); line != "message_size_limit = 73400320" {
		t.Errorf("main.cf: %q", line)
	}

	got := f.detail(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 2098, "max_size_mb": 71}, http.StatusBadGateway)
	if !strings.HasPrefix(got, "the webmail's server block was not changed: the panel cannot read "+block+", which it would put back if nginx did not take the change: ") ||
		!strings.HasSuffix(got, "; the mail settings name port 2096 again, the port the block was written for") {
		t.Errorf("answer: %q", got)
	}
	if got, _ := f.agent.File(block); got != old || port() != 2096 {
		t.Errorf("after the move: port %d, block\n%s", port(), got)
	}
	if line := f.messageSizeLine(); line != "message_size_limit = 74448896" {
		t.Errorf("main.cf: %q", line)
	}

	// A move saved while this render ran is the next render's.
	f.agent.SetBefore(func(p string, body []byte) {
		if p != "/v1/config/apply" || !strings.Contains(string(body), `"origin":"mail"`) {
			return
		}
		c := f.s.loadMailConfig(f.ctx)
		c.WebmailPort = 2097
		if err := f.s.saveMailConfig(f.ctx, c); err != nil {
			t.Error(err)
		}
	})
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 2098, "max_size_mb": 72}, http.StatusOK, nil)
	f.agent.SetBefore(nil)
	if port() != 2097 {
		t.Errorf("a move saved meanwhile: port %d", port())
	}
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 2096}, http.StatusOK, nil)

	// No port the host was prepared for (a panel that never wrote the
	// block): nothing says which port the block is on, nor puts one back.
	if err := f.db.DeleteSetting(f.ctx, settingWebmailPortReady); err != nil {
		t.Fatal(err)
	}
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 2098}, http.StatusOK, nil)
	if port() != 2098 {
		t.Errorf("nothing known: port %d", port())
	}
	if err := f.db.SetSetting(f.ctx, settingWebmailPortReady, "2096"); err != nil {
		t.Fatal(err)
	}
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 2096}, http.StatusOK, nil)

	// The webmail job's port, which it opened in the panel's firewall: the
	// render of the site's apply takes it back, and the firewall follows.
	if job := f.webmailJob(map[string]any{"domain": "webmail.example.com", "user": "alex", "port": 2099}); job.Status != store.JobDone {
		t.Fatalf("webmail job: %s %s", job.Status, job.Error)
	}
	f.settle()
	if port() != 2096 || open("2099") || !open("2096") {
		text, _ := f.agent.File(nftRulesPath)
		t.Errorf("after the job: port %d, firewall\n%s", port(), text)
	}
}

// A port the host served the webmail on stays the administrator's choice
// when its block was not there for another reason — a move of the webmail's
// site to another address took it, a hand removed it — and the master does
// not take it back on (a port another program holds on the new address):
// the answer says that nothing serves it, and a later change serves it
// again. A port given a first time — or again once it was switched off —
// that the master does not take goes, as often as it is tried.
func TestWebmailPortKeptWhenBlockWentElsewhere(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	block := f.s.webmailConfPath()
	old, _ := f.agent.File(block)
	port := func() int { return f.s.loadMailConfig(f.ctx).WebmailPort }
	if _, err := f.s.agent.RemovePaths(f.ctx, &agent.RemovePathsRequest{Paths: []string{block}}); err != nil {
		t.Fatal(err)
	}
	f.hostFiles(map[string][]byte{})
	f.refuseNginx(applying(":2096 ssl"))
	got := f.detail(http.MethodPut, "/mail/settings", map[string]any{"max_size_mb": 70}, http.StatusUnprocessableEntity)
	if !strings.HasPrefix(got, "nginx did not take the webmail's server block on port 2096 on reload, although nginx -t passed (previous version restored") ||
		!strings.HasSuffix(got, "; the mail settings still name port 2096, which nothing serves until nginx takes the webmail's server block on it (mp mail apply writes it again)") {
		t.Errorf("answer: %q", got)
	}
	if _, ok := f.agent.File(block); ok || port() != 2096 {
		t.Errorf("after the refusal: port %d", port())
	}
	f.agent.SetBefore(nil)
	f.call(http.MethodPut, "/mail/settings", map[string]any{"max_size_mb": 71}, http.StatusOK, nil)
	if got, _ := f.agent.File(block); got != old || port() != 2096 {
		t.Errorf("once nginx takes it: port %d, block\n%s", port(), got)
	}

	// Switched off, then on again on the same port: the port is the
	// request's, and goes.
	f.hostFiles(map[string][]byte{block: []byte(old)})
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 0}, http.StatusOK, nil)
	f.hostFiles(map[string][]byte{})
	for _, p := range []int{2096, 2097, 2097} {
		f.refuseNginx(applying(fmt.Sprintf(":%d ssl", p)))
		got = f.detail(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": p}, http.StatusUnprocessableEntity)
		if !strings.HasSuffix(got, "; the mail settings name no webmail port again: the webmail is on none") {
			t.Errorf("%d: answer %q", p, got)
		}
		if _, ok := f.agent.File(block); ok || port() != 0 {
			t.Errorf("%d: after the refusal: port %d", p, port())
		}
	}

	// No block to take away, and the removal refused before anything
	// went: nothing changed, and the port stays chosen for a webmail
	// installed again (forgetWebmail).
	f.agent.SetBefore(nil)
	if _, err := f.s.changeMailConfig(f.ctx, func(c *mailConfig) { c.Webmail, c.WebmailPort = "", 2096 }); err != nil {
		t.Fatal(err)
	}
	f.agent.Fail["/v1/paths/remove"] = "validation failed after removal: nginx -t"
	got = f.detail(http.MethodPut, "/mail/settings", map[string]any{"max_size_mb": 72}, http.StatusUnprocessableEntity)
	delete(f.agent.Fail, "/v1/paths/remove")
	if strings.Contains(got, "again") || strings.Contains(got, "still name") || port() != 2096 {
		t.Errorf("port %d, answer %q", port(), got)
	}
}

// A forced reload of phpMyAdmin's block that did not change (a renewed
// certificate under the same name) has nothing to put back: what the
// master refuses is elsewhere, and the panel says so, not "restored".
func TestPMACertReloadRefused(t *testing.T) {
	f, _ := newPMAFixture(t)
	f.pmaInstalled(map[string]any{})
	file := f.s.pmaNginxConf()
	old, _ := f.agent.File(file)
	f.hostFiles(map[string][]byte{file: []byte(old)})
	if err := f.db.SetSetting(f.ctx, settingPMACert, "renewed"); err != nil {
		t.Fatal(err)
	}
	logs := f.logged()
	f.refuseNginx(every)
	f.s.pmaCertCheck(f.ctx)
	if got := logs.String(); !strings.Contains(got, "the file did not change, so what the master refuses is elsewhere") || strings.Contains(got, "restored") {
		t.Errorf("logged: %s", got)
	}
	if got, _ := f.agent.File(file); got != old {
		t.Errorf("the block:\n%s", got)
	}
}

// The mail render that follows a certificate — of a request (mp ssl import,
// mp ssl rm, the panel's certificate) or of the job that issued it — runs
// to its end whatever its client does, and within its bound: an agent that
// hangs does not hold the render's turn, and every mail change behind it,
// for ever.
func TestMailFollowsCertBounded(t *testing.T) {
	f := newMailFixture(t)
	f.settle()
	cert, err := f.db.GetCertificateByName(f.ctx, "mail.example.com")
	if err != nil {
		t.Fatal(err)
	}
	renders := func() int {
		n := 0
		for _, set := range f.agent.ConfigSets() {
			if set.Origin == "mail" {
				n++
			}
		}
		return n
	}
	// The request's client left before the render.
	gone, cancel := context.WithCancel(f.ctx)
	cancel()
	before := renders()
	f.s.mailFollowsCert(gone, cert)
	if renders() != before+1 {
		t.Errorf("the render of a client that left did not run: %d renders", renders()-before)
	}

	shortenNginxRequest(t, 300*time.Millisecond)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.agent.SetBefore(func(p string, body []byte) {
		if p == "/v1/config/apply" && strings.Contains(string(body), `"origin":"mail"`) {
			select {
			case <-release:
			case <-time.After(5 * time.Second):
			}
		}
	})
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	start := time.Now()
	f.s.mailFollowsCert(f.ctx, cert)
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("the render of a request held on for %s", d)
	}

	// The job that issued it.
	f.fakeOrders()
	var ref apitypes.JobRef
	start = time.Now()
	f.call(http.MethodPost, fmt.Sprintf("/certificates/%d/renew", cert.ID), nil, http.StatusAccepted, &ref)
	job := f.waitJob(ref.JobID)
	if job.Status != store.JobDone || !strings.Contains(job.Log, "warning: the mail services did not pick up the certificate: ") {
		t.Errorf("%s %s\n%s", job.Status, job.Error, job.Log)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("the render of the job held on for %s", d)
	}
}
