package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"monopanel/internal/apitypes"
	"monopanel/internal/config"
	"monopanel/internal/store"
)

// refusedName sends a change of a host name that an account has, and returns
// the accounts the refusal names.
func (f *siteFixture) refusedName(method, path string, body map[string]any, want string) string {
	f.t.Helper()
	code, raw := f.do(method, path, body)
	var e struct {
		Detail string
		Errors []struct {
			Location string
			Value    any
		}
	}
	if err := json.Unmarshal(raw, &e); err != nil || code != http.StatusUnprocessableEntity || !strings.Contains(e.Detail, want) {
		f.t.Fatalf("%s %s %v: %d %s (want 422 with %q)", method, path, body, code, raw, want)
	}
	for _, d := range e.Errors {
		if s, ok := d.Value.(string); ok && d.Location == apitypes.SharedName {
			return s
		}
	}
	return ""
}

// The panel does not take a name an ordinary account has: the account's site
// would receive the cookies of whoever opens the panel by it. An
// administrator who means it says so, and the names of the administrators'
// own sites are theirs.
func TestPanelTakesNoNameOfAnAccount(t *testing.T) {
	f, file := newConfigFixture(t, func(c *config.Config) { c.Web.Hostname = "panel.example.com" })
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "aliases": []string{"cp.shop.example.com"}, "php_version": "8.4", "ssl": "none"})
	if err := f.db.CreateMailDomain(f.ctx, &store.MailDomain{UserID: mustUser(t, f, "alex").ID, Name: "post.example.com"}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"shop.example.com":     "shop.example.com is a site of alex",
		"CP.shop.example.com.": "cp.shop.example.com is an alias of the site shop.example.com of alex",
		"post.example.com":     "post.example.com is a mail domain of alex",
	} {
		if got := f.refusedName(http.MethodPut, "/system/config", map[string]any{"hostname": name, "log_level": "debug"}, want); got != "alex" {
			t.Errorf("%s: the refusal names %q", name, got)
		}
	}
	if calls := f.agent.PanelConfigs(); len(calls) != 0 {
		t.Fatalf("a refused name went to the agent: %+v", calls)
	}
	if c := f.checks("host names"); len(c) != 0 {
		t.Errorf("doctor: %+v", c)
	}

	// Its own other names, below or above theirs, are free.
	f.call(http.MethodPut, "/system/config", map[string]any{"hostname": "panel.shop.example.com"}, http.StatusOK, nil)
	f.call(http.MethodPut, "/system/config", map[string]any{"hostname": "shop.example.com", "shared_name": true}, http.StatusOK, nil)
	calls := f.agent.PanelConfigs()
	if len(calls) != 2 || calls[1].Set["web.hostname"] != "shop.example.com" || len(calls[1].Set) != 1 {
		t.Fatalf("a name that is meant: %+v", calls)
	}
	// The administrator knows of it, so the doctor has nothing to say; of a
	// name that came another way — root wrote the file — it says what is
	// open, before the restart as well.
	if c := f.checks("host names"); len(c) != 0 {
		t.Errorf("doctor, of a name that is meant: %+v", c)
	}
	byHand := f.s.cfg
	byHand.Web.Hostname = "cp.shop.example.com"
	if err := byHand.Save(file); err != nil {
		t.Fatal(err)
	}
	if c := f.checks("host names"); len(c) != 1 || c[0].Status != "warn" || !strings.Contains(c[0].Detail, "cp.shop.example.com, the panel's name after its restart, is also an alias of the site shop.example.com of alex (mp config set web.hostname <name> gives another one; mp config set web.hostname cp.shop.example.com --shared-name says that it is meant)") {
		t.Errorf("doctor: %+v", c)
	}
	byHand.Web.Hostname = "shop.example.com"
	if err := byHand.Save(file); err != nil {
		t.Fatal(err)
	}
	// Other settings are changed as ever with such a name in the file.
	f.call(http.MethodPut, "/system/config", map[string]any{"hostname": "shop.example.com", "jobs_workers": 3}, http.StatusOK, nil)
	// The name the panel runs with is no new one.
	f.call(http.MethodPut, "/system/config", map[string]any{"hostname": "panel.example.com"}, http.StatusOK, nil)

	admin := mustUser(t, f, "admin")
	if err := f.db.CreateSite(f.ctx, &store.Site{UserID: admin.ID, Domain: "own.example.com", PHPVersion: "8.4"}); err != nil {
		t.Fatal(err)
	}
	f.call(http.MethodPut, "/system/config", map[string]any{"hostname": "own.example.com"}, http.StatusOK, nil)
	if c := f.checks("host names"); len(c) != 0 {
		t.Errorf("doctor, with an administrator's own site: %+v", c)
	}
}

// A name in use from before stays: the panel starts with it, the doctor
// names it, and it can be saved again.
func TestPanelKeepsTheNameItRunsWith(t *testing.T) {
	f, _ := newConfigFixture(t, func(c *config.Config) { c.Web.Hostname = "shop.example.com" })
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	const running = "shop.example.com, the panel's name, is also "
	if c := f.checks("host names"); len(c) != 1 || c[0].Status != "warn" || !strings.Contains(c[0].Detail, running+"a site of alex (mp config set web.hostname <name> --restart gives another one; mp config set web.hostname shop.example.com --shared-name says that it is meant)") {
		t.Fatalf("doctor: %+v", c)
	}
	f.call(http.MethodPut, "/system/config", map[string]any{"hostname": "panel.example.com"}, http.StatusOK, nil)
	// With another one waiting for the restart there is nothing to keep.
	if c := f.checks("host names"); len(c) != 1 || !strings.Contains(c[0].Detail, running+"a site of alex (mp config set web.hostname <name> --restart gives another one)") {
		t.Errorf("doctor, before the restart: %+v", c)
	}
	f.call(http.MethodPut, "/system/config", map[string]any{"hostname": "shop.example.com"}, http.StatusOK, nil)
	if c := f.checks("host names"); len(c) != 1 {
		t.Errorf("doctor, with the name saved again: %+v", c)
	}

	// Said of the name it has: no change, but on record, and the doctor is
	// silent — about the accounts that have the name now.
	written := len(f.agent.PanelConfigs())
	f.call(http.MethodPut, "/system/config", map[string]any{"hostname": "Shop.example.com.", "shared_name": true}, http.StatusOK, nil)
	if got := len(f.agent.PanelConfigs()); got != written {
		t.Errorf("the file was written again: %d calls, had %d", got, written)
	}
	log, err := f.db.ListAudit(f.ctx, store.AuditFilter{Limit: 1})
	if err != nil || len(log) != 1 || log[0].Action != "config.set" || log[0].Details["shared_name"] != true {
		t.Errorf("the audit log: %+v %v", log, err)
	}
	if c := f.checks("host names"); len(c) != 0 {
		t.Errorf("doctor, of a name that is meant: %+v", c)
	}
	bob := &store.User{Login: "bob"}
	if err := f.db.CreateUser(f.ctx, bob); err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateMailDomain(f.ctx, &store.MailDomain{UserID: bob.ID, Name: "shop.example.com"}); err != nil {
		t.Fatal(err)
	}
	if c := f.checks("host names"); len(c) != 1 || !strings.Contains(c[0].Detail, running+"a mail domain of bob (") {
		t.Errorf("doctor, once another account has it: %+v", c)
	}
}

// The mail server's name goes by the same rule, whoever gives it: the
// settings, the install, and the host itself when the install was given
// none. The site the webmail lives in may have it.
func TestMailServerTakesNoNameOfAnAccount(t *testing.T) {
	f := newMailFixture(t)
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	name := func() string { return f.s.loadMailConfig(f.ctx).Hostname }
	for _, c := range []struct{ method, path string }{{http.MethodPut, "/mail/settings"}, {http.MethodPost, "/mail/install"}} {
		if got := f.refusedName(c.method, c.path, map[string]any{"hostname": "Shop.example.com"}, "shop.example.com is a site of alex"); got != "alex" {
			t.Errorf("%s: the refusal names %q", c.path, got)
		}
	}
	if got := name(); got != "mail.example.com" {
		t.Fatalf("a refused name went in: %s", got)
	}
	f.call(http.MethodPut, "/mail/settings", map[string]any{"hostname": "shop.example.com", "shared_name": true}, http.StatusOK, nil)
	if got := name(); got != "shop.example.com" {
		t.Fatalf("a name that is meant: %s", got)
	}
	if c := f.checks("host names"); len(c) != 0 {
		t.Errorf("doctor, of a name that is meant: %+v", c)
	}
	// It was not said of the panel's name, which is worth more.
	f.s.cfg.Web.Hostname = "shop.example.com"
	if c := f.checks("host names"); len(c) != 1 || !strings.Contains(c[0].Detail, "shop.example.com, the panel's name, is also a site of alex (") {
		t.Errorf("doctor, once the panel has the name: %+v", c)
	}
	f.s.cfg.Web.Hostname = "panel.example.com"
	if err := f.db.DeleteSetting(f.ctx, "shared_names"); err != nil {
		t.Fatal(err)
	}
	if c := f.checks("host names"); len(c) != 1 || !strings.Contains(c[0].Detail, "shop.example.com, the mail server's name, is also a site of alex (mp mail settings --hostname <name> gives another one; mp mail settings --hostname shop.example.com --shared-name says that it is meant)") {
		t.Errorf("doctor: %+v", c)
	}
	// Other settings, and an install again under the name it has.
	f.call(http.MethodPut, "/mail/settings", map[string]any{"hostname": "shop.example.com", "send_limit": 300}, http.StatusOK, nil)
	f.call(http.MethodPut, "/mail/settings", map[string]any{"hostname": "mail.example.com"}, http.StatusOK, nil)

	// The webmail's site has what its visitors send anyway — but not what the
	// administrators send to the panel.
	if _, err := f.s.changeMailConfig(f.ctx, func(c *mailConfig) { c.Webmail = "shop.example.com" }); err != nil {
		t.Fatal(err)
	}
	if err := f.s.mailNameFree(f.ctx, "shop.example.com", false); err != nil {
		t.Errorf("the webmail's own site: %v", err)
	}
	if err := f.s.panelNameFree(f.ctx, "shop.example.com", false); err == nil {
		t.Error("the panel takes the name of the webmail's site")
	}
}

// Without a name the install takes the host's, which an account may have by
// now.
func TestMailInstallByTheHostsNameOfAnAccount(t *testing.T) {
	f := newSiteFixture(t)
	f.agent.Hostname = "shop.example.com"
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	if job := f.installMail(map[string]any{}); job.Status != store.JobFailed || !strings.Contains(job.Error, "shop.example.com is a site of alex") {
		t.Fatalf("mail.install: %s %q", job.Status, job.Error)
	}
	if f.s.loadMailConfig(f.ctx).Hostname != "" {
		t.Error("a refused name went in")
	}
}
