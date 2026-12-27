package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/agent/agenttest"
	"monopanel/internal/apitypes"
	"monopanel/internal/localguard"
	"monopanel/internal/store"
)

// hostWithout is a host that has every package but these.
func (f *siteFixture) hostWithout(pkgs ...string) {
	f.agent.NotInstalled = map[string]bool{}
	for _, p := range pkgs {
		f.agent.NotInstalled[p] = true
	}
}

// guarded are the lists the agent holds the server to.
func (f *siteFixture) guarded() map[string][]string {
	f.t.Helper()
	st, err := f.s.agent.LocalGuardStatus(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return st.Services
}

func (f *siteFixture) access(service string) apitypes.ServiceAccess {
	f.t.Helper()
	var a apitypes.ServiceAccess
	f.call(http.MethodGet, "/stack/"+service+"/access", nil, http.StatusOK, &a)
	return a
}

// newAccount makes an account the way the panel does and returns the log of
// its job.
func (f *siteFixture) newAccount(login string) string {
	f.t.Helper()
	var created struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/users", map[string]any{"login": login, "password": login + "-password-1", "role": "user"}, http.StatusAccepted, &created)
	job := f.waitJob(created.JobID)
	if job.Status != store.JobDone {
		f.t.Fatalf("account %s: %s %s", login, job.Status, job.Error)
	}
	return job.Log
}

func isGuardApply(c agenttest.Call) bool { return c.Path == "/v1/guard/apply" }

func isInstallOf(pkg string) func(agenttest.Call) bool {
	return func(c agenttest.Call) bool {
		var req agent.PkgRequest
		return c.Path == "/v1/pkg" && json.Unmarshal(c.Body, &req) == nil && req.Action == "install" && slices.Contains(req.Packages, pkg)
	}
}

// A server that updates with memcached in use: every account it has keeps
// connecting, one made later does not, and the list an administrator changed
// since is not made anew at the next start.
func TestSharedServicesKeepTheAccountsOfAnUpgrade(t *testing.T) {
	f := newSiteFixture(t)
	f.secondAccount("bob")
	f.hostWithout("sphinxsearch")
	f.s.startupRefresh(f.ctx)
	if got := f.guarded(); !slices.Equal(got["memcached"], []string{"alex", "bob"}) || len(got) != 1 {
		t.Fatalf("after the update: %v", got)
	}
	log := f.newAccount("carol")
	if !strings.Contains(log, "mp stack memcached --allow carol") {
		t.Errorf("the new account's job does not say that it is not on the list:\n%s", log)
	}
	if a := f.access("memcached"); !slices.Equal(a.Accounts, []string{"alex", "bob"}) || !slices.Equal(a.Others, []string{"carol"}) || a.Table != apitypes.AccessTableLoaded {
		t.Errorf("after a new account: %+v", a)
	}
	f.call(http.MethodPut, "/stack/memcached/access", map[string]any{"deny": []string{"bob"}}, http.StatusOK, nil)
	f.s.startupRefresh(f.ctx)
	if got := f.guarded(); !slices.Equal(got["memcached"], []string{"alex"}) {
		t.Errorf("the next start brought back an account that was taken off: %v", got)
	}
	if a := f.access("sphinx"); a.Installed || a.Address != "127.0.0.1:9306" {
		t.Errorf("Sphinx is not installed: %+v", a)
	}
	// The agent hears of every login of the panel's, on the list or not: a
	// local user that is none of them is not an account.
	var last agent.LocalGuardRequest
	for _, c := range f.agent.Calls() {
		if isGuardApply(c) {
			last = agent.LocalGuardRequest{}
			if err := json.Unmarshal(c.Body, &last); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !slices.Equal(last.Accounts, []string{"admin", "alex", "bob", "carol"}) {
		t.Errorf("the panel's logins: %v", last.Accounts)
	}
}

// The account the webmail has to itself takes no part: beside it the only
// hosting account is still the only one, and nobody is told how to let the
// webmail connect.
func TestSharedServiceBesideTheWebmailsAccount(t *testing.T) {
	f, _, home := newWebmailAccounts(t)
	f.hostWithout("memcached", "sphinxsearch")
	f.s.startupRefresh(f.ctx)
	webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com"})
	made(t, f, "webmail")
	if job := f.stackJob(t, http.MethodPost, "/stack/install", map[string]any{"component": "memcached"}); job.Status != store.JobDone {
		t.Fatalf("install: %s %s", job.Status, job.Error)
	}
	if got := f.guarded(); !slices.Equal(got["memcached"], []string{"alex"}) {
		t.Errorf("after the install: %v", got)
	}
	if a := f.access("memcached"); len(a.Others) != 0 {
		t.Errorf("the lists: %+v", a)
	}
	// Made while the service is there.
	f.deleteUser("webmail")
	_, job := webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com"})
	if strings.Contains(job.Log, "memcached") {
		t.Errorf("the webmail's job:\n%s", job.Log)
	}
}

// Installed by the panel, the service is for the only account of the server,
// and the guard is there before the package, whose daemon starts at once.
func TestSharedServiceForTheOnlyAccount(t *testing.T) {
	f := newSiteFixture(t)
	f.hostWithout("memcached", "sphinxsearch")
	f.s.startupRefresh(f.ctx)
	if got := f.guarded(); len(got) != 0 {
		t.Fatalf("a guard for services that are not there: %v", got)
	}
	from := len(f.agent.Calls())
	job := f.stackJob(t, http.MethodPost, "/stack/install", map[string]any{"component": "memcached"})
	if job.Status != store.JobDone {
		t.Fatalf("install: %s %s", job.Status, job.Error)
	}
	if got := f.guarded(); !slices.Equal(got["memcached"], []string{"alex"}) {
		t.Fatalf("after the install: %v", got)
	}
	if guard, pkg := f.callAt(from, isGuardApply), f.callAt(from, isInstallOf("memcached")); guard < 0 || pkg < 0 || guard > pkg {
		t.Errorf("the guard (call %d) has to be loaded before the package (call %d) starts its daemon", guard, pkg)
	}
	if !strings.Contains(job.Log, "alex alone connects to it") {
		t.Errorf("the install does not say who connects:\n%s", job.Log)
	}
	f.newAccount("bob")
	if got := f.guarded(); !slices.Equal(got["memcached"], []string{"alex"}) {
		t.Errorf("an account made later is on the list: %v", got)
	}
	f.call(http.MethodPut, "/stack/memcached/access", map[string]any{"allow": []string{"bob"}}, http.StatusOK, nil)
	if got := f.guarded(); !slices.Equal(got["memcached"], []string{"alex", "bob"}) {
		t.Errorf("allowed: %v", got)
	}
}

// With several accounts nobody is chosen for the administrator.
func TestSharedServiceOfSeveralAccounts(t *testing.T) {
	f := newSiteFixture(t)
	f.secondAccount("bob")
	f.hostWithout("memcached", "sphinxsearch")
	sphinxAnswers(f, func() string { return sphinxSchema() })
	for _, name := range []string{"memcached", "sphinx"} {
		job := f.stackJob(t, http.MethodPost, "/stack/install", map[string]any{"component": name})
		if job.Status != store.JobDone {
			t.Fatalf("install %s: %s %s", name, job.Status, job.Error)
		}
		if !strings.Contains(job.Log, "no account connects to it until mp stack "+name+" --allow <login>") {
			t.Errorf("the install of %s does not say that nobody connects:\n%s", name, job.Log)
		}
		if got, on := f.guarded()[name]; !on || len(got) != 0 {
			t.Errorf("%s: %v %v", name, got, on)
		}
	}
	if a := f.access("memcached"); !slices.Equal(a.Others, []string{"alex", "bob"}) || len(a.Accounts) != 0 {
		t.Errorf("list: %+v", a)
	}
}

// A service installed before there is an account goes to the first one.
func TestSharedServiceOfTheFirstAccount(t *testing.T) {
	f := newSiteFixture(t)
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.DeleteUser(f.ctx, alex.ID); err != nil {
		t.Fatal(err)
	}
	f.hostWithout("memcached", "sphinxsearch")
	if job := f.stackJob(t, http.MethodPost, "/stack/install", map[string]any{"component": "memcached"}); job.Status != store.JobDone {
		t.Fatalf("install: %s %s", job.Status, job.Error)
	}
	if got, on := f.guarded()["memcached"]; !on || len(got) != 0 {
		t.Fatalf("without accounts: %v %v", got, on)
	}
	log := f.newAccount("bob")
	if got := f.guarded(); !slices.Equal(got["memcached"], []string{"bob"}) {
		t.Errorf("the first account: %v", got)
	}
	if !strings.Contains(log, "the server's only account") {
		t.Errorf("the first account's job says nothing of it:\n%s", log)
	}
	f.newAccount("carol")
	if got := f.guarded(); !slices.Equal(got["memcached"], []string{"bob"}) {
		t.Errorf("the second account: %v", got)
	}
}

// Where the guard cannot be loaded a service for several accounts is not
// installed, and nothing is left of the attempt; one account has nobody to
// be kept from.
func TestSharedServiceWithoutTheGuard(t *testing.T) {
	f := newSiteFixture(t)
	bob := f.secondAccount("bob")
	f.hostWithout("memcached", "sphinxsearch")
	f.agent.SetFail("/v1/guard/apply", "nft: Operation not permitted")
	from := len(f.agent.Calls())
	job := f.stackJob(t, http.MethodPost, "/stack/install", map[string]any{"component": "memcached"})
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "Operation not permitted") || !strings.Contains(job.Error, "shared by every account") {
		t.Fatalf("install: %s %q", job.Status, job.Error)
	}
	if f.callAt(from, isInstallOf("memcached")) >= 0 {
		t.Error("memcached was installed with nothing that keeps the accounts apart")
	}
	if a := f.access("memcached"); a.Installed {
		t.Errorf("a list in force for a service that is not there: %+v", a)
	}
	if _, err := f.db.DeleteUser(f.ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	job = f.stackJob(t, http.MethodPost, "/stack/install", map[string]any{"component": "memcached"})
	if job.Status != store.JobDone || !strings.Contains(job.Log, "warning: the table that decides which accounts connect to memcached is not loaded") {
		t.Fatalf("one account: %s %s\n%s", job.Status, job.Error, job.Log)
	}
}

// A package that does not install leaves no guard behind.
func TestSharedServicePackageFails(t *testing.T) {
	f := newSiteFixture(t)
	f.hostWithout("memcached", "sphinxsearch")
	f.agent.SetBefore(func(p string, body []byte) {
		if p != "/v1/pkg" {
			return
		}
		if isInstallOf("memcached")(agenttest.Call{Path: p, Body: body}) {
			f.agent.SetFail(p, "no such package")
		} else {
			f.agent.SetFail(p, "")
		}
	})
	if job := f.stackJob(t, http.MethodPost, "/stack/install", map[string]any{"component": "memcached"}); job.Status != store.JobFailed {
		t.Fatalf("install: %s", job.Status)
	}
	f.agent.SetBefore(nil)
	f.agent.SetFail("/v1/pkg", "")
	if got := f.guarded(); len(got) != 0 || f.access("memcached").Installed {
		t.Errorf("left behind: %v", got)
	}
}

// Removed, the service needs no guard; installed again it is for the
// accounts it was for.
func TestSharedServiceRemovedAndBack(t *testing.T) {
	f := newSiteFixture(t)
	f.secondAccount("bob")
	f.hostWithout("memcached", "sphinxsearch")
	install := func() {
		t.Helper()
		if job := f.stackJob(t, http.MethodPost, "/stack/install", map[string]any{"component": "memcached"}); job.Status != store.JobDone {
			t.Fatalf("install: %s %s", job.Status, job.Error)
		}
	}
	install()
	f.call(http.MethodPut, "/stack/memcached/access", map[string]any{"allow": []string{"bob"}}, http.StatusOK, nil)
	if job := f.stackJob(t, http.MethodDelete, "/stack/memcached", nil); job.Status != store.JobDone {
		t.Fatalf("remove: %s %s", job.Status, job.Error)
	}
	f.hostWithout("memcached", "sphinxsearch")
	if got := f.guarded(); len(got) != 0 {
		t.Errorf("a guard for a service that was removed: %v", got)
	}
	install()
	if got := f.guarded(); !slices.Equal(got["memcached"], []string{"bob"}) {
		t.Errorf("installed again: %v", got)
	}
	// An install on top of a running one changes nothing.
	install()
	if got := f.guarded(); !slices.Equal(got["memcached"], []string{"bob"}) {
		t.Errorf("installed over itself: %v", got)
	}
	// Nor does a package that came back past the panel: the list is the one
	// an administrator made.
	if job := f.stackJob(t, http.MethodDelete, "/stack/memcached", nil); job.Status != store.JobDone {
		t.Fatalf("remove: %s %s", job.Status, job.Error)
	}
	f.hostWithout("sphinxsearch")
	f.s.startupRefresh(f.ctx)
	if got := f.guarded(); !slices.Equal(got["memcached"], []string{"bob"}) {
		t.Errorf("found again: %v", got)
	}
}

// The uid of a deleted account is free for the next one: it leaves the lists
// and the table.
func TestDeletedAccountLeavesTheLists(t *testing.T) {
	f := newSiteFixture(t)
	f.secondAccount("bob")
	f.hostWithout("sphinxsearch")
	f.s.startupRefresh(f.ctx)
	if got := f.guarded(); !slices.Contains(got["memcached"], "bob") {
		t.Fatalf("before: %v", got)
	}
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodDelete, "/users/bob", nil, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobDone {
		t.Fatalf("delete: %s %s", job.Status, job.Error)
	}
	if got := f.guarded(); !slices.Equal(got["memcached"], []string{"alex"}) {
		t.Errorf("after the deletion: %v", got)
	}
}

func TestServiceAccessRequests(t *testing.T) {
	f := newSiteFixture(t)
	f.userWithPassword("bob", "bob-password-1", 1504)
	f.hostWithout("memcached", "sphinxsearch")
	put := func(body map[string]any, want int, says string) {
		t.Helper()
		status, out := f.do(http.MethodPut, "/stack/memcached/access", body)
		if status != want || !strings.Contains(string(out), says) {
			t.Errorf("%v: %d %s, want %d %q", body, status, out, want, says)
		}
	}
	put(map[string]any{"allow": []string{"bob"}}, http.StatusConflict, "mp stack install memcached")
	f.hostWithout("sphinxsearch")
	f.s.startupRefresh(f.ctx)
	put(map[string]any{}, http.StatusUnprocessableEntity, "name an account")
	put(map[string]any{"allow": []string{"nobody"}}, http.StatusUnprocessableEntity, "not a hosting account")
	put(map[string]any{"allow": []string{"admin"}}, http.StatusUnprocessableEntity, "not a hosting account")
	put(map[string]any{"allow": []string{"bob"}, "deny": []string{"bob"}}, http.StatusUnprocessableEntity, "not both")
	put(map[string]any{"deny": []string{"bob"}}, http.StatusOK, `"others":["bob"]`)
	entries, err := f.db.ListAudit(f.ctx, store.AuditFilter{Limit: 10})
	if err != nil || !slices.ContainsFunc(entries, func(e store.AuditEntry) bool { return e.Action == "stack.access" && e.Target == "memcached" }) {
		t.Errorf("audit: %v %+v", err, entries)
	}
	// Kept, and said to be, when the table does not load.
	f.agent.SetFail("/v1/guard/apply", "nft: broken")
	put(map[string]any{"allow": []string{"bob"}}, http.StatusBadGateway, "the list is kept")
	f.agent.SetFail("/v1/guard/apply", "")
	if a := f.access("memcached"); !slices.Contains(a.Accounts, "bob") {
		t.Errorf("the list lost the change: %+v", a)
	}
	f.s.keepLocalGuard(f.ctx)
	if got := f.guarded(); !slices.Contains(got["memcached"], "bob") {
		t.Errorf("the panel did not try again: %v", got)
	}
	if status, _ := f.do(http.MethodGet, "/stack/nginx/access", nil); status != http.StatusUnprocessableEntity {
		t.Errorf("nginx has no list: %d", status)
	}
	f.loginAs("bob", "bob-password-1")
	for _, m := range []string{http.MethodGet, http.MethodPut} {
		if status, _ := f.do(m, "/stack/memcached/access", map[string]any{"allow": []string{"bob"}}); status != http.StatusForbidden {
			t.Errorf("%s by an account: %d", m, status)
		}
	}
}

func TestSharedServicesDoctor(t *testing.T) {
	f := newSiteFixture(t)
	f.hostWithout("memcached", "sphinxsearch")
	if c := doctorLine(f, "shared services"); c != nil {
		t.Fatalf("a line for services that are not there: %+v", c)
	}
	f.hostWithout("sphinxsearch")
	f.s.startupRefresh(f.ctx)
	want := func(when, status string, says ...string) {
		t.Helper()
		c := doctorLine(f, "shared services")
		if c == nil || c.Status != status {
			t.Fatalf("%s: %+v, want %s", when, c, status)
		}
		for _, s := range says {
			if !strings.Contains(c.Detail, s) {
				t.Errorf("%s: %q does not say %q", when, c.Detail, s)
			}
		}
	}
	want("one account", "ok", "alex alone connects to memcached")
	bob := f.secondAccount("bob")
	if err := f.db.ChangeServiceAccess(f.ctx, "memcached", []int64{bob.ID}, nil); err != nil {
		t.Fatal(err)
	}
	f.s.keepLocalGuard(f.ctx)
	want("two accounts", "warn", "2 accounts share memcached", "alex, bob", "mp stack memcached --deny", "mp valkey add cache --user")
	f.agent.LocalGuard.Table = localguard.TableMissing
	want("no table", "fail", "every account connects to memcached (127.0.0.1:11211)", "systemctl reload-or-restart monopanel-guard")
	f.agent.LocalGuard.Table = localguard.TableOutdated
	want("an old table", "warn", "made for other accounts")
	f.agent.LocalGuard.Table, f.agent.LocalGuard.Enabled = localguard.TableLoaded, false
	want("a disabled unit", "warn", "systemctl enable monopanel-guard")
	f.agent.LocalGuard.Enabled = true
	f.agent.LocalGuardError = "nft: broken"
	want("nft does not answer", "warn", "cannot tell whether", "nft: broken")
	f.agent.LocalGuardError = ""
	f.call(http.MethodPut, "/stack/memcached/access", map[string]any{"deny": []string{"bob"}}, http.StatusOK, nil)
	f.agent.LocalGuard.Refused = map[string]int64{"memcached": 7}
	want("a refused account", "ok", "7 refused since the table was loaded", "mp stack memcached --allow")
}

// nginx may connect to every shared service, and it connects for whoever a
// site belongs to: an account does not point its site there. An
// administrator does; a site that has such a backend keeps it and is named.
func TestSiteBackendIsNotASharedService(t *testing.T) {
	f := newSiteFixture(t)
	f.userWithPassword("bob", "bob-password-1", 1504)
	site := f.createSite(map[string]any{"domain": "admin.example.com", "user": "bob", "backend": "http://127.0.0.1:9306", "mode": "proxy", "ssl": "none"})
	if site.Backend != "http://127.0.0.1:9306" {
		t.Fatalf("an administrator's choice: %+v", site)
	}
	c := doctorLine(f, "site backends")
	if c == nil || c.Status == "ok" || !strings.Contains(c.Detail, "admin.example.com of bob → Sphinx") {
		t.Errorf("doctor: %+v", c)
	}
	f.loginAs("bob", "bob-password-1")
	for _, backend := range []string{"http://127.0.0.1:11211", "http://localhost:9312", "http://127.0.0.1:09306"} {
		status, out := f.do(http.MethodPost, "/sites", map[string]any{"domain": "own.example.com", "backend": backend, "mode": "proxy", "ssl": "none"})
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(out), "which the accounts of a server share") {
			t.Errorf("%s: %d %s", backend, status, out)
		}
	}
	own := f.createSite(map[string]any{"domain": "own.example.com", "backend": "http://127.0.0.1:3000", "mode": "proxy", "ssl": "none"})
	if status, out := f.do(http.MethodPatch, "/sites/"+own.Domain, map[string]any{"backend": "http://127.0.0.1:11211"}); status != http.StatusUnprocessableEntity {
		t.Errorf("changed to a shared service: %d %s", status, out)
	}
	// What it has already stays through a change of something else.
	if status, out := f.do(http.MethodPatch, "/sites/admin.example.com", map[string]any{"backend": "http://127.0.0.1:9306", "http2": false}); status != http.StatusOK && status != http.StatusAccepted {
		t.Errorf("a kept backend: %d %s", status, out)
	}
}

// Port 25 of other hosts is open to every account until the switch in the
// mail settings closes it to all but root and postfix.
func TestBlockDirectSMTP(t *testing.T) {
	f := newMailFixtureOn(t, nil, func(f *siteFixture) { f.hostWithout("memcached", "sphinxsearch") })
	smtp := func() bool { return f.agent.LocalGuard != nil && f.agent.LocalGuard.SMTP }
	var st apitypes.MailStatus
	f.call(http.MethodGet, "/mail", nil, http.StatusOK, &st)
	if st.BlockDirectSMTP || smtp() {
		t.Fatalf("closed without being asked: %+v", st)
	}
	// Open is the default and no fault, but the doctor says so.
	if c := doctorLine(f, "direct smtp"); c == nil || c.Status != "ok" || !strings.Contains(c.Detail, "past the mail policy") || !strings.Contains(c.Detail, "--block-direct-smtp true") {
		t.Errorf("doctor while it is open: %+v", c)
	}
	f.call(http.MethodPut, "/mail/settings", map[string]any{"block_direct_smtp": true}, http.StatusOK, &st)
	if !st.BlockDirectSMTP || !smtp() {
		t.Fatalf("not closed: %v %v", st.BlockDirectSMTP, smtp())
	}
	if c := doctorLine(f, "direct smtp"); c == nil || c.Status != "ok" || !strings.Contains(c.Detail, "only root and postfix") {
		t.Errorf("doctor: %+v", c)
	}
	f.agent.LocalGuard.Table = localguard.TableMissing
	if c := doctorLine(f, "direct smtp"); c == nil || c.Status != "fail" || !strings.Contains(c.Detail, "port 25 of other hosts") {
		t.Errorf("doctor without the table: %+v", c)
	}
	// Another setting does not touch it.
	f.call(http.MethodPut, "/mail/settings", map[string]any{"max_size_mb": 30}, http.StatusOK, &st)
	if !st.BlockDirectSMTP || !smtp() {
		t.Error("another setting opened port 25")
	}
	f.agent.SetFail("/v1/guard/apply", "nft: broken")
	if status, out := f.do(http.MethodPut, "/mail/settings", map[string]any{"block_direct_smtp": false}); status != http.StatusBadGateway || !strings.Contains(string(out), "the setting is kept") {
		t.Errorf("a table that does not load: %d %s", status, out)
	}
	f.agent.SetFail("/v1/guard/apply", "")
	f.s.keepLocalGuard(f.ctx)
	if smtp() {
		t.Error("the panel did not try again")
	}
}

// A guard that does not load — a container that may not touch nft's rules —
// keeps no other setting from the mail server: the web page sends the whole
// form, this setting in it. Who asks for the guard hears that it did not load,
// and the rest is in place all the same.
func TestMailSettingsWithoutTheGuard(t *testing.T) {
	f := newMailFixtureOn(t, nil, func(f *siteFixture) { f.hostWithout("memcached", "sphinxsearch") })
	f.agent.SetFail("/v1/guard/apply", "nft: broken")
	size := func(mb int) string { return fmt.Sprintf("message_size_limit = %d", mb*1024*1024) }
	if status, out := f.do(http.MethodPut, "/mail/settings", map[string]any{"max_size_mb": 64, "block_direct_smtp": false}); status != http.StatusOK {
		t.Errorf("a form that leaves port 25 open: %d %s", status, out)
	}
	if got := f.messageSizeLine(); got != size(64) {
		t.Errorf("main.cf: %q, want %q", got, size(64))
	}
	if status, out := f.do(http.MethodPut, "/mail/settings", map[string]any{"max_size_mb": 70, "block_direct_smtp": true}); status != http.StatusBadGateway || !strings.Contains(string(out), "the setting is kept") {
		t.Errorf("a form that closes it: %d %s", status, out)
	}
	if got := f.messageSizeLine(); got != size(70) {
		t.Errorf("main.cf: %q, want %q", got, size(70))
	}
}

// A site that comes with a migration may have such a backend: an
// administrator runs the migration, and the plan names it to them.
func TestMigrationNamesASharedBackend(t *testing.T) {
	fakeUnixAccounts(t)
	source := newSiteFixture(t)
	for domain, backend := range map[string]string{"cache.example.com": "http://localhost:11211", "app.example.com": "http://127.0.0.1:3000"} {
		source.createSite(map[string]any{"domain": domain, "user": "alex", "mode": "proxy", "backend": backend, "ssl": "none"})
	}
	var grant struct {
		Token string `json:"token"`
	}
	source.call(http.MethodPost, "/migrate/grant", map[string]any{"scope": "user:alex", "hours": 1, "current_password": "secret-password"}, http.StatusCreated, &grant)
	target := newSiteFixture(t)
	var plan apitypes.MigrationPlan
	target.call(http.MethodPost, "/migrate/plan", map[string]any{"source": source.ts.URL, "token": grant.Token, "scope": "user:alex", "as": "alex2", "insecure": true}, http.StatusOK, &plan)
	const text = "is the port of memcached"
	if !plan.OK || !issueWith(plan.Warnings, "site", "cache.example.com", text) || issueWith(plan.Warnings, "site", "app.example.com", text) {
		t.Fatalf("the plan (ok: %v, %+v) warns of %+v", plan.OK, plan.Conflicts, plan.Warnings)
	}
}
