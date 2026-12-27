package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// suspendedFixture has a second account, ira, who can sign in, and her site
// suspended by the administrator.
func suspendedFixture(t *testing.T) (f *siteFixture, conf string) {
	t.Helper()
	f = newSiteFixture(t)
	f.userWithPassword("ira", "ira-password", 1501)
	f.createSite(map[string]any{"domain": "shop.example.com", "aliases": []string{"www.shop.example.com"}, "user": "ira", "php_version": "8.4", "ssl": "none"})
	return f, "/etc/nginx/monopanel/sites/shop.example.com.conf"
}

// stub tells whether nginx has the page of a suspended site for shop.
func (f *siteFixture) stub(conf string) bool {
	text, _ := f.agent.File(conf)
	return strings.Contains(text, "return 503") && !strings.Contains(text, "fastcgi_pass")
}

// The page of a suspended site goes in whatever the account did to the
// site's directories, PHP branch and logs, and nothing of them is touched.
func TestSuspendedSiteNeedsNothingOfItsAccount(t *testing.T) {
	f, conf := suspendedFixture(t)
	f.agent.Reset()
	for _, p := range []string{"/v1/dirs/ensure", "/v1/file/ensure", "/v1/sitelogs/ensure"} {
		f.agent.SetFail(p, "/var/www/ira/data/www is a symlink")
	}
	if err := f.db.UpsertPHPVersion(f.ctx, &store.PHPVersion{Version: "8.4", Source: "sury", Status: "error"}); err != nil {
		t.Fatal(err)
	}
	f.siteAction("shop.example.com", "suspend")
	if !f.stub(conf) {
		t.Fatal("nginx has no page of a suspended site")
	}
	if got := mustSite(t, f, "shop.example.com"); got.Status != store.SiteSuspended || got.LastError != "" || !got.Suspended {
		t.Fatalf("site: %s %q", got.Status, got.LastError)
	}
	if !slices.Contains(f.agent.Removed(), "/etc/php/8.4/fpm/pool.d/shop.example.com.conf") {
		t.Errorf("its pool stays: %v", f.agent.Removed())
	}
	for _, p := range []string{"/v1/dirs/ensure", "/v1/file/ensure"} {
		if f.agent.Called(p) {
			t.Errorf("%s is asked for a suspended site", p)
		}
	}
	if text, ok := f.agent.File("/etc/php/8.4/fpm/pool.d/shop.example.com.conf"); ok && text != "" {
		t.Error("a pool is written for a suspended site")
	}
}

// An apply that fails does not end a suspension: the site stays suspended,
// with the error, its PHP stops all the same, and what its account applies
// next is the page of a suspended site again. The doctor names it meanwhile.
func TestFailedApplyKeepsTheSuspension(t *testing.T) {
	f, conf := suspendedFixture(t)
	f.followSockets()
	refused := true
	f.refuseNginx(func(p string, body []byte) bool { return refused && applying("shop.example.com")(p, body) })
	from := len(f.agent.ServiceActions())
	var out apitypes.JobRef
	f.call(http.MethodPost, "/sites/shop.example.com/suspend", nil, http.StatusAccepted, &out)
	if j := f.waitJob(out.JobID); j.Status != store.JobFailed || !strings.Contains(j.Error, "the page of a suspended site is not in place") {
		t.Fatalf("the apply nginx refused: %s %s", j.Status, j.Error)
	}
	got := mustSite(t, f, "shop.example.com")
	if got.Status != store.SiteSuspended || !strings.Contains(got.LastError, "mp site apply shop.example.com") {
		t.Fatalf("after the failure: %s %q", got.Status, got.LastError)
	}
	if acts := f.agent.ServiceActions()[from:]; !slices.ContainsFunc(acts, func(a string) bool { return strings.Contains(a, "php8.4-fpm") }) {
		t.Errorf("the branch keeps the site's pool: %v", acts)
	}
	if c := f.doctorCheck("suspensions"); !strings.HasPrefix(c, "warn: ") || !strings.Contains(c, "shop.example.com (") {
		t.Errorf("doctor: %q", c)
	}

	refused = false
	f.loginAs("ira", "ira-password")
	for _, change := range []func(){
		func() { f.siteAction("shop.example.com", "apply") },
		func() { f.updateSite("shop.example.com", map[string]any{"client_max_body": "128m"}) },
	} {
		change()
		if got := mustSite(t, f, "shop.example.com"); got.Status != store.SiteSuspended || got.LastError != "" || !f.stub(conf) {
			t.Fatalf("after the account's own apply: %s %q, stub %v", got.Status, got.LastError, f.stub(conf))
		}
	}
	f.login()
	if c := f.doctorCheck("suspensions"); c != "" {
		t.Errorf("doctor, once the page is in place: %q", c)
	}
	f.siteAction("shop.example.com", "unsuspend")
	if got := mustSite(t, f, "shop.example.com"); got.Status != store.SiteActive || got.Suspended || f.stub(conf) {
		t.Fatalf("enabled: %s, stub %v", got.Status, f.stub(conf))
	}
}

// A site that serves a backend has no PHP to stop: while nginx does not take
// the page, its visitors get to the backend, and the job says that.
func TestSuspendedProxySiteWithoutItsPage(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "app.example.com", "user": "alex", "mode": "proxy", "backend": "http://127.0.0.1:3000", "ssl": "none"})
	f.refuseNginx(applying("app.example.com"))
	var out apitypes.JobRef
	f.call(http.MethodPost, "/sites/app.example.com/suspend", nil, http.StatusAccepted, &out)
	if j := f.waitJob(out.JobID); j.Status != store.JobFailed || !strings.Contains(j.Error, "nginx sends the site's visitors to its backend until it is") || strings.Contains(j.Error, "PHP") {
		t.Errorf("the apply nginx refused: %s %s", j.Status, j.Error)
	}
	if got := mustSite(t, f, "app.example.com"); got.Status != store.SiteSuspended {
		t.Errorf("after the failure: %s %q", got.Status, got.LastError)
	}
}

// The account of a suspended site cannot bring its names back by removing
// the site or by taking a name off it; what else it changes goes in, a new
// name included, and an administrator removes the site as before. A removal
// that fails leaves it suspended.
func TestAccountKeepsItsSuspendedSite(t *testing.T) {
	f, conf := suspendedFixture(t)
	f.siteAction("shop.example.com", "suspend")
	f.loginAs("ira", "ira-password")
	const says = "suspended by an administrator"
	for what, d := range map[string]string{
		"a removal":        f.detail(http.MethodDelete, "/sites/shop.example.com", nil, http.StatusForbidden),
		"a purge":          f.detail(http.MethodDelete, "/sites/shop.example.com?purge=true", nil, http.StatusForbidden),
		"a name taken off": f.detail(http.MethodPatch, "/sites/shop.example.com", map[string]any{"aliases": []string{}}, http.StatusForbidden),
		"a name replaced":  f.detail(http.MethodPatch, "/sites/shop.example.com", map[string]any{"aliases": []string{"new.example.com"}}, http.StatusForbidden),
		"an unsuspend":     f.detail(http.MethodPost, "/sites/shop.example.com/unsuspend", nil, http.StatusForbidden),
	} {
		if what != "an unsuspend" && !strings.Contains(d, says) {
			t.Errorf("%s: %q", what, d)
		}
	}
	for _, name := range []string{"shop.example.com", "www.shop.example.com"} {
		f.call(http.MethodPost, "/sites", map[string]any{"domain": name, "php_version": "8.4", "ssl": "none"}, http.StatusUnprocessableEntity, nil)
	}
	f.updateSite("shop.example.com", map[string]any{"aliases": []string{"www.shop.example.com", "m.shop.example.com"}, "docroot": "public"})
	got := mustSite(t, f, "shop.example.com")
	if got.Status != store.SiteSuspended || len(got.Aliases) != 2 || got.Docroot != "public" || !f.stub(conf) {
		t.Fatalf("a change of a suspended site: %s %v %q, stub %v", got.Status, got.Aliases, got.Docroot, f.stub(conf))
	}

	f.login()
	f.updateSite("shop.example.com", map[string]any{"aliases": []string{"www.shop.example.com"}})
	f.agent.SetFail("/v1/paths/remove", "boom")
	var out apitypes.JobRef
	f.call(http.MethodDelete, "/sites/shop.example.com", nil, http.StatusAccepted, &out)
	if j := f.waitJob(out.JobID); j.Status != store.JobFailed {
		t.Fatalf("the removal: %s", j.Status)
	}
	if got := mustSite(t, f, "shop.example.com"); got.Status != store.SiteSuspended || got.LastError == "" {
		t.Fatalf("after a failed removal: %s %q", got.Status, got.LastError)
	}
	f.agent.SetFail("/v1/paths/remove", "")
	f.deleteSite("shop.example.com")
	f.loginAs("ira", "ira-password")
	f.createSite(map[string]any{"domain": "shop.example.com", "php_version": "8.4", "ssl": "none"})
}

// A suspension given while the account's own removal of the site was on its
// way stops that: the mark is what decides, not what the request read.
func TestRemovalOfASiteSuspendedMeanwhile(t *testing.T) {
	f, _ := suspendedFixture(t)
	site := mustSite(t, f, "shop.example.com")
	// As the request's read saw it, the site is live.
	if err := f.db.SetSiteStatus(f.ctx, site.ID, store.SiteSuspended, ""); err != nil {
		t.Fatal(err)
	}
	p := &principal{Principal: apitypes.Principal{Login: "ira", Role: store.RoleUser}}
	if err := namesHeld(p, site, nil); err != nil {
		t.Fatalf("a site read as live: %v", err)
	}
	was := site.Clone()
	site.Aliases = nil
	if err := f.s.writeSiteChange(f.ctx, was, site); err == nil || !strings.Contains(err.Error(), "was suspended meanwhile") {
		t.Fatalf("a name taken off a site suspended meanwhile: %v", err)
	}
	if got := mustSite(t, f, "shop.example.com"); len(got.Aliases) != 1 {
		t.Fatalf("aliases: %v", got.Aliases)
	}
}

// The first start of a version writes the page of the suspended sites it
// finds without one, a site an upgrade brought back to suspended among them,
// and leaves one that is live against its administrators' last word alone,
// but for the doctor's line.
func TestStartupServesThePageOfASuspendedSite(t *testing.T) {
	f, conf := suspendedFixture(t)
	f.createSite(map[string]any{"domain": "live.example.com", "user": "ira", "php_version": "8.4", "ssl": "none"})
	for _, d := range []string{"shop.example.com", "live.example.com"} {
		f.db.Audit(f.ctx, store.AuditEntry{Actor: "admin", Action: "site.suspend", Target: d})
	}
	site := mustSite(t, f, "shop.example.com")
	if err := f.db.SetSiteStatus(f.ctx, site.ID, store.SiteSuspended, "an older panel's failed apply"); err != nil {
		t.Fatal(err)
	}
	if f.stub(conf) {
		t.Fatal("the page is there already")
	}
	if c := f.doctorCheck("suspensions"); !strings.Contains(c, "an older panel's failed apply") || !strings.Contains(c, "served all the same") || !strings.Contains(c, "live.example.com (mp site suspend <domain>") {
		t.Errorf("doctor: %q", c)
	}
	f.s.refreshSiteConfigs(f.ctx)
	f.settle()
	if got := mustSite(t, f, "shop.example.com"); got.Status != store.SiteSuspended || got.LastError != "" || !f.stub(conf) {
		t.Fatalf("after the start: %s %q, stub %v", got.Status, got.LastError, f.stub(conf))
	}
	if got := mustSite(t, f, "live.example.com"); got.Status != store.SiteActive {
		t.Fatalf("the live site: %s", got.Status)
	}
	// An administrator's word, either way, ends the line.
	f.siteAction("live.example.com", "unsuspend")
	if c := f.doctorCheck("suspensions"); c != "" {
		t.Errorf("doctor after the word: %q", c)
	}
}

// A site suspended on the source of a migration arrives suspended.
func TestMigrationKeepsASitesSuspension(t *testing.T) {
	fakeUnixAccounts(t)
	source := newSiteFixture(t)
	source.createSite(map[string]any{"domain": "off.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	source.createSite(map[string]any{"domain": "on.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	source.siteAction("off.example.com", "suspend")
	var grant struct {
		Token string `json:"token"`
	}
	source.call(http.MethodPost, "/migrate/grant", map[string]any{"scope": "user:alex", "hours": 1, "current_password": "secret-password"}, http.StatusCreated, &grant)
	target := newSiteFixture(t)
	var ref apitypes.JobRef
	target.call(http.MethodPost, "/migrate/run", map[string]any{"source": source.ts.URL, "token": grant.Token, "scope": "user:alex", "as": "alex2", "insecure": true}, http.StatusAccepted, &ref)
	if j := target.waitJob(ref.JobID); j.Status != store.JobDone || !strings.Contains(j.Log, "site off.example.com is suspended, as on the source") {
		t.Fatalf("the move: %s %s\n%s", j.Status, j.Error, j.Log)
	}
	target.settle()
	for domain, want := range map[string]string{"off.example.com": store.SiteSuspended, "on.example.com": store.SiteActive} {
		if got := mustSite(t, target, domain); got.Status != want || got.Suspended != (want == store.SiteSuspended) || target.stub("/etc/nginx/monopanel/sites/"+domain+".conf") != (want == store.SiteSuspended) {
			t.Errorf("%s: %s, want %s", domain, got.Status, want)
		}
	}
}
