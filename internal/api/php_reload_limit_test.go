package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/auth"
	"monopanel/internal/store"
)

// fpmReloads counts the reloads of a branch's php-fpm.
func (f *siteFixture) fpmReloads(version string) (n int) {
	unit := "php" + version + "-fpm.service"
	for _, set := range f.agent.ConfigSets() {
		if slices.Contains(set.Reload, unit) {
			n++
		}
	}
	for _, a := range f.agent.ServiceActions() {
		if strings.HasPrefix(a, unit+" re") {
			n++
		}
	}
	return n
}

// Changes of an account's pools reload the php-fpm every account's sites on
// the branch wait for: in a row they go through up to the allowance, then
// they are refused with the time to wait and nothing is stored or reloaded,
// until what the account used comes back. What changes no shared pool goes on
// all the while, and an administrator is not held to it.
func TestPoolChangesInARow(t *testing.T) {
	f := newSiteFixture(t)
	f.followSockets()
	now := time.Now()
	f.s.poolChanges.now = func() time.Time { return now }
	f.userWithPassword("bob", "bob-password", 1501)
	for i := range 3 {
		f.createSite(map[string]any{"domain": fmt.Sprintf("s%d.example.com", i), "user": "bob", "php_version": "8.4", "ssl": "none"})
	}
	allowance := poolChangesInRow + 3
	f.loginAs("bob", "bob-password")
	children := 10
	change := func(domain string) map[string]any {
		children++
		return map[string]any{"fpm_max_children": children}
	}
	base := f.fpmReloads("8.4")
	for i := range allowance {
		d := fmt.Sprintf("s%d.example.com", i%3)
		f.siteJob(http.MethodPatch, "/sites/"+d, change(d))
	}
	if n := f.fpmReloads("8.4") - base; n != allowance {
		t.Fatalf("%d changes, %d reloads", allowance, n)
	}
	base = f.fpmReloads("8.4")
	refused := func(method, path string, body map[string]any) {
		t.Helper()
		d := f.detail(method, path, body, http.StatusTooManyRequests)
		if !strings.Contains(d, "too many PHP changes of the sites of bob in a row") || !strings.Contains(d, "try again in 3m0s") {
			t.Fatalf("%s %s: %q", method, path, d)
		}
	}
	had := mustSite(t, f, "s0.example.com")
	for _, body := range []map[string]any{{"fpm_max_children": 99}, {"php_ini": map[string]string{"memory_limit": "64M"}}, {"allow_exec": true}, {"mode": "proxy", "backend": "http://127.0.0.1:3000"}} {
		refused(http.MethodPatch, "/sites/s0.example.com", body)
	}
	if got := mustSite(t, f, "s0.example.com"); got.FPMMaxChildren != had.FPMMaxChildren || len(got.PHPIni) != 0 || got.AllowExec || got.Mode != had.Mode {
		t.Fatalf("a refused change was stored: %+v", got)
	}
	// What reloads nobody's PHP: nginx's settings, the values the site has, an
	// apply.
	f.siteJob(http.MethodPatch, "/sites/s0.example.com", map[string]any{"client_max_body": "128m", "security_headers": true})
	f.siteJob(http.MethodPatch, "/sites/s0.example.com", map[string]any{"fpm_max_children": had.FPMMaxChildren, "allow_exec": false})
	f.siteAction("s0.example.com", "apply")
	f.createSite(map[string]any{"domain": "app.example.com", "mode": "proxy", "backend": "http://127.0.0.1:3000", "ssl": "none"})
	if n := f.fpmReloads("8.4") - base; n != 0 {
		t.Fatalf("%d reloads above the allowance", n)
	}

	f.login()
	f.siteJob(http.MethodPatch, "/sites/s0.example.com", change("s0.example.com"))
	f.siteJob(http.MethodPatch, "/sites/s0.example.com", change("s0.example.com"))

	// Back one by one.
	f.loginAs("bob", "bob-password")
	now = now.Add(poolChangeBack - time.Second)
	if d := f.detail(http.MethodPatch, "/sites/s1.example.com", change("s1.example.com"), http.StatusTooManyRequests); !strings.Contains(d, "try again in 1s") {
		t.Fatalf("a second early: %q", d)
	}
	now = now.Add(time.Second)
	f.siteJob(http.MethodPatch, "/sites/s1.example.com", change("s1.example.com"))
	f.detail(http.MethodPatch, "/sites/s1.example.com", change("s1.example.com"), http.StatusTooManyRequests)
	now = now.Add(time.Duration(allowance+5) * poolChangeBack)
	for range allowance {
		f.siteJob(http.MethodPatch, "/sites/s1.example.com", change("s1.example.com"))
	}
	f.detail(http.MethodPatch, "/sites/s1.example.com", change("s1.example.com"), http.StatusTooManyRequests)
	// Another account has its own.
	f.login()
	f.userWithPassword("carol", "carol-password", 1502)
	f.createSite(map[string]any{"domain": "c.example.com", "user": "carol", "php_version": "8.4", "ssl": "none"})
	f.loginAs("carol", "carol-password")
	f.siteJob(http.MethodPatch, "/sites/c.example.com", change("c.example.com"))
}

// Making and removing sites reloads the branch as well: a new site takes two
// of the allowance it adds one to, a removal is never refused and counts.
func TestPoolChangesOfNewAndRemovedSites(t *testing.T) {
	f := newSiteFixture(t)
	f.followSockets()
	now := time.Now()
	f.s.poolChanges.now = func() time.Time { return now }
	f.userWithPassword("bob", "bob-password", 1501)
	f.loginAs("bob", "bob-password")
	site := func(i int) map[string]any {
		return map[string]any{"domain": fmt.Sprintf("n%d.example.com", i), "php_version": "8.4", "ssl": "none"}
	}
	made := 0
	for made < 2*poolChangesInRow {
		if code, _ := f.raw(http.MethodPost, "/sites", site(made)); code == http.StatusTooManyRequests {
			break
		}
		made++
	}
	f.settle()
	if made < 20 || made > poolChangesInRow {
		t.Fatalf("%d sites in a row", made)
	}
	if _, err := f.db.GetSiteByDomain(f.ctx, fmt.Sprintf("n%d.example.com", made)); err == nil {
		t.Fatal("the refused site is stored")
	}
	for i := range made {
		f.deleteSite(fmt.Sprintf("n%d.example.com", i))
	}
	// Minutes later the account starts again, but not in a loop.
	now = now.Add((poolChangesOver + 5) * poolChangeBack)
	loops := 0
	for ; loops < 40; loops++ {
		if code, _ := f.raw(http.MethodPost, "/sites", site(100)); code == http.StatusTooManyRequests {
			break
		}
		f.settle()
		f.deleteSite("n100.example.com")
	}
	if loops == 0 || loops > 3 {
		t.Fatalf("%d times made and removed", loops)
	}
}

// A site in Apache mode has its pool in a php-fpm of its account's own, which
// no other account waits for; leaving the shared one counts.
func TestPoolChangesOfAnAccountsOwnPHP(t *testing.T) {
	f := newApacheFixture(t)
	f.followSockets()
	now := time.Now()
	f.s.poolChanges.now = func() time.Time { return now }
	f.userWithPassword("bob", "bob-password", 1501)
	f.loginAs("bob", "bob-password")
	f.createSite(map[string]any{"domain": "a.example.com", "php_version": "8.4", "ssl": "none", "mode": store.ModeApache})
	base := f.fpmReloads("8.4")
	for i := range 2 * poolChangesInRow {
		f.siteJob(http.MethodPatch, "/sites/a.example.com", map[string]any{"fpm_max_children": 10 + i})
	}
	if n := f.fpmReloads("8.4") - base; n != 0 {
		t.Fatalf("%d reloads of the shared php-fpm", n)
	}
	turns := 0
	for ; turns < 2*poolChangesInRow; turns++ {
		mode := []string{"fpm", store.ModeApache}[turns%2]
		if code, _ := f.raw(http.MethodPatch, "/sites/a.example.com", map[string]any{"mode": mode}); code == http.StatusTooManyRequests {
			break
		}
		f.settle()
	}
	if turns < 10 || turns > poolChangesInRow {
		t.Fatalf("%d turns between Apache and php-fpm", turns)
	}
}

// A CMS's preset changes the pool: its install takes its share, and one above
// the allowance changes nothing.
func TestPoolChangesOfACMSInstall(t *testing.T) {
	f := newSiteFixture(t)
	f.installDB()
	f.userWithPassword("bob", "bob-password", 1501)
	f.createSite(map[string]any{"domain": "blog.example.com", "user": "bob", "php_version": "8.4", "ssl": "none"})
	f.s.poolChanges.count(mustUser(t, f, "bob").ID, poolChangesInRow+1, poolChangesInRow+1, true)
	f.loginAs("bob", "bob-password")
	if d := f.detail(http.MethodPost, "/sites/blog.example.com/cms", map[string]any{"cms": "wordpress"}, http.StatusTooManyRequests); !strings.Contains(d, "nothing changed") {
		t.Fatalf("install above the allowance: %q", d)
	}
	if got := mustSite(t, f, "blog.example.com"); got.Preset != "" || f.lastJobLog("site.cms") != "" {
		t.Fatalf("preset %q after a refused install", got.Preset)
	}
}

// What an account sets up in one go gets through: twenty new sites in a row,
// a CMS in each.
func TestPoolChangesOfTwentyNewSitesWithACMS(t *testing.T) {
	f := cmsFixture(t, cmsSources(t))
	now := time.Now()
	f.s.poolChanges.now = func() time.Time { return now }
	f.userWithPassword("bob", "bob-password", 1501)
	f.loginAs("bob", "bob-password")
	for i := range 20 {
		d := fmt.Sprintf("n%d.example.com", i)
		if code, b := f.raw(http.MethodPost, "/sites", map[string]any{"domain": d, "php_version": "8.4", "ssl": "none"}); code != http.StatusAccepted {
			t.Fatalf("site %d: %d %s", i+1, code, b)
		}
		if code, b := f.raw(http.MethodPost, "/sites/"+d+"/cms", map[string]any{"cms": "wordpress"}); code != http.StatusAccepted {
			t.Fatalf("the CMS of site %d: %d %s", i+1, code, b)
		}
	}
	f.settle()
}

// An install that goes well changes the pool once; one that fails changes it
// back, and its account pays for that as well. An administrator's costs the
// account nothing.
func TestPoolChangesOfAFailedCMSInstall(t *testing.T) {
	f := cmsFixture(t, cmsSources(t))
	f.followSockets()
	now := time.Now()
	f.s.poolChanges.now = func() time.Time { return now }
	alex := mustUser(t, f, "alex")
	h, _ := auth.HashPassword("alex-password")
	if err := f.db.SetUserPassword(f.ctx, alex.ID, h); err != nil {
		t.Fatal(err)
	}
	f.createSite(map[string]any{"domain": "x.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	d := newFakeDocroot(t, f.agent, "data/www/x.example.com")
	f.siteAction("x.example.com", "apply")
	install := func(status string, reloads int, used float64) {
		t.Helper()
		was, base := f.s.poolChanges.used[alex.ID].n, f.fpmReloads("8.4")
		if _, job := f.installCMS(t, "x.example.com", map[string]any{"cms": "wordpress"}); job.Status != status {
			t.Fatalf("install: %s %s, want %s", job.Status, job.Error, status)
		}
		f.settle()
		if n, u := f.fpmReloads("8.4")-base, f.s.poolChanges.used[alex.ID].n-was; n != reloads || u != used {
			t.Errorf("an install that ends %s: %d reloads, %g of the allowance; want %d, %g", status, n, u, reloads, used)
		}
	}
	d.set(func() { d.installer = refused })
	install(store.JobFailed, 2, 0)
	f.loginAs("alex", "alex-password")
	install(store.JobFailed, 2, 2)
	d.set(func() { d.installer = nil })
	install(store.JobDone, 1, 1)
}
