package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// A suspension is an administrator's decision, and it comes along: the
// account and the site that are suspended on the source are suspended here,
// from the first moment on, and the plan, the log and the result say so. They
// say as well that two-factor authentication stays behind.
func TestMigrationKeepsASuspensionOfTheSource(t *testing.T) {
	fakeUnixAccounts(t)
	source := newSiteFixture(t)
	for _, domain := range []string{"shop.example.com", "closed.example.com"} {
		source.createSite(map[string]any{"domain": domain, "user": "alex", "php_version": "8.4", "ssl": "none"})
	}
	source.siteJob(http.MethodPost, "/sites/closed.example.com/suspend", nil)
	alex, err := source.db.GetUserByLogin(source.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if err := source.db.SetTOTP(source.ctx, alex.ID, "sealed", true); err != nil {
		t.Fatal(err)
	}
	source.call(http.MethodPatch, "/users/alex", map[string]any{"status": "suspended"}, http.StatusOK, nil)
	var grant struct {
		Token string `json:"token"`
	}
	source.call(http.MethodPost, "/migrate/grant", map[string]any{"scope": "user:alex", "hours": 1, "current_password": "secret-password"}, http.StatusCreated, &grant)

	target := newSiteFixture(t)
	body := map[string]any{"source": source.ts.URL, "token": grant.Token, "scope": "user:alex", "as": "alex2", "insecure": true}
	var plan apitypes.MigrationPlan
	target.call(http.MethodPost, "/migrate/plan", body, http.StatusOK, &plan)
	if !plan.OK {
		t.Fatalf("plan: %+v", plan.Conflicts)
	}
	for _, want := range []struct{ kind, target, text string }{
		{"user", "alex2", "the account is suspended on the source and arrives suspended"},
		{"user", "alex2", "the account signs in with two-factor authentication on the source, which does not move: here the password alone signs it in"},
		{"site", "closed.example.com", "the site is suspended on the source and arrives suspended"},
	} {
		if !issueWith(plan.Warnings, want.kind, want.target, want.text) {
			t.Errorf("the plan lacks %q: %+v", want.text, plan.Warnings)
		}
	}
	if issueWith(plan.Warnings, "site", "shop.example.com", "suspended") {
		t.Errorf("a live site is called suspended: %+v", plan.Warnings)
	}

	var ref apitypes.JobRef
	target.call(http.MethodPost, "/migrate/run", body, http.StatusAccepted, &ref)
	j := target.waitJob(ref.JobID)
	if j.Status != store.JobDone {
		t.Fatalf("the move: %s %s\n%s", j.Status, j.Error, j.Log)
	}
	for _, want := range []string{
		"warning: user alex2: the account is suspended on the source and arrives suspended",
		"warning: user alex2: the account signs in with two-factor authentication on the source, which does not move",
		"the account alex2 is suspended, as on the source: mp user set alex2 --status active lifts it",
		"site closed.example.com is suspended, as on the source: mp site unsuspend closed.example.com",
	} {
		if !strings.Contains(j.Log, want) {
			t.Errorf("the log lacks %q:\n%s", want, j.Log)
		}
	}
	if strings.Contains(j.Log, "was suspended during the move") {
		t.Errorf("the suspension is taken for one made here:\n%s", j.Log)
	}
	if !strings.Contains(j.Message, "it is suspended, as on the source") || !strings.Contains(j.Message, "the password alone signs it in until its owner sets 2FA up again") {
		t.Errorf("the result: %q", j.Message)
	}
	jobs, err := target.db.ListJobs(target.ctx, 50, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, job := range jobs {
		if job = target.waitJob(job.ID); job.Status != store.JobDone {
			t.Errorf("%s: %s %s", job.Type, job.Status, job.Error)
		}
	}
	if u, err := target.db.GetUserByLogin(target.ctx, "alex2"); err != nil || u.Status != store.UserSuspended {
		t.Errorf("the account after the move: %+v %v", u, err)
	}
	for domain, want := range map[string]string{"shop.example.com": store.SiteActive, "closed.example.com": store.SiteSuspended} {
		site, err := target.db.GetSiteByDomain(target.ctx, domain)
		if err != nil || site.Status != want {
			t.Errorf("%s after its apply: %+v %v, want it %s", domain, site, err, want)
		}
		conf, _ := target.agent.File("/etc/nginx/monopanel/sites/" + domain + ".conf")
		if got := strings.Contains(conf, "return 503"); got != (want == store.SiteSuspended) {
			t.Errorf("%s shows the placeholder page: %v\n%s", domain, got, conf)
		}
	}

	// What the log names lifts both, as it does for a suspension made here.
	target.call(http.MethodPatch, "/users/alex2", map[string]any{"status": "active"}, http.StatusOK, nil)
	target.siteJob(http.MethodPost, "/sites/closed.example.com/unsuspend", nil)
	if u, err := target.db.GetUserByLogin(target.ctx, "alex2"); err != nil || u.Status != store.UserActive {
		t.Errorf("the account after its suspension was lifted: %+v %v", u, err)
	}
	conf, _ := target.agent.File("/etc/nginx/monopanel/sites/closed.example.com.conf")
	if site, err := target.db.GetSiteByDomain(target.ctx, "closed.example.com"); err != nil || site.Status != store.SiteActive || strings.Contains(conf, "return 503") {
		t.Errorf("the site after its suspension was lifted: %+v %v\n%s", site, err, conf)
	}
}

// Of two-factor authentication the plan says what the source says: nothing
// for an account that signs in with the password alone, a line in the notes
// for an older MonoPanel, which does not tell.
func TestMigrationSaysWhatItKnowsOfTwoFactor(t *testing.T) {
	const unsaid = "does not say whether the account signs in with two-factor authentication"
	yes, no := true, false
	for _, c := range []struct {
		name       string
		on         *bool
		warn, note bool
	}{{"on", &yes, true, false}, {"off", &no, false, false}, {"an older source", nil, false, true}} {
		f := newMigrationTarget(t)
		src := newFakeMonoPanel(t)
		src.plan, src.state = evilBundle(t, false, false), evilBundle(t, false, true)
		src.plan.TOTPEnabled, src.state.TOTPEnabled = c.on, c.on
		src.dump = "CREATE TABLE t (id int);\n"
		var plan apitypes.MigrationPlan
		f.call(http.MethodPost, "/migrate/plan", src.request(), http.StatusOK, &plan)
		if got := issueWith(plan.Warnings, "user", "evil", "two-factor authentication"); got != c.warn {
			t.Errorf("%s: a warning %v, want %v: %+v", c.name, got, c.warn, plan.Warnings)
		}
		if got := hasNote(plan.Bundle.Notes, unsaid); got != c.note {
			t.Errorf("%s: a note %v, want %v: %q", c.name, got, c.note, plan.Bundle.Notes)
		}
		var ref apitypes.JobRef
		f.call(http.MethodPost, "/migrate/run", src.request(), http.StatusAccepted, &ref)
		job := f.waitJob(ref.JobID)
		if job.Status != store.JobDone {
			t.Fatalf("%s: %s %s\n%s", c.name, job.Status, job.Error, job.Log)
		}
		if got := strings.Contains(job.Message, "two-factor authentication did not move"); got != c.warn {
			t.Errorf("%s: the result %q", c.name, job.Message)
		}
		if got := strings.Contains(job.Log, unsaid); got != c.note {
			t.Errorf("%s: the log\n%s", c.name, job.Log)
		}
		if u, err := f.db.GetUserByLogin(f.ctx, "evil"); err != nil || u.Status != store.UserActive {
			t.Errorf("%s: the account %+v %v", c.name, u, err)
		}
	}
}

// FASTPANEL's words for a site and an account that are switched off; a word
// the panel does not know is passed on.
func TestMigrationKeepsASuspensionOfFastpanel(t *testing.T) {
	fakeUnixAccounts(t)
	column := `ALTER TABLE panel_account ADD COLUMN status TEXT`
	for _, c := range []struct {
		name    string
		site    string // the status of off.example.com
		rows    []string
		account bool
		note    bool
	}{
		{"without the column", "disabled", nil, false, false},
		{"an active account", "disabled_by_admin", []string{column, `UPDATE panel_account SET status='active'`}, false, false},
		{"an account its administrator switched off", "disabled_by_admin", []string{column, `UPDATE panel_account SET status='disabled_by_admin'`}, true, false},
		{"an account its reseller switched off", "disabled_by_reseller", []string{column, `UPDATE panel_account SET status='disabled_by_reseller'`}, true, false},
		{"a blocked account", "disabled", []string{column, `UPDATE panel_account SET status='Blocked'`}, true, false},
		{"an account of another status", "disabled", []string{column, `UPDATE panel_account SET status='frozen'`}, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			remote := fastpanelRemote(t)
			remote.answers["python3 -c"] = buildFastpanelDB(t, append([]string{
				`INSERT INTO panel_account VALUES (7, 'shop', '/var/www/shop/data', 0, 0)`,
				`INSERT INTO site VALUES (11, 'good.example.com', '/var/www/shop/data/www/good.example.com', 1, 1, NULL, 'active', 0, 7), (12, 'off.example.com', '', 0, 0, NULL, '` + c.site + `', 0, 7), (13, 'odd.example.com', '', 0, 0, NULL, 'rebuilding', 0, 7)`,
			}, c.rows...)...)
			f := newSiteFixture(t)
			body := map[string]any{"panel": "fastpanel", "source": "root@" + remote.addr, "password": remote.password, "host_key": remote.fingerprint, "scope": "user:shop"}
			var plan apitypes.MigrationPlan
			f.call(http.MethodPost, "/migrate/plan", body, http.StatusOK, &plan)
			if !plan.OK {
				t.Fatalf("plan: %+v", plan.Conflicts)
			}
			if got := issueWith(plan.Warnings, "user", "shop", "is suspended on the source"); got != c.account {
				t.Errorf("the account: %v, want %v: %+v", got, c.account, plan.Warnings)
			}
			if !issueWith(plan.Warnings, "site", "off.example.com", "the site is suspended on the source") {
				t.Errorf("the site: %+v", plan.Warnings)
			}
			notes := plan.Bundle.Notes
			if !hasNote(notes, "site odd.example.com has the status rebuilding in FASTPANEL") || hasNote(notes, "off.example.com has the status") || hasNote(notes, "two-factor") {
				t.Errorf("notes: %q", notes)
			}
			if got := hasNote(notes, "the account shop has the status frozen in FASTPANEL"); got != c.note {
				t.Errorf("the account's status is named: %v, want %v: %q", got, c.note, notes)
			}
			var ref apitypes.JobRef
			f.call(http.MethodPost, "/migrate/run", body, http.StatusAccepted, &ref)
			job := f.waitJob(ref.JobID)
			if job.Status != store.JobDone {
				t.Fatalf("the job: %s %s\n%s", job.Status, job.Error, job.Log)
			}
			want := store.UserActive
			if c.account {
				want = store.UserSuspended
			}
			if u, err := f.db.GetUserByLogin(f.ctx, "shop"); err != nil || u.Status != want {
				t.Errorf("the account: %+v %v, want it %s", u, err, want)
			}
			sites, err := f.db.ListSites(f.ctx, 0)
			if err != nil {
				t.Fatal(err)
			}
			var suspended []string
			for _, site := range sites {
				if site.Status == store.SiteSuspended {
					suspended = append(suspended, site.Domain)
				}
			}
			if len(sites) != 3 || !slices.Equal(suspended, []string{"off.example.com"}) {
				t.Errorf("%d sites, suspended %q", len(sites), suspended)
			}
		})
	}
}
