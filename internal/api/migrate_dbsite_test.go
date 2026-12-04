package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// Which site each database goes with, by the rule of its source: the
// source's own link, and for a MonoPanel older than 0.9.16 the CMS
// installer's database (sites.cms_database) — one site at most, the oldest
// of the source; only sites that arrive count.
func TestMigrateDatabaseSites(t *testing.T) {
	site := func(id int64, domain, cmsDB string) *store.Site {
		return &store.Site{ID: id, Domain: domain, CMSDatabase: cmsDB}
	}
	linked := &store.Database{Name: "linked", Site: "Shop.Example.org."}
	lost := &store.Database{Name: "lost", Site: "gone.example.org"}
	made := &store.Database{Name: "made"}
	tie := &store.Database{Name: "tie"}
	plain := &store.Database{Name: "plain"}
	behind := &store.Database{Name: "behind"}
	sites := []*store.Site{
		site(9, "shop.example.org", "made"),
		site(4, "blog.example.org", "made"),
		site(0, "a.example.org", "tie"),
		site(0, "b.example.org", "tie"),
	}
	dbs := []*store.Database{linked, lost, made, tie, plain, behind}

	// An old source: no links of its own, the CMS installer's databases go
	// with their sites — the lower id of two, the first in the bundle where
	// the ids are the same — and a site that does not arrive (gone, not in
	// sites) takes none.
	old := &apitypes.MigrationBundle{}
	links, missing := migrateDatabaseSites(old, sites, dbs)
	want := map[*store.Database]string{linked: "shop.example.org", made: "blog.example.org", tie: "a.example.org"}
	if len(links) != len(want) {
		t.Errorf("links of an old source: %v", names(links))
	}
	for d, domain := range want {
		if links[d] != domain {
			t.Errorf("%s goes with %q, want %q", d.Name, links[d], domain)
		}
	}
	if len(missing) != 1 || missing[lost] != "gone.example.org" {
		t.Errorf("lost links: %v", names(missing))
	}

	// A source of 0.9.16 names every link: a database it names with none
	// stays without one, whatever site says its CMS made it.
	links, _ = migrateDatabaseSites(&apitypes.MigrationBundle{DatabaseSites: true}, sites, dbs)
	if len(links) != 1 || links[linked] != "shop.example.org" {
		t.Errorf("links of a source that names them: %v", names(links))
	}

	// The CMS rule looks only at the sites that arrive.
	links, _ = migrateDatabaseSites(old, sites[:1], []*store.Database{made})
	if links[made] != "shop.example.org" {
		t.Errorf("with blog.example.org left behind, made goes with %q", links[made])
	}
}

func names(m map[*store.Database]string) map[string]string {
	out := map[string]string{}
	for d, v := range m {
		out[d.Name] = v
	}
	return out
}

// The bundle of a MonoPanel names the site of a database by its domain, and
// says it names them all: a database without one names none. The receiving
// panel links the same database with the same site, and a database whose
// owner unlinked it on the source stays unlinked, though its site says its
// CMS installer made it.
func TestMigrationKeepsDatabaseSites(t *testing.T) {
	fakeUnixAccounts(t)
	source := newSiteFixture(t)
	source.installDB()
	alex, err := source.db.GetUserByLogin(source.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	shop := source.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	blog := source.createSite(map[string]any{"domain": "blog.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	blog.CMS, blog.CMSDatabase = "wordpress", "blogdb"
	if err := source.db.UpdateSite(source.ctx, blog); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"shopdb", "blogdb"} {
		if err := source.db.CreateDatabase(source.ctx, &store.Database{UserID: alex.ID, Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	shopDB, _ := source.db.GetDatabaseByName(source.ctx, "shopdb")
	if err := source.db.SetDatabaseSite(source.ctx, shopDB.ID, &shop.ID); err != nil {
		t.Fatal(err)
	}

	// The source's bundle: the domain, not the source's id.
	var raw struct {
		DatabaseSites bool                         `json:"database_sites"`
		Databases     []map[string]json.RawMessage `json:"databases"`
	}
	source.call(http.MethodGet, "/migrate/plan?scope=user:alex", nil, http.StatusOK, &raw)
	if !raw.DatabaseSites || len(raw.Databases) != 2 {
		t.Fatalf("bundle: %+v", raw)
	}
	for _, d := range raw.Databases {
		var name, site string
		json.Unmarshal(d["name"], &name) //nolint:errcheck // checked below
		_, hasSite := d["site"]
		json.Unmarshal(d["site"], &site) //nolint:errcheck // checked below
		if _, id := d["site_id"]; id {
			t.Errorf("%s carries the source's site id: %s", name, d["site_id"])
		}
		switch name {
		case "shopdb":
			if site != "shop.example.com" {
				t.Errorf("shopdb names site %q", site)
			}
		case "blogdb":
			if hasSite {
				t.Errorf("blogdb, unlinked, names a site: %s", d["site"])
			}
		}
	}

	var grant struct {
		Token string `json:"token"`
	}
	source.call(http.MethodPost, "/migrate/grant", map[string]any{"scope": "user:alex", "hours": 1}, http.StatusCreated, &grant)
	target := newSiteFixture(t)
	target.installDB()
	body := map[string]any{"source": source.ts.URL, "token": grant.Token, "scope": "user:alex", "as": "alex2", "insecure": true}

	var plan apitypes.MigrationPlan
	target.call(http.MethodPost, "/migrate/plan", body, http.StatusOK, &plan)
	if !plan.OK {
		t.Fatalf("plan: %+v", plan.Conflicts)
	}
	shown := map[string]string{}
	for _, d := range plan.Bundle.Databases {
		shown[d.Name] = d.Site
		if d.SiteID != nil {
			t.Errorf("the plan shows a site id for %s", d.Name)
		}
	}
	if shown["shopdb"] != "shop.example.com" || shown["blogdb"] != "" {
		t.Errorf("the plan's links: %v", shown)
	}

	var ref struct {
		JobID int64 `json:"job_id"`
	}
	target.call(http.MethodPost, "/migrate/run", body, http.StatusAccepted, &ref)
	job := target.waitJob(ref.JobID)
	if job.Status != store.JobDone {
		t.Fatalf("job: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if !strings.Contains(job.Log, "database shopdb goes with site shop.example.com") {
		t.Errorf("job log:\n%s", job.Log)
	}
	moved, err := target.db.GetSiteByDomain(target.ctx, "shop.example.com")
	if err != nil {
		t.Fatal(err)
	}
	got, err := target.db.GetDatabaseByName(target.ctx, "shopdb")
	if err != nil || got.SiteID == nil || *got.SiteID != moved.ID || got.Site != "shop.example.com" || got.UserID != moved.UserID {
		t.Fatalf("shopdb here: %+v %v", got, err)
	}
	if blogdb, err := target.db.GetDatabaseByName(target.ctx, "blogdb"); err != nil || blogdb.SiteID != nil {
		t.Errorf("blogdb, unlinked on the source: %+v %v", blogdb, err)
	}
}

// A bundle of a MonoPanel older than 0.9.16 names no links: the database
// the CMS installer made goes with its site, as the upgrade links it on a
// server. Two sites that say so give it to the older one.
func TestMigrationLinksDatabasesOfAnOldSource(t *testing.T) {
	f := newMigrationTarget(t)
	src := newFakeMonoPanel(t)
	bundle := func(secrets bool) *apitypes.MigrationBundle {
		b := evilBundle(t, false, secrets)
		b.Sites[0].ID, b.Sites[0].CMS, b.Sites[0].CMSDatabase = 7, "wordpress", "evil_db"
		b.Sites[1].ID, b.Sites[1].CMS, b.Sites[1].CMSDatabase = 3, "wordpress", "evil_db"
		b.Databases = append(b.Databases, &store.Database{Name: "evil_two", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci"})
		return b
	}
	src.plan, src.state = bundle(false), bundle(true)
	src.dump = "CREATE TABLE t (id int);\n"

	var plan apitypes.MigrationPlan
	f.call(http.MethodPost, "/migrate/plan", src.request(), http.StatusOK, &plan)
	if !plan.OK {
		t.Fatalf("plan: %+v", plan.Conflicts)
	}
	for _, d := range plan.Bundle.Databases {
		if want := map[string]string{"evil_db": "shop.example.org"}[d.Name]; d.Site != want {
			t.Errorf("the plan links %s with %q, want %q", d.Name, d.Site, want)
		}
	}
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/migrate/run", src.request(), http.StatusAccepted, &ref)
	job := f.waitJob(ref.JobID)
	if job.Status != store.JobDone {
		t.Fatalf("job: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if db, err := f.db.GetDatabaseByName(f.ctx, "evil_db"); err != nil || db.Site != "shop.example.org" {
		t.Errorf("evil_db: %+v %v\n%s", db, err, job.Log)
	}
	if db, err := f.db.GetDatabaseByName(f.ctx, "evil_two"); err != nil || db.SiteID != nil {
		t.Errorf("evil_two, no site's: %+v %v", db, err)
	}
}

// A database is never linked with a site of another account: a source that
// names a site it does not hand over — one another account has here — gets
// a warning in the plan and a database without a site, and the move goes on.
func TestMigrationNeverLinksAnotherAccountsSite(t *testing.T) {
	f := newMigrationTarget(t)
	src := newFakeMonoPanel(t)
	bundle := func(secrets bool) *apitypes.MigrationBundle {
		b := evilBundle(t, false, secrets)
		b.DatabaseSites = true
		b.Databases[0].Site = "victim.example.org"
		b.Databases = append(b.Databases, &store.Database{Name: "evil_two", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci", Site: "Good.Example.org."})
		return b
	}
	src.plan, src.state = bundle(false), bundle(true)
	src.dump = "CREATE TABLE t (id int);\n"

	var plan apitypes.MigrationPlan
	f.call(http.MethodPost, "/migrate/plan", src.request(), http.StatusOK, &plan)
	if !plan.OK || !issueWith(plan.Warnings, "database", "evil_db", "its site on the source, victim.example.org, does not arrive") {
		t.Fatalf("plan: %+v %+v", plan.Conflicts, plan.Warnings)
	}
	for _, d := range plan.Bundle.Databases {
		if want := map[string]string{"evil_two": "good.example.org"}[d.Name]; d.Site != want {
			t.Errorf("the plan links %s with %q, want %q", d.Name, d.Site, want)
		}
	}
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/migrate/run", src.request(), http.StatusAccepted, &ref)
	job := f.waitJob(ref.JobID)
	if job.Status != store.JobDone || !strings.Contains(job.Log, "database evil_db: its site on the source, victim.example.org, did not arrive") {
		t.Fatalf("job: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if db, err := f.db.GetDatabaseByName(f.ctx, "evil_db"); err != nil || db.SiteID != nil {
		t.Errorf("evil_db went with a site: %+v %v", db, err)
	}
	if db, err := f.db.GetDatabaseByName(f.ctx, "evil_two"); err != nil || db.Site != "good.example.org" {
		t.Errorf("evil_two: %+v %v", db, err)
	}
	if linked, err := f.db.ListSiteDatabases(f.ctx, 0); err != nil || len(linked) != 1 {
		t.Errorf("linked databases here: %d %v", len(linked), err)
	}
}

// The link the import makes holds the rules a person meets: the site and
// the database both of the account, the site not being removed.
func TestLinkMigratedDatabase(t *testing.T) {
	f := newMigrationTarget(t)
	evil := f.userWithPassword("evil", "evil-password-1", 1601)
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []*store.Database{{UserID: evil.ID, Name: "evil_db"}, {UserID: alex.ID, Name: "alex_db"}} {
		if err := f.db.CreateDatabase(f.ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	own := &store.Site{UserID: evil.ID, Domain: "own.example.org", Mode: store.ModeFPM, PHPVersion: "8.4", Status: store.SitePending}
	going := &store.Site{UserID: evil.ID, Domain: "going.example.org", Mode: store.ModeFPM, PHPVersion: "8.4", Status: store.SiteDeleting}
	for _, s := range []*store.Site{own, going} {
		if err := f.db.CreateSite(f.ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		db, site, err string
	}{
		{"evil_db", "victim.example.org", store.ErrOtherAccount.Error()},
		{"evil_db", "going.example.org", "being removed"},
		// Another account's database with that account's own site.
		{"alex_db", "victim.example.org", "the database belongs to another account"},
		{"evil_db", "nowhere.example.org", store.ErrNotFound.Error()},
	} {
		err := f.s.linkMigratedDatabase(f.ctx, evil, c.db, c.site)
		if err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s with %s: %v, want %q", c.db, c.site, err, c.err)
		}
	}
	if linked, _ := f.db.ListSiteDatabases(f.ctx, 0); len(linked) != 0 {
		t.Fatalf("refused links were made: %d", len(linked))
	}
	if err := f.s.linkMigratedDatabase(f.ctx, evil, "evil_db", "own.example.org"); err != nil {
		t.Fatal(err)
	}
	if db, _ := f.db.GetDatabaseByName(f.ctx, "evil_db"); db.Site != "own.example.org" {
		t.Errorf("evil_db: %+v", db)
	}
	if !errors.Is(f.s.linkMigratedDatabase(f.ctx, evil, "evil_db", "victim.example.org"), store.ErrOtherAccount) {
		t.Error("another account's site must be ErrOtherAccount")
	}
}
