package store

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
)

// before0035 takes sites back to the schema before 0035. The upgrade tests
// of the earlier migrations run every later one again, this one too.
var before0035 = []string{
	`ALTER TABLE sites DROP COLUMN suspended`,
	`ALTER TABLE user_shares DROP COLUMN former`,
	`ALTER TABLE sites DROP COLUMN cms_install`,
}

// suspendedMark is the column as stored: scanSite does not tell a mark the
// status contradicts from one it goes with.
func suspendedMark(t *testing.T, db *DB, id int64) int {
	t.Helper()
	var n int
	if err := db.SQL().QueryRowContext(context.Background(), `SELECT suspended FROM sites WHERE id=?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// An upgrade marks the sites suspended now, and those a failed apply or a
// removal under way took the status from: the last word of the
// administrators on them, since the site was made, is the suspension. What
// is live stays live, what failed without a suspension stays failed, and so
// does what an apply had brought back before it failed.
func TestMigrationSiteSuspended(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "panel.db")
	db, err := Open(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	const old = `INSERT INTO sites(id, user_id, domain, php_version, status, last_error, created_at, updated_at) VALUES(?, 7, ?, '8.4', ?, ?, '2026-03-01T10:00:00.5Z', '2026-03-01T10:00:00.5Z')`
	stmts := slices.Concat([]string{`DELETE FROM schema_migrations WHERE version >= 35`}, before0035, []string{
		`INSERT INTO users(id, login, role, created_at, updated_at) VALUES(7, 'alex', 'user', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
	})
	for _, stmt := range stmts {
		if _, err := db.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	type said struct{ action, ts, result string }
	const before, later, latest = "2026-02-01T10:00:00.123456789Z", "2026-03-02T10:00:00.123456789Z", "2026-03-03T10:00:00Z"
	// The applies of the sites, and how they ended.
	type applied struct{ ts, status, message string }
	const page, live = " is suspended (503 stub, pool stopped)", "/ is live (PHP 8.4, PHP-FPM)"
	applies := map[string][]applied{
		"failed-stub.example.com":  {{later, JobDone, live}, {latest, JobDone, page}, {latest, JobFailed, "applying"}},
		"served-since.example.com": {{latest, JobDone, live}},
		"leaving-live.example.com": {{latest, JobDone, live}},
	}
	cases := []struct {
		domain, status string
		audit          []said
		want           string
		mark           int
	}{
		{"suspended.example.com", SiteSuspended, nil, SiteSuspended, 1},
		{"failed-stub.example.com", SiteError, []said{{"site.unsuspend", later, "ok"}, {"site.suspend", latest, "ok"}}, SiteSuspended, 1},
		{"brought-back.example.com", SiteError, []said{{"site.suspend", later, "ok"}, {"site.unsuspend", latest, "ok"}}, SiteError, 0},
		{"made-again.example.com", SiteError, []said{{"site.suspend", before, "ok"}}, SiteError, 0},
		{"refused.example.com", SiteError, []said{{"site.suspend", later, "denied"}}, SiteError, 0},
		{"failed.example.com", SiteError, []said{{"site.update", later, "ok"}}, SiteError, 0},
		{"live.example.com", SiteActive, []said{{"site.suspend", later, "ok"}}, SiteActive, 0},
		{"leaving.example.com", SiteDeleting, []said{{"site.suspend", later, "ok"}, {"site.delete", latest, "ok"}}, SiteDeleting, 1},
		{"served-since.example.com", SiteError, []said{{"site.suspend", later, "ok"}}, SiteError, 0},
		{"leaving-live.example.com", SiteDeleting, []said{{"site.suspend", later, "ok"}}, SiteDeleting, 0},
	}
	for i, c := range cases {
		if _, err := db.SQL().ExecContext(ctx, old, i+1, c.domain, c.status, "boom"); err != nil {
			t.Fatal(err)
		}
		for _, a := range c.audit {
			if _, err := db.SQL().ExecContext(ctx, `INSERT INTO audit_log(ts, actor, action, target, result) VALUES(?,'admin',?,?,?)`, a.ts, a.action, c.domain, a.result); err != nil {
				t.Fatal(err)
			}
		}
		for _, a := range applies[c.domain] {
			if _, err := db.SQL().ExecContext(ctx, `INSERT INTO jobs(type, payload, status, message, lock_key, created_at) VALUES('site.apply', '{}', ?, ?, ?, ?)`, a.status, "https://"+c.domain+a.message, "site:"+c.domain, a.ts); err != nil {
				t.Fatal(err)
			}
		}
	}
	db.Close()
	if db, err = Open(ctx, file); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i, c := range cases {
		got, err := db.GetSiteByDomain(ctx, c.domain)
		if err != nil {
			t.Fatal(err)
		}
		if mark := suspendedMark(t, db, int64(i+1)); got.Status != c.want || mark != c.mark || got.LastError != "boom" {
			t.Errorf("%s (%s): %s, mark %d, %q; want %s, mark %d, its error kept", c.domain, c.status, got.Status, mark, got.LastError, c.want, c.mark)
		}
		if got.CMSInstall != nil {
			t.Errorf("%s: an unfinished install of a CMS out of nowhere: %+v", c.domain, got.CMSInstall)
		}
	}
	// An older panel, back after an update that was taken back, still adds
	// sites.
	if _, err := db.SQL().ExecContext(ctx, old, 99, "added.example.com", SitePending, ""); err != nil {
		t.Fatalf("the insert of an older panel: %v", err)
	}
}

// An older panel on this schema writes the status alone: the next start of
// this one follows what it did, and a failed apply of its ends no suspension.
func TestSuspensionsUnderAnOlderPanel(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "panel.db")
	db, err := Open(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	u := &User{Login: "alex"}
	if err := db.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		domain, status, under, want string
		mark                        int
	}{
		{"a.example.com", SiteSuspended, SiteActive, SiteActive, 0},
		{"b.example.com", SiteSuspended, SitePending, SitePending, 0},
		{"c.example.com", SiteSuspended, SiteError, SiteSuspended, 1},
		{"d.example.com", SiteSuspended, SiteDeleting, SiteDeleting, 1},
		{"e.example.com", SiteActive, SiteSuspended, SiteSuspended, 1},
		{"f.example.com", SiteActive, SiteError, SiteError, 0},
	}
	for _, c := range cases {
		s := &Site{UserID: u.ID, Domain: c.domain, PHPVersion: "8.4", Status: c.status}
		if err := db.CreateSite(ctx, s); err != nil {
			t.Fatal(err)
		}
		if _, err := db.SQL().ExecContext(ctx, `UPDATE sites SET status=? WHERE id=?`, c.under, s.ID); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = Open(ctx, file); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, c := range cases {
		got, _ := db.GetSiteByDomain(ctx, c.domain)
		if mark := suspendedMark(t, db, got.ID); got.Status != c.want || mark != c.mark {
			t.Errorf("%s, %s and then %s under the older panel: %s, mark %d; want %s, mark %d", c.domain, c.status, c.under, got.Status, mark, c.want, c.mark)
		}
	}
}

// A suspension outlives what the site's jobs end with: a failed apply of its
// page, a failed removal. Its account cannot remove the site, and only the
// administrators' word lifts it.
func TestSuspensionOutlivesTheJobs(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	db.CreateUser(ctx, u)
	s := &Site{UserID: u.ID, Domain: "example.com", Aliases: []string{"www.example.com"}, PHPVersion: "8.4", Status: SiteActive}
	if err := db.CreateSite(ctx, s); err != nil {
		t.Fatal(err)
	}
	state := func(what, status, lastError string, suspended bool) {
		t.Helper()
		got, err := db.GetSite(ctx, s.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != status || got.LastError != lastError || got.Suspended != suspended || suspendedMark(t, db, s.ID) != boolInt(suspended) {
			t.Fatalf("%s: %s %q suspended %v", what, got.Status, got.LastError, got.Suspended)
		}
	}
	ask := func(status string) {
		t.Helper()
		was, _ := db.GetSite(ctx, s.ID)
		next := was.Clone()
		next.Status = status
		if err := db.UpdateSiteChanges(ctx, was, next); err != nil {
			t.Fatal(err)
		}
	}
	read, _ := db.GetSite(ctx, s.ID)
	stale := read.Clone()
	ask(SiteSuspended)
	state("suspended", SiteSuspended, "", true)

	// The apply of its page fails, and a later one goes through.
	if err := db.SetSiteStatusFrom(ctx, s.ID, SiteSuspended, SiteError, "boom"); err != nil {
		t.Fatal(err)
	}
	state("a failed apply", SiteSuspended, "boom", true)
	applied, _ := db.GetSite(ctx, s.ID)
	applied.LastError = ""
	if err := db.SaveAppliedSite(ctx, applied, SiteSuspended, false, nil); err != nil {
		t.Fatal(err)
	}
	state("an apply that went through", SiteSuspended, "", true)

	// A name taken off by a request that read the site before the
	// suspension; what is no name goes in.
	fewer := stale.Clone()
	fewer.Aliases = nil
	if err := db.UpdateSiteChangesIfOwnerStays(ctx, stale, fewer); !errors.Is(err, ErrSuspended) {
		t.Fatalf("a name off a site suspended meanwhile: %v", err)
	}
	other := stale.Clone()
	other.ClientMaxBody = "128m"
	if err := db.UpdateSiteChangesIfOwnerStays(ctx, stale, other); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetSite(ctx, s.ID); len(got.Aliases) != 1 || got.ClientMaxBody != "128m" {
		t.Fatalf("aliases %v, client_max_body %s", got.Aliases, got.ClientMaxBody)
	}

	// Its account's removal is refused, an administrator's that fails leaves
	// it suspended.
	if _, err := db.MarkSiteRemovalUnlessSuspended(ctx, s.ID); !errors.Is(err, ErrSuspended) {
		t.Fatalf("the account's removal: %v", err)
	}
	state("after the refusal", SiteSuspended, "", true)
	if err := db.MarkSiteDeleting(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	state("being removed", SiteDeleting, "", true)
	if err := db.UpdateSiteChanges(ctx, stale, fewer); !errors.Is(err, ErrBeingRemoved) {
		t.Fatalf("a change of a site being removed: %v", err)
	}
	if err := db.SetSiteStatusFrom(ctx, s.ID, SiteDeleting, SiteError, "removal: boom"); err != nil {
		t.Fatal(err)
	}
	state("a failed removal", SiteSuspended, "removal: boom", true)

	// The end of the suspension goes over one given meanwhile, mark and all.
	ask(SitePending)
	state("unsuspended", SitePending, "removal: boom", false)
	was, _ := db.GetSite(ctx, s.ID)
	again := was.Clone()
	again.Status = SiteActive
	ask(SiteSuspended)
	if err := db.UpdateSiteChanges(ctx, was, again); err != nil {
		t.Fatal(err)
	}
	state("a status asked for over a suspension", SiteActive, "removal: boom", false)
	if was, err := db.MarkSiteRemovalUnlessSuspended(ctx, s.ID); err != nil || was != SiteActive {
		t.Fatalf("the removal of a site that is not suspended: %q %v", was, err)
	}
	if _, err := db.MarkSiteRemovalUnlessSuspended(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a site that is gone: %v", err)
	}
}
