package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// before0029 takes a database back to the schema before 0029. The upgrade
// tests of the earlier migrations run every later one again, this one too.
var before0029 = []string{
	`DROP INDEX databases_site`,
	`ALTER TABLE databases DROP COLUMN site_id`,
	`ALTER TABLE sites DROP COLUMN files_bytes`,
	`ALTER TABLE sites DROP COLUMN files_measured_at`,
}

// A site's tree is unmeasured until the API measures it; the measurement is
// kept apart from the site's settings: no write of the settings puts an old
// size back, and the measurement leaves updated_at as it was.
func TestSiteFilesSize(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	db.CreateUser(ctx, u)
	s := &Site{UserID: u.ID, Domain: "example.com", PHPVersion: "8.4"}
	if err := db.CreateSite(ctx, s); err != nil {
		t.Fatal(err)
	}
	read, err := db.GetSite(ctx, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if read.FilesBytes != nil || read.FilesMeasuredAt != nil {
		t.Fatalf("a site never measured: %v at %v", read.FilesBytes, read.FilesMeasuredAt)
	}
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	if err := db.SetSiteFilesSize(ctx, s, 123456789, at); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetSite(ctx, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.FilesBytes == nil || *got.FilesBytes != 123456789 || got.FilesMeasuredAt == nil || !got.FilesMeasuredAt.Equal(at) {
		t.Fatalf("measured: %v at %v", got.FilesBytes, got.FilesMeasuredAt)
	}
	if got.UpdatedAt != read.UpdatedAt {
		t.Fatalf("a measurement changed updated_at: %v → %v", read.UpdatedAt, got.UpdatedAt)
	}
	// Zero is a size like any other: an empty tree.
	if err := db.SetSiteFilesSize(ctx, s, 0, at); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetSite(ctx, s.ID); got.FilesBytes == nil || *got.FilesBytes != 0 {
		t.Fatalf("an empty tree: %v", got.FilesBytes)
	}
	// The settings written over a site read before the measurement leave
	// the measurement alone.
	if err := db.SetSiteFilesSize(ctx, s, 777, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	read.PHPVersion = "8.3"
	if err := db.UpdateSite(ctx, read); err != nil {
		t.Fatal(err)
	}
	was := read.Clone()
	read.RateLimit = 5
	if err := db.UpdateSiteChanges(ctx, was, read); err != nil {
		t.Fatal(err)
	}
	after, err := db.GetSite(ctx, s.ID)
	if err != nil || after.FilesBytes == nil || *after.FilesBytes != 777 || after.PHPVersion != "8.3" || after.RateLimit != 5 {
		t.Fatalf("after the settings: %+v %v", after, err)
	}
	// A clone shares nothing with the site.
	c := after.Clone()
	*c.FilesBytes = 1
	if *after.FilesBytes != 777 {
		t.Fatal("the clone shares the size with the site")
	}
	// The site goes and another takes its id (SQLite reuses the newest
	// row's): the measurement of the one gone is not the new one's.
	bob := &User{Login: "bob"}
	db.CreateUser(ctx, bob)
	if err := db.DeleteSite(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	next := &Site{UserID: bob.ID, Domain: "next.example.com", PHPVersion: "8.4"}
	if err := db.CreateSite(ctx, next); err != nil {
		t.Fatal(err)
	}
	if next.ID != s.ID {
		t.Fatalf("the new site got id %d, the one gone had %d: the case is not made", next.ID, s.ID)
	}
	if err := db.SetSiteFilesSize(ctx, s, 999999, at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the size of a site gone, written: %v", err)
	}
	if got, _ := db.GetSite(ctx, next.ID); got.FilesBytes != nil || got.FilesMeasuredAt != nil {
		t.Fatalf("the new site has the size of the one gone: %v at %v", got.FilesBytes, got.FilesMeasuredAt)
	}
}

// A database goes with a site of its own account only; the site's removal
// leaves it unlinked, and the lists name the site.
func TestDatabaseSiteLink(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	alex, bob := &User{Login: "alex"}, &User{Login: "bob"}
	db.CreateUser(ctx, alex)
	db.CreateUser(ctx, bob)
	own := &Site{UserID: alex.ID, Domain: "example.com"}
	other := &Site{UserID: bob.ID, Domain: "bob.example.com"}
	for _, s := range []*Site{own, other} {
		if err := db.CreateSite(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	d := &Database{UserID: alex.ID, Name: "alex_wp"}
	if err := db.CreateDatabase(ctx, d); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateDatabase(ctx, &Database{UserID: alex.ID, Name: "alex_other"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetDatabaseByName(ctx, "alex_wp"); got.SiteID != nil || got.Site != "" {
		t.Fatalf("a new database is linked: %v %q", got.SiteID, got.Site)
	}
	if err := db.SetDatabaseSite(ctx, d.ID, &other.ID); !errors.Is(err, ErrOtherAccount) {
		t.Fatalf("linked with another account's site: %v", err)
	}
	gone := other.ID + 100
	if err := db.SetDatabaseSite(ctx, d.ID, &gone); !errors.Is(err, ErrOtherAccount) {
		t.Fatalf("linked with a site that is not there: %v", err)
	}
	if err := db.SetDatabaseSite(ctx, d.ID+100, &own.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a database that is not there: %v", err)
	}
	if err := db.SetDatabaseSite(ctx, d.ID, &own.ID); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetDatabaseByName(ctx, "alex_wp")
	if err != nil || got.SiteID == nil || *got.SiteID != own.ID || got.Site != "example.com" {
		t.Fatalf("linked: %+v %v", got, err)
	}
	list, err := db.ListDatabases(ctx, alex.ID)
	if err != nil || len(list) != 2 || list[1].Name != "alex_wp" || list[1].Site != "example.com" || list[0].SiteID != nil {
		t.Fatalf("list: %+v %v", list, err)
	}
	linked, err := db.ListSiteDatabases(ctx, 0)
	if err != nil || len(linked) != 1 || linked[0].Name != "alex_wp" || len(linked[0].Users) != 0 {
		t.Fatalf("linked ones: %+v %v", linked, err)
	}
	if mine, _ := db.ListSiteDatabases(ctx, bob.ID); len(mine) != 0 {
		t.Fatalf("bob's linked ones: %+v", mine)
	}
	if err := db.SetDatabaseSite(ctx, d.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetDatabaseByName(ctx, "alex_wp"); got.SiteID != nil || got.Site != "" {
		t.Fatalf("unlinked: %v %q", got.SiteID, got.Site)
	}
	// The site goes, the database stays, unlinked.
	if err := db.SetDatabaseSite(ctx, d.ID, &own.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteSite(ctx, own.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := db.GetDatabaseByName(ctx, "alex_wp"); err != nil || got.SiteID != nil || got.Site != "" {
		t.Fatalf("after the site's removal: %+v %v", got, err)
	}
}

// A panel of 0.9.15 upgrades with its CMS databases linked to their sites
// (sites.cms_database of the same account) and nothing else linked or
// changed; no site has a size yet.
func TestMigrationSiteSizesOnUpgrade(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "panel.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	// Back to the schema before 0029.
	for _, stmt := range append([]string{`DELETE FROM schema_migrations WHERE version = 29`}, before0029...) {
		if _, err := db.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	alex, bob := &User{Login: "alex"}, &User{Login: "bob"}
	db.CreateUser(ctx, alex)
	db.CreateUser(ctx, bob)
	sites := map[string]*Site{
		"wp.example.com":    {UserID: alex.ID, Domain: "wp.example.com", CMS: "wordpress", CMSDatabase: "alex_wordpress"},
		"plain.example.com": {UserID: alex.ID, Domain: "plain.example.com"},
		// bob's site names alex's database: another account's, not linked.
		"bob.example.com": {UserID: bob.ID, Domain: "bob.example.com", CMS: "joomla", CMSDatabase: "alex_shop"},
		// A CMS database that is gone (mp db rm clears cms_database, an
		// older store may still have it): nothing to link.
		"old.example.com": {UserID: bob.ID, Domain: "old.example.com", CMS: "opencart", CMSDatabase: "bob_opencart"},
	}
	for _, s := range sites {
		if err := db.CreateSite(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []*Database{{UserID: alex.ID, Name: "alex_wordpress"}, {UserID: alex.ID, Name: "alex_shop"}, {UserID: bob.ID, Name: "bob_data"}} {
		if err := db.CreateDatabase(ctx, d); err != nil {
			t.Fatal(err)
		}
		if err := db.SetDatabaseSize(ctx, d.ID, 4096); err != nil {
			t.Fatal(err)
		}
	}
	before := databaseLines(ctx, t, db)
	db.Close()

	db, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	list, err := db.ListDatabases(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	links := map[string]string{}
	for i, d := range list {
		links[d.Name] = d.Site
		if want := before[i]; d.Name+" 4096 "+time.Time(d.UpdatedAt).UTC().Format(timeFormat) != want {
			t.Errorf("database %s changed: %d %v, was %q", d.Name, d.SizeBytes, d.UpdatedAt, want)
		}
	}
	if links["alex_wordpress"] != "wp.example.com" || links["alex_shop"] != "" || links["bob_data"] != "" {
		t.Fatalf("links after the upgrade: %v", links)
	}
	all, err := db.ListSites(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range all {
		if s.FilesBytes != nil || s.FilesMeasuredAt != nil {
			t.Errorf("site %s has a size after the upgrade: %v at %v", s.Domain, s.FilesBytes, s.FilesMeasuredAt)
		}
	}
	if v, _ := db.SchemaVersion(ctx); v < 29 {
		t.Fatalf("schema %d", v)
	}
}

// databaseLines are the databases of a store as "<name> <size> <updated_at>".
func databaseLines(ctx context.Context, t *testing.T, db *DB) []string {
	t.Helper()
	rows, err := db.SQL().QueryContext(ctx, `SELECT name || ' ' || size_bytes || ' ' || updated_at FROM databases ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			t.Fatal(err)
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
