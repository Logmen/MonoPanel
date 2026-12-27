package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
)

// shareFixture is a site of alex's, below its docroot public, with a folder
// shared with guest without PHP and one shared with PHP.
func shareFixture(t *testing.T, db *DB) (site *Site, kaspy, code *Share) {
	t.Helper()
	ctx := context.Background()
	alex, guest := &User{Login: "alex", Role: RoleUser}, &User{Login: "guest", Role: RoleUser}
	for _, u := range []*User{alex, guest} {
		if err := db.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	site = &Site{UserID: alex.ID, Domain: "shop.example.com", Docroot: "public", PHPVersion: "8.4", Status: SiteActive}
	if err := db.CreateSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	kaspy = &Share{UserID: guest.ID, SiteID: site.ID, Path: "upload/kaspy", Name: "kaspy", NoPHP: true, Status: ShareWaiting}
	code = &Share{UserID: guest.ID, SiteID: site.ID, Path: "code", Name: "code"}
	for _, sh := range []*Share{kaspy, code} {
		if err := db.CreateShare(ctx, sh); err != nil {
			t.Fatal(err)
		}
	}
	return site, kaspy, code
}

func mustShare(t *testing.T, db *DB, sh *Share) *Share {
	t.Helper()
	got, err := db.GetShare(context.Background(), sh.UserID, sh.Name)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// The shared folders of an older panel stay as they were: mounted or
// failed, and none remembers another folder.
func TestMigrationShareFormer(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "panel.db")
	db, err := Open(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	_, kaspy, code := shareFixture(t, db)
	for _, stmt := range slices.Concat([]string{`DELETE FROM schema_migrations WHERE version >= 35`}, before0035, []string{
		`UPDATE user_shares SET status='active' WHERE name='kaspy'`,
		`UPDATE user_shares SET status='failed', last_error='boom' WHERE name='code'`,
	}) {
		if _, err := db.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if db, err = Open(ctx, file); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if sh := mustShare(t, db, kaspy); sh.Status != ShareActive || !sh.NoPHP || len(sh.Former) != 0 {
		t.Errorf("%+v", sh)
	}
	if sh := mustShare(t, db, code); sh.Status != ShareFailed || sh.LastError != "boom" || sh.NoPHP || len(sh.Former) != 0 {
		t.Errorf("%+v", sh)
	}
}

// A change of the docroot notes where the folders given without PHP were,
// with the change and not without it.
func TestDocrootChangeKeepsTheSharedFolders(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	site, kaspy, code := shareFixture(t, db)
	move := func(docroot string) {
		t.Helper()
		was := *site
		site.Docroot = docroot
		if err := db.UpdateSiteChanges(ctx, &was, site); err != nil {
			t.Fatal(err)
		}
	}
	former := func(want ...string) {
		t.Helper()
		if sh := mustShare(t, db, kaspy); !slices.Equal(sh.Former, want) {
			t.Errorf("the folders of before: %q, want %q", sh.Former, want)
		}
		if sh := mustShare(t, db, code); len(sh.Former) != 0 {
			t.Errorf("a folder given with PHP remembers %q", sh.Former)
		}
	}
	was := *site
	site.HTTP3 = true
	if err := db.UpdateSiteChanges(ctx, &was, site); err != nil {
		t.Fatal(err)
	}
	former()
	move("")
	former("public/upload/kaspy")
	move("web")
	former("public/upload/kaspy", "upload/kaspy")
	move("public") // back where it was, and away again
	move("web")
	former("public/upload/kaspy", "upload/kaspy", "web/upload/kaspy")

	// A change that does not go in leaves no trace.
	move("site")
	held := *site
	held.IP, held.Docroot = "203.0.113.20", "elsewhere"
	stale := *site
	stale.DefaultTLS = !site.DefaultTLS
	if err := db.UpdateSiteChanges(ctx, &stale, &held); !errors.Is(err, ErrChanged) {
		t.Fatalf("a change of the address over another default_tls: %v", err)
	}
	former("public/upload/kaspy", "upload/kaspy", "web/upload/kaspy")

	// What another version knew is added once.
	for range 2 {
		if err := db.AddShareFormer(ctx, kaspy.ID, "old/kaspy"); err != nil {
			t.Fatal(err)
		}
	}
	former("public/upload/kaspy", "upload/kaspy", "web/upload/kaspy", "old/kaspy")

	// The newest are kept.
	for i := range formerFolders {
		move(fmt.Sprintf("d%d", i))
	}
	got := mustShare(t, db, kaspy).Former
	if len(got) != formerFolders || got[len(got)-1] != fmt.Sprintf("d%d/upload/kaspy", formerFolders-2) || slices.Contains(got, "public/upload/kaspy") {
		t.Errorf("%d folders: %q", len(got), got)
	}
}

// Only the folders that wait for their site fail with it.
func TestFailWaitingShares(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	site, kaspy, code := shareFixture(t, db)
	if sh := mustShare(t, db, kaspy); sh.Status != ShareWaiting {
		t.Fatalf("%+v", sh)
	}
	if err := db.SetShareStatus(ctx, code.ID, ShareActive, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.FailWaitingShares(ctx, site.ID+1, "another site"); err != nil {
		t.Fatal(err)
	}
	if sh := mustShare(t, db, kaspy); sh.Status != ShareWaiting {
		t.Errorf("failed with another site: %+v", sh)
	}
	if err := db.FailWaitingShares(ctx, site.ID, "nginx -t"); err != nil {
		t.Fatal(err)
	}
	if sh := mustShare(t, db, kaspy); sh.Status != ShareFailed || sh.LastError != "nginx -t" {
		t.Errorf("%+v", sh)
	}
	if sh := mustShare(t, db, code); sh.Status != ShareActive || sh.LastError != "" {
		t.Errorf("a mounted folder failed too: %+v", sh)
	}
}
