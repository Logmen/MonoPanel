package store

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
)

// before0032 takes a database back to the schema before 0032. The upgrade
// tests of the earlier migrations run every later one again, this one too.
var before0032 = []string{
	`ALTER TABLE certificates DROP COLUMN ca`,
	`DROP TABLE acme_authorities`,
}

// An authority is one per name and per subscription, its keys change with
// their account, and it stays while a certificate is ordered from it.
func TestAuthorities(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	a := &Authority{Name: "sectigo", DirectoryURL: "https://ca.example/dir", EABKeyID: "Kid", EABKeyEnc: "enc", AccountURL: "https://ca.example/account/1"}
	if err := db.CreateAuthority(ctx, a); err != nil || a.ID == 0 || a.CreatedAt.Std().IsZero() {
		t.Fatalf("create: %+v %v", a, err)
	}
	for _, dup := range []Authority{
		{Name: "sectigo", DirectoryURL: "https://ca.example/dir", EABKeyID: "other", EABKeyEnc: "enc"},
		{Name: "again", DirectoryURL: "https://ca.example/dir", EABKeyID: "Kid", EABKeyEnc: "enc"},
	} {
		if err := db.CreateAuthority(ctx, &dup); !errors.Is(err, ErrExists) {
			t.Errorf("%s %s: %v, want ErrExists", dup.Name, dup.EABKeyID, err)
		}
	}
	// Key ids tell case apart; another directory is another CA.
	b := &Authority{Name: "second", DirectoryURL: "https://ca.example/dir", EABKeyID: "kid", EABKeyEnc: "enc"}
	c := &Authority{Name: "third", DirectoryURL: "https://other.example/dir", EABKeyID: "Kid", EABKeyEnc: "enc"}
	if err := errors.Join(db.CreateAuthority(ctx, b), db.CreateAuthority(ctx, c)); err != nil {
		t.Fatal(err)
	}
	b.EABKeyID = "Kid"
	if err := db.UpdateAuthorityKeys(ctx, b); !errors.Is(err, ErrExists) {
		t.Errorf("another authority's subscription: %v", err)
	}
	a.EABKeyID, a.EABKeyEnc, a.AccountURL = "New", "enc2", "https://ca.example/account/2"
	if err := db.UpdateAuthorityKeys(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got, err := db.GetAuthority(ctx, "sectigo"); err != nil || got.EABKeyID != "New" || got.EABKeyEnc != "enc2" || got.AccountURL != a.AccountURL || got.DirectoryURL != a.DirectoryURL {
		t.Fatalf("after the change: %+v %v", got, err)
	}
	if list, err := db.ListAuthorities(ctx); err != nil || len(list) != 3 || list[0].Name != "second" {
		t.Fatalf("list: %v %v", list, err)
	}
	cert := &Certificate{Name: "example.kz", CA: "sectigo", DirectoryURL: a.DirectoryURL}
	if err := db.UpsertCertificate(ctx, cert); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetCertificateByName(ctx, "example.kz"); got.CA != "sectigo" {
		t.Fatalf("the certificate's CA: %q", got.CA)
	}
	if err := db.DeleteAuthority(ctx, "sectigo"); !errors.Is(err, ErrInUse) {
		t.Errorf("removed under a certificate: %v", err)
	}
	cert.CA, cert.DirectoryURL = "", "https://acme.example/dir"
	if err := db.UpsertCertificate(ctx, cert); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteAuthority(ctx, "sectigo"); err != nil {
		t.Errorf("remove: %v", err)
	}
	if err := db.DeleteAuthority(ctx, "sectigo"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed twice: %v", err)
	}
}

// A database of 0.9.17 upgrades with its certificates as they were, and a
// panel of that version, back on the upgraded one, writes its records still:
// it names its columns, and the new one has a default.
func TestMigrationAuthorities(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "panel.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	const old = `INSERT INTO certificates(user_id, name, names, kind, directory_url, key_type, email, issuer, serial, not_before, not_after, auto_renew, status, last_error, last_attempt, cert_path, key_path, chain_path, dns_provider, created_at, updated_at)
		VALUES(NULL,?,'["old.example.com"]','acme','https://acme.example/dir','ec384','ops@example.com','R12','0A',NULL,NULL,1,'valid','',NULL,'/c','/k','/ch','cf','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`
	for _, stmt := range slices.Concat([]string{`DELETE FROM schema_migrations WHERE version >= 32`}, before0032, before0033, before0035) {
		if _, err := db.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if _, err := db.SQL().ExecContext(ctx, old, "old.example.com"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if db, err = Open(ctx, path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.SQL().ExecContext(ctx, old, "later.example.com"); err != nil {
		t.Fatalf("the insert of an older panel: %v", err)
	}
	for _, name := range []string{"old.example.com", "later.example.com"} {
		c, err := db.GetCertificateByName(ctx, name)
		if err != nil || c.CA != "" || c.DNSProvider != "cf" || c.DirectoryURL != "https://acme.example/dir" || !c.AutoRenew {
			t.Errorf("%s: %+v %v", name, c, err)
		}
	}
}
