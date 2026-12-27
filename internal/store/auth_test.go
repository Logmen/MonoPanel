package store

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
)

// The action filter is a literal prefix: "%" and "_" are those characters,
// not LIKE wildcards that matched every entry, and case counts.
func TestAuditActionPrefixIsLiteral(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	for _, a := range []string{"auth.login", "user.create", "token.revoke"} {
		db.Audit(ctx, AuditEntry{Actor: "root", Action: a})
	}
	for prefix, want := range map[string]int{"": 3, "auth.": 1, "user.": 1, "token.revoke": 1, "%": 0, "_": 0, "a_th.": 0, "%.": 0, "AUTH.": 0, "auth.login.x": 0} {
		got, err := db.ListAudit(ctx, AuditFilter{Action: prefix})
		if err != nil || len(got) != want {
			t.Errorf("action %q: %d entries (%v), want %d", prefix, len(got), err, want)
		}
	}
}

// A one-time code's time step is spent once: the same step, or an earlier
// one, is refused afterwards; a new secret starts afresh, and switching the
// same secret on keeps what was spent.
func TestTOTPStepClaimedOnce(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	u := &User{Login: "alex", Role: RoleAdmin}
	if err := db.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := db.SetTOTP(ctx, u.ID, "enc-1", false); err != nil {
		t.Fatal(err)
	}
	claim := func(step int64) bool {
		t.Helper()
		ok, err := db.ClaimTOTPStep(ctx, u.ID, step)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !claim(100) || claim(100) || claim(99) {
		t.Fatal("step 100 claimed twice, or an earlier one after it")
	}
	// Confirming 2FA switches the same secret on: the spent step stays spent.
	if err := db.SetTOTP(ctx, u.ID, "enc-1", true); err != nil {
		t.Fatal(err)
	}
	if claim(100) || !claim(101) {
		t.Fatal("enable forgot the spent step")
	}
	// A new secret (setup again, disable, reset) starts afresh.
	if err := db.SetTOTP(ctx, u.ID, "enc-2", false); err != nil {
		t.Fatal(err)
	}
	if !claim(50) {
		t.Fatal("a new secret kept the old secret's steps")
	}
}

// Token ids are never given again, and a revoke returns what was revoked.
func TestAPITokenIDsNotReused(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	u := &User{Login: "alex", Role: RoleAdmin}
	if err := db.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	a := &APIToken{UserID: u.ID, Name: "a", Hash: "ha"}
	b := &APIToken{UserID: u.ID, Name: "b", Hash: "hb"}
	for _, tok := range []*APIToken{a, b} {
		if err := db.CreateAPIToken(ctx, tok); err != nil {
			t.Fatal(err)
		}
	}
	gone, err := db.DeleteAPIToken(ctx, b.ID, u.ID)
	if err != nil || gone.Name != "b" || gone.UserID != u.ID || gone.ID != b.ID {
		t.Fatalf("revoked %+v, %v", gone, err)
	}
	if _, err := db.DeleteAPIToken(ctx, b.ID, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoking it again: %v", err)
	}
	if _, err := db.DeleteAPIToken(ctx, a.ID, u.ID+1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another account's token: %v", err)
	}
	c := &APIToken{UserID: u.ID, Name: "c", Hash: "hc"}
	if err := db.CreateAPIToken(ctx, c); err != nil {
		t.Fatal(err)
	}
	if c.ID <= b.ID {
		t.Fatalf("token id %d given again (revoked %d)", c.ID, b.ID)
	}
}

// A database of 0.9.13 — api_tokens without AUTOINCREMENT, users without
// totp_last_step — upgrades with its tokens as they were: same ids, the
// hashes still sign in, and the id of a token revoked after the upgrade is
// not given again.
func TestMigrationTokenIDsOnUpgrade(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "panel.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	// Back to the schema before 0025.
	for _, stmt := range append(append([]string{`DELETE FROM schema_migrations WHERE version >= 25`}, slices.Concat(before0029, before0032, before0033, before0035)...), []string{
		`DROP TABLE api_tokens`,
		`CREATE TABLE api_tokens (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL DEFAULT '[]', last_used_at TEXT, expires_at TEXT, created_at TEXT NOT NULL)`,
		`ALTER TABLE users DROP COLUMN totp_last_step`,
		`INSERT INTO users(id, login, role, created_at, updated_at, totp_secret_enc, totp_enabled) VALUES(7, 'alex', 'admin', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'enc', 1)`,
		`INSERT INTO api_tokens(id, user_id, name, hash, scopes, created_at) VALUES(3, 7, 'billing', 'h3', '["billing"]', '2026-01-01T00:00:00Z')`,
		`INSERT INTO api_tokens(id, user_id, name, hash, created_at) VALUES(5, 7, 'ci', 'h5', '2026-01-01T00:00:00Z')`,
	}...) {
		if _, err := db.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	db.Close()
	db, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tok, err := db.GetAPITokenByHash(ctx, "h3")
	if err != nil || tok.ID != 3 || tok.Name != "billing" || tok.Scopes[0] != "billing" {
		t.Fatalf("token after the upgrade: %+v %v", tok, err)
	}
	if _, enabled, err := db.TOTP(ctx, 7); err != nil || !enabled {
		t.Fatalf("2FA after the upgrade: %v %v", enabled, err)
	}
	if ok, err := db.ClaimTOTPStep(ctx, 7, 1); err != nil || !ok {
		t.Fatalf("claim after the upgrade: %v %v", ok, err)
	}
	if _, err := db.DeleteAPIToken(ctx, 5, 0); err != nil {
		t.Fatal(err)
	}
	next := &APIToken{UserID: 7, Name: "new", Hash: "h6"}
	if err := db.CreateAPIToken(ctx, next); err != nil {
		t.Fatal(err)
	}
	if next.ID <= 5 {
		t.Fatalf("id %d given again after the upgrade", next.ID)
	}
}

// The newest token of 0.9.13, revoked before the upgrade (mp token revoke, or
// a console's token, gone as its command ended), left no row, and 0025's
// AUTOINCREMENT counted on from the rows there were: its id was given once
// more. The audit log lists every action that made a token, and the count
// starts above their number (0028); a fresh database starts at 1.
func TestMigrationTokenIDsRevokedBeforeUpgrade(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "panel.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	// Back to the schema before 0025, as 0.9.13 left it: #1 kept, #2 revoked,
	// #3 the console's, #4 the newest, revoked.
	for _, stmt := range append(append([]string{`DELETE FROM schema_migrations WHERE version >= 25`}, slices.Concat(before0029, before0032, before0033, before0035)...), []string{
		`DROP TABLE api_tokens`,
		`CREATE TABLE api_tokens (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL DEFAULT '[]', last_used_at TEXT, expires_at TEXT, created_at TEXT NOT NULL)`,
		`ALTER TABLE users DROP COLUMN totp_last_step`,
		`INSERT INTO users(id, login, role, created_at, updated_at) VALUES(7, 'alex', 'admin', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
		`INSERT INTO api_tokens(id, user_id, name, hash, created_at) VALUES(1, 7, 'billing', 'h1', '2026-01-01T00:00:00Z')`,
		`INSERT INTO audit_log(ts, actor, action, target, details) VALUES('2026-01-01T00:00:00Z', 'alex', 'token.create', 'billing', '{"account":"alex"}')`,
		`INSERT INTO audit_log(ts, actor, action, target, details) VALUES('2026-01-02T00:00:00Z', 'alex', 'token.create', 'ci', '{"account":"alex"}')`,
		`INSERT INTO audit_log(ts, actor, action) VALUES('2026-01-03T00:00:00Z', 'alex', 'token.revoke')`,
		`INSERT INTO audit_log(ts, actor, action, target) VALUES('2026-01-04T00:00:00Z', 'alex', 'console.run', 'site list')`,
		`INSERT INTO audit_log(ts, actor, action, target, details) VALUES('2026-01-05T00:00:00Z', 'alex', 'token.create', 'deploy', 'not json')`,
		`INSERT INTO audit_log(ts, actor, action) VALUES('2026-01-06T00:00:00Z', 'alex', 'token.revoke')`,
	}...) {
		if _, err := db.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	db.Close()
	db, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if tok, err := db.GetAPITokenByHash(ctx, "h1"); err != nil || tok.ID != 1 || tok.Name != "billing" {
		t.Fatalf("token after the upgrade: %+v %v", tok, err)
	}
	next := &APIToken{UserID: 7, Name: "new", Hash: "h5"}
	if err := db.CreateAPIToken(ctx, next); err != nil {
		t.Fatal(err)
	}
	if next.ID <= 4 {
		t.Fatalf("id %d given again after the upgrade: 0.9.13 gave #4 (revoked) before it", next.ID)
	}

	fresh := openTest(t)
	u := &User{Login: "alex", Role: RoleAdmin}
	if err := fresh.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	first := &APIToken{UserID: u.ID, Name: "first", Hash: "hf"}
	if err := fresh.CreateAPIToken(ctx, first); err != nil {
		t.Fatal(err)
	}
	if first.ID != 1 {
		t.Fatalf("the first token of a new install: #%d", first.ID)
	}
}
