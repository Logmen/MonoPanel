package store

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"monopanel/internal/auth"
)

// before0031 takes api_tokens back to the schema before 0031. The upgrade
// tests of the earlier migrations run every later one again, this one too.
var before0031 = []string{
	`ALTER TABLE api_tokens DROP COLUMN parent_id`,
	`ALTER TABLE api_tokens DROP COLUMN session_id`,
	`ALTER TABLE api_tokens DROP COLUMN console`,
}

// tokenNames are the names of every token there is.
func tokenNames(t *testing.T, db *DB) []string {
	t.Helper()
	rows, err := db.SQL().QueryContext(context.Background(), `SELECT name FROM api_tokens ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// The token of a console command goes with the session or the API token it
// was started with, whichever way that one ends, and none is made for one
// that is gone already. Other tokens stay.
func TestConsoleTokenGoesWithItsCaller(t *testing.T) {
	ctx := context.Background()
	for name, end := range map[string]func(db *DB, u *User, script *APIToken) error{
		"sign-out":              func(db *DB, _ *User, _ *APIToken) error { return db.DeleteSession(ctx, "s1") },
		"every session ends":    func(db *DB, u *User, _ *APIToken) error { _, err := db.DeleteUserSessions(ctx, u.ID, ""); return err },
		"other sessions end":    func(db *DB, u *User, _ *APIToken) error { _, err := db.DeleteUserSessions(ctx, u.ID, "s2"); return err },
		"the API token revoked": func(db *DB, _ *User, k *APIToken) error { _, err := db.DeleteAPIToken(ctx, k.ID, 0); return err },
	} {
		t.Run(name, func(t *testing.T) {
			db := openTest(t)
			u := &User{Login: "admin", Role: RoleAdmin, PasswordHash: "h"}
			if err := db.CreateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"s1", "s2"} {
				if err := db.CreateSession(ctx, &Session{ID: id, UserID: u.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
					t.Fatal(err)
				}
			}
			script := &APIToken{UserID: u.ID, Name: "script", Hash: "h-script"}
			tokens := []*APIToken{script, {UserID: u.ID, Name: "of s1", Hash: "h1", Console: true, SessionID: "s1"}, {UserID: u.ID, Name: "of s2", Hash: "h2", Console: true, SessionID: "s2"}}
			for _, tok := range tokens {
				if err := db.CreateAPIToken(ctx, tok); err != nil {
					t.Fatal(err)
				}
			}
			child := &APIToken{UserID: u.ID, Name: "of script", Hash: "h3", Console: true, ParentID: script.ID}
			if err := db.CreateAPIToken(ctx, child); err != nil {
				t.Fatal(err)
			}
			if got, err := db.GetAPIToken(ctx, tokens[1].ID); err != nil || !got.Console || got.SessionID != "s1" || got.ParentID != 0 {
				t.Fatalf("stored: %+v %v", got, err)
			}
			if err := end(db, u, script); err != nil {
				t.Fatal(err)
			}
			want := map[string][]string{
				"sign-out":              {"of s2", "of script", "script"},
				"every session ends":    {"of script", "script"},
				"other sessions end":    {"of s2", "of script", "script"},
				"the API token revoked": {"of s1", "of s2"},
			}[name]
			if got := tokenNames(t, db); !slices.Equal(got, want) {
				t.Fatalf("tokens left: %v, want %v", got, want)
			}
			late := &APIToken{UserID: u.ID, Name: "late", Hash: "h4", Console: true, SessionID: "s1"}
			if name == "the API token revoked" {
				late.SessionID, late.ParentID = "", script.ID
			}
			if err := db.CreateAPIToken(ctx, late); !errors.Is(err, ErrNotFound) {
				t.Fatalf("a console token for a caller that is gone: %v", err)
			}
		})
	}
}

// A database of 0.9.16 upgrades with its sessions and tokens as they were;
// only what a console command left behind when its process was killed goes.
func TestMigrationConsoleTokens(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "panel.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range slices.Concat([]string{`DELETE FROM schema_migrations WHERE version >= 31`}, before0031, before0032, before0033, before0035, []string{
		`INSERT INTO users(id, login, role, created_at, updated_at) VALUES(7, 'admin', 'admin', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
		`INSERT INTO sessions(id, user_id, expires_at, created_at) VALUES('s1', 7, '2099-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
		`INSERT INTO api_tokens(id, user_id, name, hash, scopes, created_at) VALUES(3, 7, 'billing', 'h3', '["billing"]', '2026-01-01T00:00:00Z')`,
		`INSERT INTO api_tokens(id, user_id, name, hash, created_at, expires_at) VALUES(4, 7, 'console 10:11:12', 'h4', '2026-12-20T10:11:12.123456789Z', '2026-12-20T10:41:12.123456789Z')`,
		// Made by a person under such a name: a day at least, or no term.
		`INSERT INTO api_tokens(id, user_id, name, hash, created_at, expires_at) VALUES(5, 7, 'console 10:11:13', 'h5', '2026-12-20T10:11:13Z', '2026-12-21T10:11:13Z')`,
		`INSERT INTO api_tokens(id, user_id, name, hash, created_at) VALUES(6, 7, 'console 10:11:14', 'h6', '2026-12-20T10:11:14Z')`,
		`INSERT INTO users(id, login, role, created_at, updated_at) VALUES(9, 'alex', 'user', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
		// Of accounts an older panel removed, one of them beside alex's.
		`INSERT INTO api_tokens(id, user_id, name, hash, scopes, created_at) VALUES(10, 7, 'migration gone', 'h10', '["migrate:user:gone"]', '2026-12-20T10:11:14Z')`,
		`INSERT INTO api_tokens(id, user_id, name, hash, scopes, created_at) VALUES(11, 7, 'migration ale', 'h11', '["billing","migrate:user:ale"]', '2026-12-20T10:11:14Z')`,
		`INSERT INTO api_tokens(id, user_id, name, hash, scopes, created_at) VALUES(12, 7, 'migration both', 'h12', '["migrate:user:gone","migrate:user:alex"]', '2026-12-20T10:11:14Z')`,
		`INSERT INTO api_tokens(id, user_id, name, hash, scopes, created_at) VALUES(13, 7, 'odd', 'h13', 'not json', '2026-12-20T10:11:14Z')`,
		`INSERT INTO api_tokens(id, user_id, name, hash, scopes, created_at, expires_at) VALUES(8, 7, 'migration alex', 'h8', '["migrate:user:alex"]', '2098-12-20T10:11:13Z', '2098-12-20T11:11:13Z')`,
	}) {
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
	if got, want := tokenNames(t, db), []string{"billing", "console 10:11:13", "console 10:11:14", "migration alex", "migration both", "odd"}; !slices.Equal(got, want) {
		t.Fatalf("tokens after the upgrade: %v, want %v", got, want)
	}
	if tok, err := db.GetAPITokenByHash(ctx, "h3"); err != nil || tok.ID != 3 || tok.Console || tok.SessionID != "" || tok.ParentID != 0 || !slices.Equal(tok.Scopes, []string{"billing"}) {
		t.Fatalf("token after the upgrade: %+v %v", tok, err)
	}
	// Its id is hashed since 0033.
	sess, err := db.GetSession(ctx, auth.HashToken("s1"))
	if err != nil {
		t.Fatalf("session after the upgrade: %v", err)
	}
	next := &APIToken{UserID: 7, Name: "console", Hash: "h9", Console: true, SessionID: sess.ID}
	if err := db.CreateAPIToken(ctx, next); err != nil || next.ID <= 13 {
		t.Fatalf("a console token after the upgrade: #%d %v", next.ID, err)
	}
}

// An account's removal takes the administrators' tokens that hand it over
// along: by the whole scope in the list, never by a part of one, and with
// the account's row or not at all.
func TestDeleteUserRevokesItsGrants(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	admin, bob, bobby := &User{Login: "admin", Role: RoleAdmin}, &User{Login: "bob"}, &User{Login: "bobby"}
	for _, u := range []*User{admin, bob, bobby} {
		if err := db.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	for name, scopes := range map[string][]string{
		"a bob":      {"migrate:user:bob"},
		"b bob+":     {"billing", "migrate:user:bob"},
		"c bobby":    {"migrate:user:bobby"},
		"d label":    {"about migrate:user:bob"},
		"e none":     nil,
		"f unparsed": nil,
	} {
		if err := db.CreateAPIToken(ctx, &APIToken{UserID: admin.ID, Name: name, Hash: name, Scopes: scopes}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE api_tokens SET scopes='migrate:user:bob' WHERE name='f unparsed'`); err != nil {
		t.Fatal(err)
	}
	// The row that does not go keeps its grants.
	if _, err := db.SQL().ExecContext(ctx, `CREATE TRIGGER keep BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT, 'kept'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DeleteUser(ctx, bob.ID); err == nil {
		t.Fatal("the removal went through")
	}
	if got := tokenNames(t, db); len(got) != 6 {
		t.Fatalf("tokens after a removal that failed: %v", got)
	}
	if _, err := db.SQL().ExecContext(ctx, `DROP TRIGGER keep`); err != nil {
		t.Fatal(err)
	}
	revoked, err := db.DeleteUser(ctx, bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tok := range revoked {
		names = append(names, tok.Name)
	}
	slices.Sort(names)
	if want := []string{"a bob", "b bob+"}; !slices.Equal(names, want) {
		t.Errorf("revoked: %v, want %v", names, want)
	}
	if got, want := tokenNames(t, db), []string{"c bobby", "d label", "e none", "f unparsed"}; !slices.Equal(got, want) {
		t.Errorf("tokens left: %v, want %v", got, want)
	}
	if _, err := db.DeleteUser(ctx, bob.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a second removal: %v", err)
	}
}

// A sign-in's session goes in only while what the sign-in verified holds.
func TestSignInSessionWantsWhatWasVerified(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex", PasswordHash: "old"}
	if err := db.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	n := 0
	try := func(what string, v SignIn, want error) {
		t.Helper()
		n++
		id := string(rune('a' + n))
		if err := db.CreateSignInSession(ctx, &Session{ID: id, UserID: u.ID, ExpiresAt: time.Now().Add(time.Hour)}, v); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
		if _, err := db.GetSession(ctx, id); (err == nil) != (want == nil) {
			t.Errorf("%s: session: %v", what, err)
		}
	}
	try("as it is", SignIn{PasswordHash: "old"}, nil)
	try("another password", SignIn{PasswordHash: "new"}, ErrNotFound)
	try("no password", SignIn{}, ErrNotFound)
	if err := db.SetTOTP(ctx, u.ID, "enc", false); err != nil {
		t.Fatal(err)
	}
	try("a secret not confirmed yet", SignIn{PasswordHash: "old"}, nil)
	if err := db.SetTOTP(ctx, u.ID, "enc", true); err != nil {
		t.Fatal(err)
	}
	try("2FA switched on", SignIn{PasswordHash: "old"}, ErrNotFound)
	try("the code of another secret", SignIn{PasswordHash: "old", TOTPSecretEnc: "enc0"}, ErrNotFound)
	try("with the code", SignIn{PasswordHash: "old", TOTPSecretEnc: "enc"}, nil)
	if err := db.SetUserStatus(ctx, u.ID, UserSuspended); err != nil {
		t.Fatal(err)
	}
	try("suspended", SignIn{PasswordHash: "old", TOTPSecretEnc: "enc"}, ErrNotFound)
}
