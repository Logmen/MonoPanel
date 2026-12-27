package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"monopanel/internal/auth"
)

// before0033 takes a database back to the schema before 0033. The upgrade
// tests of the earlier migrations run every later one again, this one too.
var before0033 = []string{
	`DROP TABLE signin_networks`,
	`ALTER TABLE users DROP COLUMN totp_misses`,
	`ALTER TABLE users DROP COLUMN totp_closed_until`,
	`ALTER TABLE users DROP COLUMN totp_known_misses`,
	`ALTER TABLE users DROP COLUMN totp_known_closed_until`,
	`ALTER TABLE sessions DROP COLUMN old_cookie`,
}

// The code step of an account closes after a few wrong codes, for longer
// after each further one, up to some hours; a right code, a new password and
// a new secret open it.
func TestTOTPStepCloses(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex", PasswordHash: "x"}
	if err := db.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1_800_000_000, 0)
	known := false
	try := func(want time.Duration) {
		t.Helper()
		if got, _, err := db.TryTOTP(ctx, u.ID, known, at); err != nil || got != want {
			t.Fatalf("closed for %v (%v), want %v", got, err, want)
		}
	}
	for range 5 {
		try(0)
	}
	for _, pause := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute,
		64 * time.Minute, 128 * time.Minute, 256 * time.Minute, 6 * time.Hour, 6 * time.Hour} {
		try(pause)
		at = at.Add(pause - time.Second)
		try(time.Second)
		at = at.Add(time.Second)
		try(0)
	}
	try(6 * time.Hour)
	for name, open := range map[string]func() error{
		"a right code":     func() error { return db.PassTOTP(ctx, u.ID, false) },
		"a new password":   func() error { h := "y"; return db.UpdateUserChanges(ctx, u.ID, UserChanges{PasswordHash: &h}) },
		"mp setup":         func() error { return db.SetUserPassword(ctx, u.ID, "z") },
		"2FA reset":        func() error { return db.SetTOTP(ctx, u.ID, "", false) },
		"2FA on once more": func() error { return db.SetTOTP(ctx, u.ID, "enc", true) },
	} {
		if err := open(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for range 5 {
			try(0)
		}
		try(time.Minute)
	}
	// Anything else about the account leaves it closed.
	mail := "alex@example.com"
	if err := db.UpdateUserChanges(ctx, u.ID, UserChanges{Email: &mail}); err != nil {
		t.Fatal(err)
	}
	try(time.Minute)
	if _, _, err := db.TryTOTP(ctx, u.ID+1, false, at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a try for no account: %v", err)
	}

	// Places the account is known from have a count of their own, which wrong
	// codes from elsewhere do not close and a right one there opens alone.
	known = true
	for range 5 {
		try(0)
	}
	try(time.Minute)
	if err := db.PassTOTP(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	try(0)
	known = false
	try(time.Minute)
	for name, open := range map[string]func() error{
		"a right code from a new place": func() error { return db.PassTOTP(ctx, u.ID, false) },
		"a new password":                func() error { h := "y"; return db.UpdateUserChanges(ctx, u.ID, UserChanges{PasswordHash: &h}) },
		"mp setup":                      func() error { return db.SetUserPassword(ctx, u.ID, "z") },
		"2FA reset":                     func() error { return db.SetTOTP(ctx, u.ID, "", false) },
	} {
		if err := open(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, known = range []bool{true, false} {
			for range 5 {
				try(0)
			}
			try(time.Minute)
		}
	}
}

// Tries at the same moment are counted one by one before any code is looked
// at: no more of them pass than one after another would.
func TestTOTPTriesAtOnce(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	if err := db.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	var passed atomic.Int32
	var wg sync.WaitGroup
	at := time.Now()
	for range 40 {
		wg.Go(func() {
			if wait, _, err := db.TryTOTP(ctx, u.ID, false, at); err != nil {
				t.Error(err)
			} else if wait == 0 {
				passed.Add(1)
			}
		})
	}
	wg.Wait()
	if n := passed.Load(); n != totpFreeMisses {
		t.Fatalf("%d codes looked at, want %d", n, totpFreeMisses)
	}
}

// The networks an account signed in from are its own, the latest are kept,
// and they go with it.
func TestSignInNetworks(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	alex, bob := &User{Login: "alex"}, &User{Login: "bob"}
	for _, u := range []*User{alex, bob} {
		if err := db.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	since := time.Now().Add(-time.Hour)
	known := func(u *User, network string, want bool) {
		t.Helper()
		if got, err := db.SignedInFrom(ctx, u.ID, network, since); err != nil || got != want {
			t.Fatalf("%s from %s: %v %v, want %v", u.Login, network, got, err, want)
		}
	}
	if err := db.RememberSignIn(ctx, alex.ID, "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	if err := db.RememberSignIn(ctx, alex.ID, ""); err != nil {
		t.Fatal(err)
	}
	known(alex, "203.0.113.9", true)
	known(alex, "203.0.113.10", false)
	known(alex, "", false)
	known(bob, "203.0.113.9", false)
	if got, err := db.SignedInFrom(ctx, alex.ID, "203.0.113.9", time.Now().Add(time.Hour)); err != nil || got {
		t.Fatalf("a sign-in before the time asked for: %v %v", got, err)
	}
	for i := range signInNetworksKept {
		if err := db.RememberSignIn(ctx, alex.ID, fmt.Sprintf("198.51.100.%d", i)); err != nil {
			t.Fatal(err)
		}
		if i == signInNetworksKept/2 {
			// Used again: not the oldest any more.
			if err := db.RememberSignIn(ctx, alex.ID, "198.51.100.0"); err != nil {
				t.Fatal(err)
			}
		}
	}
	known(alex, "203.0.113.9", false)
	known(alex, "198.51.100.0", true)
	known(alex, "198.51.100.1", true)
	if _, err := db.DeleteUser(ctx, alex.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM signin_networks`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d networks of a removed account left: %v", n, err)
	}
	// A sign-in that ends after the removal leaves nothing.
	if err := db.RememberSignIn(ctx, alex.ID, "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	known(alex, "203.0.113.9", false)
}

// actors lists who the audit entries and the jobs go by, oldest first, each
// with what it did.
func actors(t *testing.T, db *DB) []string {
	t.Helper()
	rows, err := db.SQL().QueryContext(context.Background(), `SELECT who || ' ' || what FROM (
		SELECT 0 AS kind, id, actor AS who, action AS what FROM audit_log UNION ALL SELECT 1, id, requested_by, type FROM jobs) ORDER BY kind, id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// The jobs and the audit entries of a removed account are not the next
// account's of the same login; an administrator still finds them by it.
func TestTracesOfARemovedAccount(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	other := &User{Login: "bobby"}
	if err := db.CreateUser(ctx, other); err != nil {
		t.Fatal(err)
	}
	write := func(login, what string) {
		t.Helper()
		if err := db.Audit(ctx, AuditEntry{Actor: login, Action: what}); err != nil {
			t.Fatal(err)
		}
		if err := db.EnqueueJob(ctx, &Job{Type: what, RequestedBy: login}); err != nil {
			t.Fatal(err)
		}
	}
	write("bob", "before") // typed at the sign-in form before there was a bob
	write("bobby", "neighbour")
	bob := &User{Login: "bob"}
	if err := db.CreateUser(ctx, bob); err != nil {
		t.Fatal(err)
	}
	write("bob", "own")
	if err := db.CreateUser(ctx, &User{Login: "bob"}); !errors.Is(err, ErrExists) {
		t.Fatalf("a login taken: %v", err)
	}
	if _, err := db.DeleteUser(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	write("bob", "late") // a request that was under way
	next := &User{Login: "bob"}
	if err := db.CreateUser(ctx, next); err != nil {
		t.Fatal(err)
	}
	write("bob", "new")
	first := FormerLogin("bob", bob.ID)
	want := []string{"bob#0 before", "bobby neighbour", first + " own", "bob#0 late", "bob new"}
	if got := actors(t, db); !slices.Equal(got, slices.Concat(want, want)) {
		t.Fatalf("entries go by %q, want twice %q", got, want)
	}
	jobs, err := db.ListJobsFiltered(ctx, JobFilter{RequestedBy: "bob"})
	if err != nil || len(jobs) != 1 || jobs[0].Type != "new" {
		t.Fatalf("jobs of the new account: %+v %v", jobs, err)
	}
	for _, c := range []struct {
		f    AuditFilter
		want []string
	}{
		{AuditFilter{Actor: "bob"}, []string{"new"}},
		{AuditFilter{Actor: "bob", Former: true}, []string{"new", "late", "own", "before"}},
		{AuditFilter{Actor: first}, []string{"own"}},
		{AuditFilter{Actor: "bobby", Former: true}, []string{"neighbour"}},
		{AuditFilter{Actor: "bo", Former: true}, nil},
		{AuditFilter{Former: true}, []string{"new", "late", "own", "neighbour", "before"}},
	} {
		list, err := db.ListAudit(ctx, c.f)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range list {
			got = append(got, e.Action)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("audit of %+v: %q, want %q", c.f, got, c.want)
		}
	}
}

// A database of 0.9.17 upgrades: the browsers stay signed in, their sessions
// stored hashed; a two-factor sign-in that is on stays on, a secret nobody
// confirmed goes; what accounts removed before left behind leaves the sight
// of the accounts that have their logins now; and the networks accounts
// signed in from are known.
func TestMigrationSignIns(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "panel.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range slices.Concat([]string{`DELETE FROM schema_migrations WHERE version >= 33`}, before0033, before0035, []string{
		`INSERT INTO users(id, login, role, created_at, updated_at, totp_secret_enc, totp_enabled) VALUES(1, 'admin', 'admin', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'on', 1)`,
		// bob was #2 and #3 before this one, the first of them removed twice over;
		// the removal of admin failed, and that account is still there.
		`INSERT INTO users(id, login, role, created_at, updated_at, totp_secret_enc) VALUES(3, 'bob', 'user', '2026-03-01T00:00:00.5Z', '2026-03-01T00:00:00.5Z', 'pending')`,
		`INSERT INTO sessions(id, user_id, expires_at, created_at) VALUES('cookie-of-admin', 1, '2099-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
		`INSERT INTO sessions(id, user_id, expires_at, created_at) VALUES('cookie-of-bob', 3, '2099-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
		`INSERT INTO api_tokens(id, user_id, name, hash, created_at) VALUES(3, 1, 'billing', 'h3', '2026-01-01T00:00:00Z')`,
		`INSERT INTO api_tokens(id, user_id, name, hash, created_at, console, session_id) VALUES(4, 1, 'console 10:11:12', 'h4', '2026-01-01T00:00:00Z', 1, 'cookie-of-admin')`,
		`INSERT INTO jobs(type, payload, status, requested_by, created_at, finished_at) VALUES
			('user.provision', '{"user_id":2,"login":"bob"}', 'done', 'admin', '2026-01-02T00:00:00Z', '2026-01-02T00:00:01Z'),
			('site.apply', '{}', 'done', 'bob', '2026-01-03T00:00:00Z', '2026-01-03T00:00:01Z'),
			('user.delete', '{"user_id":2,"login":"bob"}', 'failed', 'admin', '2026-01-04T00:00:00Z', '2026-01-04T00:00:01Z'),
			('site.apply', '{}', 'done', 'bob', '2026-01-05T00:00:00Z', '2026-01-05T00:00:01Z'),
			('user.delete', '{"user_id":2,"login":"bob"}', 'done', 'admin', '2026-01-06T00:00:00Z', '2026-01-06T00:00:01Z'),
			('site.apply', '{}', 'done', 'bob', '2026-02-01T00:00:00Z', '2026-02-01T00:00:01Z'),
			('user.delete', '{"user_id":3,"login":"bob","purge":true}', 'done', 'admin', '2026-02-02T00:00:00Z', '2026-02-02T00:00:01.25Z'),
			('site.apply', '{}', 'done', 'bob', '2026-03-02T00:00:00Z', '2026-03-02T00:00:01Z'),
			('site.apply', '{}', 'done', 'gone', '2026-03-02T00:00:00Z', '2026-03-02T00:00:01Z'),
			('user.delete', '{"user_id":4,"login":"gone"}', 'running', 'admin', '2026-03-03T00:00:00Z', NULL),
			('user.delete', '{"user_id":1,"login":"admin"}', 'failed', 'root', '2026-03-03T00:00:00Z', '2026-03-03T00:00:01Z'),
			('user.delete', 'not json', 'done', 'admin', '2026-03-03T00:00:00Z', '2026-03-03T00:00:01Z'),
			('stack.install', '{}', 'done', 'root', '2025-12-01T00:00:00Z', '2025-12-01T00:00:01Z'),
			('backup.run', '{}', 'done', 'scheduler', '2025-12-01T00:00:00Z', '2025-12-01T00:00:01Z')`,
		`INSERT INTO audit_log(ts, actor, action, ip, result) VALUES
			('2025-12-31T00:00:00Z', 'admin', 'auth.login', '192.0.2.66', 'denied'),
			('2026-01-03T00:00:00Z', 'bob', 'auth.login', '192.0.2.2', 'ok'),
			('2026-02-01T00:00:00Z', 'bob', 'auth.login', '192.0.2.3', 'ok'),
			('2026-02-20T00:00:00Z', 'bob', 'auth.login', '192.0.2.99', 'denied'),
			('2026-03-01T00:00:00.5Z', 'bob', 'auth.login', '192.0.2.4', 'ok'),
			('2026-03-02T00:00:00Z', 'bob', 'auth.login', '192.0.2.4', 'ok'),
			('2026-03-02T00:00:00Z', 'gone', 'auth.login', '192.0.2.5', 'ok'),
			('2026-03-02T00:00:00Z', 'nobody ever', 'auth.login', '192.0.2.67', 'denied'),
			('2026-03-02T00:00:00Z', 'root', 'user.create', 'local', 'ok'),
			('2026-03-03T00:00:00Z', 'admin', 'auth.login', '2001:db8:1:2::7', 'ok'),
			('2026-03-03T00:00:00Z', 'admin', 'auth.login', '192.0.2.77', 'denied'),
			('2026-03-04T00:00:00Z', 'admin', 'auth.login', 'local', 'ok')`,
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

	for cookie, user := range map[string]int64{"cookie-of-admin": 1, "cookie-of-bob": 3} {
		if _, err := db.GetSession(ctx, cookie); !errors.Is(err, ErrNotFound) {
			t.Fatalf("the cookie's own value is still in the database: %v", err)
		}
		if s, err := db.GetSession(ctx, auth.HashToken(cookie)); err != nil || s.UserID != user || !s.OldCookie {
			t.Fatalf("session after the upgrade: %+v %v", s, err)
		}
	}
	if err := db.CreateSession(ctx, &Session{ID: auth.HashToken("new"), UserID: 1, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if s, err := db.GetSession(ctx, auth.HashToken("new")); err != nil || s.OldCookie {
		t.Fatalf("a session that began after the upgrade: %+v %v", s, err)
	}
	if got := tokenNames(t, db); !slices.Equal(got, []string{"billing"}) {
		t.Fatalf("tokens after the upgrade: %v", got)
	}
	if secret, on, err := db.TOTP(ctx, 1); err != nil || !on || secret != "on" {
		t.Fatalf("2FA of admin: %q %v %v", secret, on, err)
	}
	if secret, on, err := db.TOTP(ctx, 3); err != nil || on || secret != "" {
		t.Fatalf("a secret nobody confirmed: %q %v %v", secret, on, err)
	}
	want := []string{
		"admin#0 auth.login", "bob#2 auth.login", "bob#3 auth.login", "bob#0 auth.login", "bob auth.login", "bob auth.login", "gone#4 auth.login",
		"nobody ever auth.login", "root user.create", "admin auth.login", "admin auth.login", "admin auth.login",
		"admin user.provision", "bob#2 site.apply", "admin user.delete", "bob#2 site.apply", "admin user.delete", "bob#3 site.apply", "admin user.delete",
		"bob site.apply", "gone#4 site.apply", "admin user.delete", "root user.delete", "admin user.delete", "root stack.install", "scheduler backup.run",
	}
	if got := actors(t, db); !slices.Equal(got, want) {
		t.Fatalf("entries go by\n%q, want\n%q", got, want)
	}
	var networks []string
	rows, err := db.SQL().QueryContext(ctx, `SELECT user_id || ' ' || network || ' ' || last_at FROM signin_networks ORDER BY user_id, network`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		networks = append(networks, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"1 2001:db8:1:2::/64 2026-03-03T00:00:00Z", "3 192.0.2.4 2026-03-02T00:00:00Z"}; !slices.Equal(networks, want) {
		t.Fatalf("networks after the upgrade: %q, want %q", networks, want)
	}
}
