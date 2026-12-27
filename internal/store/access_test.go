package store

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
)

func TestServiceAccess(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ids := map[string]int64{}
	for _, login := range []string{"bob", "alex"} {
		u := &User{Login: login}
		if err := db.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		ids[login] = u.ID
	}
	list := func(service string, want ...string) {
		t.Helper()
		got, err := db.ListServiceAccess(ctx, service)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v %v, want %v", service, got, err, want)
		}
	}
	list("memcached")
	for range 2 { // again changes nothing
		if err := db.ChangeServiceAccess(ctx, "memcached", []int64{ids["bob"], ids["alex"]}, nil); err != nil {
			t.Fatal(err)
		}
	}
	list("memcached", "alex", "bob")
	list("sphinx")
	if err := db.ChangeServiceAccess(ctx, "memcached", nil, []int64{ids["alex"], 999}); err != nil {
		t.Fatal(err)
	}
	list("memcached", "bob")
	// An account that does not exist is not put on a list, and nothing else
	// of the change happens.
	if err := db.ChangeServiceAccess(ctx, "memcached", []int64{ids["alex"], 999}, nil); err == nil {
		t.Error("an account that does not exist is on the list")
	}
	list("memcached", "bob")
	// The id of an account that is gone may go to a later one, which must
	// not find itself on the list.
	if _, err := db.DeleteUser(ctx, ids["bob"]); err != nil {
		t.Fatal(err)
	}
	later := &User{Login: "carol"}
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO users(id, login, created_at, updated_at) VALUES(?, ?, '2026-12-27T00:00:00Z', '2026-12-27T00:00:00Z')`, ids["bob"], later.Login); err != nil {
		t.Fatal(err)
	}
	list("memcached")
}

// A database of 0.9.17 upgrades with its accounts as they are and nobody on
// a list: the panel fills it once it has seen which services the server has.
func TestMigrationServiceAccessOnUpgrade(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "panel.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`DELETE FROM schema_migrations WHERE version >= 36`,
		`DROP TABLE service_access`,
		`DROP TABLE valkey_memory`,
		`INSERT INTO users(id, login, role, unix_uid, unix_gid, home, status, created_at, updated_at) VALUES(1, 'admin', 'admin', NULL, NULL, NULL, 'active', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
		`INSERT INTO users(id, login, role, unix_uid, unix_gid, home, status, created_at, updated_at) VALUES(2, 'alex', 'user', 1001, 1001, '/var/www/alex', 'active', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
		`INSERT INTO settings(key, value) VALUES('memcached.memory_mb', '256')`,
	} {
		if _, err := db.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	db.Close()
	if db, err = Open(ctx, path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	users, err := db.ListUsers(ctx)
	if err != nil || len(users) != 2 || users[0].UnixUID != nil || users[1].UnixUID == nil || *users[1].UnixUID != 1001 {
		t.Fatalf("the accounts after the upgrade: %+v %v", users, err)
	}
	if v, err := db.GetSetting(ctx, "memcached.memory_mb"); v != "256" {
		t.Errorf("memcached's settings after the upgrade: %q %v", v, err)
	}
	for _, service := range []string{"memcached", "sphinx"} {
		if got, err := db.ListServiceAccess(ctx, service); err != nil || len(got) != 0 {
			t.Errorf("%s after the upgrade: %v %v", service, got, err)
		}
	}
	if err := db.ChangeServiceAccess(ctx, "memcached", []int64{2}, nil); err != nil {
		t.Fatal(err)
	}
}
