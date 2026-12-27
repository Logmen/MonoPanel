package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/secrets"
)

func testKey(t *testing.T, text string) *secrets.Box {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret.key")
	if err := os.WriteFile(p, []byte(strings.Repeat(text, 8)), 0o600); err != nil {
		t.Fatal(err)
	}
	box, err := secrets.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	return box
}

const repoWithPassword = "rest:https://backup:repo-pass-1@backup.example.com/alex"

// sealFixture is a database of an older version with one app that has
// variables, one without, and three repositories, one with a password.
func sealFixture(t *testing.T) (*DB, string, int64) {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "p.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	u := &User{Login: "alex", Role: RoleUser, Status: UserActive}
	if err := db.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	for _, a := range []*App{{UserID: u.ID, Name: "bot", Command: "/bin/bot", Env: []string{"KEY=env-secret-1", "MODE=prod"}}, {UserID: u.ID, Name: "plain", Command: "/bin/plain"}} {
		if err := db.CreateApp(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	for name, repo := range map[string]string{"far": repoWithPassword, "disk": "/srv/backups", "box": "sftp:backup@box.example.com:/srv"} {
		if err := db.CreateBackupTarget(ctx, &BackupTarget{Name: name, Type: "rest", Repository: repo, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	return db, path, u.ID
}

func column(t *testing.T, db *DB, q string, args ...any) string {
	t.Helper()
	var v string
	if err := db.sql.QueryRow(q, args...).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The variables of apps and a repository's password are in the file in the
// clear until the panel's key encrypts them, and what reads them sees no
// difference before, after, or once they were written back.
func TestSecretsAreSealed(t *testing.T) {
	ctx := context.Background()
	db, path, uid := sealFixture(t)
	db.UseKey(testKey(t, "key-one-"))
	reads := func(when string) {
		t.Helper()
		a, err := db.GetAppByName(ctx, uid, "bot")
		if err != nil || a.EnvErr() != nil || !slices.Equal(a.Env, []string{"KEY=env-secret-1", "MODE=prod"}) {
			t.Fatalf("%s: app %+v %v", when, a, err)
		}
		if a, err = db.GetAppByName(ctx, uid, "plain"); err != nil || a.EnvErr() != nil || len(a.Env) != 0 || a.Env == nil {
			t.Fatalf("%s: the app without variables: %+v %v", when, a, err)
		}
		for name, repo := range map[string]string{"far": repoWithPassword, "disk": "/srv/backups", "box": "sftp:backup@box.example.com:/srv"} {
			if tg, err := db.GetBackupTarget(ctx, name); err != nil || tg.RepositoryErr() != nil || tg.Repository != repo {
				t.Fatalf("%s: target %s: %+v %v", when, name, tg, err)
			}
		}
	}
	reads("before")
	if n, err := db.SealSecrets(ctx); n != 2 || err != nil {
		t.Fatalf("sealed: %d %v", n, err)
	}
	if err := db.Rebuild(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	reads("sealed")
	if found := inDatabaseFiles(t, path, "env-secret-1", "repo-pass-1"); len(found) > 0 {
		t.Fatalf("still in the clear: %v", found)
	}
	// What has no secret in it stays readable in the file.
	if column(t, db, `SELECT env FROM apps WHERE name='plain'`) != "[]" || column(t, db, `SELECT repository FROM backup_targets WHERE name='disk'`) != "/srv/backups" {
		t.Fatal("a value without a secret was encrypted")
	}
	if n, err := db.SealSecrets(ctx); n != 0 || err != nil {
		t.Fatalf("a second pass: %d %v", n, err)
	}

	// What is written from here on is encrypted at once.
	a, _ := db.GetAppByName(ctx, uid, "bot")
	a.Env = []string{"KEY=env-secret-2"}
	if err := db.UpdateApp(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateApp(ctx, &App{UserID: uid, Name: "new", Command: "/bin/new", Env: []string{"KEY=env-secret-3"}}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateBackupTarget(ctx, &BackupTarget{Name: "far2", Type: "rest", Repository: "rest:https://u:repo-pass-2@h/", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if found := inDatabaseFiles(t, path, "env-secret-2", "env-secret-3", "repo-pass-2"); len(found) > 0 {
		t.Fatalf("written in the clear: %v", found)
	}

	if n, err := db.UnsealSecrets(ctx); n != 4 || err != nil {
		t.Fatalf("written back: %d %v", n, err)
	}
	if env, repo := column(t, db, `SELECT env FROM apps WHERE name='bot'`), column(t, db, `SELECT repository FROM backup_targets WHERE name='far'`); env != `["KEY=env-secret-2"]` || repo != repoWithPassword {
		t.Fatalf("written back: %s, %s", env, repo)
	}
	a.Env = []string{"KEY=env-secret-1", "MODE=prod"}
	if err := db.UpdateApp(ctx, a); err != nil {
		t.Fatal(err)
	}
	reads("written back")
	if n, err := db.SealSecrets(ctx); n != 0 || err != nil {
		t.Fatalf("a pass before the older version came: %d %v", n, err)
	}
	if column(t, db, `SELECT env FROM apps WHERE name='bot'`) != `["KEY=env-secret-1","MODE=prod"]` {
		t.Fatal("a value is encrypted after the way back, for a version that cannot read it")
	}
	if err := db.SealAgain(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := db.SealSecrets(ctx); n != 4 || err != nil {
		t.Fatalf("the next start of this version: %d %v", n, err)
	}
}

// With another key, or none, the variables are unreadable, not absent: a
// change of the app keeps what is stored, and only new ones replace it.
func TestSealedWithAnotherKey(t *testing.T) {
	ctx := context.Background()
	db, _, uid := sealFixture(t)
	if _, err := db.SealSecrets(ctx); !errors.Is(err, ErrNoKey) {
		t.Fatalf("without a key: %v", err)
	}
	db.UseKey(testKey(t, "key-one-"))
	if _, err := db.SealSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	stored := column(t, db, `SELECT env FROM apps WHERE name='bot'`)
	for _, c := range []struct {
		key  *secrets.Box
		want error
	}{{testKey(t, "key-two-"), ErrSealed}, {nil, ErrNoKey}} {
		db.UseKey(c.key)
		a, err := db.GetAppByName(ctx, uid, "bot")
		if err != nil || !errors.Is(a.EnvErr(), c.want) || len(a.Env) != 0 {
			t.Fatalf("%v: %+v %v", c.want, a, err)
		}
		a.Description = "changed"
		if err := db.UpdateApp(ctx, a); err != nil {
			t.Fatal(err)
		}
		if got := column(t, db, `SELECT env FROM apps WHERE name='bot'`); got != stored {
			t.Fatalf("%v: a change of the description wrote the variables: %s", c.want, got)
		}
		if tg, err := db.GetBackupTarget(ctx, "far"); err != nil || !errors.Is(tg.RepositoryErr(), c.want) || tg.Repository != "" {
			t.Fatalf("%v: %+v %v", c.want, tg, err)
		}
		if n, err := db.UnsealSecrets(ctx); n != 0 || !errors.Is(err, c.want) || !strings.Contains(err.Error(), "app bot") || !strings.Contains(err.Error(), "backup target far") {
			t.Fatalf("%v: the way back: %d %v", c.want, n, err)
		}
		if err := db.SetSetting(ctx, settingSealed, "1"); err != nil {
			t.Fatal(err)
		}
	}
	// Without a key nothing is written in the clear behind one's back.
	a, _ := db.GetAppByName(ctx, uid, "bot")
	a.SetEnv([]string{"KEY=env-secret-9"})
	if err := db.UpdateApp(ctx, a); !errors.Is(err, ErrNoKey) {
		t.Fatalf("a secret without a key: %v", err)
	}
	db.UseKey(testKey(t, "key-two-"))
	if err := db.UpdateApp(ctx, a); err != nil {
		t.Fatal(err)
	}
	if a, err := db.GetAppByName(ctx, uid, "bot"); err != nil || a.EnvErr() != nil || !slices.Equal(a.Env, []string{"KEY=env-secret-9"}) {
		t.Fatalf("new variables: %+v %v", a, err)
	}
}
