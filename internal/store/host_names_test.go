package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The accounts that have a host name: by a site's domain, an alias or a mail
// domain, the exact name only, and not an administrator's own.
func TestNameHolders(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "panel.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	bob, root := &User{Login: "bob"}, &User{Login: "root2", Role: RoleAdmin}
	for _, u := range []*User{bob, root} {
		if err := db.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []*Site{
		{UserID: bob.ID, Domain: "shop.example.com", Aliases: []string{"www.shop.example.com", "panel.example.com"}, PHPVersion: "8.4"},
		{UserID: root.ID, Domain: "own.example.com", Aliases: []string{"alias.own.example.com"}, PHPVersion: "8.4"},
	} {
		if err := db.CreateSite(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []*MailDomain{{UserID: bob.ID, Name: "mail.example.com"}, {UserID: root.ID, Name: "post.example.com"}, {UserID: bob.ID, Name: "shop.example.com"}} {
		if err := db.CreateMailDomain(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{
		"shop.example.com":      "[a site of bob a mail domain of bob]",
		"Panel.Example.com.":    "[an alias of the site shop.example.com of bob]",
		"mail.example.com":      "[a mail domain of bob]",
		"own.example.com":       "[]",
		"alias.own.example.com": "[]",
		"post.example.com":      "[]",
		"example.com":           "[]",
		"a.shop.example.com":    "[]",
		"":                      "[]",
	} {
		held, err := db.NameHolders(ctx, name)
		if got := fmt.Sprint(held); err != nil || got != want {
			t.Errorf("%q: %s %v, want %s", name, got, err, want)
		}
		// The same beside the panel, which has the database open.
		if held, err = NameHoldersIn(ctx, path, name); err != nil || fmt.Sprint(held) != want {
			t.Errorf("%q in the file: %v %v, want %s", name, held, err, want)
		}
	}

	// A database of another version answers too, and is left as it is; a file
	// that is none says so, and one that is not there holds nothing.
	for _, stmt := range []string{`ALTER TABLE sites DROP COLUMN suspended`, `DELETE FROM schema_migrations WHERE version >= 35`} {
		if _, err := db.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if held, err := NameHoldersIn(ctx, path, "mail.example.com"); err != nil || len(held) != 1 {
		t.Errorf("an older database: %v %v", held, err)
	}
	var n int
	if err := db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations WHERE version >= 35`).Scan(&n); err != nil || n != 0 {
		t.Errorf("a look migrated the database: %d %v", n, err)
	}
	bad := filepath.Join(t.TempDir(), "bad.db")
	if err := os.WriteFile(bad, []byte("not a database, but text long enough to be taken for a header"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NameHoldersIn(ctx, bad, "mail.example.com"); err == nil {
		t.Error("a file that is no database holds no names")
	}
	none := filepath.Join(t.TempDir(), "none.db")
	if held, err := NameHoldersIn(ctx, none, "mail.example.com"); err != nil || held != nil {
		t.Errorf("no database: %v %v", held, err)
	}
	if _, err := os.Stat(none); err == nil {
		t.Error("a look made a database")
	}
}

// The names an administrator took although accounts have them: for the
// accounts named then, the panel's word for the mail server too and not the
// other way round, the last word of a name alone, and no more than a few.
func TestSharedNames(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	with := func(name string, mail bool, want string) {
		t.Helper()
		if got, err := db.NameSharedWith(ctx, name, mail); err != nil || fmt.Sprint(got) != want {
			t.Errorf("%s (mail %v): %v %v, want %s", name, mail, got, err, want)
		}
	}
	share := func(name string, mail bool, logins ...string) {
		t.Helper()
		var held []NameHolder
		for _, l := range logins {
			held = append(held, NameHolder{Login: l})
		}
		if err := db.ShareName(ctx, name, mail, held); err != nil {
			t.Fatal(err)
		}
	}
	with("a.example.com", false, "[]")
	share("A.example.com.", false, "bob", "bob", "ann")
	share("m.example.com", true, "bob")
	with("a.example.com", false, "[bob ann]")
	with("a.example.com", true, "[bob ann]")
	with("m.example.com", true, "[bob]")
	with("m.example.com", false, "[]")
	with("example.com", true, "[]")
	share("a.example.com", false, "eve")
	with("a.example.com", false, "[eve]")
	for i := range sharedNamesKept - 1 {
		share(fmt.Sprintf("n%d.example.com", i), false, "bob")
	}
	with("a.example.com", false, "[eve]")
	with("m.example.com", true, "[]")
	// A value nothing can be read from says nothing, and is replaced.
	if err := db.SetSetting(ctx, settingSharedNames, "{"); err != nil {
		t.Fatal(err)
	}
	with("a.example.com", false, "[]")
	share("a.example.com", false, "bob")
	with("a.example.com", false, "[bob]")
}

// An account that is removed takes its place in the list along: the next one
// of its login is somebody else, whom no administrator has said it of.
func TestSharedNameOfARemovedAccount(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	bob := &User{Login: "bob", Role: RoleUser}
	if err := db.CreateUser(ctx, bob); err != nil {
		t.Fatal(err)
	}
	if err := db.ShareName(ctx, "bob.example.com", false, []NameHolder{{Login: "bob"}, {Login: "bobby"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DeleteUser(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateUser(ctx, &User{Login: "bob", Role: RoleUser}); err != nil {
		t.Fatal(err)
	}
	got, err := db.NameSharedWith(ctx, "bob.example.com", false)
	if err != nil || slices.Contains(got, "bob") || !slices.Contains(got, "bobby") {
		t.Fatalf("%v %v", got, err)
	}
}

// The list is not a text to replace a login in: an account may be called what
// the list calls its fields, or what a name in it is called.
func TestSharedNamesOfAnAccountCalledLikeAField(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	if err := db.ShareName(ctx, "bob.example.com", true, []NameHolder{{Login: "bob"}}); err != nil {
		t.Fatal(err)
	}
	for _, login := range []string{"name", "mail", "accounts"} {
		u := &User{Login: login, Role: RoleUser}
		if err := db.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if got, err := db.NameSharedWith(ctx, "bob.example.com", true); err != nil || !slices.Equal(got, []string{"bob"}) {
			t.Errorf("after the account %s was made: %v %v", login, got, err)
		}
		if _, err := db.DeleteUser(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
		if got, err := db.NameSharedWith(ctx, "bob.example.com", true); err != nil || !slices.Equal(got, []string{"bob"}) {
			t.Errorf("after the account %s was removed: %v %v", login, got, err)
		}
	}
}
