package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
)

// NameHolder is an ordinary account that has a host name: as a site's domain
// or alias, or as a mail domain.
type NameHolder struct {
	Login string
	// Site is the site that has the name, Alias whether as one of its
	// aliases.
	Site  string
	Alias bool
	// MailDomain says that the name is a mail domain of the account, and
	// Site is empty.
	MailDomain bool
}

func (h NameHolder) String() string {
	switch {
	case h.MailDomain:
		return "a mail domain of " + h.Login
	case h.Alias:
		return fmt.Sprintf("an alias of the site %s of %s", h.Site, h.Login)
	}
	return "a site of " + h.Login
}

// NameHolders returns the ordinary accounts that have a host name, in lower
// case and without the final dot, among the names of their sites and their
// mail domains. An administrator's own are not counted: what is served there
// is nobody else's.
func (d *DB) NameHolders(ctx context.Context, name string) ([]NameHolder, error) {
	return nameHolders(ctx, d.sql, name)
}

// NameHoldersIn is NameHolders for the commands that work beside the panel,
// or without it — mp setup, mp config set --local — on the database file
// itself. It is only read, by the columns every version has: such a command
// has no business migrating a database, and must not wait long for a panel
// at work. A file that is not there holds no names.
func NameHoldersIn(ctx context.Context, path, name string) ([]NameHolder, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(2000)")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	return nameHolders(ctx, db, name)
}

func nameHolders(ctx context.Context, db *sql.DB, name string) ([]NameHolder, error) {
	if name = strings.ToLower(strings.TrimSuffix(name, ".")); name == "" {
		return nil, nil
	}
	rows, err := db.QueryContext(ctx, `SELECT u.login, s.domain, s.domain<>?1, 0 FROM sites s JOIN users u ON u.id=s.user_id
			WHERE u.role<>?2 AND (s.domain=?1 OR EXISTS (SELECT 1 FROM json_each(s.aliases) WHERE json_each.value=?1))
		UNION ALL SELECT u.login, '', 0, 1 FROM mail_domains m JOIN users u ON u.id=m.user_id WHERE u.role<>?2 AND m.name=?1`, name, RoleAdmin)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NameHolder
	for rows.Next() {
		var h NameHolder
		if err := rows.Scan(&h.Login, &h.Site, &h.Alias, &h.MailDomain); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// settingSharedNames holds the names of the panel and its mail server that
// an administrator took although ordinary accounts have them (sharedName).
const settingSharedNames = "shared_names"

// sharedNamesKept bounds the list: the panel and the mail server have a name
// each, and one more while a change waits for its restart.
const sharedNamesKept = 8

type sharedName struct {
	Name string `json:"name"`
	// Mail: said of the mail server's name, not of the panel's.
	Mail     bool     `json:"mail,omitempty"`
	Accounts []string `json:"accounts"`
}

// ShareName records that an administrator gives the panel — with mail, its
// mail server — a name these accounts have. An account that gets the name
// later is not among them.
func (d *DB) ShareName(ctx context.Context, name string, mail bool, held []NameHolder) error {
	said := sharedName{Name: strings.ToLower(strings.TrimSuffix(name, ".")), Mail: mail}
	for _, h := range held {
		if !slices.Contains(said.Accounts, h.Login) {
			said.Accounts = append(said.Accounts, h.Login)
		}
	}
	names, err := d.sharedNames(ctx)
	if err != nil {
		return err
	}
	names = append(slices.DeleteFunc(names, func(n sharedName) bool { return n.Name == said.Name && n.Mail == mail }), said)
	b, err := json.Marshal(names[max(0, len(names)-sharedNamesKept):])
	if err != nil {
		return err
	}
	return d.SetSetting(ctx, settingSharedNames, string(b))
}

// unshareNames takes an account out of what ShareName recorded: whoever has
// its login next is somebody else, of whom nobody has said it. A name that no
// account is left of goes as well.
func unshareNames(ctx context.Context, tx *sql.Tx, login string) error {
	var v string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, settingSharedNames).Scan(&v); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	names := parseSharedNames(v)
	if !slices.ContainsFunc(names, func(n sharedName) bool { return slices.Contains(n.Accounts, login) }) {
		return nil
	}
	for i := range names {
		names[i].Accounts = slices.DeleteFunc(names[i].Accounts, func(l string) bool { return l == login })
	}
	b, err := json.Marshal(slices.DeleteFunc(names, func(n sharedName) bool { return len(n.Accounts) == 0 }))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE settings SET value=? WHERE key=?`, string(b), settingSharedNames)
	return err
}

// NameSharedWith are the accounts ShareName was told of for the name. What was
// said of the panel's name holds for the mail server's too, not the other way
// round: a session of the panel is worth more than one of the webmail.
func (d *DB) NameSharedWith(ctx context.Context, name string, mail bool) ([]string, error) {
	names, err := d.sharedNames(ctx)
	if err != nil {
		return nil, err
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	var out []string
	for _, n := range names {
		if n.Name == name && (mail || !n.Mail) {
			out = append(out, n.Accounts...)
		}
	}
	return out, nil
}

func (d *DB) sharedNames(ctx context.Context) ([]sharedName, error) {
	v, err := d.GetSetting(ctx, settingSharedNames)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return parseSharedNames(v), nil
}

func parseSharedNames(v string) []sharedName {
	var names []sharedName
	_ = json.Unmarshal([]byte(v), &names) // what cannot be read says nothing
	return names
}
