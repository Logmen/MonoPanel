package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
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
