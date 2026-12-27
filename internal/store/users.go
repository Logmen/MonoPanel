package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
)

// Roles.
const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

// User statuses.
const (
	UserActive    = "active"
	UserSuspended = "suspended"
	UserPending   = "pending"
	UserDeleting  = "deleting"
)

// User is a panel account; role=user accounts also own a unix user.
type User struct {
	ID           int64  `json:"id"`
	Login        string `json:"login"`
	Role         string `json:"role"`
	PasswordHash string `json:"-"`
	Email        string `json:"email,omitempty"`
	UnixUID      *int   `json:"unix_uid,omitempty"`
	UnixGID      *int   `json:"unix_gid,omitempty"`
	Home         string `json:"home,omitempty"`
	Shell        bool   `json:"shell"`
	Status       string `json:"status"`
	QuotaMB      *int   `json:"quota_mb,omitempty"`
	CreatedAt    Time   `json:"created_at"`
	UpdatedAt    Time   `json:"updated_at"`
}

const userCols = `id, login, role, COALESCE(password_hash,''), COALESCE(email,''), unix_uid, unix_gid, COALESCE(home,''), shell, status, quota_mb, created_at, updated_at`

func scanUser(s scanner) (*User, error) {
	var u User
	var uid, gid, quota sql.NullInt64
	var created, updated string
	var shell int
	if err := s.Scan(&u.ID, &u.Login, &u.Role, &u.PasswordHash, &u.Email, &uid, &gid, &u.Home, &shell, &u.Status, &quota, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.Shell = shell != 0
	u.UnixUID, u.UnixGID, u.QuotaMB = intPtr(uid), intPtr(gid), intPtr(quota)
	u.CreatedAt, u.UpdatedAt = Time(parseTime(created)), Time(parseTime(updated))
	return &u, nil
}

// FormerLogin is the name the jobs and the audit entries of a removed
// account go by, one no login can have: they are found by the login, and the
// next account of that login is somebody else. id 0 stands for entries from
// before there was an account: somebody typed the name at the sign-in form.
func FormerLogin(login string, id int64) string {
	return login + "#" + strconv.FormatInt(id, 10)
}

// renameTraces moves the jobs and the audit entries that go by a login, and
// takes it out of the names the panel shares with accounts.
func renameTraces(ctx context.Context, tx *sql.Tx, login, to string) error {
	for _, q := range []string{`UPDATE jobs SET requested_by=? WHERE requested_by=?`, `UPDATE audit_log SET actor=? WHERE actor=?`} {
		if _, err := tx.ExecContext(ctx, q, to, login); err != nil {
			return err
		}
	}
	return unshareNames(ctx, tx, login)
}

// CreateUser inserts a user and fills ID and timestamps. What goes by its
// login already is not its own (FormerLogin) and gets out of its sight.
func (d *DB) CreateUser(ctx context.Context, u *User) error {
	if u.Role == "" {
		u.Role = RoleUser
	}
	if u.Status == "" {
		u.Status = UserActive
	}
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	ts := now()
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO users(login, role, password_hash, email, unix_uid, unix_gid, home, shell, status, quota_mb, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`,
		u.Login, u.Role, nullStr(u.PasswordHash), nullStr(u.Email), nullIntPtr(u.UnixUID), nullIntPtr(u.UnixGID), nullStr(u.Home), boolInt(u.Shell), u.Status, nullIntPtr(u.QuotaMB), ts, ts).Scan(&id)
	if err != nil {
		if isUnique(err) {
			return ErrExists
		}
		return err
	}
	if err := renameTraces(ctx, tx, u.Login, FormerLogin(u.Login, 0)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	u.ID = id
	u.CreatedAt = Time(parseTime(ts))
	u.UpdatedAt = u.CreatedAt
	return nil
}

// GetUserByLogin returns a user by login.
func (d *DB) GetUserByLogin(ctx context.Context, login string) (*User, error) {
	return scanUser(d.sql.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE login=?`, login))
}

// GetUserByID returns a user by id.
func (d *DB) GetUserByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(d.sql.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=?`, id))
}

// GetUserByUnixUID maps a unix uid (from SO_PEERCRED) to a panel user.
func (d *DB) GetUserByUnixUID(ctx context.Context, uid int) (*User, error) {
	return scanUser(d.sql.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE unix_uid=?`, uid))
}

// ListUsers returns all users ordered by login.
func (d *DB) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY login`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountUsers returns the number of users per role.
func (d *DB) CountUsers(ctx context.Context) (map[string]int, error) {
	return d.counts(ctx, `SELECT role, COUNT(*) FROM users GROUP BY role`)
}

// CountJobsOf is CountJobs for the jobs an account asked for.
func (d *DB) CountJobsOf(ctx context.Context, login string) (map[string]int, error) {
	return d.counts(ctx, `SELECT status, COUNT(*) FROM jobs WHERE requested_by=? GROUP BY status`, login)
}

func (d *DB) counts(ctx context.Context, query string, args ...any) (map[string]int, error) {
	rows, err := d.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var of string
		var n int
		if err := rows.Scan(&of, &n); err != nil {
			return nil, err
		}
		out[of] = n
	}
	return out, rows.Err()
}

// SetUserUnix records the provisioned unix identity.
func (d *DB) SetUserUnix(ctx context.Context, id int64, uid, gid int, home string) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE users SET unix_uid=?, unix_gid=?, home=?, updated_at=? WHERE id=?`, uid, gid, home, now(), id)
	return err
}

// SetUserStatus updates the status, whatever it is now: the removal's own
// mark and the way back from its failure. Anything else that changes the
// status goes through ActivateUser or UpdateUserChanges, which leave an
// account being removed so.
func (d *DB) SetUserStatus(ctx context.Context, id int64, status string) error {
	res, err := d.sql.ExecContext(ctx, `UPDATE users SET status=?, updated_at=? WHERE id=?`, status, now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkUserRemoval marks an account being removed and returns the status it
// had: what a removal cancelled in the queue puts back (UndoUserRemoval).
func (d *DB) MarkUserRemoval(ctx context.Context, id int64) (was string, err error) {
	return d.markRemoval(ctx, "users", id, UserDeleting)
}

// UndoUserRemoval gives an account marked being removed the status it had
// before; one no longer marked keeps the status it has.
func (d *DB) UndoUserRemoval(ctx context.Context, id int64, was string) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE users SET status=?, updated_at=? WHERE id=? AND status=?`, was, now(), id, UserDeleting)
	return err
}

// ActivateUser makes an account active once its unix side is made: an
// account still pending, and no other. A provision also runs for a change
// of the shell, and a suspension — one asked for together with that change
// included — is not its to lift. The status the account has afterwards is
// returned. The removal's mark stays too (ErrBeingRemoved): the removal is
// queued, and what reads the account meanwhile (a restore into its home, an
// apply of its sites, the log rotation) must find it being removed. A gone
// account is ErrNotFound.
func (d *DB) ActivateUser(ctx context.Context, id int64) (string, error) {
	res, err := d.sql.ExecContext(ctx, `UPDATE users SET status=?, updated_at=? WHERE id=? AND status=?`, UserActive, now(), id, UserPending)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return UserActive, nil
	}
	var status string
	if err := d.sql.QueryRowContext(ctx, `SELECT status FROM users WHERE id=?`, id).Scan(&status); errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	} else if err != nil {
		return "", err
	}
	if status == UserDeleting {
		return status, ErrBeingRemoved
	}
	return status, nil
}

// userWritten tells why a write that leaves an account being removed alone
// changed no row: the account is gone (ErrNotFound) or being removed
// (ErrBeingRemoved).
func (d *DB) userWritten(ctx context.Context, res sql.Result, id int64) error {
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	var status string
	if err := d.sql.QueryRowContext(ctx, `SELECT status FROM users WHERE id=?`, id).Scan(&status); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	return ErrBeingRemoved
}

// SetUserPassword stores a new password hash. The code step that wrong
// one-time codes closed is open again: they came from somebody who had the
// old password.
func (d *DB) SetUserPassword(ctx context.Context, id int64, hash string) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE users SET password_hash=?, `+codeStepOpen+`, updated_at=? WHERE id=?`, hash, now(), id)
	return err
}

// DeleteUser removes a user and, through cascades, sessions and tokens. The
// administrators' tokens that hand this account over (MigrationScope) go in
// the same transaction and are returned: the scope names the login, and a
// later account by the same login is another one. The whole token goes, even
// if it has other scopes: a migration scope closes everything but /migrate
// to it, and taken out alone it would leave a token without that limit. The
// account's jobs and audit entries stay, for administrators, under a name
// that is not a login (FormerLogin).
func (d *DB) DeleteUser(ctx context.Context, id int64) ([]*APIToken, error) {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	// Read to the end before the next statement: the transaction is on one
	// connection.
	revoked, err := func() ([]*APIToken, error) {
		rows, err := tx.QueryContext(ctx, `DELETE FROM api_tokens WHERE EXISTS (
			SELECT 1 FROM json_each(CASE WHEN json_valid(api_tokens.scopes) THEN api_tokens.scopes ELSE '[]' END) AS scope
			WHERE scope.value = (SELECT ? || users.login FROM users WHERE users.id = ?)) RETURNING `+tokenCols, MigrationScope(""), id)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []*APIToken
		for rows.Next() {
			t, err := scanToken(rows)
			if err != nil {
				return nil, err
			}
			out = append(out, t)
		}
		return out, rows.Err()
	}()
	if err != nil {
		return nil, err
	}
	var login string
	if err := tx.QueryRowContext(ctx, `DELETE FROM users WHERE id=? RETURNING login`, id).Scan(&login); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	if err := renameTraces(ctx, tx, login, FormerLogin(login, id)); err != nil {
		return nil, err
	}
	return revoked, tx.Commit()
}

// UserChanges are the fields of an account a change sets; a nil one is
// left as it is.
type UserChanges struct {
	Email        *string
	Shell        *bool
	Status       *string
	PasswordHash *string
}

// UpdateUserChanges writes the fields c sets and leaves every other column
// as it is now: a request that read the account, changed one field and
// wrote the whole profile back would put back what changed beside it
// meanwhile — a suspension, the provision's activation, a shell switched by
// another request. Nothing goes onto an account being removed
// (ErrBeingRemoved), the password hash neither: a change refused for the
// removal changed nothing. A gone account is ErrNotFound.
func (d *DB) UpdateUserChanges(ctx context.Context, id int64, c UserChanges) error {
	var set []string
	var args []any
	if c.Email != nil {
		set, args = append(set, "email=?"), append(args, nullStr(*c.Email))
	}
	if c.Shell != nil {
		set, args = append(set, "shell=?"), append(args, boolInt(*c.Shell))
	}
	if c.Status != nil {
		set, args = append(set, "status=?"), append(args, *c.Status)
	}
	if c.PasswordHash != nil {
		// The code step opens again, as SetUserPassword says.
		set, args = append(set, "password_hash=?", codeStepOpen), append(args, *c.PasswordHash)
	}
	set = append(set, "updated_at=?")
	args = append(args, now(), id, UserDeleting)
	res, err := d.sql.ExecContext(ctx, `UPDATE users SET `+strings.Join(set, ", ")+` WHERE id=? AND status<>?`, args...)
	if err != nil {
		return err
	}
	return d.userWritten(ctx, res, id)
}
