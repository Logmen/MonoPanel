package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// APIToken is a Bearer credential; only the hash is stored.
type APIToken struct {
	ID         int64      `json:"id"`
	UserID     int64      `json:"user_id"`
	Name       string     `json:"name"`
	Hash       string     `json:"-"`
	Scopes     []string   `json:"scopes"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`

	// Console marks the token of one console command. It ends with the
	// session (SessionID, which is the cookie's value: never shown) or the
	// API token (ParentID) that started the command.
	Console   bool   `json:"-"`
	SessionID string `json:"-"`
	ParentID  int64  `json:"-"`
}

// MigrationScope is the scope of a token that hands the account over to
// another panel (mp migrate grant).
func MigrationScope(login string) string { return "migrate:user:" + login }

const tokenCols = `id, user_id, name, hash, scopes, last_used_at, expires_at, created_at, console, COALESCE(session_id,''), COALESCE(parent_id,0)`

func scanToken(s scanner) (*APIToken, error) {
	var t APIToken
	var scopes, created string
	var last, exp sql.NullString
	var console int
	if err := s.Scan(&t.ID, &t.UserID, &t.Name, &t.Hash, &scopes, &last, &exp, &created, &console, &t.SessionID, &t.ParentID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(scopes), &t.Scopes)
	if t.Scopes == nil {
		t.Scopes = []string{}
	}
	t.LastUsedAt, t.ExpiresAt, t.CreatedAt = parseTimePtr(last), parseTimePtr(exp), parseTime(created)
	t.Console = console != 0
	return &t, nil
}

// CreateAPIToken inserts a token record. ErrNotFound: the account, or the
// session or token a console's token belongs to, is gone meanwhile.
func (d *DB) CreateAPIToken(ctx context.Context, t *APIToken) error {
	if t.Scopes == nil {
		t.Scopes = []string{}
	}
	scopes, _ := json.Marshal(t.Scopes)
	ts := now()
	var parent any
	if t.ParentID != 0 {
		parent = t.ParentID
	}
	err := d.sql.QueryRowContext(ctx, `INSERT INTO api_tokens(user_id, name, hash, scopes, expires_at, created_at, console, session_id, parent_id) VALUES(?,?,?,?,?,?,?,?,?) RETURNING id`,
		t.UserID, t.Name, t.Hash, string(scopes), timePtrStr(t.ExpiresAt), ts, boolInt(t.Console), nullStr(t.SessionID), parent).Scan(&t.ID)
	if err != nil {
		if isUnique(err) {
			return ErrExists
		}
		if isForeignKey(err) {
			return ErrNotFound
		}
		return err
	}
	t.CreatedAt = parseTime(ts)
	return nil
}

// GetAPITokenByHash returns a valid (unexpired) token.
func (d *DB) GetAPITokenByHash(ctx context.Context, hash string) (*APIToken, error) {
	return scanToken(d.sql.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE hash=? AND (expires_at IS NULL OR expires_at > ?)`, hash, now()))
}

// GetAPIToken returns a valid (unexpired) token by its id.
func (d *DB) GetAPIToken(ctx context.Context, id int64) (*APIToken, error) {
	return scanToken(d.sql.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE id=? AND (expires_at IS NULL OR expires_at > ?)`, id, now()))
}

// DeleteConsoleTokens removes the tokens of console commands: at the API's
// start none of them runs any more.
func (d *DB) DeleteConsoleTokens(ctx context.Context) (int64, error) {
	res, err := d.sql.ExecContext(ctx, `DELETE FROM api_tokens WHERE console=1`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteExpiredAPITokens purges the tokens whose term is over.
func (d *DB) DeleteExpiredAPITokens(ctx context.Context) (int64, error) {
	res, err := d.sql.ExecContext(ctx, `DELETE FROM api_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?`, now())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// TouchAPIToken records usage.
func (d *DB) TouchAPIToken(ctx context.Context, id int64) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE api_tokens SET last_used_at=? WHERE id=?`, now(), id)
	return err
}

// ListAPITokens returns a user's tokens.
func (d *DB) ListAPITokens(ctx context.Context, userID int64) ([]*APIToken, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE user_id=? ORDER BY id`, userID)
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
}

// DeleteAPIToken revokes a token owned by userID and returns what it was
// (the audit names the token and its account); userID 0 revokes any token
// and is reserved for administrators.
func (d *DB) DeleteAPIToken(ctx context.Context, id, userID int64) (*APIToken, error) {
	query, args := `DELETE FROM api_tokens WHERE id=? AND user_id=? RETURNING `+tokenCols, []any{id, userID}
	if userID == 0 {
		query, args = `DELETE FROM api_tokens WHERE id=? RETURNING `+tokenCols, []any{id}
	}
	return scanToken(d.sql.QueryRowContext(ctx, query, args...))
}
