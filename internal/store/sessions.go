package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Session is a browser login. Its ID is the hash of the cookie's value
// (auth.HashToken): the value itself is with the browser alone.
type Session struct {
	ID        string
	UserID    int64
	ExpiresAt time.Time
	IP        string
	UA        string
	CreatedAt time.Time
	// OldCookie marks a session that began before the cookie had its new
	// name over HTTPS: its browser still sends the old one.
	OldCookie bool
}

// CreateSession inserts a session.
func (d *DB) CreateSession(ctx context.Context, s *Session) error {
	ts := now()
	_, err := d.sql.ExecContext(ctx, `INSERT INTO sessions(id, user_id, expires_at, ip, ua, created_at) VALUES(?,?,?,?,?,?)`,
		s.ID, s.UserID, s.ExpiresAt.UTC().Format(timeFormat), s.IP, s.UA, ts)
	if err == nil {
		s.CreatedAt = parseTime(ts)
	}
	return err
}

// SignIn is what a sign-in verified: the password hash and, with two-factor
// sign-in on, the encrypted secret the one-time code was checked against
// ("" with it off).
type SignIn struct {
	PasswordHash  string
	TOTPSecretEnc string
}

// CreateSignInSession inserts the session of a sign-in, in one statement
// with the look whether what was verified still holds: a password changed, a
// two-factor sign-in switched on or an account suspended since then leaves
// no session made on the strength of what was before. ErrNotFound then.
func (d *DB) CreateSignInSession(ctx context.Context, s *Session, v SignIn) error {
	ts := now()
	res, err := d.sql.ExecContext(ctx, `INSERT INTO sessions(id, user_id, expires_at, ip, ua, created_at)
		SELECT ?, id, ?, ?, ?, ? FROM users WHERE id=? AND password_hash=? AND status=? AND CASE WHEN totp_enabled<>0 THEN totp_secret_enc ELSE '' END = ?`,
		s.ID, s.ExpiresAt.UTC().Format(timeFormat), s.IP, s.UA, ts, s.UserID, v.PasswordHash, UserActive, v.TOTPSecretEnc)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	s.CreatedAt = parseTime(ts)
	return nil
}

// GetSession returns a live (unexpired) session.
func (d *DB) GetSession(ctx context.Context, id string) (*Session, error) {
	var s Session
	var exp, created string
	var old int
	err := d.sql.QueryRowContext(ctx, `SELECT id, user_id, expires_at, ip, ua, created_at, old_cookie FROM sessions WHERE id=? AND expires_at > ?`, id, now()).
		Scan(&s.ID, &s.UserID, &exp, &s.IP, &s.UA, &created, &old)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	s.ExpiresAt, s.CreatedAt, s.OldCookie = parseTime(exp), parseTime(created), old != 0
	return &s, nil
}

// DeleteSession removes a session (logout).
func (d *DB) DeleteSession(ctx context.Context, id string) error {
	_, err := d.sql.ExecContext(ctx, `DELETE FROM sessions WHERE id=?`, id)
	return err
}

// DeleteUserSessions signs an account out everywhere except the session keep
// (empty keeps none): a changed password or a suspension must end the browser
// sessions that were opened with the old state.
func (d *DB) DeleteUserSessions(ctx context.Context, userID int64, keep string) (int64, error) {
	res, err := d.sql.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=? AND id<>?`, userID, keep)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteExpiredSessions purges old sessions.
func (d *DB) DeleteExpiredSessions(ctx context.Context) (int64, error) {
	res, err := d.sql.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
