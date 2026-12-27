package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// signInNetworksKept is how many networks of an account are remembered, the
// latest ones.
const signInNetworksKept = 50

// RememberSignIn notes the network (auth.Network) an account signed in from.
func (d *DB) RememberSignIn(ctx context.Context, userID int64, network string) error {
	if network == "" {
		return nil
	}
	if _, err := d.sql.ExecContext(ctx, `INSERT INTO signin_networks(user_id, network, last_at) SELECT id, ?, ? FROM users WHERE id=?
		ON CONFLICT(user_id, network) DO UPDATE SET last_at=excluded.last_at`, network, now(), userID); err != nil {
		return err
	}
	_, err := d.sql.ExecContext(ctx, `DELETE FROM signin_networks WHERE user_id=? AND network NOT IN (
		SELECT network FROM signin_networks WHERE user_id=? ORDER BY last_at DESC LIMIT ?)`, userID, userID, signInNetworksKept)
	return err
}

// SignedInFrom says whether the account signed in from the network since the
// time given.
func (d *DB) SignedInFrom(ctx context.Context, userID int64, network string, since time.Time) (bool, error) {
	var one int
	err := d.sql.QueryRowContext(ctx, `SELECT 1 FROM signin_networks WHERE user_id=? AND network=? AND last_at > ?`, userID, network, since.UTC().Format(timeFormat)).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
