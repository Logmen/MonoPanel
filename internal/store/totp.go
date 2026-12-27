package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// How the code step of an account closes: a few wrong codes are free, then it
// is shut for a minute, for two after the next wrong one, and so on up to
// some hours. Only who has the password gets to that step, so nobody else
// can shut it to the account's owner; and a new password opens it again.
const (
	totpFreeMisses  = 5
	totpFirstPause  = 60
	totpLongestStop = 6 * 3600
)

// TOTP returns the encrypted secret and whether 2FA is enabled.
func (d *DB) TOTP(ctx context.Context, userID int64) (secretEnc string, enabled bool, err error) {
	var en int
	err = d.sql.QueryRowContext(ctx, `SELECT totp_secret_enc, totp_enabled FROM users WHERE id=?`, userID).Scan(&secretEnc, &en)
	return secretEnc, en != 0, err
}

// SetTOTP stores the secret and enabled flag. A new secret (setup, disable,
// an administrator's reset) starts the record of used codes afresh; the
// same secret switched on keeps it, so the code that confirmed 2FA does not
// sign in afterwards. Whichever it is, the code step is open again.
func (d *DB) SetTOTP(ctx context.Context, userID int64, secretEnc string, enabled bool) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE users SET totp_last_step = CASE WHEN totp_secret_enc = ? THEN totp_last_step ELSE 0 END,
		totp_secret_enc=?, totp_enabled=?, totp_misses=0, totp_closed_until=0, updated_at=? WHERE id=?`, secretEnc, secretEnc, boolInt(enabled), now(), userID)
	return err
}

// TryTOTP counts a try at the account's one-time code, before the code is
// looked at: many tries at once cannot all pass while none is counted yet.
// wait is 0 when the code may be looked at, or for how long the code step is
// still closed; next is for how long it closes now unless the code is right
// (PassTOTP takes the count back).
func (d *DB) TryTOTP(ctx context.Context, userID int64, at time.Time) (wait, next time.Duration, err error) {
	t := at.Unix()
	var until int64
	err = d.sql.QueryRowContext(ctx, `UPDATE users SET totp_misses = totp_misses + 1,
		totp_closed_until = CASE WHEN totp_misses + 1 < ? THEN 0 ELSE ? + min(? << min(totp_misses + 1 - ?, 20), ?) END
		WHERE id=? AND totp_closed_until <= ? RETURNING totp_closed_until`, totpFreeMisses, t, totpFirstPause, totpFreeMisses, totpLongestStop, userID, t).Scan(&until)
	if err == nil {
		return 0, time.Duration(max(until-t, 0)) * time.Second, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, 0, err
	}
	if err := d.sql.QueryRowContext(ctx, `SELECT totp_closed_until FROM users WHERE id=?`, userID).Scan(&until); errors.Is(err, sql.ErrNoRows) {
		return 0, 0, ErrNotFound
	} else if err != nil {
		return 0, 0, err
	}
	// Opened in between: the next try finds it so.
	return time.Duration(max(until-t, 1)) * time.Second, 0, nil
}

// PassTOTP forgets the account's wrong codes: a right one was given.
func (d *DB) PassTOTP(ctx context.Context, userID int64) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE users SET totp_misses=0, totp_closed_until=0 WHERE id=?`, userID)
	return err
}

// ClaimTOTPStep records that a one-time code of the time step was used, and
// reports false when that step or a later one was used already: a code
// signs in once (RFC 6238 §5.2). One statement, so two sign-ins with the
// same code at once cannot both pass.
func (d *DB) ClaimTOTPStep(ctx context.Context, userID, step int64) (bool, error) {
	res, err := d.sql.ExecContext(ctx, `UPDATE users SET totp_last_step=? WHERE id=? AND totp_last_step < ?`, step, userID, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
