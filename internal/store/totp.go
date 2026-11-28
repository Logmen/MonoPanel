package store

import "context"

// TOTP returns the encrypted secret and whether 2FA is enabled.
func (d *DB) TOTP(ctx context.Context, userID int64) (secretEnc string, enabled bool, err error) {
	var en int
	err = d.sql.QueryRowContext(ctx, `SELECT totp_secret_enc, totp_enabled FROM users WHERE id=?`, userID).Scan(&secretEnc, &en)
	return secretEnc, en != 0, err
}

// SetTOTP stores the secret and enabled flag. A new secret (setup, disable,
// an administrator's reset) starts the record of used codes afresh; the
// same secret switched on keeps it, so the code that confirmed 2FA does not
// sign in afterwards.
func (d *DB) SetTOTP(ctx context.Context, userID int64, secretEnc string, enabled bool) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE users SET totp_last_step = CASE WHEN totp_secret_enc = ? THEN totp_last_step ELSE 0 END,
		totp_secret_enc=?, totp_enabled=?, updated_at=? WHERE id=?`, secretEnc, secretEnc, boolInt(enabled), now(), userID)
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
