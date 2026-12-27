package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"monopanel/internal/secrets"
)

// The secrets among the rows — the variables of apps, the password in a
// repository's address, the webhooks — are encrypted with the panel's key,
// which is kept outside the database: a copy of the file alone gives none of
// them away. Versions before 0.9.18 kept these in the clear and cannot read
// them encrypted, so writing them so has a beginning (SealSecrets, once the
// update to this version stands) and a way back (UnsealSecrets, before an
// older version is installed over this one); reading takes both forms always.

// sealedPrefix begins what the key encrypted (secrets.Box). No value kept
// here begins so in the clear: variables are a JSON list, and a repository is
// a path or one of restic's schemes.
const sealedPrefix = "v1:"

// settingSealed is there while secrets are written encrypted. It is looked up
// at every such write, which are few: the way back runs in another process
// than the API.
const settingSealed = "secrets.sealed"

// settingUnsealed is there from the way back on until this version starts
// again (SealAgain): the panel that runs meanwhile, for as long as it takes to
// replace it, must not encrypt anew what the older version is to read.
const settingUnsealed = "secrets.unsealed"

// ErrNoKey is returned where a secret has to be written encrypted and the
// panel could not read its key.
var ErrNoKey = errors.New("the panel's secret key is unavailable: secrets are kept encrypted with it")

// ErrSealed is returned for a secret the panel's key does not open: the
// database came from another server without its key, or the key was replaced.
var ErrSealed = errors.New("it is encrypted with another secret key than this server has")

// UseKey gives the database the panel's key.
func (d *DB) UseKey(k *secrets.Box) { d.key = k }

// Seal is a secret as it is to be stored now: encrypted, or as it is while
// the encrypting has not begun.
func (d *DB) Seal(ctx context.Context, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if _, err := d.GetSetting(ctx, settingSealed); errors.Is(err, ErrNotFound) {
		return plain, nil
	} else if err != nil {
		return "", err
	}
	if d.key == nil {
		return "", ErrNoKey
	}
	return d.key.Encrypt(plain)
}

// Unseal is a stored secret, whichever way it was stored.
func (d *DB) Unseal(stored string) (string, error) {
	if !strings.HasPrefix(stored, sealedPrefix) {
		return stored, nil
	}
	if d.key == nil {
		return "", ErrNoKey
	}
	plain, err := d.key.Decrypt(stored)
	if err != nil {
		return "", ErrSealed
	}
	return plain, nil
}

// SealSecrets has secrets written encrypted from now on and encrypts those
// that are not yet; it returns how many those were. It is run at every start:
// after a time under an older version there are new ones in the clear.
func (d *DB) SealSecrets(ctx context.Context) (int, error) {
	if d.key == nil {
		return 0, ErrNoKey
	}
	// One statement: the way back may begin at this very moment.
	if _, err := d.sql.ExecContext(ctx, `INSERT INTO settings(key, value) SELECT ?, '1' WHERE NOT EXISTS (SELECT 1 FROM settings WHERE key=?)
		ON CONFLICT(key) DO UPDATE SET value='1'`, settingSealed, settingUnsealed); err != nil {
		return 0, err
	}
	return d.convertSecrets(ctx, func(stored string) (string, error) {
		if strings.HasPrefix(stored, sealedPrefix) {
			return stored, nil
		}
		return d.Seal(ctx, stored)
	})
}

// SealAgain ends what UnsealSecrets began: this version has started.
func (d *DB) SealAgain(ctx context.Context) error { return d.DeleteSetting(ctx, settingUnsealed) }

// UnsealSecrets has secrets written as they are again and decrypts the stored
// ones. One the key does not open stays as it is and is named in the error;
// the others are done all the same.
func (d *DB) UnsealSecrets(ctx context.Context) (int, error) {
	if err := d.SetSetting(ctx, settingUnsealed, "1"); err != nil {
		return 0, err
	}
	if err := d.DeleteSetting(ctx, settingSealed); err != nil {
		return 0, err
	}
	return d.convertSecrets(ctx, d.Unseal)
}

// convertSecrets rewrites the secrets of the rows that f changes. A row that
// was written meanwhile is left alone: whoever wrote it went by the setting,
// which is set or gone before the first row is read.
func (d *DB) convertSecrets(ctx context.Context, f func(string) (string, error)) (int, error) {
	changed := 0
	var failed []error
	for _, c := range []struct{ what, list, update string }{
		{"variables of the app", `SELECT id, name, env FROM apps WHERE env NOT IN ('', '[]')`, `UPDATE apps SET env=? WHERE id=? AND env=?`},
		{"repository of the backup target", `SELECT id, name, repository FROM backup_targets`, `UPDATE backup_targets SET repository=? WHERE id=? AND repository=?`},
	} {
		list, err := d.textRows(ctx, c.list)
		if err != nil {
			return changed, err
		}
		for _, r := range list {
			name, value := r.texts[0], r.texts[1]
			if !strings.HasPrefix(value, sealedPrefix) && !strings.HasPrefix(value, "[") && !secrets.InURL(value) {
				continue // an address without a password
			}
			v, err := f(value)
			if err != nil {
				failed = append(failed, fmt.Errorf("%s %s: %w", c.what, name, err))
				continue
			}
			if v == value {
				continue
			}
			res, err := d.sql.ExecContext(ctx, c.update, v, r.id, value)
			if err != nil {
				return changed, err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				changed++
			}
		}
	}
	return changed, errors.Join(failed...)
}

// ReplaceSetting changes a setting that still has the value it was read with;
// it tells whether it had.
func (d *DB) ReplaceSetting(ctx context.Context, key, was, value string) (bool, error) {
	res, err := d.sql.ExecContext(ctx, `UPDATE settings SET value=? WHERE key=? AND value=?`, value, key, was)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// sealEnv is the variables of an app as apps.env keeps them.
func (d *DB) sealEnv(ctx context.Context, env []string) (string, error) {
	if len(env) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return d.Seal(ctx, string(b))
}

// sealRepository is a repository's address as backup_targets keeps it:
// encrypted where a password is in it.
func (d *DB) sealRepository(ctx context.Context, repo string) (string, error) {
	if !secrets.InURL(repo) {
		return repo, nil
	}
	return d.Seal(ctx, repo)
}
