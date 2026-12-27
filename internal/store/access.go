package store

import "context"

// ListServiceAccess returns the logins of the accounts that may connect to a
// shared service (memcached, sphinx), in order.
func (d *DB) ListServiceAccess(ctx context.Context, service string) ([]string, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT u.login FROM service_access a JOIN users u ON u.id = a.user_id WHERE a.service = ? ORDER BY u.login`, service)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var login string
		if err := rows.Scan(&login); err != nil {
			return nil, err
		}
		out = append(out, login)
	}
	return out, rows.Err()
}

// ChangeServiceAccess puts accounts on the list of a shared service and
// takes others off it, all of it or nothing. One that is there already, or
// is not, is no error.
func (d *DB) ChangeServiceAccess(ctx context.Context, service string, allow, deny []int64) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	for _, id := range allow {
		if _, err := tx.ExecContext(ctx, `INSERT INTO service_access(service, user_id, created_at) VALUES(?,?,?) ON CONFLICT DO NOTHING`, service, id, now()); err != nil {
			return err
		}
	}
	for _, id := range deny {
		if _, err := tx.ExecContext(ctx, `DELETE FROM service_access WHERE service=? AND user_id=?`, service, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
