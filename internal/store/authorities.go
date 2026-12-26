package store

import (
	"context"
	"database/sql"
	"errors"
)

// Authority is a certificate authority that takes orders with the keys of a
// subscription (ACME external account binding), as Sectigo does. The
// certificates ordered there carry its name (Certificate.CA).
type Authority struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	DirectoryURL string `json:"directory_url"`
	// EABKeyID tells the subscription ("EAB MAC ID"); its key is stored
	// encrypted and never leaves the panel.
	EABKeyID   string `json:"eab_kid"`
	EABKeyEnc  string `json:"-"`
	AccountURL string `json:"account_url,omitempty"`
	CreatedAt  Time   `json:"created_at"`
	UpdatedAt  Time   `json:"updated_at"`
}

const authorityCols = `id, name, directory_url, eab_kid, eab_hmac_enc, account_url, created_at, updated_at`

func scanAuthority(s scanner) (*Authority, error) {
	var a Authority
	var created, updated string
	if err := s.Scan(&a.ID, &a.Name, &a.DirectoryURL, &a.EABKeyID, &a.EABKeyEnc, &a.AccountURL, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	a.CreatedAt, a.UpdatedAt = Time(parseTime(created)), Time(parseTime(updated))
	return &a, nil
}

// CreateAuthority inserts an authority; ErrExists when its name, or its
// subscription at the same directory, is there already.
func (d *DB) CreateAuthority(ctx context.Context, a *Authority) error {
	ts := now()
	err := d.sql.QueryRowContext(ctx, `INSERT INTO acme_authorities(name, directory_url, eab_kid, eab_hmac_enc, account_url, created_at, updated_at) VALUES(?,?,?,?,?,?,?) RETURNING id`,
		a.Name, a.DirectoryURL, a.EABKeyID, a.EABKeyEnc, a.AccountURL, ts, ts).Scan(&a.ID)
	if err != nil {
		if isUnique(err) {
			return ErrExists
		}
		return err
	}
	a.CreatedAt, a.UpdatedAt = Time(parseTime(ts)), Time(parseTime(ts))
	return nil
}

// UpdateAuthorityKeys writes an authority's keys and the account they made.
func (d *DB) UpdateAuthorityKeys(ctx context.Context, a *Authority) error {
	ts := now()
	res, err := d.sql.ExecContext(ctx, `UPDATE acme_authorities SET eab_kid=?, eab_hmac_enc=?, account_url=?, updated_at=? WHERE id=?`, a.EABKeyID, a.EABKeyEnc, a.AccountURL, ts, a.ID)
	if err != nil {
		if isUnique(err) {
			return ErrExists
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	a.UpdatedAt = Time(parseTime(ts))
	return nil
}

// GetAuthority returns an authority by name.
func (d *DB) GetAuthority(ctx context.Context, name string) (*Authority, error) {
	return scanAuthority(d.sql.QueryRowContext(ctx, `SELECT `+authorityCols+` FROM acme_authorities WHERE name=?`, name))
}

// ListAuthorities returns all authorities.
func (d *DB) ListAuthorities(ctx context.Context) ([]*Authority, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT `+authorityCols+` FROM acme_authorities ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Authority{}
	for rows.Next() {
		a, err := scanAuthority(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteAuthority removes an authority that no certificate is ordered from;
// ErrInUse when one is (checked with the removal: an order may come between
// a look at the certificates and this).
func (d *DB) DeleteAuthority(ctx context.Context, name string) error {
	res, err := d.sql.ExecContext(ctx, `DELETE FROM acme_authorities WHERE name=?1 AND NOT EXISTS (SELECT 1 FROM certificates WHERE ca=?1)`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	if _, err := d.GetAuthority(ctx, name); err != nil {
		return err
	}
	return ErrInUse
}
