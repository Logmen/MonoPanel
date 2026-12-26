package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"time"
)

// Certificate kinds and statuses.
const (
	CertKindACME       = "acme"
	CertKindCustom     = "custom"
	CertKindSelfSigned = "selfsigned"

	CertPending = "pending"
	CertValid   = "valid"
	CertError   = "error"
	// CertExpired is never stored: the API reports a valid certificate
	// whose NotAfter has passed so (nothing else changes the record once it
	// runs out — an imported one is never renewed).
	CertExpired = "expired"

	// DefaultCertKeyType is the key type of a record that names none: the
	// certificate minimum's ECDSA P-384 (acme.DefaultKeyType, which the API
	// checks this against; the store does not import the ACME client).
	DefaultCertKeyType = "ec384"
)

// Certificate is a TLS certificate managed by the panel. Name is the primary
// hostname and the directory under <data>/certs/.
type Certificate struct {
	ID           int64      `json:"id"`
	UserID       *int64     `json:"user_id,omitempty"`
	Name         string     `json:"name"`
	Names        []string   `json:"names"`
	Kind         string     `json:"kind"`
	DirectoryURL string     `json:"directory_url,omitempty"`
	KeyType      string     `json:"key_type"`
	Email        string     `json:"email,omitempty"`
	Issuer       string     `json:"issuer,omitempty"`
	Serial       string     `json:"serial,omitempty"`
	NotBefore    *time.Time `json:"not_before,omitempty"`
	NotAfter     *time.Time `json:"not_after,omitempty"`
	AutoRenew    bool       `json:"auto_renew"`
	Status       string     `json:"status"`
	LastError    string     `json:"last_error,omitempty"`
	LastAttempt  *time.Time `json:"last_attempt,omitempty"`
	// UsedByPanel and UsedBySites are computed by the API for every
	// certificate it returns (the list and a single one): a certificate
	// somebody serves cannot simply be deleted.
	UsedByPanel bool     `json:"used_by_panel"`
	UsedBySites []string `json:"used_by_sites"`
	// LeafKey, BelowMinimum, EarlyRenewal and RenewsSoon are computed by
	// the API from the certificate file, never stored: the key the
	// certificate has now (ec256, ec384, rsa2048, …; for an ACME record the
	// API reports in KeyType what it orders next — the stored type moved up
	// to the minimum, the stored one staying as it is for a panel of an
	// older version), whether that key is below the minimum (ECDSA P-384 /
	// RSA-3072), whether the renewal loop replaces it ahead of time (an
	// ACME certificate that renews itself, while the early renewal is on),
	// and whether, below the minimum, it is within the 30 days before its
	// end that the ordinary renewal takes, at the minimum, whatever the
	// early renewal says.
	LeafKey      string `json:"leaf_key,omitempty"`
	BelowMinimum bool   `json:"below_minimum,omitempty"`
	EarlyRenewal bool   `json:"early_renewal,omitempty"`
	RenewsSoon   bool   `json:"renews_soon,omitempty"`
	CertPath     string `json:"cert_path,omitempty"`
	KeyPath      string `json:"key_path,omitempty"`
	ChainPath    string `json:"chain_path,omitempty"`
	DNSProvider  string `json:"dns_provider,omitempty"`
	// CA is the authority (Authority.Name) an ACME certificate is ordered
	// from and renewed at; empty for the CA of DirectoryURL without keys of
	// a subscription, Let's Encrypt.
	CA        string `json:"ca,omitempty"`
	CreatedAt Time   `json:"created_at"`
	UpdatedAt Time   `json:"updated_at"`
}

const certCols = `id, user_id, name, names, kind, directory_url, key_type, email, issuer, serial, not_before, not_after, auto_renew, status, last_error, last_attempt, cert_path, key_path, chain_path, created_at, updated_at, dns_provider, ca`

func scanCert(s scanner) (*Certificate, error) {
	var c Certificate
	var userID sql.NullInt64
	var names, created, updated string
	var nb, na, la sql.NullString
	var auto int
	if err := s.Scan(&c.ID, &userID, &c.Name, &names, &c.Kind, &c.DirectoryURL, &c.KeyType, &c.Email, &c.Issuer, &c.Serial, &nb, &na, &auto, &c.Status, &c.LastError, &la, &c.CertPath, &c.KeyPath, &c.ChainPath, &created, &updated, &c.DNSProvider, &c.CA); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if userID.Valid {
		v := userID.Int64
		c.UserID = &v
	}
	_ = json.Unmarshal([]byte(names), &c.Names)
	if c.Names == nil {
		c.Names = []string{}
	}
	c.NotBefore, c.NotAfter, c.LastAttempt = parseTimePtr(nb), parseTimePtr(na), parseTimePtr(la)
	c.AutoRenew = auto != 0
	c.CreatedAt, c.UpdatedAt = Time(parseTime(created)), Time(parseTime(updated))
	return &c, nil
}

func nullInt64Ptr(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

// UpsertCertificate inserts or updates by name and fills ID.
func (d *DB) UpsertCertificate(ctx context.Context, c *Certificate) error {
	if c.Names == nil {
		c.Names = []string{c.Name}
	}
	names, _ := json.Marshal(c.Names)
	if c.Kind == "" {
		c.Kind = CertKindACME
	}
	if c.KeyType == "" {
		c.KeyType = DefaultCertKeyType
	}
	if c.Status == "" {
		c.Status = CertPending
	}
	ts := now()
	err := d.sql.QueryRowContext(ctx, `INSERT INTO certificates(user_id, name, names, kind, directory_url, key_type, email, issuer, serial, not_before, not_after, auto_renew, status, last_error, last_attempt, cert_path, key_path, chain_path, dns_provider, ca, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET user_id=excluded.user_id, names=excluded.names, kind=excluded.kind, directory_url=excluded.directory_url, key_type=excluded.key_type, email=excluded.email,
			issuer=excluded.issuer, serial=excluded.serial, not_before=excluded.not_before, not_after=excluded.not_after, auto_renew=excluded.auto_renew, status=excluded.status,
			last_error=excluded.last_error, last_attempt=excluded.last_attempt, cert_path=excluded.cert_path, key_path=excluded.key_path, chain_path=excluded.chain_path, dns_provider=excluded.dns_provider, ca=excluded.ca, updated_at=excluded.updated_at
		RETURNING id, created_at`,
		nullInt64Ptr(c.UserID), c.Name, string(names), c.Kind, c.DirectoryURL, c.KeyType, c.Email, c.Issuer, c.Serial, timePtrStr(c.NotBefore), timePtrStr(c.NotAfter), boolInt(c.AutoRenew), c.Status, c.LastError, timePtrStr(c.LastAttempt), c.CertPath, c.KeyPath, c.ChainPath, c.DNSProvider, c.CA, ts, ts).Scan(&c.ID, &ts)
	if err != nil {
		return err
	}
	c.CreatedAt = Time(parseTime(ts))
	c.UpdatedAt = Time(time.Now().UTC())
	return nil
}

// GetCertificate returns a certificate by id.
func (d *DB) GetCertificate(ctx context.Context, id int64) (*Certificate, error) {
	return scanCert(d.sql.QueryRowContext(ctx, `SELECT `+certCols+` FROM certificates WHERE id=?`, id))
}

// GetCertificateByName returns a certificate by primary name.
func (d *DB) GetCertificateByName(ctx context.Context, name string) (*Certificate, error) {
	return scanCert(d.sql.QueryRowContext(ctx, `SELECT `+certCols+` FROM certificates WHERE name=?`, name))
}

// ListCertificates returns all certificates ordered by name.
func (d *DB) ListCertificates(ctx context.Context) ([]*Certificate, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT `+certCols+` FROM certificates ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Certificate
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListCertificatesForRenewal returns ACME certificates with auto-renew whose
// expiry is before the given time (or unknown) and that are not mid-issue.
func (d *DB) ListCertificatesForRenewal(ctx context.Context, before time.Time) ([]*Certificate, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT `+certCols+` FROM certificates WHERE auto_renew=1 AND kind=? AND status<>? AND (not_after IS NULL OR not_after < ?) ORDER BY not_after`,
		CertKindACME, CertPending, before.UTC().Format(timeFormat))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Certificate
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CertNamesOnce lists each name of every stored certificate once: two
// spellings of a name (case, a trailing dot, an address written out) are
// one, and the first of them stays where it is. A certificate OpenSSL 4 made
// carries its first name twice — it copies the CN into the SAN it is given —
// and up to 0.9.13 the record listed it twice (mp ssl list, the Web UI, the
// names a renewal ordered). It returns the names of the records it changed.
// A record is written only while its names are still the ones read: one
// a renewal saved meanwhile keeps what the renewal wrote.
func (d *DB) CertNamesOnce(ctx context.Context) ([]string, error) {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	type fix struct {
		id        int64
		name, was string
		names     []string
	}
	// Read to the end before anything is written: the transaction is on
	// one connection.
	fixes, err := func() ([]fix, error) {
		rows, err := tx.QueryContext(ctx, `SELECT id, name, names FROM certificates ORDER BY id`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []fix
		for rows.Next() {
			var f fix
			if err := rows.Scan(&f.id, &f.name, &f.was); err != nil {
				return nil, err
			}
			var names []string
			if json.Unmarshal([]byte(f.was), &names) != nil {
				continue
			}
			if f.names = namesOnce(names); len(f.names) < len(names) {
				out = append(out, f)
			}
		}
		return out, rows.Err()
	}()
	if err != nil {
		return nil, err
	}
	var changed []string
	for _, f := range fixes {
		raw, _ := json.Marshal(f.names)
		res, err := tx.ExecContext(ctx, `UPDATE certificates SET names=? WHERE id=? AND names=?`, string(raw), f.id, f.was)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			changed = append(changed, f.name)
		}
	}
	return changed, tx.Commit()
}

// namesOnce is names with each name once, the first spelling of it kept.
func namesOnce(names []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(names))
	for _, n := range names {
		key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if ip := net.ParseIP(key); ip != nil {
			key = ip.String()
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, n)
	}
	return out
}

// SetCertificateStatus records the outcome of an issue attempt.
func (d *DB) SetCertificateStatus(ctx context.Context, id int64, status, lastError string) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE certificates SET status=?, last_error=?, last_attempt=?, updated_at=? WHERE id=?`, status, lastError, now(), now(), id)
	return err
}

// SetCertificateOwner gives a certificate to another account.
func (d *DB) SetCertificateOwner(ctx context.Context, id, userID int64) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE certificates SET user_id=?, updated_at=? WHERE id=?`, userID, now(), id)
	return err
}

// DeleteCertificate removes the row. The sites that referenced it lose the
// reference (the foreign key sets it to NULL) and with it their claim to it:
// a site still marked as given it by hand would hold on to whatever its next
// apply picks in its place (sites.cert_pinned) — and one with SSL off, which
// the panel lets the certificate go from, may hold the reference.
func (d *DB) DeleteCertificate(ctx context.Context, id int64) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if _, err := tx.ExecContext(ctx, `UPDATE sites SET cert_pinned=0 WHERE certificate_id=? AND cert_pinned<>0`, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM certificates WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// FindCertificate picks the certificate a name given by a person means: the
// one whose record has that name — the name mp ssl list shows, and the
// directory under <data>/certs/ — else the one that carries the name among
// its names. Several carrying it and none named so is a question only the
// person can answer: c is nil then and candidates lists them. A wildcard
// that merely covers the name does not count: *.example.com is not
// www.example.com's certificate by name.
func FindCertificate(certs []*Certificate, ref string) (c *Certificate, candidates []*Certificate) {
	ref = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ref), "."))
	for _, c := range certs {
		if c.Name == ref {
			return c, nil
		}
	}
	for _, c := range certs {
		for _, n := range c.Names {
			if strings.EqualFold(strings.TrimSuffix(n, "."), ref) {
				candidates = append(candidates, c)
				break
			}
		}
	}
	if len(candidates) == 1 {
		return candidates[0], nil
	}
	return nil, candidates
}

// CertDay is the day a certificate's validity starts or ends, in UTC and
// saying so: the CLI, the TUI, the Web UI, the doctor and the job logs all
// show the same date for the same instant, wherever they run (a host east
// of UTC would otherwise show the next day in some places).
func CertDay(t time.Time) string {
	return t.UTC().Format("2006-01-02") + " UTC"
}

// CertExpiredAt says whether a certificate's validity has run out by now.
func CertExpiredAt(notAfter *time.Time, now time.Time) bool {
	return notAfter != nil && !now.Before(*notAfter)
}
