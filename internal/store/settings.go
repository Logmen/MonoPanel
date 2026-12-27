package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// GetSetting returns a raw setting value.
func (d *DB) GetSetting(ctx context.Context, key string) (string, error) {
	var v string
	err := d.sql.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return v, err
}

// SetSetting upserts a setting.
func (d *DB) SetSetting(ctx context.Context, key, value string) error {
	_, err := d.sql.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// DeleteSetting removes a setting; one that is not there is no error.
func (d *DB) DeleteSetting(ctx context.Context, key string) error {
	_, err := d.sql.ExecContext(ctx, `DELETE FROM settings WHERE key=?`, key)
	return err
}

// AuditEntry is one line of the audit log.
type AuditEntry struct {
	ID      int64          `json:"id"`
	Time    time.Time      `json:"ts"`
	Actor   string         `json:"actor"`
	Action  string         `json:"action"`
	Target  string         `json:"target,omitempty"`
	IP      string         `json:"ip,omitempty"`
	Result  string         `json:"result"`
	Details map[string]any `json:"details,omitempty"`
}

// SetAuditSink adds a second destination for every audit entry — the API
// mirrors the log to a file for people who read logs on disk.
func (d *DB) SetAuditSink(sink func(AuditEntry)) { d.auditSink = sink }

// Audit appends an entry.
func (d *DB) Audit(ctx context.Context, e AuditEntry) error {
	if e.Result == "" {
		e.Result = "ok"
	}
	details := "{}"
	if e.Details != nil {
		b, _ := json.Marshal(e.Details)
		details = string(b)
	}
	ts := now()
	res, err := d.sql.ExecContext(ctx, `INSERT INTO audit_log(ts, actor, action, target, ip, result, details) VALUES(?,?,?,?,?,?,?)`,
		ts, e.Actor, e.Action, e.Target, e.IP, e.Result, details)
	if err == nil && d.auditSink != nil {
		e.ID, _ = res.LastInsertId()
		e.Time = parseTime(ts)
		d.auditSink(e)
	}
	if err == nil && e.Result == auditDenied && d.denied.Add(1)%auditDeniedEvery == 0 {
		// The cap holds between the hourly passes too: each portion is
		// more than what came since the last one.
		_, _ = d.PruneDenied(ctx, e.Action, AuditDeniedKept, 5*auditDeniedEvery)
	}
	return err
}

const (
	// auditDenied is the result of an entry for a request that was refused.
	auditDenied = "denied"
	// AuditDeniedKept is how many of those the database keeps of each action,
	// the newest ones. Anybody who reaches the panel's port can have one
	// written — a sign-in with a wrong password — as often as the limiter of
	// sign-ins lets each address; the file of the audit log has every one of
	// them for as long as its rotation keeps it. Counted by action, they do
	// not push out what a stranger cannot write: a second factor refused
	// after the right password, a refused change of a password.
	AuditDeniedKept = 20000
	// auditDeniedEvery is how many of them come between two looks at the cap.
	auditDeniedEvery = 100
)

// PruneAudit removes up to limit audit entries older than before, the oldest
// first, and returns how many went. The newest entry stays whatever its age:
// SQLite gives the id after the highest one to the next, and an id names one
// entry only.
func (d *DB) PruneAudit(ctx context.Context, before time.Time, limit int) (int64, error) {
	res, err := d.sql.ExecContext(ctx, `DELETE FROM audit_log WHERE id IN (
		SELECT id FROM audit_log WHERE ts<? AND id<(SELECT MAX(id) FROM audit_log) ORDER BY ts LIMIT ?)`, before.UTC().Format(timeFormat), limit)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneDenied removes up to limit entries of refused requests for an action,
// the oldest first, that have more than keep newer ones of it, and returns
// how many went.
func (d *DB) PruneDenied(ctx context.Context, action string, keep, limit int) (int64, error) {
	res, err := d.sql.ExecContext(ctx, `DELETE FROM audit_log WHERE id IN (
		SELECT id FROM audit_log WHERE result='denied' AND action=? AND id<=(SELECT id FROM audit_log WHERE result='denied' AND action=? ORDER BY id DESC LIMIT 1 OFFSET ?)
			AND id<(SELECT MAX(id) FROM audit_log) ORDER BY id LIMIT ?)`, action, action, keep, limit)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeniedActions lists the actions the audit log has refused requests of.
func (d *DB) DeniedActions(ctx context.Context) ([]string, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT DISTINCT action FROM audit_log WHERE result='denied'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AuditFilter narrows ListAudit: an empty field matches everything, Action
// matches a literal prefix, case and all ("auth." is every sign-in event; a
// "%" or "_" in it is that character, not a LIKE wildcard).
type AuditFilter struct {
	Limit  int
	Actor  string
	Action string
	// Former adds the entries of the removed accounts that had the login
	// Actor (FormerLogin): for administrators, never for an account that
	// asks for its own.
	Former bool
}

// ListAudit returns the newest entries.
func (d *DB) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	// Each condition only when it is asked for: an "(? = '' OR actor = ?)"
	// has SQLite read the whole log for an account with few entries, where
	// "actor = ?" finds them in the index.
	q, args := `SELECT id, ts, actor, action, target, ip, result, details FROM audit_log WHERE 1=1`, []any{}
	if f.Actor != "" {
		if f.Former {
			q += ` AND (actor=? OR substr(actor, 1, length(?) + 1) = ? || '#')`
			args = append(args, f.Actor, f.Actor, f.Actor)
		} else {
			q += ` AND actor=?`
			args = append(args, f.Actor)
		}
	}
	if f.Action != "" {
		q += ` AND substr(action, 1, length(?))=?`
		args = append(args, f.Action, f.Action)
	}
	rows, err := d.sql.QueryContext(ctx, q+` ORDER BY id DESC LIMIT ?`, append(args, f.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts, details string
		if err := rows.Scan(&e.ID, &ts, &e.Actor, &e.Action, &e.Target, &e.IP, &e.Result, &details); err != nil {
			return nil, err
		}
		e.Time = parseTime(ts)
		_ = json.Unmarshal([]byte(details), &e.Details)
		out = append(out, e)
	}
	return out, rows.Err()
}
