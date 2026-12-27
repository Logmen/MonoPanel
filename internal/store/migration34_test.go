package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// A database of 0.9.17 upgrades with its jobs and its audit log as they
// were — nothing goes with the migration itself —, what it finished can be
// cleaned and pruned after it, and a panel of that version, back on the
// upgraded one, queues and finishes jobs still.
func TestMigrationQueueAndRetention(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "panel.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	const (
		oldJob = `INSERT INTO jobs(type, lock_key, status, payload, progress, log, error, requested_by, idempotency_key, created_at, started_at, finished_at)
			VALUES('user.provision', 'user:alex', ?, '{"user_id":1,"password_enc":"v1:c2VjcmV0"}', 100, 'done', '', 'admin', ?, ?, ?, ?)`
		oldEntry = `INSERT INTO audit_log(ts, actor, action, target, ip, result, details) VALUES(?, 'alex', 'site.create', 'example.com', '203.0.113.5', 'ok', '{}')`
	)
	for _, stmt := range append([]string{
		`DELETE FROM schema_migrations WHERE version >= 34`,
		`DROP INDEX jobs_served`, `DROP INDEX jobs_finished`, `DROP INDEX audit_ts`, `DROP INDEX audit_actor`, `DROP INDEX audit_denied`,
	}, before0035...) {
		if _, err := db.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	long, recent := "2026-01-01T00:00:00.5Z", time.Now().UTC().Format(timeFormat)
	for _, a := range [][]any{{"done", nil, long, long, long}, {"queued", "backup:1:2026", recent, nil, nil}, {"done", nil, recent, recent, recent}} {
		if _, err := db.SQL().ExecContext(ctx, oldJob, a...); err != nil {
			t.Fatal(err)
		}
	}
	for _, ts := range []string{long, recent} {
		if _, err := db.SQL().ExecContext(ctx, oldEntry, ts); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = Open(ctx, path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	count := func(q string) (n int) {
		t.Helper()
		if err := db.SQL().QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT count(*) FROM jobs WHERE payload LIKE '%v1:c2VjcmV0%'`); n != 3 {
		t.Fatalf("jobs after the migration: %d", n)
	}
	if n := count(`SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN ('jobs_served','jobs_finished','audit_ts','audit_actor','audit_denied')`); n != 5 {
		t.Fatalf("indexes: %d", n)
	}
	if next, err := db.RedactEndedJobs(ctx, 0, 100); next != 0 || err != nil {
		t.Fatalf("redact: %d %v", next, err)
	}
	if n := count(`SELECT count(*) FROM jobs WHERE payload LIKE '%v1:c2VjcmV0%' AND status='queued'`); n != 1 || count(`SELECT count(*) FROM jobs WHERE payload LIKE '%v1:c2VjcmV0%'`) != 1 {
		t.Fatalf("the queued job needs its secret, the ended ones do not: %d", n)
	}
	cutoff := time.Now().AddDate(0, 0, -30)
	if n, err := db.PruneJobs(ctx, cutoff, 100); n != 1 || err != nil {
		t.Fatalf("jobs pruned: %d %v", n, err)
	}
	if n, err := db.PruneAudit(ctx, cutoff, 100); n != 1 || err != nil {
		t.Fatalf("entries pruned: %d %v", n, err)
	}
	if _, err := db.SQL().ExecContext(ctx, oldJob, "queued", nil, recent, nil, nil); err != nil {
		t.Fatalf("the insert of an older panel: %v", err)
	}
	if j, err := db.ClaimJob(ctx, "w"); err != nil || j.ID != 2 {
		t.Fatalf("claimed: %+v %v", j, err)
	}
}
