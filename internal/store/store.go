// Package store is the panel's state: SQLite in WAL mode with embedded
// migrations. It is the single source of truth for desired state.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver, keeps the binary CGO-free

	"monopanel/internal/secrets"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

var (
	// ErrNotFound is returned when a row does not exist.
	ErrNotFound = errors.New("not found")
	// ErrExists is returned on unique constraint violations.
	ErrExists = errors.New("already exists")
	// ErrInUse is returned when what is to be removed is still referred to.
	ErrInUse = errors.New("in use")
	// ErrBeingRemoved is returned for a change of a site or an account whose
	// removal is under way: it has its job queued, which must find the row
	// as its removal left it.
	ErrBeingRemoved = errors.New("being removed")
	// ErrSuspended is returned for what the account of a suspended site may
	// not do with it: remove it, or take a name off it.
	ErrSuspended = errors.New("suspended")
	// ErrChanged is returned for a change of a row whose check was made on a
	// field another request has changed since: read again, it may be refused.
	ErrChanged = errors.New("changed meanwhile")
)

// DB wraps the SQLite handle.
type DB struct {
	sql       *sql.DB
	auditSink func(AuditEntry)
	// denied counts the entries of refused requests this process wrote
	// into the audit log (Audit).
	denied atomic.Int64
	// key encrypts the secrets among the rows (seal.go); nil without one.
	key *secrets.Box
}

// Open opens (creating if needed) the database and applies migrations.
func Open(ctx context.Context, path string) (*DB, error) {
	if err := registerFunctions(); err != nil {
		return nil, err
	}
	// secure_delete: what a statement removes or replaces is overwritten in
	// the file, not left in its free space for whoever gets a copy of it.
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)&_pragma=secure_delete(ON)"
	sqldb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	sqldb.SetMaxOpenConns(4)
	if err := sqldb.PingContext(ctx); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	// The database holds password hashes and encrypted secrets.
	_ = os.Chmod(path, 0o640)
	db := &DB{sql: sqldb}
	if err := db.migrate(ctx); err != nil {
		sqldb.Close()
		return nil, err
	}
	if err := db.settleSuspensions(ctx); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("sites: %w", err)
	}
	return db, nil
}

// Close closes the database.
func (d *DB) Close() error { return d.sql.Close() }

// Size is how many bytes of the database file hold something, and how many
// are free pages.
func (d *DB) Size(ctx context.Context) (used, free int64, err error) {
	var pages, unused, size int64
	for _, q := range []struct {
		pragma string
		v      *int64
	}{{"page_count", &pages}, {"freelist_count", &unused}, {"page_size", &size}} {
		if err := d.sql.QueryRowContext(ctx, `PRAGMA `+q.pragma).Scan(q.v); err != nil {
			return 0, 0, err
		}
	}
	return (pages - unused) * size, unused * size, nil
}

// Rebuild writes the database anew without its free space, and with it goes
// what older versions, which did not overwrite what they removed, left
// there: rows deleted long ago, earlier states of rows changed since. The disk
// has to hold what is used twice more while it lasts. Nobody writes meanwhile
// — about a second for 150 MB on a fast disk, seven for 800 —, and limit does
// not bound all of it: SQLite makes a copy first, and once limit is over
// that is given up and the database is as it was; writing the copy back, one to
// three times as long, always runs to its end.
func (d *DB) Rebuild(ctx context.Context, limit time.Duration) error {
	schema := func() (v int64, err error) {
		err = d.sql.QueryRowContext(ctx, `PRAGMA schema_version`).Scan(&v)
		return v, err
	}
	was, err := schema()
	if err != nil {
		return err
	}
	vctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	if _, err := d.sql.ExecContext(vctx, `VACUUM`); err != nil {
		// The driver answers with the end of vctx even when the copy was being
		// written back by then. A database written anew counts one more.
		if now, verr := schema(); verr != nil || now == was {
			return err
		}
	}
	return d.Checkpoint(ctx)
}

// OverwriteFree overwrites the free pages alone, for a database Rebuild would
// hold up too long: it fills them with zeros in rows of a table of its own,
// one statement for each step bytes with a pause between two, so that others
// write in between, and removes these rows the same way. What an older
// version left in pages that are partly in use stays until Rebuild.
func (d *DB) OverwriteFree(ctx context.Context, step int64, pause time.Duration) error {
	wait := func() error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pause):
			return nil
		}
	}
	if _, err := d.sql.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS free_space (id INTEGER PRIMARY KEY, zeros BLOB)`); err != nil {
		return err
	}
	_, left, err := d.Size(ctx)
	// Others free pages meanwhile, overwritten already: only as much as there
	// was at the start is filled.
	for ; err == nil && left > 0; left -= step {
		if _, err = d.sql.ExecContext(ctx, `INSERT INTO free_space(zeros) VALUES(zeroblob(?))`, min(left, step)); err == nil {
			err = wait()
		}
	}
	for err == nil {
		var res sql.Result
		if res, err = d.sql.ExecContext(ctx, `DELETE FROM free_space WHERE id=(SELECT MAX(id) FROM free_space)`); err != nil {
			break
		}
		if n, _ := res.RowsAffected(); n == 0 {
			_, err = d.sql.ExecContext(ctx, `DROP TABLE free_space`)
			break
		}
		err = wait()
	}
	if err != nil {
		return err
	}
	return d.Checkpoint(ctx)
}

// Checkpoint moves what the write-ahead log holds into the database file and
// empties the log: until then it keeps earlier states of the pages, those a
// statement has overwritten since included.
func (d *DB) Checkpoint(ctx context.Context) error {
	for try := 0; ; try++ {
		// A checkpoint another connection is at is answered at once, not
		// waited for.
		var busy, frames, moved int
		if err := d.sql.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &moved); err != nil {
			return err
		}
		if busy == 0 {
			return nil
		}
		if try == 20 {
			return errors.New("the write-ahead log is in use")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// SQL exposes the raw handle for ad-hoc queries (diagnostics only).
func (d *DB) SQL() *sql.DB { return d.sql }

func (d *DB) migrate(ctx context.Context) error {
	if _, err := d.sql.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("migrations table: %w", err)
	}
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		verStr, _, _ := strings.Cut(name, "_")
		ver, err := strconv.Atoi(verStr)
		if err != nil {
			return fmt.Errorf("migration %s: bad version prefix", name)
		}
		var applied int
		if err := d.sql.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version=?`, ver).Scan(&applied); err != nil {
			return err
		}
		if applied > 0 {
			continue
		}
		body, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		tx, err := d.sql.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		for _, stmt := range splitStatements(string(body)) {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				tx.Rollback()
				return fmt.Errorf("migration %s: %w\nstatement: %s", name, err, stmt)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, applied_at) VALUES(?,?,?)`, ver, name, now()); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func splitStatements(body string) []string {
	var lines []string
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "--") {
			continue
		}
		lines = append(lines, l)
	}
	var out []string
	for _, s := range strings.Split(strings.Join(lines, "\n"), ";") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// SchemaVersion returns the highest applied migration.
func (d *DB) SchemaVersion(ctx context.Context) (int, error) {
	var v sql.NullInt64
	if err := d.sql.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, err
	}
	return int(v.Int64), nil
}

const timeFormat = time.RFC3339Nano

func now() string { return time.Now().UTC().Format(timeFormat) }

func parseTime(s string) time.Time {
	t, _ := time.Parse(timeFormat, s)
	return t
}

func parseTimePtr(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t := parseTime(ns.String)
	return &t
}

func timePtrStr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(timeFormat)
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullIntPtr(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func intPtr(n sql.NullInt64) *int {
	if !n.Valid {
		return nil
	}
	v := int(n.Int64)
	return &v
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func isForeignKey(err error) bool {
	return err != nil && strings.Contains(err.Error(), "FOREIGN KEY constraint failed")
}

type scanner interface{ Scan(dest ...any) error }
