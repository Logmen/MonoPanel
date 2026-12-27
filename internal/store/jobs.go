package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"monopanel/internal/secrets"
)

// Job statuses.
const (
	JobQueued    = "queued"
	JobRunning   = "running"
	JobDone      = "done"
	JobFailed    = "failed"
	JobCancelled = "cancelled"
)

// Job is a unit of asynchronous work executed by the job runner.
type Job struct {
	ID             int64           `json:"id"`
	Type           string          `json:"type"`
	Payload        json.RawMessage `json:"payload"`
	Status         string          `json:"status"`
	Progress       int             `json:"progress"`
	Message        string          `json:"message"`
	Log            string          `json:"log,omitempty"`
	Error          string          `json:"error,omitempty"`
	RequestedBy    string          `json:"requested_by"`
	LockKey        string          `json:"lock_key,omitempty"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
	Worker         string          `json:"worker,omitempty"`
	CreatedAt      Time            `json:"created_at"`
	StartedAt      *time.Time      `json:"started_at,omitempty"`
	FinishedAt     *time.Time      `json:"finished_at,omitempty"`
}

const jobCols = `id, type, payload, status, progress, message, log, error, requested_by, lock_key, COALESCE(idempotency_key,''), worker, created_at, started_at, finished_at`

func scanJob(s scanner) (*Job, error) {
	var j Job
	var payload, created string
	var started, finished sql.NullString
	if err := s.Scan(&j.ID, &j.Type, &payload, &j.Status, &j.Progress, &j.Message, &j.Log, &j.Error, &j.RequestedBy, &j.LockKey, &j.IdempotencyKey, &j.Worker, &created, &started, &finished); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	j.Payload = json.RawMessage(payload)
	j.CreatedAt = Time(parseTime(created))
	j.StartedAt, j.FinishedAt = parseTimePtr(started), parseTimePtr(finished)
	return &j, nil
}

// JobRedacted stands in a job's payload where a secret was.
const JobRedacted = "[redacted]"

// RedactPayload returns the payload of a job without the secrets it carries:
// the value of every field named <…>_enc, token, password or secret, at any
// depth, becomes JobRedacted. An empty one stays empty — it says that none
// was given. A payload without such a field is returned as it is.
func RedactPayload(p json.RawMessage) json.RawMessage {
	if !bytes.Contains(p, []byte(`_enc"`)) && !bytes.Contains(p, []byte(`"token"`)) &&
		!bytes.Contains(p, []byte(`"password"`)) && !bytes.Contains(p, []byte(`"secret"`)) {
		return p
	}
	// Numbers as they are written: through a float64 a long one comes out
	// as another.
	dec := json.NewDecoder(bytes.NewReader(p))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return p
	}
	redactFields(v)
	b, err := json.Marshal(v)
	if err != nil {
		return p
	}
	return b
}

func redactFields(v any) {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if strings.HasSuffix(k, "_enc") || k == "token" || k == "password" || k == "secret" {
				if sv, ok := val.(string); ok && sv == "" {
					continue
				}
				t[k] = JobRedacted
				continue
			}
			redactFields(val)
		}
	case []any:
		for _, val := range t {
			redactFields(val)
		}
	}
}

// lastQueued is the job queued last of those that wait under a lock key,
// when it is for the very work of another: the same type, payload and
// requester.
const lastQueued = `FROM (SELECT * FROM jobs WHERE lock_key=? AND status=? ORDER BY id DESC LIMIT 1) WHERE type=? AND requested_by=? AND payload=?`

// EnqueueJob inserts a queued job. With an idempotency key that already
// exists, the existing job is loaded into j instead. So is, for a job with a
// lock key and no idempotency key, the job queued last under that lock key
// when the same requester asked for the very same work: it reads what it
// works on when it runs, and so does what this request asks for as well. One
// that runs already may have read it before the request, and is never taken
// for it. Nor is one with another job queued after it — a shell given, taken
// away and given again ends as the last request has it — or another
// requester's, which an ordinary account could not follow.
func (d *DB) EnqueueJob(ctx context.Context, j *Job) error {
	if len(j.Payload) == 0 {
		j.Payload = json.RawMessage("{}")
	}
	if j.IdempotencyKey != "" {
		existing, err := scanJob(d.sql.QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE idempotency_key=?`, j.IdempotencyKey))
		if err == nil {
			*j = *existing
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	same := []any{j.LockKey, JobQueued, j.Type, j.RequestedBy, string(j.Payload)}
	merges := j.IdempotencyKey == "" && j.LockKey != ""
	for {
		ts := now()
		// One statement: of two requests at once one inserts, and the other
		// finds what it inserted.
		err := d.sql.QueryRowContext(ctx, `INSERT INTO jobs(type, payload, status, requested_by, lock_key, idempotency_key, created_at)
			SELECT ?,?,?,?,?,?,? WHERE NOT ? OR NOT EXISTS (SELECT 1 `+lastQueued+`) RETURNING id`,
			append([]any{j.Type, string(j.Payload), JobQueued, j.RequestedBy, j.LockKey, nullStr(j.IdempotencyKey), ts, merges}, same...)...).Scan(&j.ID)
		if err == nil {
			j.Status = JobQueued
			j.CreatedAt = Time(parseTime(ts))
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		queued, err := scanJob(d.sql.QueryRowContext(ctx, `SELECT `+jobCols+` `+lastQueued, same...))
		if err == nil {
			*j = *queued
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		// A worker took it between the two statements, or another job came
		// after it: this request gets a job of its own.
	}
}

// ClaimJob atomically takes a queued job whose lock key is not held by a
// running job and none of whose exclusive types runs: each of the exclusive
// groups is job types of which no two run at the same time, whatever their
// lock keys. A job held back that way stays queued, and the jobs queued
// after it are claimed as before.
//
// The requesters take turns: of those with a job that may run, the one whose
// last job started longest ago is next, with its oldest one. Whoever queued
// a hundred jobs has the others' wait for one of them, not for all. The jobs
// of one lock key run in the order they were queued, whoever asked for them.
//
// It returns nil, nil when nothing is runnable.
func (d *DB) ClaimJob(ctx context.Context, worker string, exclusive ...[]string) (*Job, error) {
	return d.claimJob(ctx, worker, nil, 0, exclusive)
}

// ClaimSpareJob is ClaimJob for a spare worker, one kept for the other jobs
// while jobs of the long types — those that may run for hours — or jobs of
// one requester hold every other worker. It claims no job of the long types,
// and none at all while fewer than busy of them run, unless busy jobs run
// that one requester asked for: then it claims another requester's.
func (d *DB) ClaimSpareJob(ctx context.Context, worker string, long []string, busy int, exclusive ...[]string) (*Job, error) {
	if len(long) == 0 {
		return nil, nil
	}
	return d.claimJob(ctx, worker, long, busy, exclusive)
}

func (d *DB) claimJob(ctx context.Context, worker string, long []string, busy int, exclusive [][]string) (*Job, error) {
	q := `UPDATE jobs SET status=?, started_at=?, worker=? WHERE id = (
			SELECT j.id FROM jobs j
			WHERE j.status=? AND NOT EXISTS (SELECT 1 FROM jobs r WHERE r.status=? AND r.lock_key<>'' AND r.lock_key=j.lock_key)`
	args := []any{JobRunning, now(), worker, JobQueued, JobRunning}
	if len(long) > 0 {
		in := strings.TrimSuffix(strings.Repeat("?,", len(long)), ",")
		q += `
			AND j.type NOT IN (` + in + `)
			AND ((SELECT COUNT(*) FROM jobs r WHERE r.status=? AND r.type IN (` + in + `)) >= ?
				OR (SELECT COUNT(*) >= ? AND COUNT(DISTINCT r.requested_by)=1 AND MAX(r.requested_by)<>j.requested_by FROM jobs r WHERE r.status=?))`
		for _, t := range long {
			args = append(args, t)
		}
		args = append(args, JobRunning)
		for _, t := range long {
			args = append(args, t)
		}
		args = append(args, busy, busy, JobRunning)
	}
	// held says that an exclusive group holds the job under the alias back.
	held := func(alias string) string {
		cond := []string{"0"}
		for _, types := range exclusive {
			if len(types) == 0 {
				continue
			}
			in := strings.TrimSuffix(strings.Repeat("?,", len(types)), ",")
			cond = append(cond, `(`+alias+`.type IN (`+in+`) AND EXISTS (SELECT 1 FROM jobs r WHERE r.status=? AND r.type IN (`+in+`)))`)
			for _, t := range types {
				args = append(args, t)
			}
			args = append(args, JobRunning)
			for _, t := range types {
				args = append(args, t)
			}
		}
		return `(` + strings.Join(cond, " OR ") + `)`
	}
	q += `
			AND NOT ` + held("j")
	args = append(args, JobQueued)
	q += `
			AND NOT EXISTS (SELECT 1 FROM jobs o WHERE o.status=? AND o.lock_key<>'' AND o.lock_key=j.lock_key AND o.id<j.id AND NOT ` + held("o") + `)`
	// A start still to come — the clock was ahead when that job started, and
	// was set right since — is no turn: its requester would be last until
	// then.
	args = append(args, now())
	q += `
			ORDER BY (SELECT s.started_at FROM jobs s WHERE s.requested_by=j.requested_by AND s.started_at<=? ORDER BY s.started_at DESC LIMIT 1), j.id LIMIT 1
		) RETURNING ` + jobCols
	j, err := scanJob(d.sql.QueryRowContext(ctx, q, args...))
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return j, err
}

// UpdateJobProgress sets progress and message.
func (d *DB) UpdateJobProgress(ctx context.Context, id int64, progress int, message string) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE jobs SET progress=?, message=? WHERE id=?`, progress, message, id)
	return err
}

// AppendJobLog appends text to the job log.
func (d *DB) AppendJobLog(ctx context.Context, id int64, text string) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE jobs SET log = log || ? WHERE id=?`, text, id)
	return err
}

// JobLogContains reports whether some job wrote the text into its log: how
// the panel recognises a step an earlier version of it took.
func (d *DB) JobLogContains(ctx context.Context, text string) bool {
	found, err := d.FindInJobLogs(ctx, text)
	return err == nil && found
}

// FindInJobLogs is JobLogContains for a caller that keeps the answer: a "no"
// is no because the logs were read.
func (d *DB) FindInJobLogs(ctx context.Context, text string) (bool, error) {
	var found bool
	err := d.sql.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE instr(log, ?) > 0)`, text).Scan(&found)
	return found, err
}

// JobsOverTo is the id up to which every job is over, 0 without any.
func (d *DB) JobsOverTo(ctx context.Context) (int64, error) {
	var id int64
	err := d.sql.QueryRowContext(ctx, `SELECT coalesce((SELECT MIN(id)-1 FROM jobs WHERE status IN (?,?)), (SELECT MAX(id) FROM jobs), 0)`, JobQueued, JobRunning).Scan(&id)
	return id, err
}

// JobsPending tells whether any job waits or runs.
func (d *DB) JobsPending(ctx context.Context) (bool, error) {
	var some bool
	err := d.sql.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE status IN (?,?))`, JobQueued, JobRunning).Scan(&some)
	return some, err
}

// FinishJob marks a job done or failed, and takes the secrets out of its
// payload (RedactPayload): nothing runs it again. A job a shutdown cut off
// is not finished — it runs again after the restart, and needs them.
func (d *DB) FinishJob(ctx context.Context, id int64, status, errMsg string) error {
	progress := 100
	if status != JobDone {
		progress = -1
	}
	// The payload is written once, when the job is queued: nothing changes
	// it between these two statements.
	var payload string
	if err := d.sql.QueryRowContext(ctx, `SELECT payload FROM jobs WHERE id=?`, id).Scan(&payload); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	_, err := d.sql.ExecContext(ctx, `UPDATE jobs SET status=?, error=?, finished_at=?, payload=?, progress=CASE WHEN ?>=0 THEN ? ELSE progress END WHERE id=?`,
		status, errMsg, now(), string(RedactPayload(json.RawMessage(payload))), progress, progress, id)
	return err
}

// OpenJobs are the jobs of a lock key that wait in the queue or run, in the
// order they were queued.
func (d *DB) OpenJobs(ctx context.Context, lockKey string) ([]*Job, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE lock_key=? AND status IN (?,?) ORDER BY id`, lockKey, JobQueued, JobRunning)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// JobEndedSince tells whether a job of one of the types ended under a lock key
// at or after the given time.
func (d *DB) JobEndedSince(ctx context.Context, lockKey string, since time.Time, types ...string) (bool, error) {
	args := []any{lockKey, JobDone, JobFailed, since.UTC().Format(timeFormat)}
	for _, t := range types {
		args = append(args, t)
	}
	var ended bool
	err := d.sql.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE lock_key=? AND status IN (?,?) AND finished_at>=? AND type IN (`+strings.TrimSuffix(strings.Repeat("?,", len(types)), ",")+`))`, args...).Scan(&ended)
	return ended, err
}

// FirstCancelled is when the first of the cancelled jobs of a type and a lock
// key was queued, ErrNotFound without one.
func (d *DB) FirstCancelled(ctx context.Context, typ, lockKey string) (time.Time, error) {
	var at sql.NullString
	if err := d.sql.QueryRowContext(ctx, `SELECT MIN(created_at) FROM jobs WHERE lock_key=? AND status=? AND type=?`, lockKey, JobCancelled, typ).Scan(&at); err != nil {
		return time.Time{}, err
	}
	if !at.Valid {
		return time.Time{}, ErrNotFound
	}
	return parseTime(at.String), nil
}

// ErrJobNotQueued is returned for the cancel of a job that no longer waits
// in the queue: it runs, or is over.
var ErrJobNotQueued = errors.New("the job is not queued")

// ErrJobBegun is returned for the cancel of a job that waits in the queue
// once more: a restart of the panel cut it off (RequeueStaleJobs), and what
// it had done by then only its next run finishes.
var ErrJobBegun = errors.New("the job had begun already")

// CancelJob takes a job out of the queue before a worker takes it: it never
// runs, and why says who wanted that. The job is returned as it was queued,
// its payload whole, for the caller to take back what its request wrote; the
// row keeps it without its secrets, as that of a finished job. ErrJobNotQueued
// when it runs or is over, ErrJobBegun when it ran once and is to run again,
// both with the job as it is then.
func (d *DB) CancelJob(ctx context.Context, id int64, why string) (*Job, error) {
	j, err := d.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if j.Status != JobQueued {
		return j, ErrJobNotQueued
	}
	if j.StartedAt != nil {
		return j, ErrJobBegun
	}
	ts := now()
	res, err := d.sql.ExecContext(ctx, `UPDATE jobs SET status=?, error=?, finished_at=?, payload=? WHERE id=? AND status=?`,
		JobCancelled, why, ts, string(RedactPayload(j.Payload)), id, JobQueued)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// A worker took it meanwhile.
		if j, err = d.GetJob(ctx, id); err != nil {
			return nil, err
		}
		return j, ErrJobNotQueued
	}
	at := parseTime(ts)
	j.Status, j.Error, j.FinishedAt = JobCancelled, why, &at
	return j, nil
}

// CountQueuedJobs is how many jobs of a requester wait in the queue. The
// unary plus has SQLite look through the queue, not through every job the
// requester ever asked for.
func (d *DB) CountQueuedJobs(ctx context.Context, requestedBy string) (int, error) {
	var n int
	err := d.sql.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE status=? AND +requested_by=?`, JobQueued, requestedBy).Scan(&n)
	return n, err
}

// PruneJobs removes up to limit jobs that ended before the given time, the
// oldest first, and returns how many went. What waits or runs stays, and so
// does the newest job whatever its age: SQLite gives the id after the highest
// one to the next, and the audit log, links and the panel's own notes name
// jobs by their ids.
func (d *DB) PruneJobs(ctx context.Context, before time.Time, limit int) (int64, error) {
	res, err := d.sql.ExecContext(ctx, `DELETE FROM jobs WHERE id IN (
		SELECT id FROM jobs WHERE finished_at<? AND +status IN (?,?,?) AND id<(SELECT MAX(id) FROM jobs) ORDER BY finished_at LIMIT ?)`,
		before.UTC().Format(timeFormat), JobDone, JobFailed, JobCancelled, limit)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RedactEndedJobs takes the secrets out of the payloads of the jobs that
// ended under a version that kept them there (FinishJob does it since), up
// to limit jobs after the id given. It returns the id to go on from, 0 once
// there is none left to look at.
func (d *DB) RedactEndedJobs(ctx context.Context, after int64, limit int) (next int64, err error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT id, payload FROM jobs WHERE id>? AND status IN (?,?,?)
		AND (payload LIKE '%_enc"%' OR payload LIKE '%"token"%' OR payload LIKE '%"password"%' OR payload LIKE '%"secret"%') ORDER BY id LIMIT ?`,
		after, JobDone, JobFailed, JobCancelled, limit)
	if err != nil {
		return after, err
	}
	defer rows.Close()
	clean := map[int64]string{}
	n := 0
	for rows.Next() {
		var payload string
		if err := rows.Scan(&next, &payload); err != nil {
			return after, err
		}
		n++
		if c := string(RedactPayload(json.RawMessage(payload))); c != payload {
			clean[next] = c
		}
	}
	if err := rows.Err(); err != nil {
		return after, err
	}
	rows.Close()
	if len(clean) > 0 {
		tx, err := d.sql.BeginTx(ctx, nil)
		if err != nil {
			return after, err
		}
		for id, payload := range clean {
			if _, err := tx.ExecContext(ctx, `UPDATE jobs SET payload=? WHERE id=?`, payload, id); err != nil {
				tx.Rollback() //nolint:errcheck // the first error is the one to report
				return after, err
			}
		}
		if err := tx.Commit(); err != nil {
			return after, err
		}
	}
	if n < limit {
		return 0, nil
	}
	return next, nil
}

// providerKey is how the API key of a DNS provider stands in the errors of
// orders that versions before 0.9.18 kept: a parameter of the address that
// could not be reached. One provider the panel offers wants it there.
var providerKey = regexp.MustCompile(`\bApiKey=[^&"\s]+`)

// RedactProviderKeys takes such keys out of the texts of the jobs that ended,
// those after the id given, and of the certificates. An order's error comes
// without them since (acme.Manager.Issue).
func (d *DB) RedactProviderKeys(ctx context.Context, after int64) error {
	for _, c := range []struct {
		list, update string
		args         []any
	}{
		{`SELECT id, error, log FROM jobs WHERE id>? AND status IN (?,?,?) AND (error LIKE '%ApiKey=%' OR log LIKE '%ApiKey=%')`, `UPDATE jobs SET error=?, log=? WHERE id=?`,
			[]any{after, JobDone, JobFailed, JobCancelled}},
		{`SELECT id, last_error, '' FROM certificates WHERE last_error LIKE '%ApiKey=%'`, `UPDATE certificates SET last_error=?||? WHERE id=?`, nil},
	} {
		list, err := d.textRows(ctx, c.list, c.args...)
		if err != nil {
			return err
		}
		for _, r := range list {
			for i, text := range r.texts {
				r.texts[i] = providerKey.ReplaceAllString(text, "ApiKey="+secrets.Hidden)
			}
			if _, err := d.sql.ExecContext(ctx, c.update, r.texts[0], r.texts[1], r.id); err != nil {
				return err
			}
		}
	}
	return nil
}

// textRow is the id of a row and two of its texts.
type textRow struct {
	id    int64
	texts [2]string
}

// textRows reads all the rows of a query for an id and two texts, before the
// first of them is changed.
func (d *DB) textRows(ctx context.Context, query string, args ...any) ([]textRow, error) {
	rows, err := d.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []textRow
	for rows.Next() {
		var r textRow
		if err := rows.Scan(&r.id, &r.texts[0], &r.texts[1]); err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	return list, rows.Err()
}

// JobByIdempotencyKey returns the job an idempotency key was given to;
// ErrNotFound when none was.
func (d *DB) JobByIdempotencyKey(ctx context.Context, key string) (*Job, error) {
	return scanJob(d.sql.QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE idempotency_key=?`, key))
}

// GetJob returns a job by id.
func (d *DB) GetJob(ctx context.Context, id int64) (*Job, error) {
	return scanJob(d.sql.QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE id=?`, id))
}

// LastJob returns the newest job of a type under a lock key; ErrNotFound when
// there is none, or none any more (PruneJobs).
func (d *DB) LastJob(ctx context.Context, typ, lockKey string) (*Job, error) {
	return scanJob(d.sql.QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE lock_key=? AND type=? ORDER BY id DESC LIMIT 1`, lockKey, typ))
}

// ListJobs returns recent jobs (newest first), optionally filtered by status.
func (d *DB) ListJobs(ctx context.Context, limit int, status string) ([]*Job, error) {
	return d.ListJobsFiltered(ctx, JobFilter{Limit: limit, Status: status})
}

// JobFilter narrows ListJobsFiltered; an empty field matches every job.
type JobFilter struct {
	Limit       int
	Status      string
	RequestedBy string
	// Type is one job type: a search for a kind of job that may be anywhere
	// in a long queue (the restores in place an account's removal waits for).
	Type string
}

// ListJobsFiltered returns the newest jobs that match. The filters are part
// of the query, so Limit counts matching jobs: an account that sees only its
// own jobs gets as many of them as it asked for, however many other jobs
// are newer.
func (d *DB) ListJobsFiltered(ctx context.Context, f JobFilter) ([]*Job, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	q, args := `SELECT `+jobCols+` FROM jobs WHERE 1=1`, []any{}
	if f.Status != "" {
		q += ` AND status=?`
		args = append(args, f.Status)
	}
	if f.RequestedBy != "" {
		q += ` AND requested_by=?`
		args = append(args, f.RequestedBy)
	}
	if f.Type != "" {
		q += ` AND type=?`
		args = append(args, f.Type)
	}
	rows, err := d.sql.QueryContext(ctx, q+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		j.Log = ""
		out = append(out, j)
	}
	return out, rows.Err()
}

// RequeueStaleJobs returns jobs left "running" by a previous process to the queue.
func (d *DB) RequeueStaleJobs(ctx context.Context) (int64, error) {
	res, err := d.sql.ExecContext(ctx, `UPDATE jobs SET status=?, worker='', log = log || ? WHERE status=?`, JobQueued, "[runner] requeued after restart\n", JobRunning)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CountJobs returns counts per status.
func (d *DB) CountJobs(ctx context.Context) (map[string]int, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT status, COUNT(*) FROM jobs GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var s string
		var n int
		if err := rows.Scan(&s, &n); err != nil {
			return nil, err
		}
		out[s] = n
	}
	return out, rows.Err()
}
