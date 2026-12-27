package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func queueJob(t *testing.T, db *DB, by, typ, lock, payload string) *Job {
	t.Helper()
	j := &Job{Type: typ, LockKey: lock, RequestedBy: by, Payload: json.RawMessage(payload)}
	if err := db.EnqueueJob(context.Background(), j); err != nil {
		t.Fatal(err)
	}
	return j
}

func claimNext(t *testing.T, db *DB, worker string, exclusive ...[]string) *Job {
	t.Helper()
	j, err := db.ClaimJob(context.Background(), worker, exclusive...)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

// The same request made again while its job still waits is that job: one that
// runs, one of another requester and one with work of its own are not.
func TestEnqueueReturnsTheQueuedJobOfTheSameWork(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	const payload = `{"site_id":1}`
	first := queueJob(t, db, "alex", "site.fix", "site:a.example.com", payload)
	if again := queueJob(t, db, "alex", "site.fix", "site:a.example.com", payload); again.ID != first.ID || again.Status != JobQueued {
		t.Fatalf("asked again: %+v, want #%d", again, first.ID)
	}
	for what, j := range map[string]*Job{
		"another requester": queueJob(t, db, "kate", "site.fix", "site:a.example.com", payload),
		"another type":      queueJob(t, db, "alex", "site.apply", "site:a.example.com", payload),
		"another object":    queueJob(t, db, "alex", "site.fix", "site:b.example.com", payload),
		"another payload":   queueJob(t, db, "alex", "site.fix", "site:a.example.com", `{"site_id":2}`),
	} {
		if j.ID == first.ID {
			t.Errorf("%s got job #%d", what, first.ID)
		}
	}
	// A job without a lock key works on nothing in particular: two of them
	// are two.
	if a, b := queueJob(t, db, "alex", "test", "", ""), queueJob(t, db, "alex", "test", "", ""); a.ID == b.ID {
		t.Error("two jobs without a lock key became one")
	}
	// A key names the job it was given to, whatever else waits.
	keyed := &Job{Type: "site.fix", LockKey: "site:a.example.com", RequestedBy: "alex", Payload: json.RawMessage(payload), IdempotencyKey: "k1"}
	if err := db.EnqueueJob(ctx, keyed); err != nil || keyed.ID == first.ID {
		t.Fatalf("a job with a key of its own: %+v %v", keyed, err)
	}
	if got := claimNext(t, db, "w1"); got.ID != first.ID {
		t.Fatalf("claimed %+v", got)
	}
	second := queueJob(t, db, "alex", "site.fix", "site:a.example.com", payload)
	if second.ID == first.ID {
		t.Fatal("a running job was returned for a new request")
	}
	db.FinishJob(ctx, first.ID, JobDone, "")
	if third := queueJob(t, db, "alex", "site.fix", "site:a.example.com", payload); third.ID == first.ID {
		t.Fatal("a finished job was returned for a new request")
	}
}

// What was asked for last is what is done last: a request made again after
// another one about the same object is a job of its own, behind that one.
func TestEnqueueKeepsTheOrderOfRequests(t *testing.T) {
	db := openTest(t)
	give := queueJob(t, db, "admin", "user.provision", "user:kate", `{"shell":true}`)
	take := queueJob(t, db, "admin", "user.provision", "user:kate", `{"shell":false}`)
	again := queueJob(t, db, "admin", "user.provision", "user:kate", `{"shell":true}`)
	if again.ID == give.ID || again.ID <= take.ID {
		t.Fatalf("given #%d, taken away #%d, given again #%d", give.ID, take.ID, again.ID)
	}
	if once := queueJob(t, db, "admin", "user.provision", "user:kate", `{"shell":true}`); once.ID != again.ID {
		t.Fatalf("given once more: #%d, want #%d", once.ID, again.ID)
	}
}

// Of requests that come at the same moment one queues the job.
func TestEnqueueAtTheSameTimeQueuesOne(t *testing.T) {
	db := openTest(t)
	ids := make([]int64, 24)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j := &Job{Type: "site.apply", LockKey: "site:a.example.com", RequestedBy: "alex", Payload: json.RawMessage(`{"site_id":1}`)}
			if err := db.EnqueueJob(context.Background(), j); err != nil {
				t.Error(err)
			}
			ids[i] = j.ID
		}()
	}
	wg.Wait()
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("ids: %v", ids)
		}
	}
	if n, _ := db.CountQueuedJobs(context.Background(), "alex"); n != 1 {
		t.Fatalf("%d jobs queued", n)
	}
}

// Whoever has a long backlog has the others wait for one job of it, not for
// all of them.
func TestRequestersTakeTurns(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	for i := range 6 {
		queueJob(t, db, "alex", "site.fix", fmt.Sprintf("site:%d.example.com", i), `{}`)
	}
	queueJob(t, db, "admin", "user.provision", "user:kate", `{}`)
	queueJob(t, db, "kate", "site.apply", "site:kate.example.com", `{}`)
	queueJob(t, db, "admin", "mail.apply", "mail", `{}`)
	order := func(n int) string {
		var by []string
		for range n {
			j := claimNext(t, db, "w1")
			if j == nil {
				break
			}
			by = append(by, j.RequestedBy)
			db.FinishJob(ctx, j.ID, JobDone, "")
		}
		return strings.Join(by, " ")
	}
	if got, want := order(9), "alex admin kate alex admin alex alex alex alex"; got != want {
		t.Fatalf("the order of the claims: %s\nwant:                    %s", got, want)
	}
	// The clock was years ahead when a job of kate's started: it does not
	// send her to the end of the line until then.
	j := queueJob(t, db, "kate", "site.apply", "site:kate.example.com", `{}`)
	if _, err := db.sql.Exec(`UPDATE jobs SET status=?, started_at='2061-01-01T00:00:00Z' WHERE id=?`, JobDone, j.ID); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		queueJob(t, db, "alex", "site.fix", fmt.Sprintf("site:%d.example.com", i), `{}`)
	}
	queueJob(t, db, "kate", "site.apply", "site:kate.example.com", `{}`)
	if got := order(4); got != "kate alex alex alex" {
		t.Fatalf("after a clock ahead: %s", got)
	}
}

// The jobs of one lock key run in the order they were queued, whoever asked
// for them and whoever's turn it is: the last word on an object is the last
// request's.
func TestOneLockKeyKeepsItsOrder(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	run := func() *Job {
		t.Helper()
		j := claimNext(t, db, "w1")
		if j == nil {
			t.Fatal("nothing claimed")
		}
		db.FinishJob(ctx, j.ID, JobDone, "")
		return j
	}
	queueJob(t, db, "admin", "test", "", "")
	run() // admin was served last: it would be kate's turn
	apply := queueJob(t, db, "admin", "site.apply", "site:kate.example.com", `{}`)
	remove := queueJob(t, db, "kate", "site.delete", "site:kate.example.com", `{}`)
	for _, want := range []*Job{apply, remove} {
		if got := run(); got.ID != want.ID {
			t.Fatalf("claimed %s #%d, want %s #%d", got.Type, got.ID, want.Type, want.ID)
		}
	}
	// But a job an exclusive group holds back holds nothing else back.
	group := []string{"stack.upgrade", "panel.update"}
	update := queueJob(t, db, "scheduler", "panel.update", "panel:update", `{}`)
	if got := claimNext(t, db, "w1", group); got.ID != update.ID {
		t.Fatalf("claimed %+v", got)
	}
	queueJob(t, db, "scheduler", "stack.upgrade", "stack", `{}`)
	install := queueJob(t, db, "admin", "stack.install", "stack", `{}`)
	if got := claimNext(t, db, "w2", group); got == nil || got.ID != install.ID {
		t.Fatalf("beside a job an exclusive group holds back: %+v, want #%d", got, install.ID)
	}
}

// Jobs of one requester that hold every worker leave the spare one to the
// others.
func TestTheSpareWorksForTheOthers(t *testing.T) {
	db := openTest(t)
	long := []string{"backup.run"}
	spare := func() *Job {
		t.Helper()
		j, err := db.ClaimSpareJob(context.Background(), "w3", long, 2)
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	for i := range 3 {
		queueJob(t, db, "alex", "site.fix", fmt.Sprintf("site:%d.example.com", i), `{}`)
	}
	claimNext(t, db, "w1")
	queueJob(t, db, "scheduler", "backup.run", "backup:local", `{}`)
	kates := queueJob(t, db, "kate", "site.apply", "site:kate.example.com", `{}`)
	if got := spare(); got != nil {
		t.Fatalf("the spare beside one worker that is free: %+v", got)
	}
	if _, err := db.sql.Exec(`UPDATE jobs SET status=? WHERE id=2`, JobRunning); err != nil { // w2 has alex's second one
		t.Fatal(err)
	}
	if got := spare(); got == nil || got.ID != kates.ID {
		t.Fatalf("the spare while alex holds both workers: %+v, want #%d", got, kates.ID)
	}
	// Now two requesters' jobs run: what is left is alex's and a backup.
	if got := spare(); got != nil {
		t.Fatalf("the spare beside jobs of two requesters: %+v", got)
	}
}

const jobSecrets = `{"login":"kate","user_id":12345678901234567890,"password_enc":"v1:c2VjcmV0LXBhc3N3b3Jk","source":{"token":"mpt-very-secret","key_enc":"","list":[{"secret":"deep-secret"}]}}`

// The secrets of a job go with its end, and not before: one a restart puts
// back into the queue runs again with them.
func TestAnEndedJobKeepsNoSecrets(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "p.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	payload := func(id int64) string {
		t.Helper()
		j, err := db.GetJob(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return string(j.Payload)
	}
	const clean = `{"login":"kate","password_enc":"[redacted]","source":{"key_enc":"","list":[{"secret":"[redacted]"}],"token":"[redacted]"},"user_id":12345678901234567890}`
	// A key takes pages of its own, which are free once it is gone: what
	// they held must not stay in them.
	key := queueJob(t, db, "admin", "migrate.run", "user:kate", `{"key_enc":"`+strings.Repeat("very-long-ssh-key ", 1000)+`"}`)
	claimNext(t, db, "w1")
	if err := db.FinishJob(ctx, key.ID, JobDone, ""); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{JobDone, JobFailed} {
		j := queueJob(t, db, "admin", "user.provision", "user:kate", jobSecrets)
		claimNext(t, db, "w1")
		if n, err := db.RequeueStaleJobs(ctx); n != 1 || err != nil {
			t.Fatalf("requeued %d, %v", n, err)
		}
		if got := payload(j.ID); got != jobSecrets {
			t.Fatalf("a requeued job lost its payload: %s", got)
		}
		claimNext(t, db, "w1")
		if err := db.FinishJob(ctx, j.ID, status, "x"); err != nil {
			t.Fatal(err)
		}
		if got := payload(j.ID); got != clean {
			t.Fatalf("after %s: %s", status, got)
		}
	}
	j := queueJob(t, db, "admin", "user.provision", "user:kate", jobSecrets)
	if _, err := db.CancelJob(ctx, j.ID, "cancelled by admin"); err != nil {
		t.Fatal(err)
	}
	if got := payload(j.ID); got != clean {
		t.Fatalf("after a cancel: %s", got)
	}
	// Neither the file nor the write-ahead log has them any more.
	if err := db.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	if found := inDatabaseFiles(t, path, "c2VjcmV0LXBhc3N3b3Jk", "mpt-very-secret", "deep-secret", "very-long-ssh-key"); len(found) > 0 {
		t.Fatalf("left in the database's files: %v", found)
	}
}

// inDatabaseFiles tells which of the texts the files of a database hold.
func inDatabaseFiles(t *testing.T, path string, texts ...string) []string {
	t.Helper()
	files, _ := filepath.Glob(path + "*")
	var found []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range texts {
			if bytes.Contains(b, []byte(s)) {
				found = append(found, filepath.Base(f)+": "+s)
			}
		}
	}
	return found
}

func TestCancelTakesOnlyWhatWaits(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	j := queueJob(t, db, "alex", "site.fix", "site:a.example.com", `{"site_id":1,"was":"active"}`)
	got, err := db.CancelJob(ctx, j.ID, "cancelled by alex")
	if err != nil || got.Status != JobCancelled || got.FinishedAt == nil || string(got.Payload) != `{"site_id":1,"was":"active"}` {
		t.Fatalf("%+v %v", got, err)
	}
	if got, _ := db.GetJob(ctx, j.ID); got.Status != JobCancelled || got.Error != "cancelled by alex" || got.FinishedAt == nil || got.StartedAt != nil {
		t.Fatalf("%+v", got)
	}
	if got := claimNext(t, db, "w1"); got != nil {
		t.Fatalf("a cancelled job was claimed: %+v", got)
	}
	if got, err := db.CancelJob(ctx, j.ID, "again"); !errors.Is(err, ErrJobNotQueued) || got.Status != JobCancelled {
		t.Fatalf("a second cancel: %+v %v", got, err)
	}
	running := queueJob(t, db, "alex", "site.fix", "site:a.example.com", `{}`)
	claimNext(t, db, "w1")
	if got, err := db.CancelJob(ctx, running.ID, "x"); !errors.Is(err, ErrJobNotQueued) || got.Status != JobRunning {
		t.Fatalf("a running job: %+v %v", got, err)
	}
	// Cut off by a restart it waits again, with its work half done.
	if n, err := db.RequeueStaleJobs(ctx); n != 1 || err != nil {
		t.Fatalf("requeued %d: %v", n, err)
	}
	if got, err := db.CancelJob(ctx, running.ID, "x"); !errors.Is(err, ErrJobBegun) || got.Status != JobQueued {
		t.Fatalf("a job that had begun: %+v %v", got, err)
	}
	if got := claimNext(t, db, "w1"); got == nil || got.ID != running.ID {
		t.Fatalf("it does not run again: %+v", got)
	}
	if _, err := db.CancelJob(ctx, 999, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no such job: %v", err)
	}
}

// What a version that kept the secrets left goes in portions, and what waits
// keeps them.
func TestSecretsOfOldJobsGoInPortions(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "p.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i := range 25 {
		status := []string{JobDone, JobFailed, JobCancelled}[i%3]
		if _, err := db.sql.Exec(`INSERT INTO jobs(type, payload, status, created_at) VALUES('user.provision', ?, ?, ?)`, jobSecrets, status, now()); err != nil {
			t.Fatal(err)
		}
	}
	waits := queueJob(t, db, "admin", "user.provision", "user:kate", jobSecrets)
	after, portions := int64(0), 0
	for {
		next, err := db.RedactEndedJobs(ctx, after, 10)
		if err != nil {
			t.Fatal(err)
		}
		portions++
		if next == 0 {
			break
		}
		after = next
	}
	if portions != 3 {
		t.Errorf("%d portions", portions)
	}
	var kept int
	db.sql.QueryRow(`SELECT COUNT(*) FROM jobs WHERE payload LIKE '%c2VjcmV0LXBhc3N3b3Jk%'`).Scan(&kept) //nolint:errcheck // counted below
	if got, _ := db.GetJob(ctx, waits.ID); kept != 1 || string(got.Payload) != jobSecrets {
		t.Fatalf("%d jobs with secrets left, the queued one: %s", kept, got.Payload)
	}
}

// A rebuild takes along what versions without secure_delete left in the free
// space of the file.
func TestRebuildLeavesNothingOfTheOld(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "p.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.sql.SetMaxOpenConns(1)
	if _, err := db.sql.Exec(`PRAGMA secure_delete=OFF`); err != nil {
		t.Fatal(err)
	}
	for range 50 {
		queueJob(t, db, "admin", "test", "", `{"token":"left-behind-`+strings.Repeat("x", 3000)+`"}`)
	}
	if _, err := db.sql.Exec(`DELETE FROM jobs`); err != nil {
		t.Fatal(err)
	}
	if err := db.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	if found := inDatabaseFiles(t, path, "left-behind-"); len(found) == 0 {
		t.Fatal("the test needs what it looks for in the free pages")
	}
	if _, free, err := db.Size(ctx); err != nil || free < 100<<10 {
		t.Fatalf("free pages before: %d %v", free, err)
	}
	// Cut off, it leaves the database as it was.
	if err := db.Rebuild(ctx, time.Microsecond); err == nil {
		t.Fatal("a rebuild with no time left went through")
	}
	if found := inDatabaseFiles(t, path, "left-behind-"); len(found) == 0 {
		t.Fatal("a rebuild cut off changed the file")
	}
	if err := db.Rebuild(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	if found := inDatabaseFiles(t, path, "left-behind-"); len(found) > 0 {
		t.Fatalf("after the rebuild: %v", found)
	}
	if _, free, _ := db.Size(ctx); free != 0 {
		t.Fatalf("free pages after: %d", free)
	}
}

// Wherever the limit falls, a rebuild says what became of the database: given
// up, it still has its free pages; past the point where it can be given up, it
// is written anew, and that is no failure.
func TestRebuildSaysWhatBecameOfTheDatabase(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	if _, err := db.sql.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<4000)
		INSERT INTO audit_log(ts, actor, action, details) SELECT '2026-01-01T00:00:00Z', 'alex', 'test', hex(randomblob(1500)) FROM n`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.sql.Exec(`DELETE FROM audit_log WHERE id%4=0`); err != nil {
		t.Fatal(err)
	}
	for limit := time.Millisecond; ; limit += limit / 8 {
		if limit > time.Minute {
			t.Fatal("no limit was enough")
		}
		started := time.Now()
		err := db.Rebuild(ctx, limit)
		took := time.Since(started)
		_, free, serr := db.Size(ctx)
		if serr != nil || (err == nil) != (free == 0) {
			t.Fatalf("with %v, after %v: %v, and %d bytes are free (%v)", limit, took, err, free, serr)
		}
		if err == nil {
			return
		}
	}
}

// A database too large to be written anew at once has its free pages
// overwritten in steps, while others write; nothing of the work stays.
func TestOverwriteFreeInSteps(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "p.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.sql.SetMaxOpenConns(1)
	if _, err := db.sql.Exec(`PRAGMA secure_delete=OFF`); err != nil {
		t.Fatal(err)
	}
	kept := queueJob(t, db, "admin", "test", "", `{"n":"kept-row"}`)
	for range 50 {
		// The end of a long value: it lies in pages of its own, which the
		// removal of the row frees.
		queueJob(t, db, "admin", "test", "", `{"token":"`+strings.Repeat("x", 9000)+`-left-behind-"}`)
	}
	if _, err := db.sql.Exec(`DELETE FROM jobs WHERE id<>?`, kept.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	if found := inDatabaseFiles(t, path, "left-behind-"); len(found) == 0 {
		t.Fatal("the test needs what it looks for in the free pages")
	}
	if _, err := db.sql.Exec(`PRAGMA secure_delete=ON`); err != nil {
		t.Fatal(err)
	}
	db.sql.SetMaxOpenConns(4)
	done := make(chan error, 1)
	go func() { done <- db.OverwriteFree(ctx, 32<<10, time.Millisecond) }()
	writes := 0
	for busy := true; busy; writes++ {
		if err := db.SetSetting(ctx, "beside", strconv.Itoa(writes)); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			busy = false
		default:
		}
	}
	if found := inDatabaseFiles(t, path, "left-behind-"); len(found) > 0 || writes < 3 {
		t.Fatalf("after it: %v, %d writes beside it", found, writes)
	}
	if found := inDatabaseFiles(t, path, "kept-row"); len(found) == 0 {
		t.Fatal("a row in use went")
	}
	var tables int
	if err := db.sql.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name='free_space'`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("its table stayed: %d %v", tables, err)
	}
}

func TestOldJobsAndEntriesGo(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	at := func(days int) string {
		return time.Now().UTC().AddDate(0, 0, -days).Format(timeFormat)
	}
	add := func(status string, finished any) {
		t.Helper()
		if _, err := db.sql.Exec(`INSERT INTO jobs(type, status, created_at, finished_at) VALUES('test', ?, ?, ?)`, status, at(400), finished); err != nil {
			t.Fatal(err)
		}
	}
	add(JobDone, at(300))      // 1
	add(JobFailed, at(200))    // 2
	add(JobCancelled, at(190)) // 3
	add(JobQueued, nil)        // 4
	add(JobRunning, nil)       // 5
	add(JobDone, at(10))       // 6
	add(JobDone, at(500))      // 7: the newest id
	cutoff := time.Now().AddDate(0, 0, -180)
	if n, err := db.PruneJobs(ctx, cutoff, 2); n != 2 || err != nil {
		t.Fatalf("the first portion: %d %v", n, err)
	}
	if n, err := db.PruneJobs(ctx, cutoff, 2); n != 1 || err != nil {
		t.Fatalf("the second portion: %d %v", n, err)
	}
	var left string
	db.sql.QueryRow(`SELECT group_concat(id) FROM (SELECT id FROM jobs ORDER BY id)`).Scan(&left) //nolint:errcheck // compared below
	if left != "4,5,6,7" {
		t.Fatalf("left: %s", left)
	}

	for i, days := range []int{400, 380, 20, 0, 500} {
		if _, err := db.sql.Exec(`INSERT INTO audit_log(ts, actor, action) VALUES(?,?,?)`, at(days), "alex", fmt.Sprintf("a%d", i+1)); err != nil {
			t.Fatal(err)
		}
	}
	cutoff = time.Now().AddDate(0, 0, -365)
	if n, err := db.PruneAudit(ctx, cutoff, 1); n != 1 || err != nil {
		t.Fatalf("the first portion of the audit log: %d %v", n, err)
	}
	if n, err := db.PruneAudit(ctx, cutoff, 100); n != 1 || err != nil {
		t.Fatalf("the rest of the audit log: %d %v", n, err)
	}
	list, _ := db.ListAudit(ctx, AuditFilter{})
	if len(list) != 3 || list[0].Action != "a5" || list[2].Action != "a3" {
		t.Fatalf("left in the audit log: %+v", list)
	}
}

// Refused requests cannot fill the database: the newest of each action stay,
// and the other entries are none of it. Whoever tries passwords does not push
// out that a second factor was refused after the right one.
func TestRefusedRequestsAreCapped(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	var mirrored int
	db.SetAuditSink(func(AuditEntry) { mirrored++ })
	db.Audit(ctx, AuditEntry{Actor: "alex", Action: "auth.login"})
	tx, err := db.sql.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO audit_log(ts, actor, action, result) VALUES(?,'alex','auth.totp','denied')`, now()); err != nil {
		t.Fatal(err)
	}
	for i := range AuditDeniedKept + 1200 {
		if _, err := tx.Exec(`INSERT INTO audit_log(ts, actor, action, result) VALUES(?,?,'auth.login','denied')`, now(), fmt.Sprintf("guess%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	denied := func() (n int) {
		db.sql.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE result='denied' AND action='auth.login'`).Scan(&n) //nolint:errcheck // compared by the callers
		return n
	}
	for range 3 * auditDeniedEvery {
		if err := db.Audit(ctx, AuditEntry{Actor: "stranger", Action: "auth.login", Result: "denied"}); err != nil {
			t.Fatal(err)
		}
	}
	if n := denied(); n != AuditDeniedKept {
		t.Fatalf("%d refused requests kept, want %d", n, AuditDeniedKept)
	}
	if mirrored != 1+3*auditDeniedEvery {
		t.Errorf("the file got %d entries", mirrored)
	}
	list, _ := db.ListAudit(ctx, AuditFilter{Actor: "alex"})
	if len(list) != 2 {
		t.Fatalf("the sign-in that went through and the second factor that was refused are not there both: %+v", list)
	}
	if actions, err := db.DeniedActions(ctx); err != nil || !slices.Equal(actions, []string{"auth.login", "auth.totp"}) {
		t.Fatalf("%v %v", actions, err)
	}
	if n, err := db.PruneDenied(ctx, "auth.login", 10, 1000); n != 1000 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if list, _ := db.ListAudit(ctx, AuditFilter{Limit: 1}); list[0].Actor != "stranger" {
		t.Fatalf("the newest entry is gone: %+v", list)
	}
}

// The queries of the queue and of the audit log find what they need in an
// index: neither grows with what the tables have piled up.
func TestQueriesUseTheIndexes(t *testing.T) {
	db := openTest(t)
	plan := func(q string, args ...any) string {
		t.Helper()
		rows, err := db.sql.Query(`EXPLAIN QUERY PLAN `+q, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var id, parent, x int
			var detail string
			if err := rows.Scan(&id, &parent, &x, &detail); err != nil {
				t.Fatal(err)
			}
			out = append(out, detail)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return strings.Join(out, "\n")
	}
	for q, want := range map[string]string{
		`SELECT id FROM audit_log WHERE 1=1 AND actor='alex' ORDER BY id DESC LIMIT 100`:                                           "audit_actor (actor=?)",
		`SELECT id FROM audit_log WHERE result='denied' AND action='auth.login' ORDER BY id DESC LIMIT 1 OFFSET 20000`:             "audit_denied (action=?)",
		`SELECT DISTINCT action FROM audit_log WHERE result='denied'`:                                                              "audit_denied",
		`SELECT id FROM audit_log WHERE ts<'2026' ORDER BY ts LIMIT 500`:                                                           "audit_ts (ts<?)",
		`SELECT id FROM jobs WHERE finished_at<'2026' AND +status IN ('done','failed','cancelled') ORDER BY finished_at LIMIT 500`: "jobs_finished (finished_at<?)",
		`SELECT s.started_at FROM jobs s WHERE s.requested_by='alex' AND s.started_at<='2026' ORDER BY s.started_at DESC LIMIT 1`:  "jobs_served (requested_by=? AND started_at<?)",
		`SELECT COUNT(*) FROM jobs WHERE status='queued' AND +requested_by='alex'`:                                                 "jobs_status (status=?)",
		`SELECT 1 ` + lastQueued: "jobs_lock (lock_key=? AND status=?)",
	} {
		if got := plan(q, make([]any, strings.Count(q, "?"))...); !strings.Contains(got, want) || strings.Contains(got, "SCAN jobs") && !strings.Contains(got, "INDEX") {
			t.Errorf("%s\n%s\nwant the index %s", q, got, want)
		}
	}
}
