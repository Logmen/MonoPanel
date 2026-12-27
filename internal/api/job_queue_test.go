package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

// keepQueued keeps the jobs of a lock key in the queue, as a running job of the
// key would, until the function it returns is called.
func (f *siteFixture) keepQueued(key string) (release func()) {
	f.t.Helper()
	var id int64
	err := f.db.SQL().QueryRow(`INSERT INTO jobs(type, status, lock_key, requested_by, created_at) VALUES('test.hold', 'running', ?, 'system', ?) RETURNING id`, key, time.Now().UTC().Format(time.RFC3339Nano)).Scan(&id)
	if err != nil {
		f.t.Fatal(err)
	}
	return func() {
		f.t.Helper()
		if err := f.db.FinishJob(f.ctx, id, store.JobDone, ""); err != nil {
			f.t.Fatal(err)
		}
	}
}

// backlog puts n jobs of an account into the queue, where they stay.
func (f *siteFixture) backlog(login string, n int) {
	f.t.Helper()
	f.keepQueued("test:backlog")
	for i := range n {
		if err := f.db.EnqueueJob(f.ctx, &store.Job{Type: "test.wait", LockKey: "test:backlog", RequestedBy: login, Payload: json.RawMessage(fmt.Sprintf(`{"n":%d}`, i))}); err != nil {
			f.t.Fatal(err)
		}
	}
}

// busy gives a worker a job that runs until the test ends, and waits until n
// of them run.
func (f *siteFixture) busy(by string, n int) *store.Job {
	f.t.Helper()
	f.s.jobs.Register("test.busy", func(ctx context.Context, _ *jobs.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	j, err := f.s.jobs.Enqueue(f.ctx, "test.busy", nil, jobs.WithRequestedBy(by))
	if err != nil {
		f.t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); f.jobsIn("test.busy", store.JobRunning) < n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			f.t.Fatalf("%d busy workers wanted", n)
		}
	}
	return j
}

func (f *siteFixture) jobsIn(typ, status string) (n int) {
	f.t.Helper()
	if err := f.db.SQL().QueryRow(`SELECT COUNT(*) FROM jobs WHERE type=? AND status=?`, typ, status).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *siteFixture) jobsOfKey(key string) (n int) {
	f.t.Helper()
	if err := f.db.SQL().QueryRow(`SELECT COUNT(*) FROM jobs WHERE lock_key=? AND type<>'test.hold'`, key).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// jobID sends a request that queues a job and returns the job's id.
func (f *siteFixture) jobID(method, path string, body any) int64 {
	f.t.Helper()
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(method, path, body, http.StatusAccepted, &out)
	return out.JobID
}

func (f *siteFixture) cancel(id int64, want int) (detail string) {
	f.t.Helper()
	status, body := f.do(http.MethodPost, "/jobs/"+itoa(id)+"/cancel", nil)
	if status != want {
		f.t.Fatalf("cancel of #%d: %d %s, want %d", id, status, body, want)
	}
	var e struct {
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal(body, &e)
	return e.Detail
}

// The same request made again while its job waits gets that job.
func TestRepeatedRequestsShareTheirJob(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	before := f.jobsOfKey("site:example.com")
	release := f.keepQueued("site:example.com")
	first := f.jobID(http.MethodPost, "/sites/example.com/fix", nil)
	for range 5 {
		if id := f.jobID(http.MethodPost, "/sites/example.com/fix", nil); id != first {
			t.Fatalf("asked again: job #%d, want #%d", id, first)
		}
	}
	if n := f.jobsOfKey("site:example.com") - before; n != 1 {
		t.Fatalf("%d jobs for one piece of work", n)
	}
	release()
	if j := f.waitJob(first); j.Status != store.JobDone {
		t.Fatalf("%s: %s", j.Status, j.Error)
	}
	if id := f.jobID(http.MethodPost, "/sites/example.com/fix", nil); id == first {
		t.Fatal("a request after the job got the finished one")
	}
}

// An account whose queue is full is refused before anything of its request is
// saved. Its removals, the administrators' requests about it and the other
// accounts go on.
func TestFullQueueOfAnAccount(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	f.userWithPassword("kate", "kate-password-1", 1501)
	for domain, login := range map[string]string{"example.com": "alex", "old.example.com": "alex", "kate.example.com": "kate"} {
		f.createSite(map[string]any{"domain": domain, "user": login, "php_version": "8.4", "ssl": "none"})
	}
	f.backlog("alex", accountQueueLimit)
	jobsBefore, _ := f.db.CountJobs(f.ctx)

	f.loginAs("alex", "alex-password")
	for path, req := range map[string]struct {
		method string
		body   any
	}{
		"/sites/example.com/fix":   {http.MethodPost, nil},
		"/sites/example.com/apply": {http.MethodPost, nil},
		"/sites/example.com":       {http.MethodPatch, map[string]any{"preset": "wordpress"}},
		"/sites/example.com/cms":   {http.MethodPost, map[string]any{"cms": "wordpress", "admin_email": "alex@example.com"}},
		"/sites":                   {http.MethodPost, map[string]any{"domain": "new.example.com", "php_version": "8.4", "ssl": "none"}},
	} {
		status, body := f.do(req.method, path, req.body)
		if status != http.StatusTooManyRequests || !strings.Contains(string(body), "mp job cancel") {
			t.Errorf("%s %s: %d %s", req.method, path, status, body)
		}
	}
	if site, _ := f.db.GetSiteByDomain(f.ctx, "example.com"); site.Preset != "" || site.Status != store.SiteActive {
		t.Errorf("a refused change was saved: preset %q, status %s", site.Preset, site.Status)
	}
	if _, err := f.db.GetSiteByDomain(f.ctx, "new.example.com"); err == nil {
		t.Error("a refused site was saved")
	}
	if now, _ := f.db.CountJobs(f.ctx); now[store.JobQueued] != jobsBefore[store.JobQueued] {
		t.Errorf("a refused request queued a job: %v → %v", jobsBefore, now)
	}
	// What queues nothing is answered as ever, and so is a removal.
	f.call(http.MethodGet, "/sites/example.com", nil, http.StatusOK, nil)
	f.waitJob(f.jobID(http.MethodDelete, "/sites/old.example.com", nil))

	f.loginAs("kate", "kate-password-1")
	f.waitJob(f.jobID(http.MethodPost, "/sites/kate.example.com/fix", nil))
	f.login()
	f.waitJob(f.jobID(http.MethodPost, "/sites/example.com/apply", nil))
	if j := f.waitJob(f.jobID(http.MethodDelete, "/users/alex", nil)); j.Status != store.JobDone {
		t.Fatalf("the removal of the account: %s %s", j.Status, j.Error)
	}
}

// Requests at the same moment do not get past the limit together.
func TestFullQueueAtTheSameMoment(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	f.backlog("alex", accountQueueLimit-3)
	// Both workers have work, of two requesters (the spare one stays out of
	// it): what the account asks for stays queued.
	f.busy("someone", 1)
	f.busy("another", 2)
	f.loginAs("alex", "alex-password")
	statuses := make([]int, 12)
	var wg sync.WaitGroup
	for i := range statuses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses[i], _ = f.do(http.MethodPost, "/sites", map[string]any{"domain": fmt.Sprintf("s%d.example.com", i), "php_version": "8.4", "ssl": "none"})
		}()
	}
	wg.Wait()
	if n, _ := f.db.CountQueuedJobs(f.ctx, "alex"); n > accountQueueLimit {
		t.Fatalf("%d jobs queued, the limit is %d (answers %v)", n, accountQueueLimit, statuses)
	}
	if n := f.jobsIn("site.apply", store.JobQueued); n < 1 {
		t.Fatalf("no request went through: %v", statuses)
	}
}

// Every operation that queues a job and is open to accounts is either held to
// the limit or named as an exception; the limit goes by the status 202.
func TestOperationsHeldToTheQueueLimit(t *testing.T) {
	f := newSiteFixture(t)
	limited := map[string]bool{}
	for _, item := range f.s.OpenAPI().Paths {
		for _, op := range []*huma.Operation{item.Get, item.Post, item.Put, item.Patch, item.Delete} {
			if op == nil || op.DefaultStatus != http.StatusAccepted {
				continue
			}
			if admin, _ := op.Metadata["admin"].(bool); !admin && !neverLimited[op.OperationID] {
				limited[op.OperationID] = true
			}
		}
	}
	for _, id := range []string{"sites-create", "sites-update", "sites-apply", "sites-fix", "sites-cms-install"} {
		if !limited[id] {
			t.Errorf("%s is not held to the limit", id)
		}
	}
}

func TestCancelJobs(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	f.userWithPassword("kate", "kate-password-1", 1501)
	f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	release := f.keepQueued("site:example.com")
	f.loginAs("alex", "alex-password")
	mine := f.jobID(http.MethodPost, "/sites/example.com/fix", nil)

	f.loginAs("kate", "kate-password-1")
	f.cancel(mine, http.StatusNotFound)
	f.loginAs("alex", "alex-password")
	var got store.Job
	f.call(http.MethodPost, "/jobs/"+itoa(mine)+"/cancel", nil, http.StatusOK, &got)
	if got.Status != store.JobCancelled || got.Error != "cancelled by alex" || got.FinishedAt == nil {
		t.Fatalf("%+v", got)
	}
	if why := f.cancel(mine, http.StatusConflict); !strings.Contains(why, "over already (cancelled)") {
		t.Errorf("a second cancel: %s", why)
	}
	f.cancel(99999, http.StatusNotFound)
	// The administrator's own job is nobody else's to cancel; the
	// administrator cancels anybody's.
	f.login()
	theirs := f.jobID(http.MethodPost, "/sites/example.com/fix", nil)
	f.loginAs("alex", "alex-password")
	f.cancel(theirs, http.StatusNotFound)
	mine = f.jobID(http.MethodPost, "/sites/example.com/fix", nil)
	f.login()
	f.cancel(mine, http.StatusOK)
	f.cancel(theirs, http.StatusOK)
	release()

	list, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "job.cancel"})
	if len(list) != 3 || list[2].Actor != "alex" || list[1].Actor != "admin" || list[1].Target != itoa(mine) {
		t.Fatalf("audit log: %+v", list)
	}
	// A running job goes on.
	if why := f.cancel(f.busy("admin", 1).ID, http.StatusConflict); !strings.Contains(why, "runs already") {
		t.Errorf("a running job: %s", why)
	}
}

// Whoever follows a job in the queue learns that it was cancelled.
func TestJobEventsTellACancel(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.keepQueued("site:example.com")
	id := f.jobID(http.MethodPost, "/sites/example.com/fix", nil)
	body := make(chan string, 1)
	req, _ := http.NewRequestWithContext(f.ctx, http.MethodGet, f.ts.URL+"/api/v1/jobs/"+itoa(id)+"/events", nil)
	req.AddCookie(f.cookie)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	go func() {
		all, _ := io.ReadAll(res.Body)
		body <- string(all)
	}()
	time.Sleep(50 * time.Millisecond)
	f.cancel(id, http.StatusOK)
	select {
	case out := <-body:
		if !strings.Contains(out, "event: cancelled") || !strings.Contains(out, "cancelled by admin") {
			t.Fatalf("the stream:\n%s", out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the stream goes on after the cancel")
	}
}

// A cancelled removal gives the site back as it was: a suspended one stays
// suspended, whoever cancels.
func TestCancelledRemovalOfASite(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	status := func() string {
		t.Helper()
		site, err := f.db.GetSiteByDomain(f.ctx, "example.com")
		if err != nil {
			t.Fatal(err)
		}
		return site.Status
	}
	for _, was := range []string{store.SiteActive, store.SiteSuspended} {
		site, _ := f.db.GetSiteByDomain(f.ctx, "example.com")
		if err := f.db.SetSiteStatus(f.ctx, site.ID, was, ""); err != nil {
			t.Fatal(err)
		}
		release := f.keepQueued("site:example.com")
		f.loginAs("alex", "alex-password")
		if was == store.SiteSuspended {
			// An administrator's to remove, not its account's (heldByAdmin).
			f.call(http.MethodDelete, "/sites/example.com", nil, http.StatusForbidden, nil)
			f.login()
		}
		first := f.jobID(http.MethodDelete, "/sites/example.com", nil)
		if again := f.jobID(http.MethodDelete, "/sites/example.com", nil); again != first {
			t.Fatalf("a removal asked for twice: #%d and #%d", first, again)
		}
		purge := f.jobID(http.MethodDelete, "/sites/example.com?purge=true", nil)
		f.cancel(first, http.StatusOK)
		if s := status(); s != store.SiteDeleting {
			t.Fatalf("one of two removals cancelled: %s", s)
		}
		f.cancel(purge, http.StatusOK)
		if s := status(); s != was {
			t.Fatalf("both removals cancelled: %s, want %s", s, was)
		}
		release()
	}
	// A removal queued by a panel that did not note the status is carried
	// out: there is nothing sure to give back.
	site, _ := f.db.GetSiteByDomain(f.ctx, "example.com")
	release := f.keepQueued("site:example.com")
	if err := f.db.MarkSiteDeleting(f.ctx, site.ID); err != nil {
		t.Fatal(err)
	}
	old := &store.Job{Type: "site.delete", LockKey: "site:example.com", RequestedBy: "alex", Payload: json.RawMessage(`{"site_id":` + itoa(site.ID) + `,"domain":"example.com"}`)}
	if err := f.db.EnqueueJob(f.ctx, old); err != nil {
		t.Fatal(err)
	}
	if why := f.cancel(old.ID, http.StatusConflict); !strings.Contains(why, "cannot be cancelled") {
		t.Errorf("%s", why)
	}
	release()
	if j := f.waitJob(old.ID); j.Status != store.JobDone {
		t.Fatalf("%s: %s", j.Status, j.Error)
	}
}

// A removal asked for again and again, with the files and without them in
// turn, stays two jobs at most: nothing else holds an account's removals.
func TestRemovalsAskedForInTurns(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	for domain, c := range map[string]struct {
		asks []string
		want int
	}{
		"example.com":       {[]string{"", "?purge=true"}, 2},
		"other.example.com": {[]string{"?purge=true", ""}, 1},
	} {
		f.login()
		f.createSite(map[string]any{"domain": domain, "user": "alex", "php_version": "8.4", "ssl": "none"})
		f.keepQueued("site:" + domain)
		f.loginAs("alex", "alex-password")
		ids := map[int64]bool{}
		for range 5 {
			for _, q := range c.asks {
				ids[f.jobID(http.MethodDelete, "/sites/"+domain+q, nil)] = true
			}
		}
		if len(ids) != c.want {
			t.Errorf("%s, asked for as %q: %d jobs, want %d", domain, c.asks, len(ids), c.want)
		}
	}
}

func TestCancelledRemovalOfAnAccount(t *testing.T) {
	f := newSiteFixture(t)
	for _, was := range []string{store.UserActive, store.UserSuspended} {
		alex, _ := f.db.GetUserByLogin(f.ctx, "alex")
		if err := f.db.SetUserStatus(f.ctx, alex.ID, was); err != nil {
			t.Fatal(err)
		}
		release := f.keepQueued("user:alex")
		id := f.jobID(http.MethodDelete, "/users/alex?purge=true", nil)
		if u, _ := f.db.GetUserByLogin(f.ctx, "alex"); u.Status != store.UserDeleting {
			t.Fatalf("while the removal waits: %s", u.Status)
		}
		f.cancel(id, http.StatusOK)
		if u, _ := f.db.GetUserByLogin(f.ctx, "alex"); u.Status != was {
			t.Fatalf("after the cancel: %s, want %s", u.Status, was)
		}
		release()
	}
}

// A site whose apply was cancelled says that its settings are not in force;
// one a later apply still comes for says nothing.
func TestCancelledApply(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	release := f.keepQueued("site:example.com")
	change := func(preset string) int64 {
		t.Helper()
		return f.jobID(http.MethodPatch, "/sites/example.com", map[string]any{"preset": preset})
	}
	first := change("wordpress")
	f.jobID(http.MethodPost, "/sites/example.com/fix", nil)
	second := change("joomla")
	if first == second {
		t.Fatal("the test needs two applies in the queue")
	}
	f.cancel(first, http.StatusOK)
	if site, _ := f.db.GetSiteByDomain(f.ctx, "example.com"); site.Status != store.SiteActive {
		t.Fatalf("with an apply still to come: %s (%s)", site.Status, site.LastError)
	}
	f.cancel(second, http.StatusOK)
	site, _ := f.db.GetSiteByDomain(f.ctx, "example.com")
	if site.Status != store.SiteError || !strings.Contains(site.LastError, "not applied") || !strings.Contains(site.LastError, "mp site apply example.com") || site.Preset != "joomla" {
		t.Fatalf("after the cancel: %s %q, preset %q", site.Status, site.LastError, site.Preset)
	}
	release()
	f.waitJob(f.jobID(http.MethodPost, "/sites/example.com/apply", nil))
	if site, _ = f.db.GetSiteByDomain(f.ctx, "example.com"); site.Status != store.SiteActive || site.LastError != "" {
		t.Fatalf("applied after all: %s %q", site.Status, site.LastError)
	}

	f.keepQueued("site:example.com")
	if err := f.db.SetSiteStatus(f.ctx, site.ID, store.SiteSuspended, ""); err != nil {
		t.Fatal(err)
	}
	f.cancel(f.jobID(http.MethodPost, "/sites/example.com/apply", nil), http.StatusOK)
	if site, _ = f.db.GetSiteByDomain(f.ctx, "example.com"); site.Status != store.SiteSuspended || !strings.Contains(site.LastError, "not applied") {
		t.Fatalf("a suspended site, which may still be served: %s %q", site.Status, site.LastError)
	}
}

// The unix user of an account is brought to what is saved by its provision
// alone: that one is not cancelled.
func TestProvisionIsNotCancelled(t *testing.T) {
	f := newSiteFixture(t)
	release := f.keepQueued("user:alex")
	id := f.jobID(http.MethodPatch, "/users/alex", map[string]any{"shell": false})
	if why := f.cancel(id, http.StatusConflict); !strings.Contains(why, "cannot be cancelled") {
		t.Errorf("%s", why)
	}
	release()
	if j := f.waitJob(id); j.Status != store.JobDone {
		t.Fatalf("%s: %s", j.Status, j.Error)
	}
}

// block holds up the jobs of a lock key that are queued after it, until the
// function it returns is called.
func (f *siteFixture) block(key string) (release func()) {
	f.t.Helper()
	free := make(chan struct{})
	f.s.jobs.Register("test.block:"+key, func(ctx context.Context, _ *jobs.Context) error {
		select {
		case <-free:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	if _, err := f.s.jobs.Enqueue(f.ctx, "test.block:"+key, nil, jobs.WithLockKey(key), jobs.WithRequestedBy("system")); err != nil {
		f.t.Fatal(err)
	}
	return sync.OnceFunc(func() { close(free) })
}

// ageJobs puts what the jobs did so far an hour back.
func (f *siteFixture) ageJobs() {
	f.t.Helper()
	at := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	if _, err := f.db.SQL().Exec(`UPDATE jobs SET created_at=?, finished_at=? WHERE finished_at IS NOT NULL`, at, at); err != nil {
		f.t.Fatal(err)
	}
}

// What came to its turn while a site was marked for its removal left the site
// alone; once the removal is cancelled, it is done after all. A removal that
// nothing met leaves nothing to do.
func TestCancelledRemovalOfASiteCatchesUp(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	const key = "site:example.com"
	f.ageJobs()
	before := f.jobsIn("site.apply", store.JobDone)
	release := f.keepQueued(key)
	f.cancel(f.jobID(http.MethodDelete, "/sites/example.com", nil), http.StatusOK)
	release()
	if n := f.jobsIn("site.apply", store.JobQueued) + f.jobsIn("site.apply", store.JobRunning) + f.jobsIn("site.apply", store.JobDone); n != before {
		t.Fatalf("%d applies more, for nothing", n-before)
	}

	for _, twice := range []bool{false, true} {
		f.ageJobs()
		release = f.keepQueued(key)
		change := f.jobID(http.MethodPatch, "/sites/example.com", map[string]any{"preset": map[bool]string{false: "wordpress", true: "joomla"}[twice]})
		unblock := f.block(key)
		removals := []int64{f.jobID(http.MethodDelete, "/sites/example.com", nil)}
		release()
		if j := f.waitJob(change); j.Status != store.JobDone || !strings.Contains(j.Log, "is being removed") {
			t.Fatalf("the change while the site is marked: %s %s", j.Status, j.Log)
		}
		if twice { // asked for once more, long after the change came to its turn
			for id, ago := range map[int64]time.Duration{removals[0]: 10 * time.Minute, change: 9 * time.Minute} {
				at := time.Now().UTC().Add(-ago).Format(time.RFC3339Nano)
				if _, err := f.db.SQL().Exec(`UPDATE jobs SET created_at=?, finished_at=CASE WHEN finished_at IS NULL THEN NULL ELSE ? END WHERE id=?`, at, at, id); err != nil {
					t.Fatal(err)
				}
			}
			removals = append(removals, f.jobID(http.MethodDelete, "/sites/example.com?purge=true", nil))
		}
		for _, id := range removals {
			f.cancel(id, http.StatusOK)
		}
		unblock()
		var id int64
		if err := f.db.SQL().QueryRow(`SELECT coalesce(max(id),0) FROM jobs WHERE type='site.apply' AND id>?`, change).Scan(&id); err != nil || id == 0 {
			t.Fatalf("the change stays unapplied (asked twice: %v): %v", twice, err)
		}
		if j := f.waitJob(id); j.Status != store.JobDone || strings.Contains(j.Log, "is being removed") {
			t.Fatalf("the apply after the cancel: %s %s %s", j.Status, j.Error, j.Log)
		}
	}
}

// So it is with an account: its provision and its sites' applies.
func TestCancelledRemovalOfAnAccountCatchesUp(t *testing.T) {
	f := newSiteFixture(t)
	for _, d := range []string{"example.com", "other.example.com"} {
		f.createSite(map[string]any{"domain": d, "user": "alex", "php_version": "8.4", "ssl": "none"})
	}
	f.ageJobs()
	releaseUser, releaseSite := f.keepQueued("user:alex"), f.keepQueued("site:example.com")
	shell := f.jobID(http.MethodPatch, "/users/alex", map[string]any{"shell": false})
	change := f.jobID(http.MethodPatch, "/sites/example.com", map[string]any{"preset": "wordpress"})
	unblock := f.block("user:alex")
	removal := f.jobID(http.MethodDelete, "/users/alex", nil)
	releaseUser()
	releaseSite()
	for _, id := range []int64{shell, change} {
		if j := f.waitJob(id); j.Status != store.JobDone || !strings.Contains(j.Log+j.Message, "is being removed") {
			t.Fatalf("#%d while the account is marked: %s %s %s", id, j.Status, j.Message, j.Log)
		}
	}
	f.cancel(removal, http.StatusOK)
	unblock()
	for typ, key := range map[string]string{"user.provision": "user:alex", "site.apply": "site:example.com"} {
		var id int64
		if err := f.db.SQL().QueryRow(`SELECT coalesce(max(id),0) FROM jobs WHERE type=? AND lock_key=? AND id>?`, typ, key, removal).Scan(&id); err != nil || id == 0 {
			t.Fatalf("no %s after the cancel: %v", typ, err)
		}
		if j := f.waitJob(id); j.Status != store.JobDone || strings.Contains(j.Log+j.Message, "is being removed") {
			t.Fatalf("the %s after the cancel: %s %s %s", typ, j.Status, j.Error, j.Log)
		}
	}
	if n := f.jobsOfKey("site:other.example.com"); n != 1 {
		t.Fatalf("%d jobs of a site nothing was skipped for", n)
	}
}

func TestCancelledInstallOfACMS(t *testing.T) {
	f := cmsFixture(t, nil)
	f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "preset": "joomla"})
	f.keepQueued("site:example.com")
	var res apitypes.CMSInstallResult
	f.call(http.MethodPost, "/sites/example.com/cms", map[string]any{"cms": "wordpress", "admin_email": "alex@example.com"}, http.StatusAccepted, &res)
	if site, _ := f.db.GetSiteByDomain(f.ctx, "example.com"); site.Preset != "wordpress" {
		t.Fatalf("the request gives the site the preset of the CMS: %q", site.Preset)
	}
	f.cancel(res.JobID, http.StatusOK)
	if site, _ := f.db.GetSiteByDomain(f.ctx, "example.com"); site.Preset != "joomla" {
		t.Fatalf("after the cancel: %q", site.Preset)
	}
	job, _ := f.db.GetJob(f.ctx, res.JobID)
	if !strings.Contains(string(job.Payload), `"admin_password_enc":"[redacted]"`) || strings.Contains(string(job.Payload), "v1:") {
		t.Fatalf("a cancelled install keeps its passwords: %s", job.Payload)
	}
}

// A job that a restart of the panel cut off waits in the queue again with its
// work half done: an install whose files are in the docroot already, a removal
// that has taken half of the site. It runs again, and cannot be cancelled as
// if it had left nothing.
func TestInterruptedJobIsNotCancelled(t *testing.T) {
	f := cmsFixture(t, nil)
	f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "preset": "joomla"})
	release := f.keepQueued("site:example.com")
	var removal int64
	for _, ask := range []func() int64{
		func() int64 {
			var res apitypes.CMSInstallResult
			f.call(http.MethodPost, "/sites/example.com/cms", map[string]any{"cms": "wordpress", "admin_email": "alex@example.com"}, http.StatusAccepted, &res)
			return res.JobID
		},
		func() int64 {
			removal = f.jobID(http.MethodDelete, "/sites/example.com", nil)
			return removal
		},
	} {
		id := ask()
		// What store.RequeueStaleJobs leaves of a job that ran.
		if _, err := f.db.SQL().Exec(`UPDATE jobs SET started_at=created_at, log='[runner] requeued after restart' WHERE id=?`, id); err != nil {
			t.Fatal(err)
		}
		job, _ := f.db.GetJob(f.ctx, id)
		was := mustSite(t, f, "example.com")
		if why := f.cancel(id, http.StatusConflict); !strings.Contains(why, "had begun") {
			t.Errorf("%s: %s", job.Type, why)
		}
		site := mustSite(t, f, "example.com")
		if site.Status != was.Status || site.Preset != was.Preset {
			t.Errorf("%s: the site is %s with the preset %s, was %s with %s", job.Type, site.Status, site.Preset, was.Status, was.Preset)
		}
		if job, _ = f.db.GetJob(f.ctx, id); job.Status != store.JobQueued {
			t.Errorf("%s: %s", job.Type, job.Status)
		}
	}
	release()
	if j := f.waitJob(removal); j.Status != store.JobDone {
		t.Fatalf("the removal, run again: %s %s", j.Status, j.Error)
	}
	if _, err := f.db.GetSiteByDomain(f.ctx, "example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the site is still there: %v", err)
	}
}

func TestCancelledWorkOnCertificatesAndPHP(t *testing.T) {
	f := newSiteFixture(t)
	c := &store.Certificate{Name: "example.com", Names: []string{"example.com"}, Kind: "le", Status: store.CertPending}
	if err := f.db.UpsertCertificate(f.ctx, c); err != nil {
		t.Fatal(err)
	}
	f.keepQueued("cert:example.com")
	order := &store.Job{Type: "cert.issue", LockKey: "cert:example.com", RequestedBy: "admin", Payload: json.RawMessage(`{"cert_id":` + itoa(c.ID) + `}`)}
	if err := f.db.EnqueueJob(f.ctx, order); err != nil {
		t.Fatal(err)
	}
	f.cancel(order.ID, http.StatusOK)
	if c, _ = f.db.GetCertificate(f.ctx, c.ID); c.Status != store.CertError || !strings.Contains(c.LastError, "cancelled by admin") {
		t.Fatalf("the certificate: %s %q", c.Status, c.LastError)
	}

	f.keepQueued("php")
	status := func(version string) string {
		t.Helper()
		v, err := f.db.GetPHPVersion(f.ctx, version)
		if err != nil {
			return "none"
		}
		return v.Status + v.LastError
	}
	f.cancel(f.jobID(http.MethodPost, "/php/versions", map[string]any{"version": "8.3"}), http.StatusOK)
	if s := status("8.3"); s != "none" {
		t.Errorf("a branch that never was there: %s", s)
	}
	f.cancel(f.jobID(http.MethodDelete, "/php/versions/8.4", nil), http.StatusOK)
	if s := status("8.4"); s != store.PHPInstalled {
		t.Errorf("a branch whose removal was cancelled: %s", s)
	}
}

// The jobs an account's removal overtook have nothing left to do.
func TestSiteFixOfAGoneSiteIsDone(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	release := f.keepQueued("site:example.com")
	id := f.jobID(http.MethodPost, "/sites/example.com/fix", nil)
	if err := f.db.DeleteSite(f.ctx, site.ID); err != nil {
		t.Fatal(err)
	}
	release()
	if j := f.waitJob(id); j.Status != store.JobDone || !strings.Contains(j.Message, "gone") {
		t.Fatalf("%s: %s %s", j.Status, j.Message, j.Error)
	}
}
