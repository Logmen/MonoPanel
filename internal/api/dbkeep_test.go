package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/buildinfo"
	"monopanel/internal/config"
	"monopanel/internal/store"
	"monopanel/internal/updater"
)

// oldRows fills the database with what a server of 0.9.17 has after a year:
// jobs and audit entries of today, of half a year and more ago.
func (f *siteFixture) oldRows() {
	f.t.Helper()
	at := func(days int) string { return time.Now().UTC().AddDate(0, 0, -days).Format(time.RFC3339Nano) }
	exec := func(q string, args ...any) {
		f.t.Helper()
		if _, err := f.db.SQL().Exec(q, args...); err != nil {
			f.t.Fatal(err)
		}
	}
	for i, days := range []int{500, 200, 170, 1} {
		exec(`INSERT INTO jobs(type, status, payload, log, requested_by, created_at, started_at, finished_at) VALUES('user.provision', 'done', ?, 'made', 'admin', ?, ?, ?)`,
			fmt.Sprintf(`{"user_id":%d,"password_enc":"v1:old-job-secret-%d"}`, i, i), at(days), at(days), at(days))
	}
	for _, days := range []int{500, 370, 360, 1} {
		exec(`INSERT INTO audit_log(ts, actor, action, target) VALUES(?, 'alex', 'site.create', ?)`, at(days), fmt.Sprintf("d%d.example.com", days))
	}
}

func (f *siteFixture) count(q string, args ...any) (n int) {
	f.t.Helper()
	if err := f.db.SQL().QueryRow(q, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *siteFixture) setting(key string) string {
	v, _ := f.db.GetSetting(f.ctx, key)
	return v
}

// inPanelDB names the texts that are in the files of the panel's database.
func (f *siteFixture) inPanelDB(texts ...string) (found []string) {
	f.t.Helper()
	files, _ := filepath.Glob(filepath.Join(f.s.cfg.DataDir, "panel.db*"))
	if len(files) == 0 {
		f.t.Fatal("no database file")
	}
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			f.t.Fatal(err)
		}
		for _, s := range texts {
			if bytes.Contains(b, []byte(s)) {
				found = append(found, filepath.Base(p)+": "+s)
			}
		}
	}
	return found
}

// updating plays the updater at work on this version, or done with it.
func (f *siteFixture) updating(status string) {
	f.t.Helper()
	f.updatingSince(status, time.Now())
}

func (f *siteFixture) updatingSince(status string, started time.Time) {
	f.t.Helper()
	dir := f.s.cfg.UpdatesDir()
	b, _ := json.Marshal(updater.State{Status: status, From: "0.9.17", To: buildinfo.Version, Started: started})
	if err := os.MkdirAll(dir, 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(updater.StateFile(dir), b, 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// What has served its term goes by the configured terms, once the start of
// the panel has read what it needs out of the audit log.
func TestOldRowsGoByTheirTerms(t *testing.T) {
	for name, c := range map[string]struct {
		jobs, audit         int
		jobsLeft, auditLeft int
	}{
		"the defaults": {180, 365, 2, 2},
		"for ever":     {0, 0, 4, 4},
		"thirty days":  {30, 30, 1, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, func(cfg *config.Config) { cfg.Jobs.KeepDays, cfg.Log.AuditKeepDays = c.jobs, c.audit })
			f.oldRows()
			const jobs, entries = `SELECT count(*) FROM jobs WHERE type='user.provision'`, `SELECT count(*) FROM audit_log WHERE action='site.create'`
			f.s.keepDB(f.ctx, time.Now())
			if n, a := f.count(jobs), f.count(entries); n != c.jobsLeft || a != 4 {
				t.Fatalf("%d jobs and %d entries left before the sweep of the purged sites' logs", n, a)
			}
			f.db.SetSetting(f.ctx, settingPurgedLogsSwept, "1")
			f.s.keepDB(f.ctx, time.Now())
			if n, a := f.count(jobs), f.count(entries); n != c.jobsLeft || a != c.auditLeft {
				t.Fatalf("%d jobs and %d entries left", n, a)
			}
		})
	}
}

// Refused sign-ins past their number go, whatever the term.
func TestRefusedSignInsAreCapped(t *testing.T) {
	f := newFixture(t, func(cfg *config.Config) { cfg.Log.AuditKeepDays = 0 })
	if _, err := f.db.SQL().Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
		INSERT INTO audit_log(ts, actor, action, result) SELECT ?, 'nobody', 'auth.login', 'denied' FROM n`, store.AuditDeniedKept+1234, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	f.s.keepDB(f.ctx, time.Now())
	if n := f.count(`SELECT count(*) FROM audit_log WHERE result='denied'`); n != store.AuditDeniedKept {
		t.Fatalf("%d refused sign-ins kept", n)
	}
}

// The secrets of jobs that ended under an older version go at the first
// look, and the ones in the clear, the old rows and the file itself wait until
// the updater has confirmed this version, and the file for a moment without
// jobs, too.
func TestOldDatabaseIsPutInOrder(t *testing.T) {
	f := newSiteFixture(t)
	f.oldRows()
	f.db.SetSetting(f.ctx, settingPurgedLogsSwept, "1")
	u, _ := f.db.GetUserByLogin(f.ctx, "alex")
	const orderFailed = `acme order: namecheap: error: Get "https://api.example.com/xml.response?ApiKey=%s&ApiUser=shop": dial tcp: i/o timeout`
	order := fmt.Sprintf(orderFailed, "old-provider-key")
	cert := &store.Certificate{Name: "alex.example.com", Names: []string{"alex.example.com"}, Kind: "acme", Status: store.CertError, LastError: order}
	if err := f.db.UpsertCertificate(f.ctx, cert); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.SQL().Exec(`UPDATE jobs SET error=?, log='started'||char(10)||? WHERE id=4`, order, order); err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateApp(f.ctx, &store.App{UserID: u.ID, Name: "bot", Command: "/bin/bot", Env: []string{"KEY=clear-env-secret"}}); err != nil {
		t.Fatal(err)
	}
	f.db.SetSetting(f.ctx, settingWebhooks, `[{"id":"aa","url":"https://h.example.com/clear-hook-url","secret":"clear-hook-secret","events":["*"],"created_at":"2026-01-01T00:00:00Z"}]`)

	f.updating(updater.StatusInstalling)
	if f.s.keepDB(f.ctx, time.Now()) {
		t.Fatal("nothing left to wait for while the update is not confirmed")
	}
	if n := f.count(`SELECT count(*) FROM jobs WHERE payload LIKE '%old-job-secret%'`); n != 0 || f.setting(settingJobsRedacted) != "4" {
		t.Fatalf("%d jobs that ended keep their secrets, looked through up to %q", n, f.setting(settingJobsRedacted))
	}
	want := fmt.Sprintf(orderFailed, "***")
	j, err := f.db.GetJob(f.ctx, 4)
	if err != nil || j.Error != want || j.Log != "started\n"+want {
		t.Fatalf("the failed order: %+v %v", j, err)
	}
	if c, err := f.db.GetCertificate(f.ctx, cert.ID); err != nil || c.LastError != want {
		t.Fatalf("its certificate: %+v %v", c, err)
	}
	if n := f.count(`SELECT count(*) FROM jobs`); n != 4 || len(f.inPanelDB("clear-env-secret")) == 0 || !strings.Contains(f.setting(settingWebhooks), "clear-hook-secret") || f.setting(settingDBRebuilt) != "" {
		t.Fatalf("done before the update was confirmed: %d jobs left, rebuilt %q", n, f.setting(settingDBRebuilt))
	}

	f.updating(updater.StatusDone)
	busy := &store.Job{Type: "nobody.runs.this", RequestedBy: "admin"}
	if err := f.db.EnqueueJob(f.ctx, busy); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.SQL().Exec(`UPDATE jobs SET status='running' WHERE id=?`, busy.ID); err != nil {
		t.Fatal(err)
	}
	if f.s.keepDB(f.ctx, time.Now()) || f.setting(settingDBRebuilt) != "" {
		t.Fatal("the file was written anew under a running job")
	}
	if n := f.count(`SELECT count(*) FROM jobs`); n != 3 {
		t.Fatalf("%d jobs left", n)
	}
	if _, err := f.db.SQL().Exec(`UPDATE jobs SET status='done', finished_at=created_at WHERE id=?`, busy.ID); err != nil {
		t.Fatal(err)
	}
	if !f.s.keepDB(f.ctx, time.Now()) || f.setting(settingDBRebuilt) != "1" {
		t.Fatalf("not written anew: %q", f.setting(settingDBRebuilt))
	}
	if found := f.inPanelDB("old-job-secret", "old-provider-key", "clear-env-secret", "clear-hook"); len(found) > 0 {
		t.Fatalf("still in the file: %v", found)
	}
	if a, err := f.db.GetAppByName(f.ctx, u.ID, "bot"); err != nil || len(a.Env) != 1 || a.Env[0] != "KEY=clear-env-secret" {
		t.Fatalf("the app after it: %+v %v", a, err)
	}
	if h, err := f.s.loadWebhooks(f.ctx)[0].open(f.db); err != nil || h.URL != "https://h.example.com/clear-hook-url" || h.Secret != "clear-hook-secret" {
		t.Fatalf("the webhook after it: %+v %v", h, err)
	}

	// An older version was back for a while: what it wrote is converted, and
	// the file is due again.
	if _, err := UnsealDB(f.ctx, f.db); err != nil {
		t.Fatal(err)
	}
	if len(f.inPanelDB("clear-env-secret")) == 0 || !strings.Contains(f.setting(settingWebhooks), "clear-hook-secret") || f.setting("secrets.sealed") != "" {
		t.Fatal("not written back")
	}
	// The panel that ran while they were written back leaves them so.
	if f.s.keepDB(f.ctx, time.Now()); len(f.inPanelDB("clear-env-secret")) == 0 || !strings.Contains(f.setting(settingWebhooks), "clear-hook-secret") {
		t.Fatal("encrypted again before the older version came")
	}
	if err := f.db.SealAgain(f.ctx); err != nil {
		t.Fatal(err)
	}
	if !f.s.keepDB(f.ctx, time.Now()) || f.setting(settingDBRebuilt) != "1" || len(f.inPanelDB("clear-env-secret", "clear-hook")) > 0 {
		t.Fatalf("after the way back: %v, rebuilt %q", f.inPanelDB("clear-env-secret", "clear-hook"), f.setting(settingDBRebuilt))
	}
}

// While the version before this one may be what runs at the next start,
// nothing it could not read is written: the updater put its binary back after
// a failed install and restarted nothing. The same build in place, or an
// install that a reboot cut short long ago, holds nothing up.
func TestDatabaseWaitsForTheVersionToStay(t *testing.T) {
	dir := t.TempDir()
	link, inPlace := filepath.Join(dir, "exe"), filepath.Join(dir, "monopanel")
	write := func(p, build string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(build), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// As the kernel shows the file of a process once another took its place.
	write(inPlace+" (deleted)", "this build")
	if err := os.Symlink(inPlace+" (deleted)", link); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		inPlace string
		status  string
		started time.Duration
		waits   bool
	}{
		"another build in place":           {"that build", updater.StatusFailed, 0, true},
		"another size":                     {"the build before", updater.StatusFailed, 0, true},
		"nothing in place":                 {"", updater.StatusFailed, 0, true},
		"the same build":                   {"this build", updater.StatusFailed, 0, false},
		"being installed":                  {"this build", updater.StatusInstalling, 40 * time.Minute, true},
		"cut short in the middle, one day": {"this build", updater.StatusInstalling, 24 * time.Hour, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSiteFixture(t)
			u, _ := f.db.GetUserByLogin(f.ctx, "alex")
			if err := f.db.CreateApp(f.ctx, &store.App{UserID: u.ID, Name: "bot", Command: "/bin/bot", Env: []string{"KEY=clear-env-secret"}}); err != nil {
				t.Fatal(err)
			}
			os.Remove(inPlace)
			if c.inPlace != "" {
				write(inPlace, c.inPlace)
			}
			f.s.selfExe = link
			f.updatingSince(c.status, time.Now().Add(-c.started))
			settled := f.s.keepDB(f.ctx, time.Now())
			if clear := len(f.inPanelDB("clear-env-secret")) > 0; settled == c.waits || clear != c.waits {
				t.Fatalf("settled %v, in the clear %v, want it to wait: %v", settled, clear, c.waits)
			}
		})
	}
}

// A job that was open when the ended ones were looked through may end under
// the version before this one, which keeps its secrets: it is looked at later.
func TestJobsOpenAtTheFirstLookAreLookedAtLater(t *testing.T) {
	f := newSiteFixture(t)
	f.oldRows()
	f.keepQueued("user:kate")
	open := &store.Job{Type: "user.provision", LockKey: "user:kate", RequestedBy: "admin", Payload: json.RawMessage(`{"user_id":9,"password_enc":"v1:open-job-secret"}`)}
	if err := f.db.EnqueueJob(f.ctx, open); err != nil {
		t.Fatal(err)
	}
	f.updating(updater.StatusInstalling)
	f.s.keepDB(f.ctx, time.Now())
	left := func(secret string) int {
		return f.count(`SELECT count(*) FROM jobs WHERE payload LIKE ?`, "%"+secret+"%")
	}
	if left("old-job-secret") != 0 || left("open-job-secret") != 1 {
		t.Fatalf("the first look takes the secrets of the jobs that are over and of no other: %d and %d left", left("old-job-secret"), left("open-job-secret"))
	}
	if _, err := f.db.SQL().Exec(`UPDATE jobs SET status='done', finished_at=? WHERE status IN ('queued','running')`, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if f.s.keepDB(f.ctx, time.Now()); left("open-job-secret") != 0 {
		t.Fatal("a job that ended under the version before keeps its secret")
	}
}

// A database that takes too long to be written anew has its free space
// overwritten instead, and is written anew at a later start; so is one too
// large to try.
func TestSlowDatabaseIsOverwrittenInSteps(t *testing.T) {
	was, most, pause := dbRebuildWait, dbRebuildMax, dbPause
	dbRebuildWait, dbPause = 0, 0
	t.Cleanup(func() { dbRebuildWait, dbRebuildMax, dbPause = was, most, pause })
	f := newSiteFixture(t)
	if _, err := f.db.SQL().Exec(`PRAGMA secure_delete=OFF`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if !f.s.keepDB(f.ctx, time.Now()) || f.setting(settingDBRebuilt) != "free" {
			t.Fatalf("rebuilt: %q", f.setting(settingDBRebuilt))
		}
	}
	dbRebuildWait = was
	if f.s.keepDB(f.ctx, time.Now()); f.setting(settingDBRebuilt) != "free" {
		t.Fatal("tried again by the same process")
	}
	f.s.dbRebuildTried, dbRebuildMax = false, 10<<10 // the next start, of a database still large
	if f.s.keepDB(f.ctx, time.Now()); f.setting(settingDBRebuilt) != "free" {
		t.Fatalf("one too large to try: %q", f.setting(settingDBRebuilt))
	}
	f.s.dbRebuildTried, dbRebuildMax = false, most
	if f.s.keepDB(f.ctx, time.Now()); f.setting(settingDBRebuilt) != "1" {
		t.Fatalf("after the next start: %q", f.setting(settingDBRebuilt))
	}
}

// The doctor's hint about CodeReady Builder outlives the job whose log it was
// read from.
func TestCRBHintOutlivesItsJob(t *testing.T) {
	was := fixtureOSRelease
	fixtureOSRelease = "ID=\"rocky\"\nVERSION_ID=\"9.6\"\n"
	t.Cleanup(func() { fixtureOSRelease = was })
	for _, c := range []struct{ log, want string }{{"crb " + crbEnabledMark, "yes"}, {"nothing of it", "no"}} {
		f := newSiteFixture(t)
		old := time.Now().UTC().AddDate(-1, 0, 0).Format(time.RFC3339Nano)
		for range 2 { // the newest job stays whatever its age
			if _, err := f.db.SQL().Exec(`INSERT INTO jobs(type, status, log, created_at, finished_at) VALUES('mail.install', 'done', ?, ?, ?)`, c.log, old, old); err != nil {
				t.Fatal(err)
			}
			c.log = ""
		}
		f.agent.ToolHook = func(req agentReq) *agentRes {
			if req.Name == "dnf" {
				return &agentRes{Output: "repo id      repo name      status\ncrb    CRB    enabled\n"}
			}
			return nil
		}
		for _, when := range []string{"before", "after"} {
			if when == "after" {
				f.s.keepDB(f.ctx, time.Now())
			}
			if hint := f.s.crbLeftoverCheck(f.ctx); (hint != nil) != (c.want == "yes") {
				t.Errorf("%s the job went: the hint %+v, want %s", when, hint, c.want)
			}
		}
		if f.setting(settingCRBByPanel) != c.want || f.count(`SELECT count(*) FROM jobs`) != 1 {
			t.Errorf("kept %q, want %q; %d jobs", f.setting(settingCRBByPanel), c.want, f.count(`SELECT count(*) FROM jobs`))
		}
	}
}

// receiver is a webhook receiver that keeps what it got.
type receiver struct {
	mu   sync.Mutex
	got  []*http.Request
	body []string
}

func (r *receiver) start(t *testing.T, answer http.HandlerFunc) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var b bytes.Buffer
		b.ReadFrom(req.Body) //nolint:errcheck // a test
		r.mu.Lock()
		r.got, r.body = append(r.got, req), append(r.body, b.String())
		r.mu.Unlock()
		answer(w, req)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func (r *receiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.got)
}

// An event goes to the webhook's own address and nowhere else: a redirect is
// a failure that names where it leads, whatever its kind, and the signed
// event does not follow it.
func TestWebhookRedirectsAreNotFollowed(t *testing.T) {
	f := newSiteFixture(t)
	var other, own receiver
	elsewhere := other.start(t, func(w http.ResponseWriter, _ *http.Request) {})
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		ts := own.start(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+"/landed?token=redirect-secret", status)
		})
		var h struct{ ID string }
		f.call(http.MethodPost, "/webhooks", map[string]any{"url": ts.URL + "/hook"}, http.StatusCreated, &h)
		before := own.count()
		code, detail := fwCall(f, http.MethodPost, "/webhooks/"+h.ID+"/test", nil)
		if code != http.StatusBadGateway || !strings.Contains(detail, elsewhere.URL+"/landed?token=***") || strings.Contains(detail, "redirect-secret") || own.count() != before+1 {
			t.Errorf("%d: answered %d %s after %d deliveries", status, code, detail, own.count()-before)
		}
	}
	if n := other.count(); n != 0 {
		t.Fatalf("%d deliveries followed a redirect", n)
	}
}

// What is secret in a webhook's address is in the delivery and nowhere else:
// not in the list, the audit log, the panel's log, an error or the database.
func TestWebhookAddressesKeepTheirSecrets(t *testing.T) {
	f := newSiteFixture(t)
	var logs bytes.Buffer
	var logMu sync.Mutex
	f.s.log = slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		logMu.Lock()
		defer logMu.Unlock()
		return logs.Write(p)
	}), nil))
	f.s.keepDB(f.ctx, time.Now())
	var got receiver
	ts := got.start(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	secret := []string{"pass-word-1", "query-token-1", "Path1Token2Path3Token4", "sign-secret-1"}
	address := strings.Replace(ts.URL, "http://", "http://panel:pass-word-1@", 1) + "/services/Path1Token2Path3Token4?token=query-token-1&room=7"
	var made, listed json.RawMessage
	f.call(http.MethodPost, "/webhooks", map[string]any{"url": address, "secret": "sign-secret-1", "events": []string{"user.*"}}, http.StatusCreated, &made)
	f.call(http.MethodGet, "/webhooks", nil, http.StatusOK, &listed)
	for what, out := range map[string]string{"create": string(made), "list": string(listed)} {
		if strings.Contains(out, "pass-word-1") || strings.Contains(out, "query-token-1") || strings.Contains(out, "sign-secret-1") || !strings.Contains(out, "http://panel:***@") || !strings.Contains(out, "room=7") {
			t.Errorf("%s: %s", what, out)
		}
	}
	var hook struct{ ID string }
	json.Unmarshal(made, &hook) //nolint:errcheck // checked by the calls below
	code, detail := fwCall(f, http.MethodPost, "/webhooks/"+hook.ID+"/test", nil)
	if code != http.StatusBadGateway || !strings.Contains(detail, "403") {
		t.Fatalf("test: %d %s", code, detail)
	}
	// The one of a finished job, and a receiver that is not there.
	f.call(http.MethodPost, "/webhooks", map[string]any{"url": "http://panel:pass-word-1@127.0.0.1:1/Path1Token2Path3Token4?token=query-token-1", "secret": "sign-secret-1"}, http.StatusCreated, &made)
	json.Unmarshal(made, &hook) //nolint:errcheck // as above
	_, refused := fwCall(f, http.MethodPost, "/webhooks/"+hook.ID+"/test", nil)
	if !strings.Contains(refused, "connection refused") || !strings.Contains(refused, "127.0.0.1:1") {
		t.Fatalf("the reason is lost: %s", refused)
	}
	ctx := f.ctx
	go f.s.webhookLoop(ctx)
	shell := false
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		// The loop subscribes in its own time: jobs until one is delivered.
		if got.count() > 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no delivery of a finished job")
		}
		f.call(http.MethodPatch, "/users/alex", map[string]any{"shell": shell}, http.StatusAccepted, nil)
		shell = !shell
	}
	audit, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Limit: 100})
	entries, _ := json.Marshal(audit)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		logMu.Lock()
		text := logs.String()
		logMu.Unlock()
		if strings.Contains(text, "webhook delivery failed") {
			for what, out := range map[string]string{"the log": text, "the audit log": string(entries), "a failed test": detail + refused} {
				for _, s := range secret {
					if strings.Contains(out, s) {
						t.Errorf("%s has %s: %s", what, s, out)
					}
				}
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the failed delivery is not logged")
		}
	}
	if !strings.Contains(string(entries), "/services/Path***") {
		t.Errorf("the audit log does not name the address: %s", entries)
	}
	if found := f.inPanelDB(secret...); len(found) > 0 {
		t.Errorf("in the database: %v", found)
	}
	got.mu.Lock()
	defer got.mu.Unlock()
	r := got.got[0]
	if user, pass, _ := r.BasicAuth(); user != "panel" || pass != "pass-word-1" || r.URL.Query().Get("token") != "query-token-1" || r.URL.Path != "/services/Path1Token2Path3Token4" {
		t.Errorf("delivered to %s as %s", r.URL, user)
	}
	if sig := r.Header.Get("X-MonoPanel-Signature"); sig != signature("sign-secret-1", got.body[0]) {
		t.Errorf("signed %s", sig)
	}
}

// signature is what a receiver compares the signature of an event with.
func signature(secret, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

type writerFunc func([]byte) (int, error)

func (w writerFunc) Write(p []byte) (int, error) { return w(p) }
