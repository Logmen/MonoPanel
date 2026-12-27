package api

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// resticSummary is what restic backup --json ends with.
const resticSummary = `{"message_type":"summary","snapshot_id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","total_files_processed":1,"total_bytes_processed":19,"data_added":19}` + "\n"

// resticCalls is a ToolHook that answers restic as a repository that is
// there would, recording each run with its repository.
type resticCalls struct {
	mu    sync.Mutex
	calls []string // "<repository> <args>"
	// snapshots is what restic snapshots --json prints.
	snapshots string
	// config is restic cat config's output, its exit code configExit.
	config     string
	configExit int
}

func (r *resticCalls) hook(req agent.ToolRequest) *agent.ToolResponse {
	if req.Name != "restic" || len(req.Args) == 0 {
		return nil
	}
	repo := ""
	for _, e := range req.Env {
		if v, ok := strings.CutPrefix(e, "RESTIC_REPOSITORY="); ok {
			repo = v
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, repo+" "+strings.Join(req.Args, " "))
	switch req.Args[0] {
	case "backup":
		return &agent.ToolResponse{Output: resticSummary}
	case "snapshots":
		return &agent.ToolResponse{Output: cmp.Or(r.snapshots, "[]") + "\n"}
	case "cat":
		return &agent.ToolResponse{Output: r.config, ExitCode: r.configExit}
	}
	return &agent.ToolResponse{}
}

func (r *resticCalls) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.calls...)
}

func (r *resticCalls) reset() {
	r.mu.Lock()
	r.calls = nil
	r.mu.Unlock()
}

// runBackup runs a backup by hand and answers the finished job.
func (f *siteFixture) runBackup(target, scope string) *store.Job {
	f.t.Helper()
	var job apitypes.JobRef
	f.call(http.MethodPost, "/backups/run", map[string]any{"target": target, "scope": scope}, http.StatusAccepted, &job)
	return f.waitJob(job.JobID)
}

// A target is registered by the rules the agent runs restic by: a local
// repository outside the system's directories and the web root (itself
// included), clean and without whitespace; a name that is no number alone;
// a retention whose fields left out are the defaults and that is not 0/0/0,
// as an update refuses it.
func TestBackupTargetCreateChecks(t *testing.T) {
	f := newSiteFixture(t)
	create := func(body map[string]any, want int) apitypes.BackupTargetResponse {
		t.Helper()
		var res apitypes.BackupTargetResponse
		if _, ok := body["type"]; !ok {
			body["type"] = "local"
		}
		status, raw := f.do(http.MethodPost, "/backups/targets", body)
		if status != want {
			t.Fatalf("%v: %d %s, want %d", body, status, raw, want)
		}
		json.Unmarshal(raw, &res) //nolint:errcheck // checked by the caller
		return res
	}
	for _, repo := range []string{"/run/tbk", "/var/backups/tbk r2", f.s.cfg.WWWRoot, f.s.cfg.WWWRoot + "/alex/bk", "/var/backups/x/", "/var/backups//x", "/", "/etc/backups", "/var/lib/monopanel-agent/repo", "/var/lib/monopanel-agent", "relative"} {
		create(map[string]any{"name": "tbk", "repository": repo}, http.StatusUnprocessableEntity)
	}
	// The panel's data directory, and anything in it: restic's cache and
	// the backups' staging are there, which the panel clears itself.
	for _, repo := range []string{f.s.cfg.DataDir, filepath.Join(f.s.cfg.DataDir, "backups", "repo")} {
		if status, raw := f.do(http.MethodPost, "/backups/targets", map[string]any{"name": "tbk", "type": "local", "repository": repo}); status != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "is the panel's data directory") {
			t.Errorf("%s: %d %s", repo, status, raw)
		}
	}
	create(map[string]any{"name": "tbk", "type": "sftp", "repository": "sftp:-oProxyCommand=id:/x"}, http.StatusUnprocessableEntity)
	create(map[string]any{"name": "tbk", "type": "sftp", "repository": "/var/backups/tbk"}, http.StatusUnprocessableEntity)
	for _, name := range []string{"5", "007"} {
		if out := create(map[string]any{"name": name, "repository": "/var/backups/n"}, http.StatusUnprocessableEntity); out.Target != nil {
			t.Errorf("%s: %+v", name, out.Target)
		}
	}
	create(map[string]any{"name": "zero", "repository": "/var/backups/z", "keep_daily": 0, "keep_weekly": 0, "keep_monthly": 0}, http.StatusUnprocessableEntity)
	if tg := create(map[string]any{"name": "tbk-a", "repository": "/var/backups/tbk-a"}, http.StatusCreated).Target; tg.KeepDaily != 7 || tg.KeepWeekly != 4 || tg.KeepMonthly != 3 {
		t.Errorf("defaults: %d/%d/%d", tg.KeepDaily, tg.KeepWeekly, tg.KeepMonthly)
	}
	if tg := create(map[string]any{"name": "tbk-b", "repository": "/var/backups/tbk-b", "keep_daily": 0, "keep_monthly": 12}, http.StatusCreated).Target; tg.KeepDaily != 0 || tg.KeepWeekly != 4 || tg.KeepMonthly != 12 {
		t.Errorf("a field left out is its default, a 0 given is 0: %d/%d/%d", tg.KeepDaily, tg.KeepWeekly, tg.KeepMonthly)
	}
	create(map[string]any{"name": "s3", "type": "s3", "repository": "s3:https://s3.example.com/bucket"}, http.StatusCreated)
	create(map[string]any{"name": "tbk2", "type": "sftp", "repository": "sftp:backup@203.0.113.7:/srv/restic"}, http.StatusCreated)
	// What the panel sets itself is not taken from the extra environment,
	// which would win: a RESTIC_REPOSITORY there sent the runs into the
	// data directory past the checks above.
	for k, v := range map[string]string{"RESTIC_REPOSITORY": filepath.Join(f.s.cfg.DataDir, "bypass"), "RESTIC_PASSWORD": "other", "RESTIC_CACHE_DIR": "/tmp/c"} {
		if status, raw := f.do(http.MethodPost, "/backups/targets", map[string]any{"name": "tbk-env", "type": "local", "repository": "/var/backups/tbk-env", "env": map[string]string{k: v}}); status != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "env "+k+": the panel ") {
			t.Errorf("env %s: %d %s", k, status, raw)
		}
	}
	if _, err := f.db.GetBackupTarget(f.ctx, "tbk-env"); err == nil {
		t.Error("a target with the panel's own variables in its environment was registered")
	}
	create(map[string]any{"name": "s3-env", "type": "s3", "repository": "s3:https://s3.example.com/b2", "env": map[string]string{"AWS_ACCESS_KEY_ID": "id", "RESTIC_COMPRESSION": "max"}}, http.StatusCreated)
}

// A target an older panel registered in the panel's data directory, which a
// new one may not be, keeps backing up there.
func TestBackupTargetInTheDataDirectoryKeepsRunning(t *testing.T) {
	f := newSiteFixture(t)
	r := &resticCalls{}
	f.agent.ToolHook = r.hook
	pw, err := f.s.secrets.Encrypt("secret")
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(f.s.cfg.DataDir, "repo")
	if err := f.db.CreateBackupTarget(f.ctx, &store.BackupTarget{Name: "old", Type: "local", Repository: repo, PasswordEnc: pw, KeepDaily: 7, KeepWeekly: 4, KeepMonthly: 3, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if j := f.runBackup("old", "user:alex"); j.Status != store.JobDone {
		t.Fatalf("backup: %s %s", j.Status, j.Error)
	}
	if calls := r.list(); len(calls) == 0 || !strings.HasPrefix(calls[0], repo+" ") {
		t.Errorf("restic calls: %v", calls)
	}
}

// The variables of a target change one by one, without its other secrets being
// given again: the ones named, an empty one going away. The audit log has
// their names alone.
func TestBackupTargetVariablesChange(t *testing.T) {
	f := newSiteFixture(t)
	r := &resticCalls{}
	var env []string
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		env = slices.DeleteFunc(slices.Clone(req.Env), func(e string) bool { return strings.HasPrefix(e, "RESTIC_CACHE_DIR=") })
		return r.hook(req)
	}
	const repo = "s3:https://s3.example.com/bucket"
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "s3", "type": "s3", "repository": repo, "password": "secret", "schedule": "daily 03:00",
		"env": map[string]string{"AWS_ACCESS_KEY_ID": "k", "AWS_SECRET_ACCESS_KEY": "old", "AWS_DEFAULT_REGION": "eu"}}, http.StatusCreated, nil)
	change := func(want int, body map[string]any) {
		t.Helper()
		f.call(http.MethodPatch, "/backups/targets/s3", body, want, nil)
	}
	runsWith := func(want ...string) {
		t.Helper()
		f.call(http.MethodGet, "/backups/targets/s3/snapshots", nil, http.StatusOK, nil)
		if want = append([]string{"RESTIC_REPOSITORY=" + repo, "RESTIC_PASSWORD=secret"}, want...); !slices.Equal(env, want) {
			t.Errorf("restic runs with %q, want %q", env, want)
		}
	}
	runsWith("AWS_ACCESS_KEY_ID=k", "AWS_DEFAULT_REGION=eu", "AWS_SECRET_ACCESS_KEY=old")
	change(http.StatusOK, map[string]any{"env": map[string]string{"AWS_SECRET_ACCESS_KEY": "new=1", "AWS_DEFAULT_REGION": "", "AWS_SESSION_TOKEN": "t"}})
	runsWith("AWS_ACCESS_KEY_ID=k", "AWS_SECRET_ACCESS_KEY=new=1", "AWS_SESSION_TOKEN=t")
	change(http.StatusOK, map[string]any{"keep_daily": 3})
	for _, env := range []map[string]string{{"RESTIC_PASSWORD": "x"}, {"RESTIC_REPOSITORY": "/srv/x"}, {"aws": "x"}, {"AWS_SESSION_TOKEN": "a\nb"}} {
		change(http.StatusUnprocessableEntity, map[string]any{"env": env})
	}
	// Nor one the agent would not run restic with, whatever comes along.
	f.agent.ToolRefuses = func(req agent.ToolRequest) string {
		if slices.Contains(req.Env, "RESTIC_CACERT=/srv/open/ca.crt") {
			return "RESTIC_CACERT is not allowed: copy it"
		}
		return ""
	}
	var problem struct{ Detail string }
	f.call(http.MethodPatch, "/backups/targets/s3", map[string]any{"env": map[string]string{"RESTIC_CACERT": "/srv/open/ca.crt", "AWS_SESSION_TOKEN": ""}}, http.StatusUnprocessableEntity, &problem)
	if problem.Detail != "RESTIC_CACERT is not allowed: copy it" {
		t.Errorf("a certificate the agent does not take: %q", problem.Detail)
	}
	runsWith("AWS_ACCESS_KEY_ID=k", "AWS_SECRET_ACCESS_KEY=new=1", "AWS_SESSION_TOKEN=t")
	change(http.StatusOK, map[string]any{"env": map[string]string{"AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "", "AWS_SESSION_TOKEN": ""}})
	runsWith()
	entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "backup.target.env"})
	if len(entries) != 2 || entries[1].Target != "s3" || fmt.Sprint(entries[1].Details) != "map[variables:[AWS_DEFAULT_REGION AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN]]" {
		t.Errorf("audit: %+v", entries)
	}
	var list []*store.BackupTarget
	f.call(http.MethodGet, "/backups/targets", nil, http.StatusOK, &list)
	if len(list) != 1 || list[0].KeepDaily != 3 || list[0].KeepWeekly != 4 || list[0].Schedule != "daily 03:00" {
		t.Errorf("the rest of the target: %+v", list[0])
	}
}

// A target is found by its name before its id, and the jobs find theirs by
// the id they were queued with: a target named "1" of an older panel, which
// took names of digits alone, neither takes the backups of the target whose
// id is 1 nor gives its own away.
func TestBackupJobsRunAgainstTheirOwnTarget(t *testing.T) {
	f := newSiteFixture(t)
	r := &resticCalls{}
	f.agent.ToolHook = r.hook
	pw, err := f.s.secrets.Encrypt("secret")
	if err != nil {
		t.Fatal(err)
	}
	// id 1, named after the id of the next one
	if err := f.db.CreateBackupTarget(f.ctx, &store.BackupTarget{Name: "2", Type: "local", Repository: "/var/backups/numeric", PasswordEnc: pw, KeepDaily: 7, KeepWeekly: 4, KeepMonthly: 3, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	var res apitypes.BackupTargetResponse
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "real", "type": "local", "repository": "/var/backups/real", "password": "secret"}, http.StatusCreated, &res)
	if res.Target.ID != 2 {
		t.Fatalf("the second target has the id %d", res.Target.ID)
	}
	if j := f.runBackup("real", "user:alex"); j.Status != store.JobDone {
		t.Fatalf("backup: %s %s", j.Status, j.Error)
	}
	for _, c := range r.list() {
		if !strings.HasPrefix(c, "/var/backups/real ") {
			t.Errorf("a backup of real ran against another repository: %s", c)
		}
	}
	runs, _ := f.db.ListBackups(f.ctx, 0, 10)
	if len(runs) != 1 || runs[0].TargetID != 2 {
		t.Errorf("runs %+v", runs)
	}
	// By its name, the target named "2"; the target with the id 2 by its own.
	var upd apitypes.BackupTargetResponse
	f.call(http.MethodPatch, "/backups/targets/2", map[string]any{"keep_daily": 3}, http.StatusOK, &upd)
	if upd.Target.Name != "2" || upd.Target.ID != 1 {
		t.Errorf("PATCH 2 changed %s (id %d)", upd.Target.Name, upd.Target.ID)
	}
	r.reset()
	if j := f.runBackup("2", "user:alex"); j.Status != store.JobDone {
		t.Fatalf("backup of 2: %s %s", j.Status, j.Error)
	}
	for _, c := range r.list() {
		if !strings.HasPrefix(c, "/var/backups/numeric ") {
			t.Errorf("a backup of the target named 2 ran against another repository: %s", c)
		}
	}
}

// Retention goes scope by scope on each host (--group-by host,tags): by
// restic's own grouping, host and paths, every snapshot with a dump — in
// its run's own directory — was a group of one and kept for good.
func TestBackupRetentionGroupsByScope(t *testing.T) {
	f := newSiteFixture(t)
	f.s.machineName = func() (string, error) { return testHost, nil }
	r := &resticCalls{}
	f.agent.ToolHook = r.hook
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "local", "type": "local", "repository": "/var/backups/local", "keep_daily": 2, "keep_weekly": 1, "keep_monthly": 1}, http.StatusCreated, nil)
	if j := f.runBackup("local", "user:alex"); j.Status != store.JobDone {
		t.Fatalf("backup: %s %s", j.Status, j.Error)
	}
	want := "/var/backups/local forget --prune --tag monopanel --group-by host,tags --keep-daily 2 --keep-weekly 1 --keep-monthly 1 --host " + testHost
	if !slices.Contains(r.list(), want) {
		t.Errorf("restic ran %q, want %q among them", r.list(), want)
	}
}

// A run whose id an earlier run had — SQLite gives a run the id of the newest
// one removed with its target — finds that run's directory of dumps, left
// by a crash or a restore of 0.9.13, and goes on: the leftover goes.
func TestBackupRunReplacesALeftoverOfItsID(t *testing.T) {
	f := newSiteFixture(t)
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.UpsertDBInstance(f.ctx, &store.DBInstance{Engine: "percona", Version: "8.4.11", Socket: "/var/run/mysqld/mysqld.sock", Service: "mysql.service", Status: store.DBReady}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateDatabase(f.ctx, &store.Database{UserID: alex.ID, Name: "alex_wp"}); err != nil {
		t.Fatal(err)
	}
	f.agent.StreamOutput["mysqldump"] = "-- dump of alex_wp\n"
	r := &resticCalls{}
	f.agent.ToolHook = r.hook
	stale := filepath.Join(f.s.cfg.DataDir, "backups", "tmp", "run-1")
	if err := os.MkdirAll(stale, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "alex_wp.sql"), []byte("-- stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "local", "type": "local", "repository": "/var/backups/local"}, http.StatusCreated, nil)
	if j := f.runBackup("local", "db:alex_wp"); j.Status != store.JobDone {
		t.Fatalf("backup over a leftover: %s %s", j.Status, j.Error)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("the run's directory stays: %v", err)
	}
}

// A run of a scope the panel does not have says which account, site or
// database is missing — by hand at once, and as a job whose scope went
// since it was queued, before restic initialises anything for it.
func TestBackupRunOfAMissingScope(t *testing.T) {
	f := newSiteFixture(t)
	r := &resticCalls{}
	f.agent.ToolHook = r.hook
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "local", "type": "local", "repository": "/var/backups/local"}, http.StatusCreated, nil)
	for scope, want := range map[string]string{
		"user:nobody":       "backup user:nobody: no account nobody in the panel",
		"site:nope.example": "backup site:nope.example: no site nope.example in the panel",
		"db:alex_nope":      "backup db:alex_nope: no database alex_nope in the panel",
	} {
		status, raw := f.do(http.MethodPost, "/backups/run", map[string]any{"target": "local", "scope": scope})
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(raw), want) {
			t.Errorf("%s: %d %s, want %q", scope, status, raw, want)
		}
	}
	tg, err := f.db.GetBackupTarget(f.ctx, "local")
	if err != nil {
		t.Fatal(err)
	}
	job, err := f.s.jobs.Enqueue(f.ctx, "backup.run", backupPayload{TargetID: tg.ID, Scope: "user:gone"})
	if err != nil {
		t.Fatal(err)
	}
	if j := f.waitJob(job.ID); j.Status != store.JobFailed || !strings.Contains(j.Error, "no account gone") {
		t.Errorf("a queued run of a scope gone: %s %s", j.Status, j.Error)
	}
	if calls := r.list(); len(calls) != 0 {
		t.Errorf("restic ran for a scope gone: %q", calls)
	}
}

// The snapshots of a target no run initialised the repository of yet are
// none; once a run made one there, a repository restic finds nothing at is
// a failure.
func TestSnapshotsOfARepositoryNotInitialisedYet(t *testing.T) {
	f := newSiteFixture(t)
	none := &agent.ToolResponse{ExitCode: 1, Output: "Fatal: unable to open config file: stat /var/backups/new/config: no such file or directory\nIs there a repository at the following location?\n/var/backups/new"}
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name == "restic" && len(req.Args) > 0 && req.Args[0] == "snapshots" {
			return none
		}
		return nil
	}
	var res apitypes.BackupTargetResponse
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "new", "type": "local", "repository": "/var/backups/new"}, http.StatusCreated, &res)
	var list []apitypes.Snapshot
	f.call(http.MethodGet, "/backups/targets/new/snapshots", nil, http.StatusOK, &list)
	if list == nil || len(list) != 0 {
		t.Errorf("snapshots %+v, want an empty list", list)
	}
	f.call(http.MethodGet, "/backups/targets/new/snapshots/latest/ls", nil, http.StatusNotFound, nil)
	none = &agent.ToolResponse{ExitCode: 10, Output: "Fatal: repository does not exist: unable to open config file"}
	f.call(http.MethodGet, "/backups/targets/new/snapshots", nil, http.StatusOK, &list)
	run := &store.Backup{TargetID: res.Target.ID, Scope: "server"}
	if err := f.db.CreateBackup(f.ctx, run); err != nil {
		t.Fatal(err)
	}
	if err := f.db.FinishBackup(f.ctx, run.ID, "done", "0123456789abcdef", 1, 1, ""); err != nil {
		t.Fatal(err)
	}
	status, raw := f.do(http.MethodGet, "/backups/targets/new/snapshots", nil)
	if status != http.StatusBadGateway || !strings.Contains(string(raw), "any more") {
		t.Errorf("a repository gone: %d %s", status, raw)
	}
	// Anything else restic fails on stays a failure.
	none = &agent.ToolResponse{ExitCode: 1, Output: "Fatal: wrong password or no key found"}
	if status, _ := f.do(http.MethodGet, "/backups/targets/new/snapshots", nil); status != http.StatusBadGateway {
		t.Errorf("a wrong password: %d", status)
	}
}

// A restore finds its snapshot first: an unknown one is a 404 at once, with
// or without a scope; latest is the snapshot it is when asked — the newest of
// the panel's, with a scope the newest that holds it — and the job restores
// that one, aside into its directory.
func TestRestoreFindsItsSnapshotFirst(t *testing.T) {
	f := newSiteFixture(t)
	dump := filepath.Join(f.s.cfg.DataDir, "backups", "tmp", "run-3", "alex_shop.sql")
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateDatabase(f.ctx, &store.Database{UserID: alex.ID, Name: "alex_shop"}); err != nil {
		t.Fatal(err)
	}
	snaps, _ := json.Marshal([]map[string]any{
		{"id": "1111111111111111", "short_id": "11111111", "time": "2026-11-26T03:00:00Z", "hostname": testHost, "paths": []string{dump}, "tags": []string{"monopanel", "scope=db:alex_shop"}},
		{"id": "2222222222222222", "short_id": "22222222", "time": "2026-11-27T03:00:00Z", "hostname": testHost, "paths": []string{"/var/www/alex"}, "tags": []string{"monopanel", "scope=user:alex"}},
	})
	f.ownHost()
	r := &resticCalls{snapshots: string(snaps)}
	f.agent.ToolHook = r.hook
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "local", "type": "local", "repository": "/var/backups/local"}, http.StatusCreated, nil)
	restore := func(body map[string]any, want int) *store.Job {
		t.Helper()
		body["target"] = "local"
		status, raw := f.do(http.MethodPost, "/backups/restore", body)
		if status != want {
			t.Fatalf("%v: %d %s, want %d", body, status, raw, want)
		}
		if want != http.StatusAccepted {
			return nil
		}
		var ref apitypes.JobRef
		json.Unmarshal(raw, &ref) //nolint:errcheck // checked below
		return f.waitJob(ref.JobID)
	}
	restore(map[string]any{"snapshot": "deadbeef"}, http.StatusNotFound)
	restore(map[string]any{"snapshot": "deadbeef", "include": []string{"/var/www/alex"}}, http.StatusNotFound)
	restore(map[string]any{"snapshot": "deadbeef", "scope": "user:alex"}, http.StatusNotFound)
	restore(map[string]any{"snapshot": "bad:id"}, http.StatusUnprocessableEntity)
	r.reset()
	if j := restore(map[string]any{"snapshot": "latest"}, http.StatusAccepted); j.Status != store.JobDone {
		t.Fatalf("latest: %s %s", j.Status, j.Error)
	}
	if want := "restore 22222222 --target " + filepath.Join(agent.RestoreDir, "22222222"); !slices.ContainsFunc(r.list(), func(c string) bool { return strings.HasSuffix(c, want) }) {
		t.Errorf("latest restored as %q, want %q", r.list(), want)
	}
	// The newest snapshot holds no dump of alex_shop: latest with the scope
	// is the newest that does.
	r.reset()
	if j := restore(map[string]any{"snapshot": "latest", "scope": "db:alex_shop"}, http.StatusAccepted); j.Status != store.JobDone {
		t.Fatalf("latest db:alex_shop: %s %s", j.Status, j.Error)
	}
	if want := "restore 11111111 --target " + filepath.Join(agent.RestoreDir, "11111111") + " --include " + dump; !slices.ContainsFunc(r.list(), func(c string) bool { return strings.HasSuffix(c, want) }) {
		t.Errorf("latest db:alex_shop restored as %q, want %q", r.list(), want)
	}
	if status, raw := f.do(http.MethodPost, "/backups/restore", map[string]any{"target": "local", "snapshot": "latest", "scope": "site:a.example.org"}); status != http.StatusUnprocessableEntity {
		t.Errorf("a scope the panel has not: %d %s", status, raw)
	}
}

// A dump restored in place by its path is loaded back into its database and
// removed, as a restore of the database by its scope does — it stayed in the
// panel's directory of the runs, loaded nowhere —; the copy of the panel's
// database and the dump of a database the panel has not are refused in
// place.
func TestInPlaceRestoreOfADumpByItsPath(t *testing.T) {
	f := newSiteFixture(t)
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	d := &store.Database{UserID: alex.ID, Name: "alex_shop"}
	if err := f.db.CreateDatabase(f.ctx, d); err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateDBUser(f.ctx, &store.DBUser{UserID: alex.ID, DatabaseID: &d.ID, Name: "alex_shop", Host: "localhost", AuthPlugin: "caching_sha2_password"}); err != nil {
		t.Fatal(err)
	}
	run := filepath.Join(f.s.cfg.DataDir, "backups", "tmp", "run-96")
	dump, panelDB, gone := filepath.Join(run, "alex_shop.sql"), filepath.Join(run, "panel.db"), filepath.Join(run, "alex_old.sql")
	snaps, _ := json.Marshal([]map[string]any{
		{"id": "abcdef0123456789", "short_id": "abcdef01", "time": "2026-11-27T03:00:00Z", "paths": []string{"/var/www", dump, gone, panelDB}, "tags": []string{"monopanel", "scope=server"}},
	})
	var mu sync.Mutex
	var restores []string
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case req.Name == "restic" && req.Args[0] == "snapshots":
			return &agent.ToolResponse{Output: string(snaps) + "\n"}
		case req.Name == "restic" && req.Args[0] == "restore":
			restores = append(restores, strings.Join(req.Args, " "))
			if slices.Contains(req.Args, dump) {
				os.MkdirAll(run, 0o750)                                        //nolint:errcheck // the test's own directory
				os.WriteFile(dump, []byte("CREATE TABLE t (i int);\n"), 0o640) //nolint:errcheck // the test's own directory
			}
			return &agent.ToolResponse{}
		case req.Name == "mysql" && strings.Contains(req.Stdin, "HEX(authentication_string)"):
			return &agent.ToolResponse{Output: "caching_sha2_password\t2441243030350A\n"}
		}
		return nil
	}
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "local", "type": "local", "repository": "/var/backups/local"}, http.StatusCreated, nil)
	var ref apitypes.JobRef
	f.call(http.MethodPost, "/backups/restore", map[string]any{"target": "local", "snapshot": "abcdef01", "in_place": true, "include": []string{dump}}, http.StatusAccepted, &ref)
	if j := f.waitJob(ref.JobID); j.Status != store.JobDone {
		t.Fatalf("restore: %s %s", j.Status, j.Error)
	}
	loaded := false
	for _, st := range f.agent.Streams() {
		loaded = loaded || st.Direction == "in" && st.Name == "mysql" && strings.Contains(strings.Join(st.Args, " "), "--user=alex_shop alex_shop")
	}
	if !loaded {
		t.Error("the dump restored in place was not loaded into its database")
	}
	if _, err := os.Stat(run); !os.IsNotExist(err) {
		t.Errorf("the dump or its run's directory stays: %v", err)
	}
	for _, inc := range [][]string{{panelDB}, {run}, {gone}, {filepath.Dir(run)}} {
		status, raw := f.do(http.MethodPost, "/backups/restore", map[string]any{"target": "local", "snapshot": "abcdef01", "in_place": true, "include": inc})
		if status != http.StatusUnprocessableEntity {
			t.Errorf("%v in place: %d %s", inc, status, raw)
		}
	}
	// Aside, the copy of the panel's database is a file like any other.
	f.call(http.MethodPost, "/backups/restore", map[string]any{"target": "local", "snapshot": "abcdef01", "include": []string{panelDB}}, http.StatusAccepted, &ref)
	if j := f.waitJob(ref.JobID); j.Status != store.JobDone {
		t.Fatalf("aside: %s %s", j.Status, j.Error)
	}
}

// Forgetting a target removes the cache restic keeps of its repository in
// the agent's cache directory, by the repository's id — unless another
// target names the same repository, or restic cannot tell the id.
func TestForgettingATargetDropsItsResticCache(t *testing.T) {
	f := newSiteFixture(t)
	id := strings.Repeat("5c", 32)
	r := &resticCalls{config: "{\n  \"version\": 2,\n  \"id\": \"" + id + "\",\n  \"chunker_polynomial\": \"3dea92648f6e83\"\n}\n"}
	f.agent.ToolHook = r.hook
	removed := func() []string {
		var out []string
		for _, c := range f.agent.Calls() {
			if c.Path == "/v1/paths/remove" {
				var req agent.RemovePathsRequest
				if json.Unmarshal(c.Body, &req) == nil && req.Recursive {
					out = append(out, req.Paths...)
				}
			}
		}
		return out
	}
	cache := agent.ResticCacheDir + "/" + id
	for _, n := range []string{"a", "b", "c"} {
		repo := "/var/backups/" + n
		if n == "b" {
			repo = "/var/backups/a"
		}
		f.call(http.MethodPost, "/backups/targets", map[string]any{"name": n, "type": "local", "repository": repo}, http.StatusCreated, nil)
	}
	// a and b share a repository: forgetting a keeps the cache b uses.
	f.call(http.MethodDelete, "/backups/targets/a", nil, http.StatusNoContent, nil)
	if slices.Contains(removed(), cache) {
		t.Fatal("the cache of a repository another target uses was removed")
	}
	f.call(http.MethodDelete, "/backups/targets/b", nil, http.StatusNoContent, nil)
	if !slices.Contains(removed(), cache) {
		t.Fatalf("the cache was not removed: %q", removed())
	}
	// No repository there (never run): nothing to remove, the target goes.
	before := len(removed())
	r.mu.Lock()
	r.configExit = 1
	r.mu.Unlock()
	f.call(http.MethodDelete, "/backups/targets/c", nil, http.StatusNoContent, nil)
	if len(removed()) != before {
		t.Errorf("removed %q for a repository restic could not open", removed()[before:])
	}
	if _, err := f.db.GetBackupTarget(f.ctx, "c"); err == nil {
		t.Error("the target stays")
	}
}

// A schedule that backed up an account, a site or a database is turned off
// once that is deleted — each run would fail on it, and one made later
// under the name would be backed up unasked —, and the scheduler turns off
// one an older panel left naming what is gone instead of queueing it.
func TestDeletionRetiresBackupSchedulesOfIt(t *testing.T) {
	f := newSiteFixture(t)
	f.userWithPassword("bob", "bob-password", 1501)
	f.createSite(map[string]any{"domain": "b.example.com", "user": "bob", "php_version": "8.4", "ssl": "none"})
	f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateDatabase(f.ctx, &store.Database{UserID: alex.ID, Name: "alex_shop"}); err != nil {
		t.Fatal(err)
	}
	for name, scope := range map[string]string{"t-user": "user:bob", "t-site": "site:b.example.com", "t-asite": "site:a.example.com", "t-db": "db:alex_shop", "t-keep": "user:alex", "t-hand": "user:bob"} {
		schedule := "weekly sat 04:00"
		if name == "t-hand" {
			schedule = "none"
		}
		f.call(http.MethodPost, "/backups/targets", map[string]any{"name": name, "type": "local", "repository": "/var/backups/" + name, "schedule": schedule, "schedule_scope": scope}, http.StatusCreated, nil)
	}
	target := func(name string) *store.BackupTarget {
		t.Helper()
		tg, err := f.db.GetBackupTarget(f.ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		return tg
	}
	scopes := map[string]string{"t-user": "user:bob", "t-site": "site:b.example.com", "t-asite": "site:a.example.com", "t-db": "db:alex_shop", "t-keep": "user:alex"}
	// Turned off, the target keeps its scope: it says what it backed up.
	retired := func(name string) bool {
		tg := target(name)
		return tg.Schedule == "" && tg.ScheduleScope == scopes[name]
	}
	var ref apitypes.JobRef
	f.call(http.MethodDelete, "/users/bob?purge=true", nil, http.StatusAccepted, &ref)
	if j := f.waitJob(ref.JobID); j.Status != store.JobDone {
		t.Fatalf("user rm: %s %s", j.Status, j.Error)
	}
	if !retired("t-user") || !retired("t-site") {
		t.Errorf("after the account's removal: %+v %+v", target("t-user"), target("t-site"))
	}
	if log := f.lastJobLog("user.delete"); !strings.Contains(log, "backup target t-user") || !strings.Contains(log, "backup target t-site") {
		t.Errorf("the removal's log does not say so: %s", log)
	}
	f.deleteSite("a.example.com")
	if !retired("t-asite") {
		t.Errorf("after the site's removal: %+v", target("t-asite"))
	}
	f.call(http.MethodDelete, "/databases/alex_shop", nil, http.StatusNoContent, nil)
	if !retired("t-db") {
		t.Errorf("after the database's removal: %+v", target("t-db"))
	}
	if retired("t-keep") {
		t.Error("the schedule of an account that is there was turned off")
	}
	// A target by hand had no schedule to turn off: it is left as it was.
	if tg := target("t-hand"); tg.Schedule != "" || tg.ScheduleScope != "user:bob" {
		t.Errorf("a target by hand: %+v", tg)
	}
	// What an older panel left: a schedule of an account gone.
	scopes["t-keep"] = "user:vanished"
	if _, err := f.db.SQL().ExecContext(f.ctx, `UPDATE backup_targets SET schedule_scope='user:vanished', schedule_at=? WHERE name='t-keep'`, time.Now().Add(-30*24*time.Hour).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	f.s.scheduledBackups(f.ctx)
	if !retired("t-keep") {
		t.Errorf("the scheduler left a schedule of an account gone: %+v", target("t-keep"))
	}
	// Turned off once: the next ticks find nothing to turn off.
	f.s.scheduledBackups(f.ctx)
	jobs, _ := f.db.ListJobs(f.ctx, 100, "")
	for _, j := range jobs {
		if j.Type == "backup.run" {
			t.Errorf("a backup of what is gone was queued: %+v", j)
		}
	}
	// A schedule is not turned on again for the scope that went — nor, with
	// the scope left out, for the whole server —, until the scope changes;
	// the rest of the target changes as before, its scope sent back as it is
	// (the web UI's edit form does).
	for _, body := range []map[string]any{{"schedule": "daily 03:00"}, {"schedule": "daily 03:00", "schedule_scope": "user:bob"}} {
		if status, raw := f.do(http.MethodPatch, "/backups/targets/t-user", body); status != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "user:bob") {
			t.Errorf("%v: %d %s", body, status, raw)
		}
	}
	f.call(http.MethodPatch, "/backups/targets/t-user", map[string]any{"schedule": "none", "schedule_scope": "user:bob", "keep_daily": 3}, http.StatusOK, nil)
	if tg := target("t-user"); tg.KeepDaily != 3 || tg.Schedule != "" || tg.ScheduleScope != "user:bob" {
		t.Errorf("a change of the retention: %+v", tg)
	}
	f.call(http.MethodPatch, "/backups/targets/t-user", map[string]any{"schedule": "daily 03:00", "schedule_scope": "user:alex"}, http.StatusOK, nil)
	if tg := target("t-user"); tg.Schedule != "daily 03:00" || tg.ScheduleScope != "user:alex" {
		t.Errorf("a schedule with a scope of the panel's: %+v", tg)
	}
	entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Limit: 100})
	n := 0
	for _, e := range entries {
		if e.Action == "backup.target.update" && e.Actor == "system" {
			n++
		}
	}
	if n != 5 {
		t.Errorf("%d audit entries of turned off schedules, want 5", n)
	}
}

// As the API starts, before its workers, the runs' directories of dumps a
// stop or a restore of 0.9.13 left behind go; nothing else there does.
func TestClearBackupStagingAtTheStart(t *testing.T) {
	f := newSiteFixture(t)
	tmp := filepath.Join(f.s.cfg.DataDir, "backups", "tmp")
	for _, d := range []string{"run-3", "run-96"} {
		if err := os.MkdirAll(filepath.Join(tmp, d), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tmp, d, "alex_wp.sql"), []byte("--"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, "note"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f.s.ClearBackupStaging()
	entries, _ := os.ReadDir(tmp)
	if len(entries) != 1 || entries[0].Name() != "note" {
		t.Errorf("left %v", entries)
	}
}

// testHost is the name the tests' server goes by (machineName), and so its
// snapshots' host.
const testHost = "web-01"

// ownHost makes the fixture's server testHost.
func (f *siteFixture) ownHost() {
	f.s.machineName = func() (string, error) { return testHost, nil }
}

// latest is this server's newest snapshot: in a repository servers share —
// retention keeps each one's apart — another server's newer one, with a
// dump of a database of the same name, is neither listed nor restored as
// latest, with a scope or without; an id takes it. Where this server made
// none, latest is a 404 that names the newest there. A target whose
// variables give restic another host name (RESTIC_HOST) takes that one's.
func TestLatestIsThisServersNewest(t *testing.T) {
	f := newSiteFixture(t)
	f.ownHost()
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateDatabase(f.ctx, &store.Database{UserID: alex.ID, Name: "alex_shop"}); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(f.s.cfg.DataDir, "backups", "tmp")
	ours, theirs := filepath.Join(tmp, "run-3", "alex_shop.sql"), filepath.Join(tmp, "run-7", "alex_shop.sql")
	snaps, _ := json.Marshal([]map[string]any{
		{"id": "1111111111111111", "short_id": "11111111", "time": "2026-11-26T03:00:00Z", "hostname": testHost, "paths": []string{"/var/www", ours}, "tags": []string{"monopanel", "scope=server"}},
		{"id": "2222222222222222", "short_id": "22222222", "time": "2026-11-28T03:00:00Z", "hostname": "web-02", "paths": []string{"/var/www", theirs}, "tags": []string{"monopanel", "scope=server"}},
	})
	r := &resticCalls{snapshots: string(snaps)}
	f.agent.ToolHook = r.hook
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "shared", "type": "local", "repository": "/var/backups/shared"}, http.StatusCreated, nil)
	var top apitypes.SnapshotListing
	f.call(http.MethodGet, "/backups/targets/shared/snapshots/latest/ls", nil, http.StatusOK, &top)
	if len(top.Entries) != 2 || top.Entries[1].Path != ours {
		t.Errorf("latest at the top: %+v", top.Entries)
	}
	restored := func(body map[string]any) []string {
		t.Helper()
		r.reset()
		var ref apitypes.JobRef
		f.call(http.MethodPost, "/backups/restore", body, http.StatusAccepted, &ref)
		if j := f.waitJob(ref.JobID); j.Status != store.JobDone {
			t.Fatalf("%v: %s %s", body, j.Status, j.Error)
		}
		var out []string
		for _, c := range r.list() {
			if strings.Contains(c, " restore ") {
				out = append(out, c)
			}
		}
		return out
	}
	if got := restored(map[string]any{"target": "shared", "snapshot": "latest", "scope": "db:alex_shop"}); len(got) != 1 || !strings.Contains(got[0], "restore 11111111 ") || !strings.HasSuffix(got[0], "--include "+ours) {
		t.Errorf("latest db:alex_shop restored %q, want this server's 11111111 and its dump", got)
	}
	if got := restored(map[string]any{"target": "shared", "snapshot": "latest"}); len(got) != 1 || !strings.Contains(got[0], "restore 11111111 ") {
		t.Errorf("latest restored %q, want this server's 11111111", got)
	}
	// The audit log names the snapshot restored, latest as it was resolved.
	entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Limit: 1})
	if len(entries) != 1 || entries[0].Action != "backup.restore" || entries[0].Target != "shared 11111111" || !strings.Contains(fmt.Sprint(entries[0].Details), "latest") {
		t.Errorf("audit: %+v", entries)
	}
	// By its id, the other server's snapshot is restored as any other.
	if got := restored(map[string]any{"target": "shared", "snapshot": "22222222", "scope": "db:alex_shop"}); len(got) != 1 || !strings.HasSuffix(got[0], "--include "+theirs) {
		t.Errorf("22222222 db:alex_shop restored %q", got)
	}
	// A server that made none there.
	f.s.machineName = func() (string, error) { return "web-03", nil }
	for _, req := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/backups/targets/shared/snapshots/latest/ls", nil},
		{http.MethodGet, "/backups/targets/shared/snapshots/latest/ls?path=/var/www", nil},
		{http.MethodPost, "/backups/restore", map[string]any{"target": "shared", "snapshot": "latest"}},
		{http.MethodPost, "/backups/restore", map[string]any{"target": "shared", "snapshot": "latest", "scope": "db:alex_shop"}},
	} {
		if status, raw := f.do(req.method, req.path, req.body); status != http.StatusNotFound || !strings.Contains(string(raw), "22222222") || !strings.Contains(string(raw), "web-02") {
			t.Errorf("%s %s %v on a server that made none: %d %s", req.method, req.path, req.body, status, raw)
		}
	}
	// restic names the snapshots by RESTIC_HOST where a target's variables
	// give it.
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "named", "type": "local", "repository": "/var/backups/shared", "env": map[string]string{"RESTIC_HOST": "web-02"}}, http.StatusCreated, nil)
	f.call(http.MethodGet, "/backups/targets/named/snapshots/latest/ls", nil, http.StatusOK, &top)
	if len(top.Entries) != 2 || top.Entries[1].Path != theirs {
		t.Errorf("latest of RESTIC_HOST web-02 at the top: %+v", top.Entries)
	}
}

// Listing a repository installs restic where no run did yet — a new server
// that is to restore from the repository of the one it replaces —, and a
// failed install says so.
func TestSnapshotsInstallResticFirst(t *testing.T) {
	f := newSiteFixture(t)
	f.ownHost()
	snaps, _ := json.Marshal([]map[string]any{
		{"id": "1111111111111111", "short_id": "11111111", "time": "2026-11-26T03:00:00Z", "hostname": testHost, "paths": []string{"/var/www"}, "tags": []string{"monopanel", "scope=server"}},
	})
	r := &resticCalls{snapshots: string(snaps)}
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name == "restic" && len(req.Args) > 0 && req.Args[0] == "ls" {
			return &agent.ToolResponse{Output: `{"time":"2026-11-26T03:00:00Z","struct_type":"snapshot"}` + "\n" + `{"name":"www","type":"dir","path":"/var/www","struct_type":"node"}` + "\n" + `{"name":"alex","type":"dir","path":"/var/www/alex","struct_type":"node"}` + "\n"}
		}
		return r.hook(req)
	}
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "old", "type": "local", "repository": "/var/backups/old"}, http.StatusCreated, nil)
	installs := func() int {
		n := 0
		for _, c := range f.agent.Calls() {
			if c.Path == "/v1/pkg" && strings.Contains(string(c.Body), `"install"`) && strings.Contains(string(c.Body), `"restic"`) {
				n++
			}
		}
		return n
	}
	f.agent.MissingPackages = map[string]bool{"restic": true}
	f.agent.MissingTools = map[string]bool{"restic": true}
	var list []apitypes.Snapshot
	f.call(http.MethodGet, "/backups/targets/old/snapshots", nil, http.StatusOK, &list)
	if len(list) != 1 || list[0].ShortID != "11111111" || installs() != 1 {
		t.Errorf("snapshots without restic: %+v, %d installs", list, installs())
	}
	f.agent.MissingTools = map[string]bool{"restic": true}
	var dir apitypes.SnapshotListing
	f.call(http.MethodGet, "/backups/targets/old/snapshots/11111111/ls?path=/var/www", nil, http.StatusOK, &dir)
	if len(dir.Entries) != 1 || installs() != 2 {
		t.Errorf("ls without restic: %+v, %d installs", dir.Entries, installs())
	}
	f.agent.MissingTools = map[string]bool{"restic": true}
	f.agent.InstallFails = map[string]string{"restic": "No match for argument: restic"}
	if status, raw := f.do(http.MethodGet, "/backups/targets/old/snapshots", nil); status != http.StatusBadGateway || !strings.Contains(string(raw), "installing it failed") {
		t.Errorf("an install that fails: %d %s", status, raw)
	}
}

// A run makes the repository of a target no run made a snapshot in yet;
// one that runs did make snapshots in and that restic finds nothing at now
// — a backup disk not mounted — fails the run rather than getting a new
// repository in its place.
func TestBackupRunKeepsToTheRepositoryItMadeSnapshotsIn(t *testing.T) {
	f := newSiteFixture(t)
	r := &resticCalls{config: "Fatal: unable to open config file: stat /var/backups/disk/config: no such file or directory\nIs there a repository at the following location?\n/var/backups/disk", configExit: 1}
	f.agent.ToolHook = r.hook
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "disk", "type": "local", "repository": "/var/backups/disk"}, http.StatusCreated, nil)
	if j := f.runBackup("disk", "user:alex"); j.Status != store.JobDone {
		t.Fatalf("the first run: %s %s", j.Status, j.Error)
	}
	if !slices.ContainsFunc(r.list(), func(c string) bool { return strings.HasSuffix(c, " init") }) {
		t.Errorf("the first run made no repository: %q", r.list())
	}
	for _, c := range []struct{ out, want string }{
		{r.config, "any more"},
		{"Fatal: wrong password or no key found", "restic cat config"},
	} {
		r.reset()
		r.mu.Lock()
		r.config = c.out
		r.mu.Unlock()
		j := f.runBackup("disk", "user:alex")
		if j.Status != store.JobFailed || !strings.Contains(j.Error, c.want) {
			t.Errorf("%q: %s %s, want failed with %q", c.out, j.Status, j.Error, c.want)
		}
		for _, call := range r.list() {
			if strings.HasSuffix(call, " init") || strings.Contains(call, " backup ") {
				t.Errorf("%q: %s", c.out, call)
			}
		}
	}
}
