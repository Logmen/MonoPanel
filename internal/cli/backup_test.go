package cli

import (
	"strings"
	"testing"
)

// backup target add takes one KEY=VALUE an --env and restore one path an
// --include, a comma in them kept: a secret or a file name may hold one. An
// explicit 0 of a retention reaches the API as 0.
func TestBackupFlagsKeepCommas(t *testing.T) {
	routes := map[string]fakeResp{
		"POST /backups/targets": {status: 201, body: map[string]any{"target": map[string]any{"name": "t1"}}},
		"POST /backups/restore": {status: 202, body: map[string]any{"job_id": 9}},
	}
	f := newFakeAPI(t, routes)
	if _, err := mp(t, "", "--json", "backup", "target", "add", "t1", "--type", "s3", "--repo", "s3:https://s3.example.com/b",
		"--env", "AWS_SECRET_ACCESS_KEY=a,b,c", "--env", "AWS_DEFAULT_REGION=eu-central-1", "--keep-daily", "0"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "POST", "/backups/targets"), map[string]any{"name": "t1", "type": "s3", "repository": "s3:https://s3.example.com/b",
		"keep_daily": float64(0), "keep_weekly": float64(4), "keep_monthly": float64(3), "env": map[string]any{"AWS_SECRET_ACCESS_KEY": "a,b,c", "AWS_DEFAULT_REGION": "eu-central-1"}})
	if _, err := mp(t, "", "--no-wait", "backup", "restore", "abcdef01", "--target", "t1", "--include", "/var/www/alex/a,b.txt", "--include", "/var/www/alex/c.txt"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "POST", "/backups/restore"), map[string]any{"target": "t1", "snapshot": "abcdef01", "include": []any{"/var/www/alex/a,b.txt", "/var/www/alex/c.txt"}})
	// A list in one flag, as --include took it before, is refused rather
	// than sent as one path restic would find nothing at.
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	if _, err := mp(t, "", "--no-wait", "backup", "restore", "abcdef01", "--target", "t1", "--include", "/var/www/alex/a,/var/www/alex/b"); exitCode(err) != 2 || !strings.Contains(err.Error(), "--include") {
		t.Errorf("a list in one --include: %v (exit %d), want exit code 2", err, exitCode(err))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) != 0 {
		t.Errorf("sent %v", f.calls)
	}
}

// The snapshots' table names each one's host: a repository servers share
// holds each one's, and latest is this server's newest.
func TestBackupSnapshotsShowTheHost(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{"GET /backups/targets/t1/snapshots": {body: []any{
		map[string]any{"id": "abcdef0123456789", "short_id": "abcdef01", "time": "2026-11-28T18:01:00Z", "hostname": "web-02", "paths": []any{"/var/www"}, "tags": []any{"monopanel", "scope=server"}},
	}}})
	out, err := mp(t, "", "backup", "snapshots", "--target", "t1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "HOST") || !strings.Contains(out, "web-02") {
		t.Errorf("snapshots:\n%s", out)
	}
}

// And what a snapshot went without, the first of it: the names are the
// accounts'.
func TestBackupSnapshotsShowWhatTheyLack(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{"GET /backups/targets/t1/snapshots": {body: []any{
		map[string]any{"id": "abcdef0123456789", "short_id": "abcdef01", "time": "2026-11-28T18:01:00Z", "paths": []any{"/var/www"}, "tags": []any{"monopanel"}, "left_out": []any{"/var/www/alex/", "/var/www/bob/a\x1b[2Jb", "the damaged tables of the database shop", "/d", "/e"}},
	}}})
	out, err := mp(t, "", "backup", "snapshots", "--target", "t1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "WITHOUT") || !strings.Contains(out, "/var/www/alex/, /var/www/bob/a") || !strings.Contains(out, ", the damaged tables of the database shop +2  /var/www\n") || strings.Contains(out, "\x1b") {
		t.Errorf("snapshots:\n%q", out)
	}
}

// target set with nothing to change is an argument error (exit code 2, as
// cron set), sent nowhere; ls needs --target as run, snapshots and restore
// do — without it the API got an empty target in its path.
func TestBackupCommandsRefuseMissingInput(t *testing.T) {
	f := newFakeAPI(t, map[string]fakeResp{})
	if _, err := mp(t, "", "backup", "target", "set", "t1"); exitCode(err) != 2 || !strings.Contains(err.Error(), "--keep-daily") || !strings.Contains(err.Error(), "--env") {
		t.Errorf("target set without a change: %v (exit %d), want exit code 2", err, exitCode(err))
	}
	if _, err := mp(t, "", "backup", "target", "set", "t1", "--env", "RESTIC_CACERT"); exitCode(err) != 2 || !strings.Contains(err.Error(), "KEY=VALUE") {
		t.Errorf("target set with a name alone: %v (exit %d), want exit code 2", err, exitCode(err))
	}
	if _, err := mp(t, "", "backup", "ls", "abcdef01"); err == nil || !strings.Contains(err.Error(), `"target"`) {
		t.Errorf("ls without --target: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) != 0 {
		t.Errorf("sent %v", f.calls)
	}
}

// At the top of a snapshot a file whose size is not known — no time with it
// either — shows no size rather than "0 B"; a known one shows it.
func TestBackupLsUnknownSize(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{"GET /backups/targets/t1/snapshots/abcdef01/ls": {body: map[string]any{"path": "", "entries": []any{
		map[string]any{"name": "/var/www/alex", "type": "dir", "path": "/var/www/alex"},
		map[string]any{"name": "/var/lib/monopanel/backups/tmp/run-1/alex_wp.sql", "type": "file", "path": "/var/lib/monopanel/backups/tmp/run-1/alex_wp.sql"},
		map[string]any{"name": "/var/lib/monopanel/backups/tmp/run-1/panel.db", "type": "file", "path": "/var/lib/monopanel/backups/tmp/run-1/panel.db", "size": 3210, "mtime": "2026-11-28T18:01:00Z"},
	}}}})
	out, err := mp(t, "", "backup", "ls", "abcdef01", "--target", "t1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "0 B") || !strings.Contains(out, "3.1 KiB") {
		t.Errorf("ls:\n%s", out)
	}
}
