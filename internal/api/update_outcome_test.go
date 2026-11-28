package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"monopanel/internal/store"
	"monopanel/internal/updater"
)

func writeUpdateState(t *testing.T, dir string, st updater.State) {
	t.Helper()
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Whole, as the installer writes it: a look meanwhile reads the old
	// state or the new one, never half of it.
	tmp := filepath.Join(dir, "state.json.tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
}

// The installer writes the outcome only after the new API has answered its
// readiness probe, so the one look at the API's start always read
// "installing" and the outcome reached the audit log on some later,
// unrelated restart, if ever. The API looks again until the installer has
// written it, records it once, with when the install began and ended, and
// without an empty error.
func TestUpdateOutcomeIsRecordedOnceTheInstallerWritesIt(t *testing.T) {
	f := newSiteFixture(t)
	dir := f.s.cfg.UpdatesDir()
	started := time.Date(2026, 11, 28, 21, 9, 8, 0, time.UTC)
	writeUpdateState(t, dir, updater.State{Status: updater.StatusInstalling, From: "0.9.12", To: "0.9.13", Started: started})
	wait, poll := updateOutcomeWait, updateOutcomePoll
	updateOutcomeWait, updateOutcomePoll = 5*time.Second, 20*time.Millisecond
	t.Cleanup(func() { updateOutcomeWait, updateOutcomePoll = wait, poll })

	done := make(chan struct{})
	go func() {
		f.s.awaitUpdateOutcome(context.Background())
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	if entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "update.", Limit: 10}); len(entries) != 0 {
		t.Fatalf("recorded while installing: %+v", entries)
	}
	finished := started.Add(6 * time.Second)
	writeUpdateState(t, dir, updater.State{Status: updater.StatusDone, From: "0.9.12", To: "0.9.13", Started: started, Finished: finished})
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the outcome was not picked up")
	}
	entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "update.", Limit: 10})
	if len(entries) != 1 || entries[0].Action != "update.done" || entries[0].Target != "0.9.13" || entries[0].Result != "ok" {
		t.Fatalf("audit: %+v", entries)
	}
	d := entries[0].Details
	if _, ok := d["error"]; ok || d["from"] != "0.9.12" || d["finished"] != "2026-11-28T21:09:14Z" || d["started"] != "2026-11-28T21:09:08Z" {
		t.Errorf("details: %v", d)
	}
	// Once: a later look (the hourly round) records nothing more.
	if f.s.reportUpdateOutcome(f.ctx) {
		t.Error("a written outcome still pending")
	}
	if entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "update.", Limit: 10}); len(entries) != 1 {
		t.Errorf("recorded twice: %+v", entries)
	}

	// A rollback, written after the old binary's restart, is an error with
	// its cause.
	writeUpdateState(t, dir, updater.State{Status: updater.StatusRolledBack, From: "0.9.13", To: "0.9.14", Started: finished, Finished: finished.Add(time.Minute), Error: "new version did not answer"})
	if f.s.reportUpdateOutcome(f.ctx) {
		t.Error("a rollback is pending")
	}
	entries, _ = f.db.ListAudit(f.ctx, store.AuditFilter{Action: "update.rolled-back", Limit: 10})
	if len(entries) != 1 || entries[0].Result != "error" || entries[0].Details["error"] != "new version did not answer" {
		t.Errorf("rollback: %+v", entries)
	}
}

// The wait ends when the state stays "installing" past its bound (an
// installer that died): nothing is recorded, and the hourly round looks
// again later.
func TestUpdateOutcomeWaitEnds(t *testing.T) {
	f := newSiteFixture(t)
	writeUpdateState(t, f.s.cfg.UpdatesDir(), updater.State{Status: updater.StatusInstalling, To: "0.9.14", Started: time.Now()})
	wait, poll := updateOutcomeWait, updateOutcomePoll
	updateOutcomeWait, updateOutcomePoll = 100*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { updateOutcomeWait, updateOutcomePoll = wait, poll })
	finished := make(chan struct{})
	go func() {
		f.s.awaitUpdateOutcome(context.Background())
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("the wait did not end")
	}
	if entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "update.", Limit: 10}); len(entries) != 0 {
		t.Errorf("recorded: %+v", entries)
	}

	// A state read halfway through a write is no reason to stop looking.
	if err := os.WriteFile(filepath.Join(f.s.cfg.UpdatesDir(), "state.json"), []byte(`{"status":"do`), 0o644); err != nil {
		t.Fatal(err)
	}
	if !f.s.reportUpdateOutcome(f.ctx) {
		t.Error("a half-written state ends the wait")
	}
}
