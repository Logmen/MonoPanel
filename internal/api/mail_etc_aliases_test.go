package api

import (
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"monopanel/internal/store"
)

// newaliasesRuns counts the newaliases the agent was asked to run.
func newaliasesRuns(f *siteFixture) int {
	n := 0
	for _, r := range f.agent.Tools() {
		if r.Name == "newaliases" {
			if len(r.Args) != 0 {
				f.t.Errorf("newaliases with %q", r.Args)
			}
			n++
		}
	}
	return n
}

// hostAliases gives the fake host /etc/aliases and its database with these
// times; a zero time leaves the file out.
func (f *siteFixture) hostAliases(src, db time.Time) {
	f.t.Helper()
	if f.agent.ModTime == nil {
		f.agent.ModTime = map[string]time.Time{}
	}
	for p, t := range map[string]time.Time{etcAliases: src, etcAliases + ".db": db} {
		if t.IsZero() {
			delete(f.agent.ModTime, p)
		} else {
			f.agent.ModTime[p] = t
		}
	}
}

// The install rebuilds the aliases whatever is there. Where /etc/aliases is
// missing — Debian's and Ubuntu's postfix made none — its log says that the
// agent made it. That the local mail which waited goes out by itself it
// says only over a postfix that was there before, which can have deferred
// some: a fresh one, which the install has just put on the host, deferred
// nothing. An install again over both says nothing of them.
func TestMailInstallMakesAliases(t *testing.T) {
	made := "/etc/aliases was missing (the postfix package made none): made it with postmaster: root, and its alias database /etc/aliases.db"
	queue := "mail to local recipients deferred meanwhile (alias database unavailable) goes out at postfix's next queue run by itself"

	fresh := newMailFixtureOn(t, nil, func(f *siteFixture) { f.agent.NotInstalled = map[string]bool{"postfix": true} })
	if n := newaliasesRuns(fresh); n != 1 {
		t.Fatalf("a fresh install ran newaliases %d times", n)
	}
	log := fresh.lastJobLog("mail.install")
	if !strings.Contains(log, "installing packages: postfix") {
		t.Fatalf("not a fresh postfix:\n%s", log)
	}
	if !strings.Contains(log, made) {
		t.Errorf("a fresh install's log does not say %q:\n%s", made, log)
	}
	if strings.Contains(log, "queue run") {
		t.Errorf("a fresh install talks of mail deferred meanwhile:\n%s", log)
	}

	f := newMailFixture(t) // a postfix there already
	if n := newaliasesRuns(f); n != 1 {
		t.Fatalf("newaliases ran %d times", n)
	}
	log = f.lastJobLog("mail.install")
	for _, want := range []string{made, queue} {
		if !strings.Contains(log, want) {
			t.Errorf("the install over a postfix that was there does not say %q:\n%s", want, log)
		}
	}

	day := time.Now().Add(-24 * time.Hour)
	f.hostAliases(day, day)
	if job := f.installMail(map[string]any{}); job.Status != store.JobDone {
		t.Fatalf("install again: %s %s", job.Status, job.Error)
	}
	if n := newaliasesRuns(f); n != 2 {
		t.Errorf("the install again ran newaliases %d times in all", n)
	}
	if log := f.lastJobLog("mail.install"); strings.Contains(log, "was missing") || strings.Contains(log, "queue run") {
		t.Errorf("an install over both talks of them:\n%s", log)
	}

	// An install again of the panel's mail, whose postfix an
	// administrator removed meanwhile (apt-get remove keeps its queue),
	// over a missing database: mail can have waited.
	f.hostAliases(day, time.Time{})
	f.agent.NotInstalled = map[string]bool{"postfix": true}
	if job := f.installMail(map[string]any{}); job.Status != store.JobDone {
		t.Fatalf("install again: %s %s", job.Status, job.Error)
	}
	log = f.lastJobLog("mail.install")
	if !strings.Contains(log, "installing packages: postfix") {
		t.Fatalf("postfix was there:\n%s", log)
	}
	if !strings.Contains(log, "the alias database /etc/aliases.db was missing: newaliases made it") || !strings.Contains(log, queue) {
		t.Errorf("an install again over a missing database:\n%s", log)
	}
}

// newaliases failing no longer passes unsaid: the install goes on — the
// virtual domains need no aliases — and its log says what fails and what
// waits meanwhile; nothing claims the file made.
func TestMailInstallSaysNewaliasesFailed(t *testing.T) {
	f := newMailFixtureOn(t, nil, func(f *siteFixture) {
		f.agent.ToolHook = func(req agentReq) *agentRes {
			if req.Name == "newaliases" {
				return &agentRes{ExitCode: 75, Output: "newaliases: fatal: open /etc/aliases: Permission denied\n"}
			}
			return nil
		}
	})
	log := f.lastJobLog("mail.install")
	if !strings.Contains(log, "warning: newaliases failed: newaliases: fatal: open /etc/aliases: Permission denied; mail to local recipients (root@localhost, the postmaster) waits in the queue, alias database unavailable, until newaliases works") {
		t.Errorf("the failure is not in the install's log:\n%s", log)
	}
	if strings.Contains(log, "made it") || strings.Contains(log, "queue run") {
		t.Errorf("the log claims a repair that failed:\n%s", log)
	}
}

// The start repairs a host whose mail server an earlier version installed
// without /etc/aliases, or whose alias database is gone: newaliases, the
// agent making the file, and the log says the queue goes on by itself.
// Where both are there nothing runs — a database older than the file
// included: that edit is the administrator's to apply (the doctor names
// it). A host without the panel's mail is left alone, and a failure is
// tried again at the next start.
func TestStartRepairsAliases(t *testing.T) {
	f := newSiteFixture(t)
	f.s.refreshMailAliases(f.ctx)
	if n := newaliasesRuns(f); n != 0 || f.agent.Called("/v1/stat") {
		t.Fatalf("a host without the panel's mail: newaliases %d, stat %v", n, f.agent.Called("/v1/stat"))
	}

	f = newMailFixture(t)
	logs := &logBuffer{}
	f.s.log = slog.New(slog.NewTextHandler(logs, nil))
	n := newaliasesRuns(f)
	f.s.startupRefresh(f.ctx)
	if got := newaliasesRuns(f); got != n+1 {
		t.Fatalf("the start ran newaliases %d times over a missing /etc/aliases", got-n)
	}
	for _, want := range []string{"/etc/aliases was missing (the postfix package made none): made it with postmaster: root", "goes out at postfix's next queue run by itself"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the start's log does not say %q:\n%s", want, logs.String())
		}
	}

	day := time.Now().Add(-24 * time.Hour)
	f.hostAliases(day, day)
	f.s.refreshMailAliases(f.ctx)
	f.hostAliases(day, day.Add(-time.Hour)) // edited since, not rebuilt
	f.s.refreshMailAliases(f.ctx)
	if got := newaliasesRuns(f); got != n+1 {
		t.Errorf("newaliases ran over a file and a database that are there (%d)", got-n-1)
	}

	f.hostAliases(day, time.Time{})
	f.agent.ToolHook = func(req agentReq) *agentRes {
		if req.Name == "newaliases" {
			return &agentRes{ExitCode: 75, Output: "postalias: fatal: open database /etc/aliases.db: No space left on device"}
		}
		return nil
	}
	f.s.refreshMailAliases(f.ctx)
	if got := newaliasesRuns(f); got != n+2 {
		t.Errorf("a missing database alone: newaliases ran %d times", got-n-1)
	}
	if !strings.Contains(logs.String(), "newaliases failed: postalias: fatal: open database /etc/aliases.db: No space left on device") || !strings.Contains(logs.String(), "the next start tries again") {
		t.Errorf("the failure is not logged:\n%s", logs.String())
	}
}

// The doctor's "mail aliases": the file and its database there and the
// database not older; otherwise a warning with what waits and the fix.
// EL 10's postfix has no Berkeley DB: the database is .lmdb there.
func TestDoctorMailAliases(t *testing.T) {
	f := newMailFixture(t)
	day := time.Now().Add(-24 * time.Hour)
	for _, c := range []struct {
		name     string
		src, db  time.Time
		want     string
		contains string
	}{
		{"no file", time.Time{}, time.Time{}, "warn", "no /etc/aliases, which main.cf reads (alias_maps): mail to local recipients (root@localhost, the postmaster) waits in the queue, alias database unavailable; mp mail apply makes it"},
		{"no database", day, time.Time{}, "warn", "no alias database /etc/aliases.db: mail to local recipients (root@localhost, the postmaster) waits in the queue, alias database unavailable; newaliases makes it"},
		{"older database", day, day.Add(-time.Second), "warn", "the alias database /etc/aliases.db is older than /etc/aliases: postfix goes by the aliases as they were before its last change; newaliases"},
		{"same second", day, day, "ok", "/etc/aliases and its database /etc/aliases.db"},
		{"rebuilt", day, day.Add(time.Minute), "ok", "/etc/aliases and its database /etc/aliases.db"},
	} {
		f.hostAliases(c.src, c.db)
		got := f.doctorCheck("mail aliases")
		if !strings.HasPrefix(got, c.want+": ") || !strings.Contains(got, c.contains) {
			t.Errorf("%s: %q", c.name, got)
		}
	}

	if _, err := f.s.changeMailConfig(f.ctx, func(c *mailConfig) { c.MapType = "lmdb" }); err != nil {
		t.Fatal(err)
	}
	f.agent.ModTime = map[string]time.Time{etcAliases: day, etcAliases + ".lmdb": day}
	if got := f.doctorCheck("mail aliases"); got != "ok: /etc/aliases and its database /etc/aliases.lmdb" {
		t.Errorf("lmdb: %q", got)
	}

	// Without the panel's mail there is no such line.
	if got := newSiteFixture(t).doctorCheck("mail aliases"); got != "" {
		t.Errorf("without mail: %q", got)
	}
}

// mp mail apply, the doctor's fix for a missing /etc/aliases, makes it, and
// says that the mail which waited for it goes out by itself; over both it
// runs nothing of the kind.
func TestMailApplyMakesMissingAliases(t *testing.T) {
	f := newMailFixture(t)
	apply := func() string {
		var ref struct {
			JobID int64 `json:"job_id"`
		}
		f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
		if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
			t.Fatalf("mail apply: %s %s", job.Status, job.Error)
		}
		return f.lastJobLog("mail.apply")
	}
	n := newaliasesRuns(f)
	if log := apply(); newaliasesRuns(f) != n+1 || !strings.Contains(log, "/etc/aliases was missing") || !strings.Contains(log, "goes out at postfix's next queue run by itself") {
		t.Errorf("mail apply over a missing /etc/aliases: %d runs\n%s", newaliasesRuns(f)-n, log)
	}
	day := time.Now().Add(-24 * time.Hour)
	f.hostAliases(day, day)
	if log := apply(); newaliasesRuns(f) != n+1 || strings.Contains(log, "aliases") {
		t.Errorf("mail apply over both: %d runs\n%s", newaliasesRuns(f)-n, log)
	}
}
