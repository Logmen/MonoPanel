package api

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"monopanel/internal/apitypes"
	"monopanel/internal/buildinfo"
	"monopanel/internal/config"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

// fakeTarget makes the binary "in" the package a shell script that answers
// the check as body says, and records the arguments it was run with.
func fakeTarget(t *testing.T, body string) (argsFile string) {
	t.Helper()
	argsFile = filepath.Join(t.TempDir(), "args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" >" + argsFile + "\n" + body + "\n"
	was := extractPanelBinary
	extractPanelBinary = func(_ context.Context, pkg, dst string) error {
		if !strings.HasSuffix(pkg, ".deb") {
			return fmt.Errorf("unexpected package %s", pkg)
		}
		return os.WriteFile(dst, []byte(script), 0o700)
	}
	t.Cleanup(func() { extractPanelBinary = was })
	return argsFile
}

// reportOf is what a target binary prints for the check.
func reportOf(t *testing.T, version string, overrides ...render.Override) string {
	t.Helper()
	b, err := json.Marshal(render.VerifyReport{Version: version, Dir: "/etc/monopanel/templates", Overrides: overrides})
	if err != nil {
		t.Fatal(err)
	}
	return "cat <<'EOF'\n" + string(b) + "\nEOF"
}

// updateWithOverride is a fixture with a release to install and an override
// of main.cf in its templates directory.
func updateWithOverride(t *testing.T) (*siteFixture, *release) {
	t.Helper()
	rel := newRelease(t, "9.9.9")
	f := newFixture(t, func(c *config.Config) { c.Update.PublicKey = rel.pub })
	f.configureUpdates(rel)
	f.override("mail/main.cf.tmpl", "smtpd_milters = {{ .Milters }}\n")
	return f, rel
}

// override puts an override of the built-in name into the fixture's
// templates_dir.
func (f *siteFixture) override(name, body string) string {
	f.t.Helper()
	p := filepath.Join(f.s.cfg.TemplatesDir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *siteFixture) applyUpdate(body map[string]any) *store.Job {
	f.t.Helper()
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/system/update/apply", body, http.StatusAccepted, &ref)
	return f.waitJob(ref.JobID)
}

// The override fits the new version: the check runs the new binary with
// the templates directory, and the package is installed.
func TestUpdateChecksOverridesFit(t *testing.T) {
	f, _ := updateWithOverride(t)
	args := fakeTarget(t, reportOf(t, "9.9.9", render.Override{Name: "mail/main.cf.tmpl", Path: "/etc/monopanel/templates/mail/main.cf.tmpl"}))
	if job := f.applyUpdate(map[string]any{}); job.Status != store.JobDone {
		t.Fatalf("update failed: %s", job.Error)
	}
	if _, ok := f.agent.LastCall("/v1/panel/install"); !ok {
		t.Fatal("the package was not installed")
	}
	got, _ := os.ReadFile(args)
	if want := "config\ntemplates\nverify\n--dir\n" + f.s.cfg.TemplatesDir + "\n--json\n"; string(got) != want {
		t.Fatalf("the new binary ran with %q, want %q", got, want)
	}
	if log := f.lastJobLog("panel.update"); !strings.Contains(log, "template overrides: the 1 in "+f.s.cfg.TemplatesDir+" fit 9.9.9") {
		t.Fatalf("log: %s", log)
	}
	// The binary's directory is gone.
	if left, _ := filepath.Glob(filepath.Join(f.s.cfg.DataDir, ".update-check-*")); len(left) > 0 {
		t.Fatalf("left behind: %v", left)
	}
}

// An override that does not fit the new version stops the update: nothing
// goes to the agent, the job names the override, the line, the field and
// the type and says what to do; the status and the doctor keep it. Forced,
// the same release installs, and the refusal is gone.
func TestUpdateRefusesAnOverrideThatDoesNotFit(t *testing.T) {
	f, _ := updateWithOverride(t)
	p := filepath.Join(f.s.cfg.TemplatesDir, "mail", "main.cf.tmpl")
	fakeTarget(t, reportOf(t, "9.9.9", render.Override{Name: "mail/main.cf.tmpl", Path: p, Problems: []string{"mail/main.cf.tmpl:1: field .Milters does not exist in render.Postfix"}}))
	job := f.applyUpdate(map[string]any{})
	if job.Status != store.JobFailed {
		t.Fatalf("an override that does not fit must stop the update: %s %s", job.Status, job.Error)
	}
	want := "9.9.9 is not installed: the template override " + p + " does not fit it (mail/main.cf.tmpl:1: field .Milters does not exist in render.Postfix); port the override (mp config templates diff mail/main.cf.tmpl) or install anyway: mp update apply --force-templates"
	if job.Error != want {
		t.Fatalf("error:\n%s\nwant:\n%s", job.Error, want)
	}
	if _, ok := f.agent.LastCall("/v1/panel/install"); ok {
		t.Fatal("the package went to the agent")
	}
	if log := f.lastJobLog("panel.update"); !strings.Contains(log, "mail/main.cf.tmpl (override "+p+") does not fit 9.9.9: mail/main.cf.tmpl:1: field .Milters does not exist in render.Postfix") {
		t.Fatalf("log: %s", log)
	}
	var st apitypes.UpdateStatus
	f.call(http.MethodGet, "/system/update", nil, http.StatusOK, &st)
	if r := st.TemplatesRefused; r == nil || r.Version != "9.9.9" || len(r.Problems) != 1 || r.Problems[0] != "mail/main.cf.tmpl:1: field .Milters does not exist in render.Postfix" {
		t.Fatalf("status: %+v", st.TemplatesRefused)
	}
	if got := f.doctorCheck("update"); !strings.HasPrefix(got, "warn: version 9.9.9 is not installed: template overrides do not fit it (mail/main.cf.tmpl:1: field .Milters") || !strings.Contains(got, "mp update apply --force-templates") {
		t.Fatalf("doctor: %q", got)
	}
	// Changed since (ported, say), the overrides are not what was refused:
	// the next check tells; as they were, the refusal is back.
	f.override("mail/main.cf.tmpl", "smtpd_milters = {{ .Milters }}\n# ported\n")
	st = apitypes.UpdateStatus{}
	f.call(http.MethodGet, "/system/update", nil, http.StatusOK, &st)
	if st.TemplatesRefused != nil {
		t.Fatalf("a refusal of other overrides: %+v", st.TemplatesRefused)
	}
	if got := f.doctorCheck("update"); strings.Contains(got, "not installed") {
		t.Fatalf("doctor, the overrides changed: %q", got)
	}
	f.override("mail/main.cf.tmpl", "smtpd_milters = {{ .Milters }}\n")
	st = apitypes.UpdateStatus{}
	f.call(http.MethodGet, "/system/update", nil, http.StatusOK, &st)
	if st.TemplatesRefused == nil {
		t.Fatal("the same overrides, the same refusal")
	}
	// A version named on the command line is named in the advice too.
	if job := f.applyUpdate(map[string]any{"version": "9.9.9"}); !strings.HasSuffix(job.Error, "install anyway: mp update apply --version 9.9.9 --force-templates") {
		t.Fatalf("with --version: %s", job.Error)
	}

	job = f.applyUpdate(map[string]any{"force_templates": true})
	if job.Status != store.JobDone {
		t.Fatalf("forced: %s", job.Error)
	}
	if _, ok := f.agent.LastCall("/v1/panel/install"); !ok {
		t.Fatal("forced, the package must be installed")
	}
	if log := f.lastJobLog("panel.update"); !strings.Contains(log, "template overrides (1): not checked against 9.9.9 (--force-templates)") {
		t.Fatalf("log: %s", log)
	}
	st = apitypes.UpdateStatus{}
	f.call(http.MethodGet, "/system/update", nil, http.StatusOK, &st)
	if st.TemplatesRefused != nil {
		t.Fatalf("the refusal outlived the forced install: %+v", st.TemplatesRefused)
	}
	if r := f.s.loadUpdateConfig(f.ctx).Refused; r != nil {
		t.Fatalf("the forced install leaves the refusal stored: %+v", r)
	}
	entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "update.apply", Limit: 1})
	if len(entries) != 1 || !strings.Contains(fmt.Sprint(entries[0].Details), "force_templates") {
		t.Fatalf("the audit log does not say the check was skipped: %+v", entries)
	}
}

// A binary that does not know the check (an older release, a downgrade),
// or a package it cannot be taken out of: the check says so in the log,
// and the update goes on — it never blocks on its own failure.
func TestUpdateGoesOnWhenTheCheckCannotRun(t *testing.T) {
	f, _ := updateWithOverride(t)
	fakeTarget(t, "echo 'Error: unknown flag: --dir' >&2\nexit 1")
	if job := f.applyUpdate(map[string]any{}); job.Status != store.JobDone {
		t.Fatalf("update failed: %s", job.Error)
	}
	if _, ok := f.agent.LastCall("/v1/panel/install"); !ok {
		t.Fatal("the package was not installed")
	}
	if log := f.lastJobLog("panel.update"); !strings.Contains(log, "template overrides: not checked against 9.9.9 (the new binary has no check of its own (an older release?): Error: unknown flag: --dir); installing") {
		t.Fatalf("log: %s", log)
	}

	// Not a report.
	fakeTarget(t, "echo hello")
	if job := f.applyUpdate(map[string]any{}); job.Status != store.JobDone {
		t.Fatalf("update failed: %s", job.Error)
	}
	if log := f.lastJobLog("panel.update"); !strings.Contains(log, "the new binary's answer is not a report: hello") {
		t.Fatalf("log: %s", log)
	}
	// JSON, but not the check's.
	fakeTarget(t, "echo '{\"overrides\": []}'")
	if job := f.applyUpdate(map[string]any{}); job.Status != store.JobDone {
		t.Fatalf("update failed: %s", job.Error)
	}
	if log := f.lastJobLog("panel.update"); !strings.Contains(log, `the new binary's answer is not a report: {"overrides": []}`) {
		t.Fatalf("log: %s", log)
	}

	// No tool to take it out with.
	was := extractPanelBinary
	extractPanelBinary = func(context.Context, string, string) error {
		return fmt.Errorf("exec: \"dpkg-deb\": executable file not found in $PATH")
	}
	t.Cleanup(func() { extractPanelBinary = was })
	if job := f.applyUpdate(map[string]any{}); job.Status != store.JobDone {
		t.Fatalf("update failed: %s", job.Error)
	}
	if log := f.lastJobLog("panel.update"); !strings.Contains(log, "template overrides: not checked against 9.9.9 (the binary cannot be taken out of monopanel_9.9.9_") || !strings.Contains(log, "dpkg-deb") {
		t.Fatalf("log: %s", log)
	}
}

// Without overrides nothing is taken out of the package or run.
func TestUpdateWithoutOverridesRunsNoCheck(t *testing.T) {
	rel := newRelease(t, "9.9.9")
	f := newFixture(t, func(c *config.Config) { c.Update.PublicKey = rel.pub })
	f.configureUpdates(rel)
	was := extractPanelBinary
	extractPanelBinary = func(context.Context, string, string) error {
		t.Error("nothing to check, nothing to extract")
		return nil
	}
	t.Cleanup(func() { extractPanelBinary = was })
	// A refusal of before is history once no override is left.
	f.s.recordRefusal(f.ctx, &updateRefusal{Version: "9.9.9", Problems: []string{"mail/main.cf.tmpl:1: x"}, Overrides: "gone"})
	if job := f.applyUpdate(map[string]any{}); job.Status != store.JobDone {
		t.Fatalf("update failed: %s", job.Error)
	}
	if r := f.s.loadUpdateConfig(f.ctx).Refused; r != nil {
		t.Fatalf("the refusal outlived the overrides: %+v", r)
	}
}

// An override that does not fit the version that runs either fails every
// render of it already: the release cannot break it more, and is no reason
// to refuse it (it may fix something else); the log names it. One that
// fits now and not the release still refuses it, alone named.
func TestUpdateIgnoresAMisfitTheRunningVersionHasToo(t *testing.T) {
	f, _ := updateWithOverride(t)
	broken := f.override("mail/main.cf.tmpl", milterOverride(t, f.s.render))
	fakeTarget(t, reportOf(t, "9.9.9", render.Override{Name: "mail/main.cf.tmpl", Path: broken, Problems: []string{"mail/main.cf.tmpl:101: field .Milter does not exist in render.Postfix"}}))
	if job := f.applyUpdate(map[string]any{}); job.Status != store.JobDone {
		t.Fatalf("a misfit the running version has too stopped the update: %s", job.Error)
	}
	if _, ok := f.agent.LastCall("/v1/panel/install"); !ok {
		t.Fatal("the package was not installed")
	}
	if log := f.lastJobLog("panel.update"); !strings.Contains(log, "mail/main.cf.tmpl (override "+broken+") does not fit 9.9.9, nor "+buildinfo.Version+", the version that runs (mail/main.cf.tmpl:101: field .Milter does not exist in render.Postfix): it fails to render already") ||
		strings.Contains(log, "template overrides: the 1 in") {
		t.Fatalf("log: %s", log)
	}

	pool := f.override("php-fpm/pool.conf.tmpl", builtin(t, f.s.render, "php-fpm/pool.conf.tmpl"))
	fakeTarget(t, reportOf(t, "9.9.9",
		render.Override{Name: "mail/main.cf.tmpl", Path: broken, Problems: []string{"mail/main.cf.tmpl:101: field .Milter does not exist in render.Postfix"}},
		render.Override{Name: "php-fpm/pool.conf.tmpl", Path: pool, Problems: []string{"php-fpm/pool.conf.tmpl:3: field .Name does not exist in render.Pool"}}))
	job := f.applyUpdate(map[string]any{})
	if job.Status != store.JobFailed || !strings.HasPrefix(job.Error, "9.9.9 is not installed: the template override "+pool+" does not fit it (php-fpm/pool.conf.tmpl:3: field .Name does not exist in render.Pool); port") {
		t.Fatalf("a new misfit: %s %s", job.Status, job.Error)
	}
	var st apitypes.UpdateStatus
	f.call(http.MethodGet, "/system/update", nil, http.StatusOK, &st)
	if r := st.TemplatesRefused; r == nil || strings.Join(r.Problems, "|") != "php-fpm/pool.conf.tmpl:3: field .Name does not exist in render.Pool" {
		t.Fatalf("status: %+v", st.TemplatesRefused)
	}
}

// The automatic update never forces: its job carries no force_templates.
// Refused, the release is left alone while the overrides stay as they
// were — another try would download it and fail the same way every day —
// and tried again once they change.
func TestScheduledUpdateNeverForces(t *testing.T) {
	f, _ := updateWithOverride(t)
	fakeTarget(t, reportOf(t, "9.9.9", render.Override{Name: "mail/main.cf.tmpl", Path: "x", Problems: []string{"x:1: field .Milters does not exist in render.Postfix"}}))
	tick := func() {
		t.Helper()
		c := f.s.loadUpdateConfig(f.ctx)
		c.AutoApply = true
		c.CheckedAt = nil
		if err := f.s.saveUpdateConfig(f.ctx, c); err != nil {
			t.Fatal(err)
		}
		f.s.updateTick(f.ctx)
	}
	updates := func() int {
		t.Helper()
		list, err := f.db.ListJobsFiltered(f.ctx, store.JobFilter{Type: "panel.update", Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	// A refusal of another release holds nothing back.
	f.s.recordRefusal(f.ctx, &updateRefusal{Version: "9.9.8", Problems: []string{"x"}, Overrides: f.s.render.OverridesSum()})
	tick()
	job := f.waitJobOfType("panel.update")
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "is not installed: the template override x does not fit it") {
		t.Fatalf("the automatic update: %s %s", job.Status, job.Error)
	}
	if strings.Contains(string(job.Payload), "force") {
		t.Fatalf("the scheduler forced: %s", job.Payload)
	}
	tick()
	if n := updates(); n != 1 {
		t.Fatalf("the refused release was tried again with the same overrides: %d jobs", n)
	}
	// Ported: the next check tries again.
	f.override("mail/main.cf.tmpl", "smtpd_milters = {{ .Milters }}\n# ported\n")
	tick()
	if n := updates(); n != 2 {
		t.Fatalf("the overrides changed, yet no new try: %d jobs", n)
	}
}

// The binary comes out of a .deb's data (dpkg-deb --fsys-tarfile: a plain
// tar) and an .rpm's payload (rpm2cpio: a plain new-ASCII cpio).
func TestExtractPanelBinary(t *testing.T) {
	bin := []byte("#!/bin/sh\necho the new panel\n")
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	for _, e := range []struct {
		name string
		body []byte
		typ  byte
	}{{"./", nil, tar.TypeDir}, {"./usr/bin/mp", nil, tar.TypeSymlink}, {"./usr/lib/systemd/system/monopanel-api.service", []byte("[Unit]\n"), tar.TypeReg}, {"./usr/bin/monopanel", bin, tar.TypeReg}} {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o755, Size: int64(len(e.body))}
		if e.typ == tar.TypeSymlink {
			h.Linkname = "/usr/bin/monopanel"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		tw.Write(e.body) //nolint:errcheck // a buffer
	}
	tw.Close()
	dir := t.TempDir()
	if err := fromTar(bytes.NewReader(tb.Bytes()), filepath.Join(dir, "a")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "a")); !bytes.Equal(got, bin) {
		t.Fatalf("tar: %q", got)
	}
	if st, _ := os.Stat(filepath.Join(dir, "a")); st.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v", st.Mode())
	}

	var cb bytes.Buffer
	cpio := func(name string, mode int64, body []byte) {
		fmt.Fprintf(&cb, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X", 1, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(name)+1, 0)
		cb.WriteString(name + "\x00")
		for cb.Len()%4 != 0 {
			cb.WriteByte(0)
		}
		cb.Write(body)
		for cb.Len()%4 != 0 {
			cb.WriteByte(0)
		}
	}
	cpio("/usr/lib/systemd/system/monopanel-api.service", 0o100644, []byte("[Unit]\nx"))
	cpio("/usr/bin/mp", 0o120777, []byte("/usr/bin/monopanel"))
	cpio("/usr/bin/monopanel", 0o100755, bin) // nfpm's rpm: absolute names
	cpio("TRAILER!!!", 0, nil)
	if err := fromCpio(bytes.NewReader(cb.Bytes()), filepath.Join(dir, "b")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "b")); !bytes.Equal(got, bin) {
		t.Fatalf("cpio: %q", got)
	}

	// Archives without it, or not archives at all.
	if err := fromCpio(strings.NewReader("garbage that is no cpio header at all, not even close to one, ok? .............................................."), filepath.Join(dir, "c")); err == nil {
		t.Fatal("not a cpio archive")
	}
	// Only a regular file of that name is the binary.
	cb.Reset()
	cpio("./usr/bin/other", 0o100755, bin)
	cpio("./usr/bin/monopanel", 0o120777, []byte("/opt/elsewhere"))
	cpio("TRAILER!!!", 0, nil)
	if err := fromCpio(bytes.NewReader(cb.Bytes()), filepath.Join(dir, "d")); err != errNoBinary {
		t.Fatalf("no binary in the cpio: %v", err)
	}
	tb.Reset()
	tw = tar.NewWriter(&tb)
	tw.WriteHeader(&tar.Header{Name: "./usr/bin/monopanel", Typeflag: tar.TypeSymlink, Linkname: "/opt/elsewhere"}) //nolint:errcheck // a buffer
	tw.Close()
	if err := fromTar(bytes.NewReader(tb.Bytes()), filepath.Join(dir, "f")); err != errNoBinary {
		t.Fatalf("a link of that name in the tar: %v", err)
	}
	if err := extractBinary(context.Background(), "/tmp/x.tar.gz", filepath.Join(dir, "e")); err == nil {
		t.Fatal("not a package")
	}
}

// The refusal stands while the release is newer than the running version:
// once it (or a later one) runs, it is history.
func TestRefusedReleaseIsNewer(t *testing.T) {
	was := buildinfo.Version
	buildinfo.Version = "0.9.16"
	t.Cleanup(func() { buildinfo.Version = was })
	for v, stands := range map[string]bool{"0.9.17": true, "0.9.16": false, "0.9.15": false} {
		if got := refusedRelease(updateConfig{Refused: &updateRefusal{Version: v}}) != nil; got != stands {
			t.Errorf("refused %s on 0.9.16: stands %v", v, got)
		}
	}
	if refusedRelease(updateConfig{}) != nil {
		t.Error("none")
	}
}

// The binary's name in both packages: dpkg-deb's tar has ./usr/bin/…,
// rpm2cpio's cpio of the panel's rpm /usr/bin/….
func TestIsPanelBinary(t *testing.T) {
	for name, want := range map[string]bool{
		"./usr/bin/monopanel": true, "/usr/bin/monopanel": true, "usr/bin/monopanel": true,
		"./usr/bin/mp": false, "/usr/bin/monopanel.bak": false, "/opt/usr/bin/monopanel": false, "./usr/bin/": false,
	} {
		if got := isPanelBinary(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
}

// Several overrides that do not fit: the error names the first and the
// others briefly; a problem in a file of an override's set (a preset) keeps
// the override's name in the status.
func TestUpdateRefusesSeveralOverrides(t *testing.T) {
	f, _ := updateWithOverride(t)
	fakeTarget(t, reportOf(t, "9.9.9",
		render.Override{Name: "nginx/site.conf.tmpl", Path: "/t/nginx/site.conf.tmpl", Problems: []string{"nginx/presets/wordpress.conf:3: field .Root does not exist in render.Site"}},
		render.Override{Name: "mail/main.cf.tmpl", Path: "/t/mail/main.cf.tmpl", Problems: []string{"mail/main.cf.tmpl:1: field .Milters does not exist in render.Postfix"}},
		render.Override{Name: "php-fpm/pool.conf.tmpl", Path: "/t/php-fpm/pool.conf.tmpl"}))
	job := f.applyUpdate(map[string]any{})
	if job.Status != store.JobFailed || !strings.HasPrefix(job.Error, "9.9.9 is not installed: the template override /t/nginx/site.conf.tmpl does not fit it (nginx/presets/wordpress.conf:3: field .Root does not exist in render.Site), nor do mail/main.cf.tmpl; port the override (mp config templates diff nginx/site.conf.tmpl)") {
		t.Fatalf("%s %s", job.Status, job.Error)
	}
	var st apitypes.UpdateStatus
	f.call(http.MethodGet, "/system/update", nil, http.StatusOK, &st)
	if r := st.TemplatesRefused; r == nil || strings.Join(r.Problems, "|") != "nginx/site.conf.tmpl: nginx/presets/wordpress.conf:3: field .Root does not exist in render.Site|mail/main.cf.tmpl:1: field .Milters does not exist in render.Postfix" {
		t.Fatalf("status: %+v", st.TemplatesRefused)
	}
}

// The doctor names a refused release also on a host that reads the
// built-in repository (no repository in the settings).
func TestDoctorNamesTheRefusalWithTheBuiltInRepository(t *testing.T) {
	f := newSiteFixture(t)
	if got := f.doctorCheck("update"); got != "" {
		t.Fatalf("no repository, nothing refused: %q", got)
	}
	f.override("mail/main.cf.tmpl", milterOverride(t, f.s.render))
	f.s.recordRefusal(f.ctx, &updateRefusal{Version: "999.0.0", Problems: []string{"mail/main.cf.tmpl:101: field .Milter does not exist in render.Postfix"}, Overrides: f.s.render.OverridesSum()})
	if got := f.doctorCheck("update"); got != "warn: version 999.0.0 is not installed: template overrides do not fit it (mail/main.cf.tmpl:101: field .Milter does not exist in render.Postfix); port them (mp config templates diff <name>) or install anyway: mp update apply --force-templates" {
		t.Fatalf("refused: %q", got)
	}
	// Removed (mp config templates rm): nothing is refused any more.
	os.Remove(filepath.Join(f.s.cfg.TemplatesDir, "mail", "main.cf.tmpl"))
	if got := f.doctorCheck("update"); got != "" {
		t.Fatalf("the override removed: %q", got)
	}
	// A refusal that does not say what it read stands for nothing.
	f.s.recordRefusal(f.ctx, &updateRefusal{Version: "999.0.0", Problems: []string{"x"}})
	if got := f.doctorCheck("update"); got != "" {
		t.Fatalf("a refusal of no overrides: %q", got)
	}
}
