package api

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/buildinfo"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

// The 0.8.12 main.cf an administrator copied: it asks for .Milter, which
// 0.9.0 renamed .Milters.
func milterOverride(t *testing.T, r *render.Renderer) string {
	t.Helper()
	b, err := r.Builtin("mail/main.cf.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(b), ".Milters", ".Milter")
	if src == string(b) {
		t.Fatal("main.cf asks for no .Milters")
	}
	return src
}

func builtin(t *testing.T, r *render.Renderer, name string) string {
	t.Helper()
	b, err := r.Builtin(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f *siteFixture) checks(prefix string) []apitypes.Check {
	var out []apitypes.Check
	for _, c := range f.s.doctor(f.ctx).Checks {
		if strings.HasPrefix(c.Name, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// The doctor's lines on templates_dir: one ok line while every override
// fits — "base unknown" in its detail, no warning of its own — a failure
// per override that does not fit, naming the field and the type, and a
// warning per override copied from a built-in that has changed since.
func TestTemplatesDoctor(t *testing.T) {
	f := newSiteFixture(t)
	dir := f.s.cfg.TemplatesDir
	if got := f.doctorCheck("templates"); got != "ok: no overrides in "+dir {
		t.Fatalf("none: %q", got)
	}

	// The built-in as it is, without a base line: it fits; where it comes
	// from is not known.
	f.override("nginx/site.conf.tmpl", builtin(t, f.s.render, "nginx/site.conf.tmpl"))
	if got := f.doctorCheck("templates"); got != "ok: 1 override fits this version; base unknown (no monopanel-base line says what it was copied from): nginx/site.conf.tmpl — mp config templates diff <name> shows how it differs from this version's built-in" {
		t.Fatalf("base unknown: %q", got)
	}
	// Copied (mp config templates copy) from this version's: it fits, and
	// its base is known; a file no template has the name of is not used.
	copied, err := f.s.render.CopyOf("nginx/site.conf.tmpl", buildinfo.Version)
	if err != nil {
		t.Fatal(err)
	}
	f.override("nginx/site.conf.tmpl", string(copied))
	f.override("php-fpm/pool.conf.tmpl", builtin(t, f.s.render, "php-fpm/pool.conf.tmpl"))
	f.override("nginx/old-site.conf.tmpl", "# 0.7\n")
	if got := f.doctorCheck("templates"); got != "ok: 2 overrides fit this version; base unknown (no monopanel-base line says what it was copied from): php-fpm/pool.conf.tmpl — mp config templates diff <name> shows how it differs from this version's built-in; not used, no template has its name: nginx/old-site.conf.tmpl" {
		t.Fatalf("two: %q", got)
	}
	os.Remove(f.s.cfg.TemplatesDir + "/php-fpm/pool.conf.tmpl")

	// Copied from an older built-in: the change does not reach the host.
	old := render.Base{Name: "nginx/site.conf.tmpl", Version: "0.8.12", SHA256: strings.Repeat("ab", 32)}.Line()
	f.override("nginx/site.conf.tmpl", old+builtin(t, f.s.render, "nginx/site.conf.tmpl"))
	cs := f.checks("template")
	if len(cs) != 1 || cs[0].Name != "template nginx/site.conf.tmpl" || cs[0].Status != "warn" ||
		!strings.Contains(cs[0].Detail, "was copied from the built-in of 0.8.12, which has changed since") || !strings.HasSuffix(cs[0].Detail, "mp config templates diff nginx/site.conf.tmpl") {
		t.Fatalf("base changed: %+v", cs)
	}

	// The 0.8.12 main.cf: every mail.apply fails on it.
	p := f.override("mail/main.cf.tmpl", milterOverride(t, f.s.render))
	cs = f.checks("template")
	var fail *apitypes.Check
	for i := range cs {
		if cs[i].Name == "templates" {
			t.Fatalf("an ok line beside the failure: %+v", cs[i])
		}
		if cs[i].Name == "template mail/main.cf.tmpl" {
			fail = &cs[i]
		}
	}
	if fail == nil || fail.Status != "fail" ||
		!strings.HasPrefix(fail.Detail, "the override "+p+" does not fit this version: mail/main.cf.tmpl:109: field .Milter does not exist in render.Postfix; mail/main.cf.tmpl:110: field .Milter does not exist in render.Postfix — every render of it fails") ||
		!strings.HasSuffix(fail.Detail, "(mp config templates diff mail/main.cf.tmpl) or remove it (mp config templates rm mail/main.cf.tmpl)") {
		t.Fatalf("misfit: %+v", cs)
	}

	// Unreadable to the panel: the built-in is used, and the doctor says so.
	if os.Geteuid() != 0 {
		os.Remove(p)
		os.Remove(f.s.cfg.TemplatesDir + "/nginx/site.conf.tmpl")
		q := f.override("nginx/site.conf.tmpl", "# mine\n")
		if err := os.Chmod(q, 0); err != nil {
			t.Fatal(err)
		}
		if got := f.doctorCheck("template nginx/site.conf.tmpl"); !strings.HasPrefix(got, "warn: the override "+q+" cannot be read by the panel (") || !strings.Contains(got, "so the built-in template is used: make it readable to the panel as mp config templates copy writes it (chown root:monopanel, chmod 0640)") {
			t.Fatalf("unreadable: %q", got)
		}
		// A directory the panel cannot read: no "no overrides".
		os.Remove(q)
		if err := os.Chmod(f.s.cfg.TemplatesDir, 0o300); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(f.s.cfg.TemplatesDir, 0o755) //nolint:errcheck // cleanup
		if got := f.doctorCheck("templates"); !strings.HasPrefix(got, "warn: the overrides in "+f.s.cfg.TemplatesDir+" cannot be read: ") {
			t.Fatalf("directory unreadable: %q", got)
		}
	}
}

// An override of a pool that switches catch_workers_output on renders, and
// the agent refuses every pool rendered from it: the doctor says so before a
// site's next change fails on it.
func TestDoctorNamesAnOverrideTheAgentRefuses(t *testing.T) {
	f := newSiteFixture(t)
	for _, name := range []string{"php-fpm/pool.conf.tmpl", "phpmyadmin/pool.conf.tmpl"} {
		src := builtin(t, f.s.render, name)
		on := strings.Replace(src, "catch_workers_output = no", "catch_workers_output = yes", 1)
		if on == src {
			t.Fatalf("%s says nothing of catch_workers_output", name)
		}
		p := f.override(name, on)
		if got := f.doctorCheck("template " + name); !strings.HasPrefix(got, "fail: the override "+p+" switches catch_workers_output on, and the agent writes no pool that has it") || !strings.Contains(got, "CVE-2026-129291") {
			t.Errorf("%s: %q", name, got)
		}
		// As the built-in has it, and as a comment.
		f.override(name, src+"; catch_workers_output = yes\n")
		if got := f.doctorCheck("templates"); !strings.HasPrefix(got, "ok: 1 override fits this version") {
			t.Errorf("%s with it off: %q", name, got)
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}

	// PHP's shared ini: root's own lines the agent takes, and one it does
	// not. A line with an action in it is not read.
	const name = "php/monopanel.ini.tmpl"
	src := builtin(t, f.s.render, name)
	line := strings.Count(src, "\n") + 3
	fits := src + "{{/* on the\ndevelopment server */}}xdebug.mode = debug\nxdebug.mode = develop\nxdebug.max_nesting_level = 512\n{{ if .NoOpcache }}opcache.preload = /x.php{{ end }}\n"
	f.override(name, fits)
	if got := f.doctorCheck("templates"); !strings.HasPrefix(got, "ok: 1 override fits this version") {
		t.Errorf("%s with lines the agent takes: %q", name, got)
	}
	p := f.override(name, strings.Replace(fits, "xdebug.mode = develop", "xdebug.mode = develop,debug", 1))
	if got := f.doctorCheck("template " + name); !strings.HasPrefix(got, fmt.Sprintf("fail: the override %s has a line the agent does not write: line %d: PHP setting \"xdebug.mode\" = develop,debug is not allowed", p, line)) || !strings.Contains(got, "in an ini file of its own") {
		t.Errorf("%s with the debugger: %q", name, got)
	}
}

// /system/templates says how each override fits.
func TestSystemTemplatesShowTheFit(t *testing.T) {
	f := newSiteFixture(t)
	copied, err := f.s.render.CopyOf("nginx/site.conf.tmpl", "0.9.15")
	if err != nil {
		t.Fatal(err)
	}
	f.override("nginx/site.conf.tmpl", string(copied))
	f.override("php-fpm/pool.conf.tmpl", builtin(t, f.s.render, "php-fpm/pool.conf.tmpl"))
	f.override("apache/site.conf.tmpl", render.Base{Name: "apache/site.conf.tmpl", Version: "0.8.12", SHA256: strings.Repeat("0", 64)}.Line()+builtin(t, f.s.render, "apache/site.conf.tmpl"))
	f.override("mail/main.cf.tmpl", milterOverride(t, f.s.render))
	var list apitypes.TemplateList
	f.call(http.MethodGet, "/system/templates", nil, http.StatusOK, &list)
	got := map[string]apitypes.TemplateInfo{}
	for _, tpl := range list.Templates {
		got[tpl.Name] = tpl
	}
	if s := got["nginx/site.conf.tmpl"]; s.Fit != "ok" || s.BaseVersion != "0.9.15" || len(s.Problems) != 0 {
		t.Fatalf("a copy: %+v", s)
	}
	if s := got["php-fpm/pool.conf.tmpl"]; s.Fit != "base_unknown" || s.BaseVersion != "" {
		t.Fatalf("no base line: %+v", s)
	}
	if s := got["apache/site.conf.tmpl"]; s.Fit != "base_changed" || s.BaseVersion != "0.8.12" {
		t.Fatalf("an older base: %+v", s)
	}
	if s := got["mail/main.cf.tmpl"]; s.Fit != "misfit" || len(s.Problems) != 2 || s.Problems[0] != "mail/main.cf.tmpl:109: field .Milter does not exist in render.Postfix" {
		t.Fatalf("a misfit: %+v", s)
	}
	if s := got["nftables/monopanel.nft.tmpl"]; s.Override || s.Fit != "" {
		t.Fatalf("the built-in: %+v", s)
	}
}

// The upgrade of a host with the 0.8.12 main.cf: the mail configuration of
// this version never gets in place, and the doctor's mail policy line is a
// failure that names the override, not a wait.
func TestMailPolicyNamesTheOverride(t *testing.T) {
	f := newMailFixture(t)
	// What the host had before the upgrade: main.cf without the policy, the
	// move not done.
	main, _ := f.agent.File("/etc/postfix/main.cf")
	tok := f.s.mailPolicyListener().MilterToken()
	stripped := strings.ReplaceAll(strings.ReplaceAll(main, tok+", ", ""), tok, "")
	if _, err := f.agent.Client().ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{
		Files: []agent.FileSpec{{Path: "/etc/postfix/main.cf", Content: stripped, Mode: 0o644}}, Origin: "test",
	}); err != nil {
		t.Fatal(err)
	}
	f.s.saveMailPolicyMove(f.ctx, mailPolicyMove{Done: 1})
	p := f.override("mail/main.cf.tmpl", milterOverride(t, f.s.render))

	f.s.moveMailPolicy(f.ctx)
	job := f.waitJobOfType("mail.apply")
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "render mail/main.cf.tmpl (override "+p+"): ") {
		t.Fatalf("mail.apply: %s %s", job.Status, job.Error)
	}
	got := f.doctorCheck("mail policy")
	if want := "fail: the mail configuration of this version is not in place, and every try fails: the override " + p + " does not fit this version (mail/main.cf.tmpl:109: field .Milter does not exist in render.Postfix): until it is ported, postfix does not ask the policy, and an account can send as another account's domain; mp config templates diff mail/main.cf.tmpl, then mp mail apply"; got != want {
		t.Fatalf("doctor:\n%s\nwant:\n%s", got, want)
	}

	// One the check cannot see fails at execution only: the failed try names
	// it all the same.
	f.override("mail/main.cf.tmpl", builtin(t, f.s.render, "mail/main.cf.tmpl")+"x = {{ len 3 }}\n")
	retryNow := func() {
		t.Helper()
		f.s.moveMailPolicy(f.ctx) // settles the last try
		m := f.s.mailPolicyMoveState(f.ctx)
		if m.Job != 0 || m.Tries == 0 {
			t.Fatalf("the last try: %+v", m)
		}
		m.Next = m.Next.AddDate(-1, 0, 0)
		f.s.saveMailPolicyMove(f.ctx, m)
		f.s.moveMailPolicy(f.ctx)
		f.settle()
	}
	retryNow()
	if job := f.waitJobOfType("mail.apply"); job.Status != store.JobFailed || !strings.Contains(job.Error, "error calling len") {
		t.Fatalf("the second try: %s %s", job.Status, job.Error)
	}
	if got := f.doctorCheck("mail policy"); !strings.HasPrefix(got, "fail: the mail configuration of this version is not in place, and every try fails: the override "+p+" fails to render (template: main.cf.tmpl:") ||
		!strings.Contains(got, "error calling len: len of type int): until it is ported") || !strings.HasSuffix(got, "mp config templates diff mail/main.cf.tmpl, then mp mail apply") {
		t.Fatalf("an execution failure: %q", got)
	}

	// Changed since the failed try (a fresh copy, say): the next try tells,
	// meanwhile a wait.
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(p, later, later); err != nil {
		t.Fatal(err)
	}
	if got := f.doctorCheck("mail policy"); !strings.HasPrefix(got, "warn: the mail configuration of this version is not in place yet (failed 2 time(s)") {
		t.Fatalf("changed since: %q", got)
	}

	// Without the override, a wait again — and then in place.
	os.Remove(p)
	if got := f.doctorCheck("mail policy"); !strings.HasPrefix(got, "warn: the mail configuration of this version is not in place yet (failed 2 time(s)") {
		t.Fatalf("without it: %q", got)
	}
	retryNow()
	if got := f.doctorCheck("mail policy"); !strings.HasPrefix(got, "ok: ") {
		t.Fatalf("after the retry: %q", got)
	}
}

// A site whose logs' move fails on an override of its templates that does
// not fit: the doctor fails, naming the override, rather than wait.
func TestSiteLogsNameTheOverride(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	p := f.override("nginx/site.conf.tmpl", builtin(t, f.s.render, "nginx/site.conf.tmpl")+"# {{ .Domian }}\n")
	f.s.moveSiteLogs(f.ctx)
	f.settle()
	f.s.moveSiteLogs(f.ctx)
	c := f.s.siteLogsCheck(f.ctx)
	if c == nil || c.Status != "fail" || !strings.HasPrefix(c.Detail, "the site.apply of every site rendered with it fails: the override "+p+" does not fit this version (nginx/site.conf.tmpl:") ||
		!strings.Contains(c.Detail, "field .Domian does not exist in render.Site); port it (mp config templates diff nginx/site.conf.tmpl), then mp site apply <domain>. still logging") ||
		!strings.Contains(c.Detail, "example.com (failed 1 time(s)") {
		t.Fatalf("doctor: %+v", c)
	}
	os.Remove(p)
	if c := f.s.siteLogsCheck(f.ctx); c == nil || c.Status != "warn" {
		t.Fatalf("without it: %+v", c)
	}
	// A preset's override that no longer defines the block the built-in
	// server block calls: the problem is found in the built-in's file, the
	// preset's override is named — not a server block nobody overrode.
	wp := f.override("nginx/presets/wordpress.conf.tmpl", "{{- define \"preset-wp\" }}{{ end }}\n")
	c = f.s.siteLogsCheck(f.ctx)
	if c == nil || c.Status != "fail" || !strings.HasPrefix(c.Detail, "the site.apply of every site rendered with it fails: the override "+wp+" does not fit this version (nginx/site.conf.tmpl:") ||
		!strings.Contains(c.Detail, `template "preset-wordpress" is not defined); port it (mp config templates diff nginx/presets/wordpress.conf.tmpl)`) {
		t.Fatalf("a preset: %+v", c)
	}
	// With the server block overridden too, either may be to blame.
	sp := f.override("nginx/site.conf.tmpl", builtin(t, f.s.render, "nginx/site.conf.tmpl"))
	if c := f.s.siteLogsCheck(f.ctx); c == nil || c.Status != "fail" || !strings.HasPrefix(c.Detail, "the site.apply of every site rendered with it fails: one of the overrides "+sp+", "+wp+" does not fit this version (nginx/site.conf.tmpl:") {
		t.Fatalf("two overrides: %+v", c)
	}
}

// main.cf without the policy after the move was done (an older version's mp
// mail apply after a downgrade, the package removed and installed again),
// and an override that does not fit: mp mail apply alone fails the same
// way, and the line says why.
func TestMailPolicyGoneNamesTheOverride(t *testing.T) {
	f := newMailFixture(t)
	main, _ := f.agent.File("/etc/postfix/main.cf")
	tok := f.s.mailPolicyListener().MilterToken()
	stripped := strings.ReplaceAll(strings.ReplaceAll(main, tok+", ", ""), tok, "")
	if _, err := f.agent.Client().ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{
		Files: []agent.FileSpec{{Path: "/etc/postfix/main.cf", Content: stripped, Mode: 0o644}}, Origin: "test",
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.doctorCheck("mail policy"); !strings.HasPrefix(got, "fail: postfix does not ask the mail policy (") || strings.Contains(got, "override") {
		t.Fatalf("without an override: %q", got)
	}
	p := f.override("mail/main.cf.tmpl", milterOverride(t, f.s.render))
	got := f.doctorCheck("mail policy")
	if !strings.HasPrefix(got, "fail: postfix does not ask the mail policy (") ||
		!strings.HasSuffix(got, "), and every mail.apply fails: the override "+p+" does not fit this version (mail/main.cf.tmpl:109: field .Milter does not exist in render.Postfix): an account can send as another account's domain; mp config templates diff mail/main.cf.tmpl, then mp mail apply") {
		t.Fatalf("with the override: %q", got)
	}
}
