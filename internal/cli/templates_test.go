package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"monopanel/internal/buildinfo"
	"monopanel/internal/render"
)

// templatesHost is a server's config.yaml with its templates_dir, and mp as
// root on it (the files are the test's own).
func templatesHost(t *testing.T) (cfg, dir string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "templates")
	cfg = filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfg, []byte("templates_dir: "+dir+"\nservice_group: mp-test-no-such-group\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	euid, uid := geteuid, overrideUID
	geteuid, overrideUID = func() int { return 0 }, os.Getuid
	t.Cleanup(func() { geteuid, overrideUID = euid, uid })
	return cfg, dir
}

func builtinOf(t *testing.T, name string) string {
	t.Helper()
	b, err := render.New("").Builtin(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// copy makes its directories 0750 under root's umask 077 too: MkdirAll
// alone leaves them 0700, and the panel would skip the override without a
// word.
func TestTemplatesCopyUnderUmask077(t *testing.T) {
	cfg, dir := templatesHost(t)
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	if out, err := mp(t, "", "--config", cfg, "config", "templates", "copy", "mail/main.cf.tmpl"); err != nil {
		t.Fatalf("copy: %v\n%s", err, out)
	}
	for _, d := range []string{dir, filepath.Join(dir, "mail")} {
		if st, err := os.Stat(d); err != nil || st.Mode().Perm() != 0o750 {
			t.Fatalf("%s: %v %v", d, st, err)
		}
	}
	if st, err := os.Stat(filepath.Join(dir, "mail", "main.cf.tmpl")); err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("the copy: %v %v", st, err)
	}
}

// show prints the built-in; a name that is not one says so, with the near
// ones.
func TestTemplatesShow(t *testing.T) {
	out, err := mp(t, "", "config", "templates", "show", "mail/main.cf.tmpl")
	if err != nil || out != builtinOf(t, "mail/main.cf.tmpl") {
		t.Fatalf("show: %v\n%s", err, out)
	}
	_, err = mp(t, "", "config", "templates", "show", "main.cf")
	if exitCode(err) != 2 || !strings.Contains(err.Error(), `there is no built-in template "main.cf"`) || !strings.Contains(err.Error(), "did you mean: mail/main.cf.tmpl") {
		t.Fatalf("an unknown name: %v", err)
	}
}

// copy writes the built-in with its base line, which the rendered file never
// shows; it does not replace an override without --force, and refuses to
// anyone but root. diff says what the override was copied from and how it
// differs; rm takes it away.
func TestTemplatesCopyDiffRm(t *testing.T) {
	cfg, dir := templatesHost(t)
	const name = "mail/main.cf.tmpl"
	p := filepath.Join(dir, "mail", "main.cf.tmpl")
	var chowned []string
	was := chownDir
	chownDir = func(d string, uid, gid int) error { chowned = append(chowned, d); return was(d, uid, gid) }
	t.Cleanup(func() { chownDir = was })
	out, err := mp(t, "", "--config", cfg, "config", "templates", "copy", name)
	if err != nil || !strings.HasPrefix(out, p+": a copy of the built-in "+name+" ("+buildinfo.Version+")") {
		t.Fatalf("copy: %v\n%s", err, out)
	}
	body, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	b := render.ParseBase(body)
	sum, _ := render.New("").BuiltinSum(name)
	if b == nil || b.Name != name || b.Version != buildinfo.Version || b.SHA256 != sum || string(render.StripBase(body)) != builtinOf(t, name) {
		t.Fatalf("the copy:\n%s", body)
	}
	if !strings.HasPrefix(string(body), "{{/* monopanel-base: "+name+" "+buildinfo.Version+" sha256:"+sum+" */ -}}\n") {
		t.Fatalf("the base line: %q", strings.SplitN(string(body), "\n", 2)[0])
	}
	for _, d := range []string{dir, filepath.Dir(p)} {
		if st, _ := os.Stat(d); st == nil || st.Mode().Perm() != 0o750 {
			t.Fatalf("%s: %v", d, st)
		}
	}
	// templates_dir was not there: copy made it, and it is the service
	// group's to read like the directories in it — the panel could not read
	// a root:root one.
	if strings.Join(chowned, " ") != filepath.Dir(p)+" "+dir {
		t.Fatalf("chowned: %v", chowned)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", st.Mode())
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".copy-*")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}

	out, err = mp(t, "", "--config", cfg, "config", "templates", "diff", name)
	if err != nil || out != "# copied from this version's built-in ("+buildinfo.Version+"): the differences below are your changes\n# the same as the built-in: the override changes nothing and only freezes it (mp config templates rm "+name+")\n" {
		t.Fatalf("diff of a fresh copy: %v\n%s", err, out)
	}

	// An existing override stays without --force.
	edited := strings.Replace(string(body), "{{ .Milters }}", "{{ .Milter }}", 1)
	if err := os.WriteFile(p, []byte(edited), 0o640); err != nil {
		t.Fatal(err)
	}
	_, err = mp(t, "", "--config", cfg, "config", "templates", "copy", name)
	if exitCode(err) != 2 || !strings.Contains(err.Error(), p+" already exists — your changes: mp config templates diff "+name+"; to replace it with a copy of the built-in: --force") {
		t.Fatalf("copy over an override: %v", err)
	}
	if now, _ := os.ReadFile(p); string(now) != edited {
		t.Fatal("the override was replaced")
	}
	out, err = mp(t, "", "--config", cfg, "config", "templates", "diff", name)
	// The line is the file's, base line and all.
	if err != nil || !strings.Contains(out, "# does not fit this version: mail/main.cf.tmpl:102: field .Milter does not exist in render.Postfix\n") ||
		!strings.Contains(out, "--- "+name+" (built-in "+buildinfo.Version+")\n+++ "+p+"\n") ||
		!strings.Contains(out, "\n-smtpd_milters = {{ .Milters }}\n+smtpd_milters = {{ .Milter }}\n") {
		t.Fatalf("diff of an edited copy: %v\n%s", err, out)
	}

	// Copied from a built-in that has changed since; one without a base.
	old := render.Base{Name: name, Version: "0.8.12", SHA256: strings.Repeat("0", 64)}.Line()
	os.WriteFile(p, []byte(old+builtinOf(t, name)), 0o640) //nolint:errcheck // checked by the diff
	if out, _ = mp(t, "", "--config", cfg, "config", "templates", "diff", name); !strings.HasPrefix(out, "# copied from the built-in of 0.8.12, which has changed since") {
		t.Fatalf("an older base: %s", out)
	}
	os.WriteFile(p, []byte("# mine\n"), 0o640) //nolint:errcheck // checked by the diff
	if out, _ = mp(t, "", "--config", cfg, "config", "templates", "diff", name); !strings.HasPrefix(out, "# base unknown: "+p+" has no monopanel-base line") || !strings.HasSuffix(out, "+# mine\n") {
		t.Fatalf("no base: %s", out)
	}

	out, err = mp(t, "", "--config", cfg, "config", "templates", "copy", name, "--force")
	if err != nil {
		t.Fatalf("copy --force: %v\n%s", err, out)
	}
	if now, _ := os.ReadFile(p); string(now) != string(body) {
		t.Fatalf("copy --force:\n%s", now)
	}

	out, err = mp(t, "", "--config", cfg, "config", "templates", "rm", name)
	if err != nil || !strings.HasPrefix(out, p+" removed: the built-in "+name+" takes effect") {
		t.Fatalf("rm: %v\n%s", err, out)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("still there")
	}
	if _, err = mp(t, "", "--config", cfg, "config", "templates", "rm", name); exitCode(err) != 2 || !strings.Contains(err.Error(), name+" is not overridden") {
		t.Fatalf("rm of none: %v", err)
	}
	if _, err = mp(t, "", "--config", cfg, "config", "templates", "diff", name); exitCode(err) != 2 || !strings.Contains(err.Error(), "the built-in: mp config templates show "+name) {
		t.Fatalf("diff of none: %v", err)
	}
	// A directory of the name is no override, and stays.
	if err := os.Mkdir(p, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err = mp(t, "", "--config", cfg, "config", "templates", "rm", name); exitCode(err) != 2 || !strings.Contains(err.Error(), p+" is a directory, not an override") {
		t.Fatalf("rm of a directory: %v", err)
	}
	os.Remove(p)

	// Not root: copy and rm refuse before they touch anything.
	geteuid = func() int { return 1000 }
	for _, cmd := range []string{"copy", "rm"} {
		_, err := mp(t, "", "--config", cfg, "config", "templates", cmd, name)
		if exitCode(err) != 4 || !strings.Contains(err.Error(), "mp config templates "+cmd+" writes to the templates directory (templates_dir), which is root's: run it as root on the server") {
			t.Fatalf("%s as a user: %v", cmd, err)
		}
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("copy as a user wrote the file")
	}
}

// A static file's copy starts with a # line, which the file keeps (the
// panel writes it without rendering it); diff of it says it is this
// version's built-in.
func TestTemplatesCopyStatic(t *testing.T) {
	cfg, dir := templatesHost(t)
	const name = "nginx/snippets/ssl.conf"
	if out, err := mp(t, "", "--config", cfg, "config", "templates", "copy", name); err != nil {
		t.Fatalf("copy: %v\n%s", err, out)
	}
	body, err := os.ReadFile(filepath.Join(dir, "nginx", "snippets", "ssl.conf"))
	if err != nil {
		t.Fatal(err)
	}
	sum, _ := render.New("").BuiltinSum(name)
	if !strings.HasPrefix(string(body), "# monopanel-base: "+name+" "+buildinfo.Version+" sha256:"+sum+"\n") || strings.Contains(string(body), "{{") {
		t.Fatalf("the copy: %q", strings.SplitN(string(body), "\n", 2)[0])
	}
	out, err := mp(t, "", "--config", cfg, "config", "templates", "diff", name)
	if err != nil || !strings.HasPrefix(out, "# copied from this version's built-in") || !strings.Contains(out, "# the same as the built-in") {
		t.Fatalf("diff: %v\n%s", err, out)
	}
}

// verify is what the update runs with the new binary: the overrides of a
// directory against this binary's templates, as JSON.
func TestTemplatesVerify(t *testing.T) {
	dir := t.TempDir()
	report := func() render.VerifyReport {
		t.Helper()
		out, err := mp(t, "", "config", "templates", "verify", "--dir", dir, "--json")
		if err != nil {
			t.Fatalf("verify: %v\n%s", err, out)
		}
		var r render.VerifyReport
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return r
	}
	if r := report(); r.Version != buildinfo.Version || r.Dir != dir || r.Overrides == nil || len(r.Overrides) != 0 {
		t.Fatalf("none: %+v", r)
	}
	os.MkdirAll(filepath.Join(dir, "mail"), 0o755)                                                 //nolint:errcheck // the report says
	os.WriteFile(filepath.Join(dir, "mail", "main.cf.tmpl"), []byte("x = {{ .Milter }}\n"), 0o644) //nolint:errcheck // the report says
	os.WriteFile(filepath.Join(dir, "mail", "old.tmpl"), []byte("x\n"), 0o644)                     //nolint:errcheck // the report says
	r := report()
	if len(r.Overrides) != 1 || r.Overrides[0].Name != "mail/main.cf.tmpl" || len(r.Overrides[0].Problems) != 1 ||
		r.Overrides[0].Problems[0] != "mail/main.cf.tmpl:1: field .Milter does not exist in render.Postfix" || len(r.Unused) != 1 || r.Unused[0] != "mail/old.tmpl" {
		t.Fatalf("a misfit: %+v", r)
	}
	if len(r.Misfits()) != 1 {
		t.Fatalf("misfits: %+v", r.Misfits())
	}
	if _, err := mp(t, "", "config", "templates", "verify", "--json"); exitCode(err) != 2 {
		t.Fatalf("without --dir: %v", err)
	}
}

// The list says how each override fits, and why one does not.
func TestTemplatesListShowsTheFit(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{"GET /system/templates": {body: map[string]any{"dir": "/etc/monopanel/templates", "templates": []map[string]any{
		{"name": "mail/main.cf.tmpl", "override": true, "path": "/etc/monopanel/templates/mail/main.cf.tmpl", "fit": "misfit", "problems": []string{"mail/main.cf.tmpl:101: field .Milter does not exist in render.Postfix"}},
		{"name": "nginx/site.conf.tmpl", "override": true, "path": "/etc/monopanel/templates/nginx/site.conf.tmpl", "fit": "base_changed", "base_version": "0.9.3"},
		{"name": "php-fpm/pool.conf.tmpl", "override": true, "path": "/etc/monopanel/templates/php-fpm/pool.conf.tmpl", "fit": "ok", "base_version": "0.9.16"},
		{"name": "nftables/monopanel.nft.tmpl"},
	}}}})
	out, err := mp(t, "", "config", "templates")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out, "\n")
	find := func(prefix string) string {
		for _, l := range lines {
			if strings.HasPrefix(l, prefix) {
				return strings.Join(strings.Fields(l), " ")
			}
		}
		return ""
	}
	if find("TEMPLATE") != "TEMPLATE OVERRIDE FIT FILE" ||
		find("mail/main.cf.tmpl") != "mail/main.cf.tmpl yes DOES NOT FIT /etc/monopanel/templates/mail/main.cf.tmpl" ||
		find("nginx/site.conf.tmpl") != "nginx/site.conf.tmpl yes base changed (0.9.3) /etc/monopanel/templates/nginx/site.conf.tmpl" ||
		find("php-fpm/pool.conf.tmpl") != "php-fpm/pool.conf.tmpl yes ok /etc/monopanel/templates/php-fpm/pool.conf.tmpl" ||
		find("nftables/monopanel.nft.tmpl") != "nftables/monopanel.nft.tmpl - -" {
		t.Fatalf("table:\n%s", out)
	}
	if !strings.Contains(out, "\ndo not fit this version:\n  mail/main.cf.tmpl:101: field .Milter does not exist in render.Postfix — mp config templates diff mail/main.cf.tmpl\n") ||
		!strings.Contains(out, "3 of 4 overridden; to override a template: mp config templates copy <template>") {
		t.Fatalf("below the table:\n%s", out)
	}
}

// mp update apply --force-templates asks the API to skip the check; mp
// update shows the release the check refused, with what to do.
func TestUpdateApplyForceTemplates(t *testing.T) {
	f := newFakeAPI(t, map[string]fakeResp{
		"POST /system/update/apply": {status: 202, body: map[string]any{"job_id": 7}},
		"GET /jobs/7":               {body: map[string]any{"id": 7, "type": "panel.update", "status": "done"}},
	})
	if _, err := mp(t, "", "--no-wait", "update", "apply", "--version", "0.9.16", "--force-templates"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "POST", "/system/update/apply"), map[string]any{"version": "0.9.16", "force_templates": true})

	newFakeAPI(t, map[string]fakeResp{"GET /system/update": {body: map[string]any{"current": "0.9.15", "latest": "0.9.16", "available": true,
		"settings":          map[string]any{"repo": "acme/panel", "channel": "stable", "check_hours": 24},
		"templates_refused": map[string]any{"version": "0.9.16", "at": "2026-12-05T10:00:00Z", "problems": []string{"mail/main.cf.tmpl: mail/main.cf.tmpl:101: field .Milter does not exist in render.Postfix"}}}}})
	out, err := mp(t, "", "update")
	if err != nil || !strings.Contains(out, "Not installed: 0.9.16 — template overrides do not fit it (") ||
		!strings.Contains(out, "\n  mail/main.cf.tmpl: mail/main.cf.tmpl:101: field .Milter does not exist in render.Postfix\n  port them (mp config templates diff <template>) or install anyway: mp update apply --force-templates\n") {
		t.Fatalf("%v\n%s", err, out)
	}
}
