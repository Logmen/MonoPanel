package render

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"testing"
	"text/template"
)

// override writes an override file under dir.
func override(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// Every template this version ships fits the model the panel renders it
// with: the check has no word against a template that renders.
func TestEveryBuiltinFitsItsModel(t *testing.T) {
	r := New("")
	names, err := r.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		ps, err := r.Check(name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		for _, p := range ps {
			t.Errorf("%s: %s", name, p)
		}
	}
}

// Each shipped file is a template the registry knows the model of, a file
// of such a template's set, or a static file; and the registry names
// nothing that is not shipped.
func TestRegistryCoversTheTemplates(t *testing.T) {
	r := New("")
	names, err := r.List()
	if err != nil {
		t.Fatal(err)
	}
	shipped := map[string]bool{}
	for _, name := range names {
		shipped[name] = true
		_, rendered := models[name]
		inSet := len(rootsOf(name)) > 0 && !rendered
		switch {
		case rendered && isStatic(name):
			t.Errorf("%s is a template and a static file at once", name)
		case !rendered && !inSet && !isStatic(name):
			t.Errorf("%s: the registry (registry.go) neither knows the type the panel renders it with nor lists it as static", name)
		}
	}
	for name, m := range models {
		if !shipped[name] {
			t.Errorf("the registry names %s, which is not shipped", name)
		}
		set, err := expand(m.set)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		for _, f := range set {
			if !shipped[f] {
				t.Errorf("the set of %s names %s, which is not shipped", name, f)
			}
		}
	}
	for _, s := range static {
		if strings.HasSuffix(s, "/") {
			if set, err := expand([]string{s}); err != nil || len(set) == 0 {
				t.Errorf("static directory %s: %v %v", s, set, err)
			}
		} else if !shipped[s] {
			t.Errorf("static file %s is not shipped", s)
		}
	}
	if got := DataType("mail/main.cf.tmpl"); got != "render.Postfix" {
		t.Errorf("DataType: %q", got)
	}
}

// The report: an override of main.cf copied from 0.8.12 asks for .Milter,
// which 0.9.0 renamed .Milters. The check names the file, the line, the
// field and the type; the renamed field passes.
func TestCheckFindsAFieldTheModelLacks(t *testing.T) {
	dir := t.TempDir()
	r := New(dir)
	override(t, dir, "mail/main.cf.tmpl", "myhostname = {{ .Hostname }}\n{{- if .TLS }}\nsmtpd_milters = {{ .Milter }}\n{{- end }}\n")
	ps, err := r.Check("mail/main.cf.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 1 || ps[0].String() != "mail/main.cf.tmpl:3: field .Milter does not exist in render.Postfix" {
		t.Fatalf("problems: %v", ps)
	}
	override(t, dir, "mail/main.cf.tmpl", "smtpd_milters = {{ .Milters }}\n")
	if ps, err := r.Check("mail/main.cf.tmpl"); err != nil || len(ps) != 0 {
		t.Fatalf("the renamed field: %v %v", ps, err)
	}
	// A deeper chain names its path; a pointer is followed.
	override(t, dir, "mail/main.cf.tmpl", "{{ .TLSGroups.EECDH }} {{ .TLSGroups.ECDH }}\n")
	ps, _ = r.Check("mail/main.cf.tmpl")
	if len(ps) != 1 || ps[0].Msg != "field .ECDH does not exist in *render.PostfixGroups (.TLSGroups.ECDH)" {
		t.Fatalf("chain: %v", ps)
	}
}

// Dot changes inside range and with, to the element's type; a variable
// declared from a field takes its type; a method counts as a field and
// gives its result's type; a function gives its result's.
func TestCheckFollowsDot(t *testing.T) {
	dir := t.TempDir()
	r := New(dir)
	cases := []struct {
		name, body string
		want       []string
	}{
		{"mysql/monopanel.cnf.tmpl", "{{ range .Settings }}{{ .Key }}{{ range .Comment }}{{ . }}{{ end }}{{ end }}", nil},
		{"mysql/monopanel.cnf.tmpl", "{{ range .Settings }}{{ .RAMMB }}{{ end }}", []string{"mysql/monopanel.cnf.tmpl:1: field .RAMMB does not exist in render.MySQLSetting"}},
		// $ is still the root inside range.
		{"mysql/monopanel.cnf.tmpl", "{{ range .Settings }}{{ $.RAMMB }}{{ $.Key }}{{ end }}", []string{"mysql/monopanel.cnf.tmpl:1: field .Key does not exist in render.MySQLConf ($.Key)"}},
		{"mysql/monopanel.cnf.tmpl", "{{ range $i, $s := .Settings }}{{ $s.Key }}{{ $s.Nope }}{{ $i }}{{ end }}", []string{"mysql/monopanel.cnf.tmpl:1: field .Nope does not exist in render.MySQLSetting ($s.Nope)"}},
		{"mail/main.cf.tmpl", "{{ with .TLSGroups }}{{ .EECDH }}{{ .Hostname }}{{ else }}{{ .Hostname }}{{ end }}", []string{"mail/main.cf.tmpl:1: field .Hostname does not exist in *render.PostfixGroups"}},
		// The else branch of with has the dot of before.
		{"mail/main.cf.tmpl", "{{ with .TLSGroups }}\n{{ .EECDH }}\n{{ else }}\n{{ .Hostname }}\n{{ .EECDH }}\n{{ end }}", []string{"mail/main.cf.tmpl:5: field .EECDH does not exist in render.Postfix"}},
		// len gives an int, which has no fields.
		{"logrotate/sites.tmpl", "{{ (len .Accounts).X }}", []string{"logrotate/sites.tmpl:1: field .X does not exist in int"}},
		// $ inside a block is what the block was handed.
		{"logrotate/sites.tmpl", "{{ define \"b\" }}\n{{ $.Login }}\n{{ $.Nope }}\n{{ end }}{{ range .Accounts }}{{ template \"b\" . }}{{ end }}", []string{"logrotate/sites.tmpl:3: field .Nope does not exist in render.LogrotateAccount ($.Nope)"}},
		{"mail/dovecot.conf.tmpl", "{{- with .CurveList }}{{ .Foo }}{{ end }}", []string{"mail/dovecot.conf.tmpl:1: field .Foo does not exist in string"}},
		{"nginx/site.conf.tmpl", "{{ $p := .Plain }}{{ $p.Domain }}{{ $p.Domian }}", []string{"nginx/site.conf.tmpl:1: field .Domian does not exist in render.Site ($p.Domian)"}},
		{"nginx/site.conf.tmpl", "{{ .ServerNames }} {{ .UpstreamTimeout }} {{ .Plain.TLS }} {{ join .Aliases \" \" }} {{ (join .Aliases \",\").X }}", []string{"nginx/site.conf.tmpl:1: field .X does not exist in string"}},
		// Arguments of functions are checked too.
		{"nginx/site.conf.tmpl", "{{ join .Alias \" \" }}{{ if and .TLS .HTTP4 }}{{ end }}", []string{"nginx/site.conf.tmpl:1: field .Alias does not exist in render.Site", "nginx/site.conf.tmpl:1: field .HTTP4 does not exist in render.Site"}},
		// What cannot be followed is not looked into: a map, a variable
		// whose type is unknown, index's result.
		{"nginx/site.conf.tmpl", "{{ $x := index .Aliases 0 }}{{ $x.Anything }}{{ $unknown := (and .TLS .HTTP2) }}{{ $unknown.Foo }}", nil},
		// A field of a slice is a field of nothing.
		{"nginx/site.conf.tmpl", "{{ .Aliases.First }}", []string{"nginx/site.conf.tmpl:1: field .First does not exist in []string (.Aliases.First)"}},
		// A block the template calls is checked with the type handed to it.
		{"nginx/site.conf.tmpl", "{{ define \"x\" }}{{ .Domain }}{{ .Mode.Y }}{{ end }}{{ template \"x\" . }}{{ template \"x\" .Plain }}", []string{"nginx/site.conf.tmpl:1: field .Y does not exist in string (.Mode.Y)"}},
		{"nginx/site.conf.tmpl", "{{ define \"x\" }}{{ .Foo }}{{ end }}{{ template \"x\" .Aliases }}", []string{"nginx/site.conf.tmpl:1: field .Foo does not exist in []string"}},
		{"nginx/site.conf.tmpl", "{{ template \"nowhere\" . }}", []string{`nginx/site.conf.tmpl:1: template "nowhere" is not defined`}},
		// An unexported field is no field for text/template.
		{"php-fpm/pool.conf.tmpl", "{{ .Name }}\n{{ .name }}", []string{"php-fpm/pool.conf.tmpl:2: field .name does not exist in render.Pool"}},
		// A parse error is a problem with its line.
		{"php-fpm/pool.conf.tmpl", "ok\n{{ nosuchfunc .Name }}", []string{`php-fpm/pool.conf.tmpl:2: does not parse: function "nosuchfunc" not defined`}},
	}
	for _, c := range cases {
		override(t, dir, c.name, c.body)
		ps, err := r.Check(c.name)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range ps {
			got = append(got, p.String())
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %q:\n got  %q\n want %q", c.name, c.body, got, c.want)
		}
		os.Remove(filepath.Join(dir, filepath.FromSlash(c.name)))
	}
}

// A preset is rendered with the sites' server blocks: its override is
// checked through them, with the type they hand its block, and named.
func TestCheckSetFiles(t *testing.T) {
	dir := t.TempDir()
	r := New(dir)
	override(t, dir, "nginx/presets/wordpress.conf.tmpl", "{{- define \"preset-wordpress\" }}\n    root {{ .Docroot }};\n    index {{ .Index }};\n{{- end }}\n")
	ps, err := r.Check("nginx/presets/wordpress.conf.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 1 || ps[0].String() != "nginx/presets/wordpress.conf.tmpl:3: field .Index does not exist in render.Site" {
		t.Fatalf("preset: %v", ps)
	}
	// One that no longer defines the block the server block calls fails in
	// the built-in's file; the override is to blame.
	override(t, dir, "nginx/presets/wordpress.conf.tmpl", "{{- define \"preset-wp\" }}{{ end }}\n")
	list, _, err := r.Overrides()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || len(list[0].Problems) != 1 || !strings.Contains(list[0].Problems[0], `template "preset-wordpress" is not defined`) || !strings.HasPrefix(list[0].Problems[0], "nginx/site.conf.tmpl:") {
		t.Fatalf("missing block: %+v", list)
	}
	// With the server block overridden too, the call fails in its file, but
	// either may be the one to blame: both are named, as a render's error
	// names both.
	site, _ := r.Builtin("nginx/site.conf.tmpl")
	override(t, dir, "nginx/site.conf.tmpl", string(site))
	list, _, _ = r.Overrides()
	if len(list) != 2 || len(list[0].Problems) != 1 || len(list[1].Problems) != 1 || list[0].Problems[0] != list[1].Problems[0] {
		t.Fatalf("missing block, two overrides: %+v", list)
	}
	// A field the server block's override lacks is its own alone.
	override(t, dir, "nginx/presets/wordpress.conf.tmpl", "{{- define \"preset-wordpress\" }}{{ end }}\n")
	override(t, dir, "nginx/site.conf.tmpl", string(site)+"{{ .Domian }}")
	list, _, _ = r.Overrides()
	for _, o := range list {
		if want := o.Name == "nginx/site.conf.tmpl"; (len(o.Problems) > 0) != want {
			t.Fatalf("a field of one override: %+v", list)
		}
	}
	os.Remove(filepath.Join(dir, "nginx", "site.conf.tmpl"))
	// Static files have nothing to check.
	override(t, dir, "nginx/snippets/ssl.conf", "{{ .Whatever }}")
	if ps, err := r.Check("nginx/snippets/ssl.conf"); err != nil || len(ps) != 0 {
		t.Fatalf("static: %v %v", ps, err)
	}
	if _, err := r.Check("nginx/nosuch.tmpl"); err == nil {
		t.Fatal("an unknown template must be an error")
	}
}

// Two overrides of one set that depend on each other fit together: the
// check reads the set as the render does.
func TestCheckReadsTheWholeSet(t *testing.T) {
	dir := t.TempDir()
	r := New(dir)
	site, _ := r.Builtin("nginx/site.conf.tmpl")
	override(t, dir, "nginx/site.conf.tmpl", string(site)+"{{ template \"preset-custom\" . }}\n")
	override(t, dir, "nginx/presets/wordpress.conf.tmpl", "{{- define \"preset-wordpress\" }}{{ end }}{{- define \"preset-custom\" }}# {{ .Domain }}{{ end }}\n")
	list, _, err := r.Overrides()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("overrides: %+v", list)
	}
	for _, o := range list {
		if len(o.Problems) > 0 {
			t.Errorf("%s: %v", o.Name, o.Problems)
		}
	}
	if _, err := r.RenderSet("nginx/site.conf.tmpl", exampleSite("fpm"), mustSet(t, r, "nginx/site.conf.tmpl")...); err != nil {
		t.Fatalf("the set renders: %v", err)
	}
}

func mustSet(t *testing.T, r *Renderer, name string) []string {
	t.Helper()
	set, err := r.Set(name)
	if err != nil || len(set) == 0 {
		t.Fatalf("set of %s: %v %v", name, set, err)
	}
	return set
}

// A render error names the override it comes from (the report: the job's
// error did not say that the administrator's file was to blame), in a
// set the override whose file the error is in, and a parse error the file.
func TestRenderErrorNamesTheOverride(t *testing.T) {
	dir := t.TempDir()
	r := New(dir)
	p := override(t, dir, "mail/main.cf.tmpl", "smtpd_milters = {{ .Milter }}\n")
	_, err := r.Render("mail/main.cf.tmpl", Postfix{})
	if err == nil || !strings.HasPrefix(err.Error(), "render mail/main.cf.tmpl (override "+p+"): template: main.cf.tmpl:1:19: executing") || !strings.Contains(err.Error(), "can't evaluate field Milter in type render.Postfix") {
		t.Fatalf("execute: %v", err)
	}
	if got := OverrideIn(err.Error()); got != p {
		t.Fatalf("OverrideIn: %q", got)
	}
	override(t, dir, "mail/main.cf.tmpl", "{{ if }}\n")
	if _, err := r.Render("mail/main.cf.tmpl", Postfix{}); err == nil || !strings.HasPrefix(err.Error(), "parse mail/main.cf.tmpl (override "+p+"): ") {
		t.Fatalf("parse: %v", err)
	}
	// The built-in names none.
	if _, err := New("").Render("mail/main.cf.tmpl", map[string]any{}); err == nil || strings.Contains(err.Error(), "override") || OverrideIn(err.Error()) != "" {
		t.Fatalf("built-in: %v", err)
	}

	// In a set: the preset's override, not the server block, when the error
	// is in the preset's file.
	wp := override(t, dir, "nginx/presets/wordpress.conf.tmpl", "{{- define \"preset-wordpress\" }}{{ .Index }}{{ end }}\n")
	s := exampleSite("fpm")
	s.Preset = "wordpress"
	set := mustSet(t, r, "nginx/site.conf.tmpl")
	_, err = r.RenderSet("nginx/site.conf.tmpl", s, set...)
	if err == nil || !strings.HasPrefix(err.Error(), "render nginx/site.conf.tmpl (override "+wp+"): template: wordpress.conf.tmpl:") {
		t.Fatalf("set: %v", err)
	}
	// A preset that no longer defines its block: the error is in the
	// built-in server block, the override is still named.
	override(t, dir, "nginx/presets/wordpress.conf.tmpl", "{{- define \"preset-wp\" }}{{ end }}\n")
	_, err = r.RenderSet("nginx/site.conf.tmpl", s, set...)
	if err == nil || !strings.HasPrefix(err.Error(), "render nginx/site.conf.tmpl (override "+wp+"): template: site.conf.tmpl:") {
		t.Fatalf("set, block gone: %v", err)
	}
	// Two overrides and a block that is not defined: the call fails in one's
	// file, but the other may be the one that no longer defines it.
	site, _ := r.Builtin("nginx/site.conf.tmpl")
	sp := override(t, dir, "nginx/site.conf.tmpl", string(site))
	_, err = r.RenderSet("nginx/site.conf.tmpl", s, set...)
	if err == nil || !strings.Contains(err.Error(), "(overrides "+sp+", "+wp+")") || OverrideIn(err.Error()) != sp {
		t.Fatalf("two overrides: %v", err)
	}
	// Both overridden, the error in the preset's file: the preset alone.
	override(t, dir, "nginx/presets/wordpress.conf.tmpl", "{{- define \"preset-wordpress\" }}{{ .Index }}{{ end }}\n")
	_, err = r.RenderSet("nginx/site.conf.tmpl", s, set...)
	if err == nil || !strings.HasPrefix(err.Error(), "render nginx/site.conf.tmpl (override "+wp+"): ") {
		t.Fatalf("two overrides, the error in one: %v", err)
	}
	// A parse error in an extra file names that file.
	override(t, dir, "nginx/presets/wordpress.conf.tmpl", "{{ end }}")
	if _, err := r.RenderSet("nginx/site.conf.tmpl", s, set...); err == nil || !strings.HasPrefix(err.Error(), "parse nginx/presets/wordpress.conf.tmpl (override "+wp+"): ") {
		t.Fatalf("parse in a set: %v", err)
	}
}

// The base line: copy writes it, the render leaves it out of the file (a
// PHP file must start with <?php, the welcome page is recognised byte for
// byte), and Overrides tells a base that is this version's built-in from
// one that changed and from none.
func TestBaseLine(t *testing.T) {
	dir := t.TempDir()
	r := New(dir)
	for _, name := range []string{"phpmyadmin/signon.php.tmpl", "site/index.html.tmpl", "mail/main.cf.tmpl"} {
		cp, err := r.CopyOf(name, "0.9.16")
		if err != nil {
			t.Fatal(err)
		}
		b := ParseBase(cp)
		sum, _ := r.BuiltinSum(name)
		if b == nil || b.Name != name || b.Version != "0.9.16" || b.SHA256 != sum {
			t.Fatalf("%s: base %+v", name, b)
		}
		if !strings.HasPrefix(string(cp), "{{/* monopanel-base: "+name+" 0.9.16 sha256:"+sum+" */ -}}\n") {
			t.Fatalf("%s: line %q", name, strings.SplitN(string(cp), "\n", 2)[0])
		}
		builtin, _ := r.Builtin(name)
		if string(StripBase(cp)) != string(builtin) {
			t.Fatalf("%s: StripBase", name)
		}
	}
	// Rendered with and without the line, the file is the same.
	cp, _ := r.CopyOf("site/index.html.tmpl", "0.9.16")
	override(t, dir, "site/index.html.tmpl", string(cp))
	got, err := r.Render("site/index.html.tmpl", Welcome{Domain: "example.com"})
	want, _ := New("").Render("site/index.html.tmpl", Welcome{Domain: "example.com"})
	if err != nil || got != want {
		t.Fatalf("rendered with the base line:\n%q\n%q %v", got, want, err)
	}
	cp, _ = r.CopyOf("phpmyadmin/signon.php.tmpl", "0.9.16")
	override(t, dir, "phpmyadmin/signon.php.tmpl", string(cp))
	if got, err := r.Render("phpmyadmin/signon.php.tmpl", PhpMyAdmin{}); err != nil || !strings.HasPrefix(got, "<?php\n") {
		t.Fatalf("php: %q %v", got[:min(len(got), 20)], err)
	}

	// A base that is not this version's built-in; none at all.
	old := Base{Name: "mail/main.cf.tmpl", Version: "0.8.12", SHA256: strings.Repeat("ab", 32)}.Line()
	override(t, dir, "mail/main.cf.tmpl", old+"myhostname = {{ .Hostname }}\n")
	override(t, dir, "mail/master.cf.tmpl", "# mine\n")
	list, unused, err := r.Overrides()
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Override{}
	for _, o := range list {
		by[o.Name] = o
	}
	if o := by["mail/main.cf.tmpl"]; o.Base == nil || o.Base.Version != "0.8.12" || !o.BaseChanged || len(o.Problems) != 0 || o.Path != filepath.Join(dir, "mail", "main.cf.tmpl") {
		t.Fatalf("changed base: %+v", o)
	}
	if o := by["mail/master.cf.tmpl"]; o.Base != nil || o.BaseChanged {
		t.Fatalf("no base: %+v", o)
	}
	if o := by["site/index.html.tmpl"]; o.Base == nil || o.BaseChanged {
		t.Fatalf("this version's base: %+v", o)
	}
	if len(unused) != 0 {
		t.Fatalf("unused: %v", unused)
	}
	// A file that matches no template is never read: it is listed apart.
	override(t, dir, "mail/main.cf.tmpl.orig", "x")
	override(t, dir, "nosuch/x.tmpl", "x")
	if _, unused, _ = r.Overrides(); !reflect.DeepEqual(unused, []string{"mail/main.cf.tmpl.orig", "nosuch/x.tmpl"}) {
		t.Fatalf("unused: %v", unused)
	}
	if ParseBase([]byte("# mail/main.cf.tmpl\n")) != nil || ParseBase([]byte("{{/* monopanel-base: x 1 sha256:short */}}")) != nil {
		t.Fatal("not a base line")
	}
}

// An override the panel cannot read is not used, and said so.
func TestOverridesUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	dir := t.TempDir()
	p := override(t, dir, "mail/main.cf.tmpl", "{{ .Milter }}")
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	r := New(dir)
	list, _, err := r.Overrides()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Unreadable == "" || len(list[0].Problems) != 0 {
		t.Fatalf("unreadable: %+v", list)
	}
	if _, ov, _ := r.Source("mail/main.cf.tmpl"); ov {
		t.Fatal("an unreadable override is not used")
	}
	// No directory at all: no overrides, no error.
	if list, unused, err := New(filepath.Join(dir, "none")).Overrides(); err != nil || len(list)+len(unused) != 0 {
		t.Fatalf("no directory: %v %v %v", list, unused, err)
	}
	// A directory the panel cannot read is no "no overrides" (copy made one
	// root's alone when templates_dir was not there).
	locked := t.TempDir()
	override(t, locked, "mail/main.cf.tmpl", "x")
	if err := os.Chmod(locked, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) }) //nolint:errcheck // cleanup
	if _, _, err := New(locked).Overrides(); err == nil || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("a directory that cannot be read: %v", err)
	}
	// So is a directory in it: its files cannot be told from none.
	sub := t.TempDir()
	override(t, sub, "mail/main.cf.tmpl", "x")
	if err := os.Chmod(filepath.Join(sub, "mail"), 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(filepath.Join(sub, "mail"), 0o755) }) //nolint:errcheck // cleanup
	if _, _, err := New(sub).Overrides(); err == nil || !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), filepath.Join(sub, "mail")) {
		t.Fatalf("a directory in it that cannot be read: %v", err)
	}
	// templates_dir that is a file.
	if _, _, err := New(override(t, t.TempDir(), "file", "x")).Overrides(); err == nil {
		t.Fatal("templates_dir that is no directory")
	}
	if _, err := New(dir).Builtin("../embed.go"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("outside the templates: %v", err)
	}
}

func TestUnified(t *testing.T) {
	a := "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n14\n15\n"
	b := strings.Replace(strings.Replace(a, "2\n", "two\n", 1), "14\n", "14\nfourteen and a half\n", 1)
	got := Unified(a, b, "built-in", "override")
	want := "--- built-in\n+++ override\n@@ -1,5 +1,5 @@\n 1\n-2\n+two\n 3\n 4\n 5\n@@ -12,4 +12,5 @@\n 12\n 13\n 14\n+fourteen and a half\n 15\n"
	if got != want {
		t.Fatalf("diff:\n%s\nwant:\n%s", got, want)
	}
	if Unified(a, a, "x", "y") != "" {
		t.Fatal("same text, no diff")
	}
	// Changes closer than two contexts make one hunk; a missing last line
	// break shows.
	got = Unified("a\nb\nc\n", "a\nB\nc", "x", "y")
	if got != "--- x\n+++ y\n@@ -1,3 +1,3 @@\n a\n-b\n-c\n+B\n+c\n\\ No newline at end of file\n" {
		t.Fatalf("no newline:\n%s", got)
	}
	// Five equal lines between two changes: one hunk (two contexts would
	// overlap); seven: two.
	b = strings.Replace(strings.Replace(a, "3\n", "three\n", 1), "9\n", "nine\n", 1)
	if got := Unified(a, b, "x", "y"); strings.Count(got, "@@ -") != 1 || !strings.Contains(got, "@@ -1,12 +1,12 @@\n") {
		t.Fatalf("one hunk:\n%s", got)
	}
	b = strings.Replace(strings.Replace(a, "3\n", "three\n", 1), "11\n", "eleven\n", 1)
	if got := Unified(a, b, "x", "y"); strings.Count(got, "@@ -") != 2 {
		t.Fatalf("two hunks:\n%s", got)
	}
	if got := Unified("", "x\n", "a", "b"); got != "--- a\n+++ b\n@@ -0,0 +1 @@\n+x\n" {
		t.Fatalf("from nothing:\n%s", got)
	}
}

// step follows what text/template follows and nothing it would refuse;
// what it cannot know (a map's keys, an interface's dynamic type) it does
// not look into.
func TestStep(t *testing.T) {
	type inner struct{ Port int }
	type data struct {
		Name   string
		hidden string
		Any    any
		Map    map[string]inner
		ByID   map[int]inner
		Inner  *inner
	}
	_ = data{}.hidden
	dt := reflect.TypeFor[data]()
	cases := []struct {
		t    reflect.Type
		name string
		want reflect.Type
		ok   bool
	}{
		{dt, "Name", reflect.TypeFor[string](), true},
		{dt, "hidden", nil, false},
		{dt, "Nope", nil, false},
		{dt, "Any", reflect.TypeFor[any](), true},
		{reflect.TypeFor[any](), "Whatever", nil, true},
		{reflect.TypeFor[map[string]inner](), "key", reflect.TypeFor[inner](), true},
		{reflect.TypeFor[map[int]inner](), "key", nil, true},
		{reflect.TypeFor[*inner](), "Port", reflect.TypeFor[int](), true},
		{reflect.TypeFor[**inner](), "Port", reflect.TypeFor[int](), true},
		{reflect.TypeFor[[]inner](), "Port", nil, false},
		// A method of the value, and one of its address.
		{reflect.TypeFor[Site](), "Plain", reflect.TypeFor[Site](), true},
		{reflect.TypeFor[*Site](), "RateZone", reflect.TypeFor[string](), true},
		{reflect.TypeFor[ptrMethods](), "Label", reflect.TypeFor[string](), true},
		{reflect.TypeFor[error](), "Error", reflect.TypeFor[string](), true},
	}
	for _, c := range cases {
		got, ok := step(c.t, c.name)
		if got != c.want || ok != c.ok {
			t.Errorf("step(%s, %s) = %v, %v; want %v, %v", c.t, c.name, got, ok, c.want, c.ok)
		}
	}
}

// ptrMethods has a method on its pointer only, which text/template calls on
// an addressable value.
type ptrMethods struct{}

func (*ptrMethods) Label() string { return "" }

// OverrideIn finds the override a render error names, also among several.
func TestOverrideIn(t *testing.T) {
	for msg, want := range map[string]string{
		"job 4: render mail/main.cf.tmpl (override /etc/monopanel/templates/mail/main.cf.tmpl): template: main.cf.tmpl:1:19: …": "/etc/monopanel/templates/mail/main.cf.tmpl",
		"render nginx/site.conf.tmpl (overrides /t/nginx/site.conf.tmpl, /t/nginx/presets/x.conf): template: …":                 "/t/nginx/site.conf.tmpl",
		"parse mail/main.cf.tmpl (override /t/mail/main.cf.tmpl): template: main.cf.tmpl:3: unexpected":                         "/t/mail/main.cf.tmpl",
		"render mail/main.cf.tmpl: template: main.cf.tmpl:1:19: executing":                                                      "",
		"apply: exit status 1 (overridden by nothing)":                                                                          "",
	} {
		if got := OverrideIn(msg); got != want {
			t.Errorf("%q: %q, want %q", msg, got, want)
		}
	}
}

// checkSrc checks a template's source against data's type, outside the
// registry: for the rules a model of the panel has no example of.
func checkSrc(t *testing.T, data any, src string) []string {
	t.Helper()
	r := New("")
	tm, err := template.New("t").Funcs(r.funcs).Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range newChecker(tm, r.funcs).run(reflect.TypeOf(data)) {
		got = append(got, p.String())
	}
	return got
}

// A variable assigned inside if, range or with is the same variable after
// the block, which may or may not have run: the check follows it as
// text/template does and never fails a template that renders — the
// reviewer's "find the account" pattern went DOES NOT FIT, and the update
// would have been refused for it. Each passing case renders too.
func TestCheckFollowsVariables(t *testing.T) {
	dir := t.TempDir()
	r := New(dir)
	data := []SiteLogrotate{{}, {Accounts: []LogrotateAccount{{Login: "bob", LogDir: "/b"}}}, {Accounts: []LogrotateAccount{{Login: "bob"}, {Login: "alex", LogDir: "/a"}}}}
	cases := []struct {
		body string
		want []string
	}{
		// Found in a loop, used after it.
		{`{{ $alex := "" }}{{ range .Accounts }}{{ if eq .Login "alex" }}{{ $alex = . }}{{ end }}{{ end }}{{ with $alex }}{{ .LogDir }}{{ end }}`, nil},
		// The previous element: the body's first lines see what its last
		// line gave on the iteration before.
		{`{{ $prev := "" }}{{ range .Accounts }}{{ if $prev }}{{ $prev.Login }}{{ end }}{{ $prev = . }}{{ end }}`, nil},
		// Settled through another variable, one iteration later.
		{`{{ $a := "" }}{{ $b := "" }}{{ range .Accounts }}{{ if $b }}{{ $b.Login }}{{ end }}{{ $b = $a }}{{ $a = . }}{{ end }}`, nil},
		// A variable the condition declares is seen by the else branch too.
		{"{{ $x := .NginxPID }}{{ with $x := .Accounts }}{{ else }}{{ range $x }}\n{{ .Nope }}{{ end }}{{ end }}", []string{"logrotate/sites.tmpl:2: field .Nope does not exist in render.LogrotateAccount"}},
		// The else branch of range sees its variables hold what was ranged
		// over.
		{"{{ $x := .NginxPID }}{{ range $x := .Accounts }}{{ else }}{{ range $x }}\n{{ .Nope }}{{ end }}{{ end }}", []string{"logrotate/sites.tmpl:2: field .Nope does not exist in render.LogrotateAccount"}},
		// Assigned by range, it holds an element after it.
		{`{{ $e := .Accounts }}{{ range $e = .Accounts }}{{ end }}{{ with .Accounts }}{{ $e.Login }}{{ end }}`, nil},
		// A block called from a loop that assigns is still checked.
		{"{{ define \"b\" }}\n{{ .Nope }}{{ end }}{{ $p := \"\" }}{{ range .Accounts }}{{ template \"b\" . }}{{ $p = . }}{{ end }}", []string{"logrotate/sites.tmpl:2: field .Nope does not exist in render.LogrotateAccount"}},
		// Assigned the type it has, it is still followed.
		{"{{ $a := .NginxPID }}{{ range .Accounts }}{{ $a = .Login }}{{ end }}{{ $a.X }}", []string{"logrotate/sites.tmpl:1: field .X does not exist in string ($a.X)"}},
		// A declaration inside a block is a variable of its own: the outer
		// one keeps its type.
		{"{{ $x := .Accounts }}{{ range .Accounts }}{{ $x := .Login }}{{ $x }}{{ end }}{{ range $x }}{{ .LogDir }}\n{{ .Nope }}{{ end }}", []string{"logrotate/sites.tmpl:2: field .Nope does not exist in render.LogrotateAccount"}},
		// So is the range variable of every iteration: assigned in the body,
		// it is the element again on the next.
		{"{{ range $a := .Accounts }}{{ $a.Login }}{{ $a = $.NginxPID }}{{ end }}{{ range $a := .Accounts }}\n{{ $a.Nope }}{{ end }}", []string{"logrotate/sites.tmpl:2: field .Nope does not exist in render.LogrotateAccount ($a.Nope)"}},
	}
	for _, c := range cases {
		override(t, dir, "logrotate/sites.tmpl", c.body)
		ps, err := r.Check("logrotate/sites.tmpl")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range ps {
			got = append(got, p.String())
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q:\n got  %q\n want %q", c.body, got, c.want)
		}
		if c.want != nil {
			continue
		}
		for _, d := range data {
			if _, err := r.Render("logrotate/sites.tmpl", d); err != nil {
				t.Errorf("%q does not render: %v", c.body, err)
			}
		}
	}
	// The variable the condition declares, in the else branch: not the
	// string of the same name outside.
	override(t, dir, "mail/main.cf.tmpl", "{{ $x := .Hostname }}{{ if $x := .TLSGroups }}{{ else }}{{ with $x }}{{ .EECDH }}{{ end }}{{ end }}")
	if ps, err := r.Check("mail/main.cf.tmpl"); err != nil || len(ps) != 0 {
		t.Fatalf("shadowed in the condition: %v %v", ps, err)
	}
	if _, err := r.Render("mail/main.cf.tmpl", Postfix{}); err != nil {
		t.Fatalf("it renders: %v", err)
	}
	// Assigned in a branch that may not have run, it may hold either type:
	// not followed (the conditions go together, which the check cannot see).
	override(t, dir, "mail/main.cf.tmpl", "{{ $g := .TLSGroups }}{{ if not .TLSGroups }}{{ $g = .Hostname }}{{ end }}{{ if .TLSGroups }}{{ $g.EECDH }}{{ end }}")
	if ps, err := r.Check("mail/main.cf.tmpl"); err != nil || len(ps) != 0 {
		t.Fatalf("assigned in a branch: %v %v", ps, err)
	}
	for _, d := range []Postfix{{}, {TLSGroups: &PostfixGroups{}}} {
		if _, err := r.Render("mail/main.cf.tmpl", d); err != nil {
			t.Fatalf("it renders: %v", err)
		}
	}
}

// range over a map gives the key and the element; a block that calls
// itself is walked once per type it is handed.
func TestCheckMapsAndRecursion(t *testing.T) {
	type data struct {
		ByName map[string]LogrotateAccount
		Self   *data
		Name   string
	}
	got := checkSrc(t, data{}, "{{ range $k, $v := .ByName }}{{ $v.Login }}{{ $k.X }}{{ end }}\n{{ range .ByName }}{{ .LogDir }}{{ .Nope }}{{ end }}")
	want := []string{"t:1: field .X does not exist in string ($k.X)", "t:2: field .Nope does not exist in render.LogrotateAccount"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("map:\n got  %q\n want %q", got, want)
	}
	// Without the guard the walk would never end: a small stack makes that
	// a quick crash rather than a gigabyte of one.
	defer debug.SetMaxStack(debug.SetMaxStack(64 << 20))
	got = checkSrc(t, data{}, "{{ define \"r\" }}{{ .Name }}{{ with .Self }}{{ template \"r\" . }}{{ end }}{{ template \"r\" . }}{{ .Nope }}{{ end }}{{ template \"r\" . }}")
	if want := []string{"t:1: field .Nope does not exist in *render.data", "t:1: field .Nope does not exist in render.data"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("recursion:\n got  %q\n want %q", got, want)
	}
}

// A static file is written as it is: its copy starts with a comment of its
// own format, never a template comment, which would reach nginx or
// fail2ban word for word (nginx -t: unknown directive "{{/*"); the copy is
// the built-in otherwise, and fits with this version's base. One that
// starts with a template's base line does not fit.
func TestCopyOfAStaticFile(t *testing.T) {
	dir := t.TempDir()
	r := New(dir)
	for _, name := range []string{"nginx/snippets/ssl.conf", "fail2ban/filter-monopanel.conf", "systemd/monopanel-php-fpm@.service"} {
		cp, err := r.CopyOf(name, "0.9.16")
		if err != nil {
			t.Fatal(err)
		}
		sum, _ := r.BuiltinSum(name)
		if line := strings.SplitN(string(cp), "\n", 2)[0]; line != "# monopanel-base: "+name+" 0.9.16 sha256:"+sum {
			t.Fatalf("%s: line %q", name, line)
		}
		builtin, _ := r.Builtin(name)
		if string(StripBase(cp)) != string(builtin) || strings.Contains(string(cp), "{{") {
			t.Fatalf("%s: the copy is not the built-in", name)
		}
		if b := ParseBase(cp); b == nil || b.Name != name || b.Version != "0.9.16" || b.SHA256 != sum {
			t.Fatalf("%s: base %+v", name, b)
		}
		override(t, dir, name, string(cp))
	}
	snippets, err := r.Snippets("nginx/snippets")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(snippets["ssl.conf"], "# monopanel-base: nginx/snippets/ssl.conf ") {
		t.Fatalf("the snippet as the panel writes it: %q", snippets["ssl.conf"][:60])
	}
	list, _, err := r.Overrides()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Fatalf("overrides: %+v", list)
	}
	for _, o := range list {
		if len(o.Problems) > 0 || o.Base == nil || o.BaseChanged {
			t.Errorf("%s: %+v", o.Name, o)
		}
	}
	// A template's base line in a static file.
	builtin, _ := r.Builtin("nginx/snippets/ssl.conf")
	sum, _ := r.BuiltinSum("nginx/snippets/ssl.conf")
	override(t, dir, "nginx/snippets/ssl.conf", Base{Name: "nginx/snippets/ssl.conf", Version: "0.9.16", SHA256: sum}.Line()+string(builtin))
	ps, err := r.Check("nginx/snippets/ssl.conf")
	if err != nil || len(ps) != 1 || !strings.HasPrefix(ps[0].String(), "nginx/snippets/ssl.conf:1: starts with a template comment") {
		t.Fatalf("check: %v %v", ps, err)
	}
	list, _, _ = r.Overrides()
	for _, o := range list {
		if o.Name == "nginx/snippets/ssl.conf" && (len(o.Problems) != 1 || !strings.Contains(o.Problems[0], "mp config templates copy nginx/snippets/ssl.conf --force")) {
			t.Fatalf("overrides: %+v", o)
		}
	}
	// A template gets the template's line, whatever it is.
	if cp, _ := r.CopyOf("mail/main.cf.tmpl", "0.9.16"); !strings.HasPrefix(string(cp), "{{/* monopanel-base: ") {
		t.Fatalf("template: %q", strings.SplitN(string(cp), "\n", 2)[0])
	}
}

// Every static file is in a format where a line that starts with # is a
// comment, which its base line is: a new kind of static file has to be
// looked at before it joins.
func TestStaticFilesTakeAHashComment(t *testing.T) {
	r := New("")
	names, err := r.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if !isStatic(name) {
			continue
		}
		switch {
		case strings.HasPrefix(name, "nginx/") && strings.HasSuffix(name, ".conf"): // nginx
		case strings.HasPrefix(name, "fail2ban/filter-") && strings.HasSuffix(name, ".conf"): // configparser
		case strings.HasPrefix(name, "systemd/") && strings.HasSuffix(name, ".service"): // a unit
		default:
			t.Errorf("%s: is # a comment in it? (staticComment, registry.go)", name)
		}
	}
}

// The fingerprint of the overrides changes with what they hold and which
// there are, and is empty without any.
func TestOverridesSum(t *testing.T) {
	dir := t.TempDir()
	r := New(dir)
	if r.OverridesSum() != "" || New("").OverridesSum() != "" {
		t.Fatal("no overrides, no fingerprint")
	}
	override(t, dir, "nosuch/x.tmpl", "x")
	if r.OverridesSum() != "" {
		t.Fatal("a file no template has the name of is no override")
	}
	override(t, dir, "mail/main.cf.tmpl", "a")
	one := r.OverridesSum()
	override(t, dir, "mail/main.cf.tmpl", "b")
	two := r.OverridesSum()
	override(t, dir, "mail/master.cf.tmpl", "b")
	three := r.OverridesSum()
	if one == "" || one == two || two == three {
		t.Fatalf("fingerprints: %q %q %q", one, two, three)
	}
	os.Remove(filepath.Join(dir, "mail", "master.cf.tmpl"))
	if r.OverridesSum() != two {
		t.Fatal("the same overrides, the same fingerprint")
	}
}
