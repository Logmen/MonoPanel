package render

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestCheckBackend(t *testing.T) {
	for _, b := range []string{
		"http://127.0.0.1:3000", "http://localhost:80", "http://10.1.2.3:8080", "http://192.168.1.10:65535", "http://172.16.0.9:9000",
		"http://unix:/run/app.sock:", "http://unix:/var/www/alex/data/run/App_1.0+dev-x@2.sock:", "http://unix:/run/user/1001/podman//app:",
	} {
		if err := CheckBackend(b); err != nil {
			t.Errorf("%s: %v", b, err)
		}
	}
	for _, b := range []string{
		"", "http://8.8.8.8:80", "https://127.0.0.1:3000", "http://127.0.0.1", "http://127.0.0.1:3000/", "http://127.0.0.1:3000\n",
		"http://unix:run/app.sock:", "http://unix:/run/app.sock", "http://unix:/run/app.sock:/", "http://unix:/run/app.sock:/x:",
		"http://unix:/run/../etc/app.sock:", "http://unix:/run/app.sock;x:", "http://unix:/run/{x}:", "http://unix:/run/$x:", "http://unix:/run/#x:",
		"http://unix:/run/\"x\":", "http://unix:/run/a b:", "http://unix:/run/a\\b:", "http://unix:/run/app.sock:\n",
	} {
		if err := CheckBackend(b); err == nil {
			t.Errorf("%q passes", b)
		}
	}
}

// A backend in neither form never reaches the text, whichever template
// renders it: the built-in one passes nothing on, an override writes a
// proxy_pass without a target, which nginx -t refuses.
func TestRenderLeavesOutARefusedBackend(t *testing.T) {
	s := exampleSite("proxy")
	s.Backend = "http://unix:/run/app.sock;marker:"
	for _, data := range []any{s, &s} {
		out, err := New("").Render("nginx/site.conf.tmpl", data)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "marker") || strings.Contains(out, "proxy_pass") || !strings.Contains(out, "location / { return 503; }") {
			t.Errorf("%T:\n%s", data, out)
		}
	}
	if s.Backend == "" {
		t.Error("the caller's site was changed")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "nginx"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nginx", "site.conf.tmpl"), []byte("location / { proxy_pass {{ .Backend }}; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := New(dir).Render("nginx/site.conf.tmpl", s); err != nil || out != "location / { proxy_pass ; }\n" {
		t.Errorf("an override: %q %v", out, err)
	}
}

// The rules that keep PHP from running below a folder match a path whose
// names hold a line break: nginx gives a location the decoded path.
func TestUploadRulesMatchEveryName(t *testing.T) {
	r := New("")
	presets := []string{"nginx/presets/wordpress.conf.tmpl", "nginx/presets/joomla.conf.tmpl", "nginx/presets/bitrix.conf.tmpl", "nginx/presets/opencart.conf.tmpl", SiteUpstreamTemplate}
	rule := regexp.MustCompile(`(?m)^\s*location ~(\*?) (\S*/\.\*\\\.\(\?:php\S*) \{`)
	for preset, dir := range map[string]string{"": "/upload/exchange", "wordpress": "/wp-content/uploads", "joomla": "/images", "opencart": "/image", "bitrix": "/upload"} {
		s := exampleSite("fpm")
		s.Preset = preset
		if preset != "" {
			s.NoPHPPaths = nil
		}
		out, err := r.RenderSet("nginx/site.conf.tmpl", s, presets...)
		if err != nil {
			t.Fatal(err)
		}
		found := rule.FindAllStringSubmatch(out, -1)
		if len(found) != 1 {
			t.Fatalf("%q: %d upload rules in\n%s", preset, len(found), out)
		}
		expr := found[0][2]
		if found[0][1] == "*" {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{dir + "/x.php", dir + "/a/b.phtml", dir + "/a\nb.php", dir + "/a\n/b.phar"} {
			if !re.MatchString(p) {
				t.Errorf("%q: %s does not match %q", preset, expr, p)
			}
		}
		if re.MatchString(dir+"/x.jpg") || re.MatchString("/index.php") {
			t.Errorf("%q: %s matches what it must not", preset, expr)
		}
	}
}
