package api

import (
	"net/http"
	"strings"
	"testing"

	"monopanel/internal/store"
)

const (
	formRefused = "a backend is http://<address>:<port>"
	homeRefused = "is outside the account's home /var/www/alex"
)

// A backend is checked wherever a site is created, in every mode: its form
// for everyone, a socket's place for the account itself.
func TestSiteCreationChecksTheBackend(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	refused := func(who, mode, backend, why string) {
		t.Helper()
		body := map[string]any{"domain": "no.example.com", "mode": mode, "backend": backend}
		if who == "admin" {
			body["user"] = "alex"
		}
		if got := f.detail(http.MethodPost, "/sites", body, http.StatusUnprocessableEntity); !strings.Contains(got, why) {
			t.Errorf("%s, %s mode, %q: %q", who, mode, backend, got)
		}
		if _, err := f.db.GetSiteByDomain(f.ctx, "no.example.com"); err == nil {
			t.Fatalf("%s, %s mode: %q was stored", who, mode, backend)
		}
	}
	bad := []string{"http://unix:/var/www/alex/data/app.sock;x:", "http://unix:/var/www/alex/{x}:", "http://unix:/var/www/alex/data/app.sock:/x:", "http://unix:/var/www/alex/../maria/app.sock:", "http://unix:/var/www/alex/data/app.sock", "http://8.8.8.8:80", "gopher"}
	for _, mode := range []string{"proxy", "fpm"} {
		for _, b := range bad {
			refused("admin", mode, b, formRefused)
		}
	}
	f.createSite(map[string]any{"domain": "a1.example.com", "user": "alex", "mode": "proxy", "backend": "http://unix:/run/app@1.sock:", "ssl": "none"})
	f.createSite(map[string]any{"domain": "a2.example.com", "user": "alex", "php_version": "8.4", "backend": "http://unix:/run/app.sock:", "ssl": "none"})

	f.loginAs("alex", "alex-password")
	for _, mode := range []string{"proxy", "fpm"} {
		for _, b := range bad {
			refused("alex", mode, b, formRefused)
		}
		for _, b := range []string{"http://unix:/run/app.sock:", "http://unix:/var/www/maria/data/app.sock:", "http://unix:/var/www/alexandra/app.sock:", "http://unix:/var/www/alex:"} {
			refused("alex", mode, b, homeRefused)
		}
	}
	for d, b := range map[string]string{"b1.example.com": "http://unix:/var/www/alex/data/run/app_1+x.sock:", "b2.example.com": "http://127.0.0.1:3000"} {
		f.createSite(map[string]any{"domain": d, "mode": "proxy", "backend": b, "ssl": "none"})
		if conf, _ := f.agent.File("/etc/nginx/monopanel/sites/" + d + ".conf"); !strings.Contains(conf, "        proxy_pass "+b+";\n") {
			t.Errorf("%s: the backend is not in its server block:\n%s", d, conf)
		}
	}
}

// A change of a site is checked the same way, and the stored backend once
// more when the site becomes a proxy: a row an older panel stored with
// another mode is rendered from then on. A backend an administrator set
// outside the home does not stand in the way of the account's other changes.
func TestSiteChangeChecksTheBackend(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	f.createSite(map[string]any{"domain": "s.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.createSite(map[string]any{"domain": "p.example.com", "user": "alex", "mode": "proxy", "backend": "http://unix:/run/app.sock:", "ssl": "none"})
	keep := func(domain, backend string) {
		t.Helper()
		site := mustSite(t, f, domain)
		was := site.Clone()
		site.Backend = backend
		if err := f.db.UpdateSiteChangesIfOwnerStays(f.ctx, was, site); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(domain string, body map[string]any, why string) {
		t.Helper()
		was := mustSite(t, f, domain)
		if got := f.detail(http.MethodPatch, "/sites/"+domain, body, http.StatusUnprocessableEntity); !strings.Contains(got, why) {
			t.Errorf("%s %v: %q", domain, body, got)
		}
		if now := mustSite(t, f, domain); now.Backend != was.Backend || now.Mode != was.Mode {
			t.Fatalf("%s %v was stored: %s %q", domain, body, now.Mode, now.Backend)
		}
	}
	const bad = "http://unix:/var/www/alex/data/app.sock;x:"

	// An administrator: the form, the stored one included.
	refused("s.example.com", map[string]any{"backend": bad}, formRefused)
	keep("s.example.com", bad)
	refused("s.example.com", map[string]any{"mode": "proxy"}, formRefused)
	f.updateSite("s.example.com", map[string]any{"rate_limit": 5}) // not a proxy: nothing renders it

	f.loginAs("alex", "alex-password")
	refused("s.example.com", map[string]any{"mode": "proxy"}, formRefused)
	refused("s.example.com", map[string]any{"backend": "http://unix:/run/app.sock:"}, homeRefused)
	refused("s.example.com", map[string]any{"mode": "proxy", "backend": "http://unix:/run/app.sock:"}, homeRefused)
	keep("s.example.com", "http://unix:/run/app.sock:")
	refused("s.example.com", map[string]any{"mode": "proxy"}, homeRefused)
	f.updateSite("s.example.com", map[string]any{"mode": "proxy", "backend": "http://unix:/var/www/alex/data/app.sock:"})
	if conf, _ := f.agent.File("/etc/nginx/monopanel/sites/s.example.com.conf"); !strings.Contains(conf, "proxy_pass http://unix:/var/www/alex/data/app.sock:;") {
		t.Errorf("the backend is not in the server block:\n%s", conf)
	}

	// The administrator's own choice stays, sent again too, and another
	// outside the home is the administrator's to make.
	f.updateSite("p.example.com", map[string]any{"client_max_body": "32m"})
	f.updateSite("p.example.com", map[string]any{"backend": "http://unix:/run/app.sock:"})
	refused("p.example.com", map[string]any{"backend": "http://unix:/run/other.sock:"}, homeRefused)
	if got := mustSite(t, f, "p.example.com"); got.Backend != "http://unix:/run/app.sock:" || got.Status != store.SiteActive {
		t.Errorf("p.example.com: %q %s", got.Backend, got.Status)
	}
	// Left for PHP, the site is a new proxy to the account afterwards.
	f.updateSite("p.example.com", map[string]any{"mode": "fpm"})
	refused("p.example.com", map[string]any{"mode": "proxy"}, homeRefused)
	f.login()
	f.updateSite("p.example.com", map[string]any{"mode": "proxy"})

	// A proxy whose stored backend is in neither form takes no other
	// change until it has one.
	keep("p.example.com", bad)
	refused("p.example.com", map[string]any{"client_max_body": "16m"}, formRefused)
	f.updateSite("p.example.com", map[string]any{"backend": "http://127.0.0.1:3000"})
}

// A migration holds a backend to its form in every mode, and brings a
// socket outside the home as an administrator would set it.
func TestMigrationChecksTheBackend(t *testing.T) {
	f := newSiteFixture(t)
	for _, mode := range []string{store.ModeProxy, store.ModeFPM} {
		site := func(backend string) *store.Site {
			s := &store.Site{Domain: "m.example.com", Mode: mode, Backend: backend, SSL: "none"}
			if mode == store.ModeFPM {
				s.PHPVersion = "8.4"
			}
			return s
		}
		if _, err := f.s.vetSite(site("http://unix:/run/app.sock;x:")); err == nil || !strings.Contains(err.Error(), "the proxy mode needs a local backend") {
			t.Errorf("%s: %v", mode, err)
		}
		if _, err := f.s.vetSite(site("http://unix:/run/app.sock:")); err != nil {
			t.Errorf("%s: %v", mode, err)
		}
	}
}

// The doctor names the proxy sites whose socket is outside their account's
// home, which work on, and those whose backend nginx is not given.
func TestDoctorNamesTheBackends(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "home.example.com", "user": "alex", "mode": "proxy", "backend": "http://unix:/var/www/alex/data/app.sock:", "ssl": "none"})
	f.createSite(map[string]any{"domain": "tcp.example.com", "user": "alex", "mode": "proxy", "backend": "http://127.0.0.1:3000", "ssl": "none"})
	if got := f.checks("site backends"); len(got) != 0 {
		t.Fatalf("nothing to name: %+v", got)
	}
	f.createSite(map[string]any{"domain": "out.example.com", "user": "alex", "mode": "proxy", "backend": "http://unix:/run/app.sock:", "ssl": "none"})
	if err := f.db.CreateSite(f.ctx, &store.Site{UserID: mustUser(t, f, "alex").ID, Domain: "bad.example.com", Mode: store.ModeProxy, Backend: "http://unix:/run/x;y:", SSL: "none", Status: store.SiteActive}); err != nil {
		t.Fatal(err)
	}
	got := f.doctorCheck("site backends")
	for _, want := range []string{"warn: ", "answers 503: bad.example.com (", "out.example.com of alex → /run/app.sock", "it keeps working"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	if strings.Contains(got, "home.example.com") || strings.Contains(got, "tcp.example.com") {
		t.Errorf("names a site it need not: %q", got)
	}
}
