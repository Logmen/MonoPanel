package render

import (
	"strings"
	"testing"
)

// sharedSite is a site with two folders another account writes to.
func sharedSite(mode, preset string) Site {
	s := exampleSite(mode)
	s.Preset, s.NoPHPPaths = preset, []string{"upload/v1.0", "docs"}
	return s
}

func sharedPaths(s Site) []string {
	var out []string
	for _, p := range s.NoPHPPaths {
		out = append(out, s.Docroot+"/"+p)
	}
	return out
}

func renderSite(t *testing.T, s Site) string {
	t.Helper()
	r := New("")
	extra, err := r.Set("nginx/site.conf.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	conf, err := r.RenderSet("nginx/site.conf.tmpl", s, extra...)
	if err != nil {
		t.Fatal(err)
	}
	return conf
}

// location is the text of a location of the block's last server.
func location(t *testing.T, conf, head string) string {
	t.Helper()
	i := strings.LastIndex(conf, "    location "+head+" {")
	if i < 0 {
		t.Fatalf("no location %s in:\n%s", head, conf)
	}
	st := statements(conf, i, len(conf))
	return conf[st[0].start:st[0].end]
}

const sharedJump = `if ($uri ~ "^/(?:upload/v1\.0|docs)(?:/|$)") { return `

// nginx serves the shared folders by itself and follows no symlink in them,
// whatever serves the rest of the site.
func TestSharedFolders(t *testing.T) {
	for _, c := range []struct{ mode, preset, missing string }{
		{"fpm", "", "/index.php?$args"}, {"fpm", "wordpress", "/index.php?$args"}, {"fpm", "joomla", "/index.php?$args"},
		{"fpm", "bitrix", "@bitrix"}, {"fpm", "opencart", "@opencart"}, {"apache", "", "=404"},
	} {
		s := sharedSite(c.mode, c.preset)
		plain := renderSite(t, s)
		conf := SharedFolders(plain, s.Home, sharedPaths(s))
		for _, r := range []string{`location ~ (?s)^/upload/v1\.0/.*\.(?:php|phtml|phar)(?:/|$) { return 403; }`, `location ~ (?s)^/docs/.*\.(?:php|phtml|phar)(?:/|$) { return 403; }`} {
			if n := strings.Count(conf, r); n != 1 {
				t.Errorf("%s %s: %d rules %s", c.mode, c.preset, n, r)
			}
		}
		if got := location(t, conf, "/"); !strings.Contains(got, sharedJump+"470; }") {
			t.Errorf("%s %s: location / serves the folders:\n%s", c.mode, c.preset, got)
		}
		if got := location(t, conf, "@monopanel_shared"); !strings.Contains(got, "disable_symlinks on from=/var/www/alex;\n        try_files $uri ${uri}index.html ${uri}index.htm $uri/ "+c.missing+";\n    }") {
			t.Errorf("%s %s:\n%s", c.mode, c.preset, got)
		}
		static := location(t, conf, "@monopanel_shared_static")
		for _, w := range []string{"disable_symlinks on from=/var/www/alex;\n        try_files $uri =404;", "include monopanel/snippets/static-cache.conf;", "add_header Strict-Transport-Security", "add_header X-Content-Type-Options nosniff always;"} {
			if !strings.Contains(static, w) {
				t.Errorf("%s %s: %q is not in\n%s", c.mode, c.preset, w, static)
			}
		}
		if n := strings.Count(conf, "return 47"); n != 2 {
			t.Errorf("%s %s: %d locations hand the folders over, want / and the static files':\n%s", c.mode, c.preset, n, conf)
		}
		if again := SharedFolders(conf, s.Home, sharedPaths(s)); again != conf {
			t.Errorf("%s %s: a block that has the lines changed:\n%s", c.mode, c.preset, again)
		}
		for _, left := range [][]string{nil, s.NoPHPPaths[1:]} {
			now := s
			now.NoPHPPaths = left
			want := SharedFolders(renderSite(t, now), s.Home, sharedPaths(now))
			if got := SharedFolders(conf, s.Home, sharedPaths(now)); got != want {
				t.Errorf("%s %s: with %q left the block is not the template's:\n%s", c.mode, c.preset, left, got)
			}
		}
	}
}

// A folder a .htaccess of the site closes stays closed when nginx serves it:
// all of it but the static files, which nginx serves of every folder.
func TestSharedFoldersBehindAHtaccess(t *testing.T) {
	const shut = `if ($uri ~ "^/(?:docs)(?:/|$)") { return 403; }`
	for _, static := range []bool{false, true} {
		s := sharedSite("apache", "")
		s.StaticByNginx = static
		plain, docs := renderSite(t, s), s.Docroot+"/docs"
		open := SharedFolders(plain, s.Home, sharedPaths(s))
		conf := SharedFolders(plain, s.Home, sharedPaths(s), docs)
		if got := location(t, conf, "@monopanel_shared"); strings.Count(got, shut) != 1 || strings.Index(got, shut) > strings.Index(got, "try_files") {
			t.Errorf("static %v: the folder is not closed:\n%s", static, got)
		}
		if n := strings.Count(conf, "return 403; }"); n != strings.Count(open, "return 403; }")+1 {
			t.Errorf("static %v: %d answers 403:\n%s", static, n, conf)
		}
		if static && strings.Contains(location(t, conf, "@monopanel_shared_static"), "403") {
			t.Errorf("the static files closed:\n%s", conf)
		}
		if again := SharedFolders(conf, s.Home, sharedPaths(s), docs); again != conf {
			t.Errorf("static %v: a block that has the lines changed:\n%s", static, again)
		}
		if again := SharedFolders(conf, s.Home, sharedPaths(s)); again != open {
			t.Errorf("static %v: the folder does not open again:\n%s", static, again)
		}
		if got := SharedFolders(plain, s.Home, sharedPaths(s), "/var/www/alex/data/www/other.example.com/docs"); got != open {
			t.Errorf("static %v: another site's folder closed something:\n%s", static, got)
		}
	}
}

// A location of the template for a part of the site that holds a shared
// folder, or lies in one, serves the folder's files no other way.
func TestSharedFoldersBelowAnotherPrefix(t *testing.T) {
	s := sharedSite("fpm", "joomla")
	s.NoPHPPaths = append(s.NoPHPPaths, "api/in")
	conf := SharedFolders(renderSite(t, s), s.Home, sharedPaths(s))
	if got := location(t, conf, "/api/"); !strings.Contains(got, `if ($uri ~ "^/(?:upload/v1\.0|docs|api/in)(?:/|$)") { return 471; }`) {
		t.Errorf("location /api/ serves the folder in it:\n%s", got)
	}
	if got := location(t, conf, "@monopanel_shared_dir"); !strings.Contains(got, "disable_symlinks on from=/var/www/alex;\n        try_files $uri ${uri}index.html ${uri}index.htm $uri/ /api/index.php?$args;\n") {
		t.Errorf("the folder below /api/:\n%s", got)
	}
	if again := SharedFolders(conf, s.Home, sharedPaths(s)); again != conf {
		t.Errorf("a block that has the lines changed:\n%s", again)
	}
	for dir, want := range map[string]bool{"/": true, "/docs": true, "/docs/": true, "/docs/a/": true, "/doc": true, "/docsx/": false, "/other/": false, "": false} {
		if got := overlap(dir, []string{"docs"}); got != want {
			t.Errorf("a location for %q and the folder docs: %v", dir, got)
		}
	}
}

// A block without shared folders, a proxy's and the page of a suspended site
// are what the template makes them.
func TestSharedFoldersLeaveTheRestAlone(t *testing.T) {
	s := sharedSite("fpm", "")
	s.NoPHPPaths = nil
	if conf := renderSite(t, s); SharedFolders(conf, s.Home, nil) != conf || SharedFolders(conf, s.Home, []string{"/var/www/alex/data/www/other.example.com/docs"}) != conf {
		t.Error("a site without shared folders changed")
	}
	p := sharedSite("proxy", "")
	p.Backend = "http://127.0.0.1:3000"
	if conf := renderSite(t, p); SharedFolders(conf, p.Home, sharedPaths(p)) != conf {
		t.Errorf("an application's site changed:\n%s", SharedFolders(conf, p.Home, sharedPaths(p)))
	}
	stub, err := New("").Render("nginx/site-suspended.conf.tmpl", s)
	if err != nil {
		t.Fatal(err)
	}
	if SharedFolders(stub, s.Home, sharedPaths(sharedSite("fpm", ""))) != stub || !PHPDenied(stub, s.Docroot+"/docs") {
		t.Error("the page of a suspended site changed, or counts as one that runs PHP")
	}
}

// A block made by an override's copy of an older template, or by an older
// version, gets the rules it lacks: before what runs PHP, after the site's
// own directives, in both servers.
func TestSharedFoldersOfAnOlderBlock(t *testing.T) {
	s := sharedSite("fpm", "")
	s.RedirectHTTPS = false
	full := renderSite(t, s)
	paths := sharedPaths(s)
	s.NoPHPPaths = nil
	old := renderSite(t, s)
	if PHPDenied(old, paths[0]) || PHPDenied(old, paths[1]) {
		t.Fatal("a block without the rules counts as one that has them")
	}
	conf := SharedFolders(old, s.Home, paths)
	for _, srv := range statements(conf, 0, len(conf)) {
		if srv.words != "server" {
			continue
		}
		body := conf[srv.start:srv.end]
		for _, p := range []string{`(?s)^/upload/v1\.0/`, "(?s)^/docs/"} {
			own, rule, php := strings.Index(body, "include monopanel/sites/"), strings.Index(body, p), strings.Index(body, `location ~ ^/[^/]+\.php`)
			if own < 0 || rule < own || php < rule {
				t.Errorf("%s: the site's directives at %d, the rule at %d, PHP at %d:\n%s", p, own, rule, php, body)
			}
		}
	}
	if !PHPDenied(conf, paths[0]) || !PHPDenied(conf, paths[1]) || !PHPDenied(full, paths[0]) || strings.Count(conf, "return 47") != 4 {
		t.Errorf("the rules are not in the block:\n%s", conf)
	}
	// In one of the two servers alone they are not enough.
	if half := strings.Replace(full, `location ~ (?s)^/docs/`, `location ~ (?s)^/dox/`, 1); half == full || PHPDenied(half, paths[1]) {
		t.Error("a rule missing in one server counts")
	}
	// A folder from before a change of the docroot, and one outside of it.
	if deep := SharedFolders(old, s.Home, []string{s.Docroot + "/public/docs", s.Home + "/data/www/example.com.d/x"}); !PHPDenied(deep, s.Docroot+"/public/docs") || strings.Contains(deep, "com.d/x") {
		t.Errorf("a folder deeper down:\n%s", deep)
	}
}

// An override's own words stay: what closes a part of the site, the ways a
// location looks, comments with braces in them.
func TestSharedFoldersInAnOverride(t *testing.T) {
	const block = `server {
    listen 203.0.113.10:80; # { not a block
    root "/var/www/alex/data/www/example.com";
    include monopanel/sites/example.com.d/*.conf;
    location ^~ /docs/private/ { deny all; }
    location ~* \.(?:sql|log)$ { deny all; return 404; }
    location ~* \.(jpg|css)$ { try_files $uri =404; expires 7d; }
    location ~* "\.(mp4|{2}webm)$" {
        # its own
        try_files $uri /none.png;
        add_header X-Own "a;b}" always;
    }
    location / { auth_basic "x"; auth_basic_user_file /etc/nginx/monopanel/x; try_files $uri $uri/ /app.php?${args}; }
    location ~ \.php$ { try_files $uri =404; fastcgi_pass unix:/run/monopanel/php/example.com.sock; }
}
`
	conf := SharedFolders(block, "/var/www/alex/", []string{"/var/www/alex/data/www/example.com/docs"})
	for _, w := range []string{
		"    location ~ (?s)^/docs/.*\\.(?:php|phtml|phar)(?:/|$) { return 403; }\n    location ^~ /docs/private/ { deny all; }\n    location ~* \\.(?:sql|log)$ { deny all; return 404; }\n",
		`    location ~* \.(jpg|css)$ { if ($uri ~ "^/(?:docs)(?:/|$)") { return 471; } try_files $uri =404; expires 7d; }`,
		"    location ~* \"\\.(mp4|{2}webm)$\" {\n        if ($uri ~ \"^/(?:docs)(?:/|$)\") { return 472; }\n        # its own\n",
		"    location @monopanel_shared_static {\n        disable_symlinks on from=/var/www/alex;\n        try_files $uri =404;\n        expires 7d;\n    }\n",
		"    location @monopanel_shared_static2 {\n        disable_symlinks on from=/var/www/alex;\n        try_files $uri =404;\n        add_header X-Own \"a;b}\" always;\n    }\n",
		"        try_files $uri ${uri}index.html ${uri}index.htm $uri/ /app.php?${args};\n        auth_basic \"x\";\n        auth_basic_user_file /etc/nginx/monopanel/x;\n    }\n}\n",
	} {
		if !strings.Contains(conf, w) {
			t.Errorf("not in the block:\n%s\n---\n%s", w, conf)
		}
	}
	if SharedFolders(conf, "/var/www/alex", []string{"/var/www/alex/data/www/example.com/docs"}) != conf {
		t.Error("the block changed once more")
	}
	// Text nginx would not read is left to nginx to refuse.
	if broken := "server {\n    root /var/www/alex;\n    location / {\n"; SharedFolders(broken, "/var/www/alex", []string{"/var/www/alex/docs"}) != broken {
		t.Error("a block without its end changed")
	}
}

// Apache serves nothing of a shared folder, also where an override's copy of
// an older template let it.
func TestSharedVhost(t *testing.T) {
	s := sharedSite("apache", "")
	conf, err := New("").Render("apache/site.conf.tmpl", s)
	if err != nil {
		t.Fatal(err)
	}
	const section = "    <Directory /var/www/alex/data/www/example.com/docs>\n        AllowOverride None\n        Require all denied\n    </Directory>\n"
	if !strings.Contains(conf, section) || s.SharedVhost(conf) != conf {
		t.Errorf("the template's virtual host:\n%s", s.SharedVhost(conf))
	}
	old := strings.ReplaceAll(conf, "        Require all denied\n", "        Options +SymLinksIfOwnerMatch\n")
	got := s.SharedVhost(old)
	if i := strings.Index(got, section); i < strings.LastIndex(got, "SymLinksIfOwnerMatch") || !strings.HasSuffix(got, "</Directory>\n</VirtualHost>\n") || s.SharedVhost(got) != got {
		t.Errorf("an older one:\n%s", got)
	}
}
