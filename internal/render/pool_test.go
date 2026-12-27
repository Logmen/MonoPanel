package render

import (
	"strings"
	"testing"
)

// The panel's own pools keep PHP's messages from nginx's error log, as a
// value no code of a site changes, and log its errors as they did.
func TestPoolsKeepPHPMessages(t *testing.T) {
	r := New("")
	apache := examplePool()
	apache.ListenOwner = "alex"
	for _, c := range []struct {
		name string
		tmpl string
		data any
		log  string
	}{
		{"a site's", "php-fpm/pool.conf.tmpl", examplePool(), "/var/log/monopanel/sites/alex/example.com.php.error.log"},
		{"one in Apache mode", "php-fpm/pool.conf.tmpl", apache, "/var/log/monopanel/sites/alex/example.com.php.error.log"},
		{"phpMyAdmin's", "phpmyadmin/pool.conf.tmpl", PhpMyAdmin{Name: "monopanel-phpmyadmin", User: "monopanel-pma", StateDir: "/var/lib/monopanel-pma"}, "/var/lib/monopanel-pma/php.error.log"},
	} {
		conf, err := r.Render(c.tmpl, c.data)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(conf, "\nphp_admin_flag[fastcgi.logging]"); n != 1 || QuietPool(conf) != conf {
			t.Errorf("%s pool sends PHP's messages to nginx (%d lines about it):\n%s", c.name, n, conf)
		}
		lines := map[string]string{}
		for _, l := range strings.Split(conf, "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				lines[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		if lines["php_admin_value[error_log]"] != c.log || lines["php_admin_flag[log_errors]"] != "on" {
			t.Errorf("%s pool: PHP's own error log:\n%s", c.name, conf)
		}
	}
}

// A pool of an override gets the line, once, where php-fpm goes by it.
func TestQuietPool(t *testing.T) {
	const line = quietPoolLines
	for _, c := range []struct{ name, in, want string }{
		{"a copy of an older template", "; mine\n[a.example.com]\nuser = alex\nphp_admin_flag[log_errors] = on\n", "; mine\n[a.example.com]\n" + line + "user = alex\nphp_admin_flag[log_errors] = on\n"},
		{"switched off already", "[a]\nuser = alex\nphp_admin_flag[fastcgi.logging] = off\n", ""},
		{"off as a value", "[a]\n php_admin_value[fastcgi.logging]=\"0\" ; no\n", ""},
		{"switched on", "[a]\nphp_admin_flag[fastcgi.logging] = on\n", "[a]\n" + line + "php_admin_flag[fastcgi.logging] = on\n"},
		{"on before off", "[a]\nphp_admin_value[fastcgi.logging] = 1\nphp_admin_flag[fastcgi.logging] = off\n", "[a]\n" + line + "php_admin_value[fastcgi.logging] = 1\nphp_admin_flag[fastcgi.logging] = off\n"},
		{"a value the site may change", "[a]\nphp_flag[fastcgi.logging] = off\n", "[a]\n" + line + "php_flag[fastcgi.logging] = off\n"},
		{"in a comment", "[a]\n;php_admin_flag[fastcgi.logging] = off\n", "[a]\n" + line + ";php_admin_flag[fastcgi.logging] = off\n"},
		{"global settings and two pools", "[global]\nerror_log = syslog\n[a]\nphp_admin_flag[fastcgi.logging] = off\n[b]\nuser = b", "[global]\nerror_log = syslog\n[a]\nphp_admin_flag[fastcgi.logging] = off\n[b]\n" + line + "user = b"},
		{"an empty pool without a line end", "[a]", "[a]\n" + line},
		{"no pool at all", "; nothing\n", ""},
	} {
		want := c.want
		if want == "" {
			want = c.in
		}
		got := QuietPool(c.in)
		if got != want {
			t.Errorf("%s:\n%s\nwant\n%s", c.name, got, want)
		}
		if again := QuietPool(got); again != got {
			t.Errorf("%s, once more:\n%s", c.name, again)
		}
	}
}

// A login may be a word php.ini has for itself (on, no, none), which php-fpm
// reads as 1 or as nothing: the pool names its account in quotes.
func TestPoolNamesTheAccountInQuotes(t *testing.T) {
	for _, login := range []string{"alex", "on", "none"} {
		p := examplePool()
		p.User, p.Group, p.ListenOwner = login, login, login
		conf, err := New("").Render("php-fpm/pool.conf.tmpl", p)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{"user  = ", "group = ", "listen.owner = "} {
			if want := "\n" + line + `"` + login + `"` + "\n"; strings.Count(conf, want) != 1 {
				t.Errorf("%s: no line %q:\n%s", login, strings.TrimSpace(want), conf)
			}
		}
	}
}
