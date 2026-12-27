package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"monopanel/internal/config"
)

// The agent tells the API about the panel's trees and the installed software,
// not about the rest of the disk: one path outside them refuses the call.
func TestStatAnswersForThePanelsTreesAlone(t *testing.T) {
	cfg := config.Default()
	for _, p := range []string{
		"/var/www/alex/data/bin/php", "/var/log/monopanel/sites/alex/example.com-access.log", "/run/monopanel/php/pma.sock",
		"/var/mail/monopanel/example.com", "/etc/nginx/monopanel/backends/alex.conf", "/etc/apache2/conf-enabled/monopanel.conf",
		"/etc/php/8.4/fpm/pool.d", "/etc/opt/remi/php84/php-fpm.d", "/etc/mysql/conf.d/zz-monopanel.cnf", "/etc/aliases", "/etc/aliases.lmdb",
		"/etc/postfix/monopanel/mailboxes", "/etc/opendkim/KeyTable", "/etc/apt/keyrings/ondrej-php.asc", "/usr/sbin/sendmail",
		"/etc/alternatives/mta", "/opt/remi/php84/root/usr/bin/php", "/opt/ioncube/ioncube_loader_lin_8.4.so", "/usr/lib/php/20240924/redis.so",
	} {
		if err := CheckStat(cfg, p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	for p, status := range map[string]int{
		"/etc/shadow": 403, "/etc/aliases.d/x": 403, "/etc/monopanel/secret.key": 403, "/etc/nginx/nginx.conf": 403, "/root/.bash_history": 403,
		"/proc/1/exe": 403, "/proc/self/root/usr/bin": 403, "/var/lib/mysql/shop": 403, "/var/www": 403, "/var/wwwroot/x": 403, "/": 403,
		"/var/www/../../root/.ssh": 403, "/usr/../etc/shadow": 403, "usr/bin/php": 400, "": 400,
	} {
		if err := CheckStat(cfg, "/usr/bin/php8.4", p); agentStatus(err) != status {
			t.Errorf("%q: %v, want %d", p, err, status)
		}
		if StatAllowed(cfg, p) {
			t.Errorf("%q is allowed", p)
		}
	}
	_, cl := serveAgent(t, cfg)
	if _, err := cl.Stat(t.Context(), "/usr/bin", "/proc/1/cwd"); agentStatus(err) != 403 {
		t.Errorf("/proc/1/cwd: %v", err)
	}
	if st, err := cl.Stat(t.Context(), "/usr/bin", "/usr/bin/no-such-program"); err != nil || !st.Entries[0].Exists || !st.Entries[0].IsDir || st.Entries[1].Exists {
		t.Errorf("/usr/bin: %+v %v", st, err)
	}
}

// Below the web root the agent goes through no symlink: what is behind one it
// does not know, and says so of that path alone — a call asks about every
// account at once.
func TestStatGoesThroughNoLinkOfAnAccount(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.WWWRoot, cfg.LogDir = filepath.Join(dir, "www"), filepath.Join(dir, "log")
	for _, d := range []string{"www/alex/data/bin", "www/maria", "www/nina", "log/sites/alex", "root/data/bin"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"www/alex/data/bin/php": "/usr/bin/php8.4",          // looked at itself
		"www/maria/data":        "../../root/data",          // the account's, in the way
		"log/x":                 filepath.Join(dir, "root"), // the API may write there
	} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"root/data/bin/php", "www/nina/data"} { // nina's data is a file
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	_, cl := serveAgent(t, cfg)
	php := func(login string) string { return filepath.Join(cfg.WWWRoot, login, "data", "bin", "php") }
	st, err := cl.Stat(t.Context(), php("maria"), php("alex"), php("nina"), php("gone"), filepath.Join(cfg.WWWRoot, "maria", "data"), filepath.Join(cfg.LogDir, "x", "data"), filepath.Join(cfg.LogDir, "sites", "alex"))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct {
		exists  bool
		link    string
		blocked bool
	}{{blocked: true}, {exists: true, link: "/usr/bin/php8.4"}, {blocked: true}, {}, {exists: true, link: "../../root/data"}, {blocked: true}, {exists: true}} {
		e := st.Entries[i]
		if e.Exists != want.exists || e.Link != want.link || (e.Blocked != "") != want.blocked {
			t.Errorf("%s: %+v", e.Path, e)
		}
		if e.Blocked != "" && (e.Size != 0 || e.UID != 0 || e.Mode != "" || !strings.Contains(e.Blocked, "refusing "+dir)) {
			t.Errorf("%s: %+v", e.Path, e)
		}
	}
	if e := st.Entries[1]; e.UID != os.Getuid() || !strings.HasPrefix(e.Mode, "Lrwx") || e.ModTime == "" {
		t.Errorf("the link: %+v", e)
	}
	if e := st.Entries[6]; !e.IsDir || e.Mode != "drwxr-xr-x" {
		t.Errorf("a directory: %+v", e)
	}
}
