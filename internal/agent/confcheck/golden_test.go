package confcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// goldenPaths are the files the renderer's goldens stand for: what the
// templates give for a server with every option in use. "" is one that goes
// to disk another way (a unit, an account's crontab, a page of a site, the
// webmail's plugin), which these checks do not read.
var goldenPaths = map[string]string{
	"apache-account.conf":             "/etc/apache2/monopanel/accounts/alex/httpd.conf",
	"apache-backend.conf":             "/etc/apache2/monopanel/accounts/alex/backend.conf",
	"apache-site.conf":                "/etc/apache2/monopanel/accounts/alex/sites/example.com.conf",
	"crontab":                         "",
	"fail2ban-jail.local":             "/etc/fail2ban/jail.d/monopanel.local",
	"fail2ban-jail-mail.local":        "/etc/fail2ban/jail.d/monopanel.local",
	"fail2ban-ports.conf":             "/etc/fail2ban/jail.d/monopanel.conf",
	"firewall.nft":                    "/etc/nftables.d/monopanel.nft",
	"firewall-plain.nft":              "/etc/nftables.d/monopanel.nft",
	"logrotate-sites":                 "/etc/logrotate.d/monopanel-sites",
	"logrotate-sites-nginx-only":      "/etc/logrotate.d/monopanel-sites",
	"logrotate-sites-shared-apache":   "/etc/logrotate.d/monopanel-sites",
	"mail-dovecot.conf":               "/etc/dovecot/dovecot.conf",
	"mail-dovecot-local.conf":         "/etc/dovecot/dovecot.conf",
	"mail-dovecot-local-noipv6.conf":  "/etc/dovecot/dovecot.conf",
	"mail-dovecot-noipv6.conf":        "/etc/dovecot/dovecot.conf",
	"mail-dovecot24.conf":             "/etc/dovecot/dovecot.conf",
	"mail-dovecot24-local.conf":       "/etc/dovecot/dovecot.conf",
	"mail-dovecot24-noipv6.conf":      "/etc/dovecot/dovecot.conf",
	"mail-main.cf":                    "/etc/postfix/main.cf",
	"mail-main-local.cf":              "/etc/postfix/main.cf",
	"mail-main-myhostname.cf":         "/etc/postfix/main.cf",
	"mail-main-noipv6.cf":             "/etc/postfix/main.cf",
	"mail-roundcube-visitor.php":      "",
	"mysql.cnf":                       "/etc/mysql/mysql.conf.d/zz-monopanel.cnf",
	"nginx-ip-default.conf":           "/etc/nginx/monopanel/http.d/ip-203.0.113.10.conf",
	"nginx-ip-default-nocert.conf":    "/etc/nginx/monopanel/http.d/ip-2001:db8::10.conf",
	"nginx-ip-default-nosni.conf":     "/etc/nginx/monopanel/http.d/ip-203.0.113.10.conf",
	"nginx-main.conf":                 "/etc/nginx/nginx.conf",
	"nginx-real-ip.conf":              "/etc/nginx/monopanel/http.d/10-real-ip.conf",
	"nginx-site-allow.conf":           "/etc/nginx/monopanel/sites/example.com.conf",
	"nginx-site-apache.conf":          "/etc/nginx/monopanel/sites/example.com.conf",
	"nginx-site-bitrix.conf":          "/etc/nginx/monopanel/sites/example.com.conf",
	"nginx-site-fpm.conf":             "/etc/nginx/monopanel/sites/example.com.conf",
	"nginx-site-joomla.conf":          "/etc/nginx/monopanel/sites/example.com.conf",
	"nginx-site-opencart.conf":        "/etc/nginx/monopanel/sites/example.com.conf",
	"nginx-site-proxy.conf":           "/etc/nginx/monopanel/sites/example.com.conf",
	"nginx-site-proxy-refused.conf":   "/etc/nginx/monopanel/sites/example.com.conf",
	"nginx-site-suspended.conf":       "/etc/nginx/monopanel/sites/example.com.conf",
	"nginx-site-webmail-port.conf":    "/etc/nginx/monopanel/http.d/monopanel-webmail.conf",
	"nginx-site-wordpress.conf":       "/etc/nginx/monopanel/sites/example.com.conf",
	"php-fpm-account.conf":            "/etc/php/8.4/fpm/monopanel/alex/php-fpm.conf",
	"php-fpm-pool.conf":               "/etc/php/8.4/fpm/pool.d/example.com.conf",
	"php-fpm-pool-valkey.conf":        "/etc/php/8.4/fpm/pool.d/example.com.conf",
	"php-ini.conf":                    "/etc/php/8.4/fpm/conf.d/99-monopanel.ini",
	"php-ini-no-opcache.conf":         "/etc/php/5.6/fpm/conf.d/99-monopanel.ini",
	"site-index.html":                 "",
	"systemd-app.service":             "",
	"systemd-app-percent.service":     "",
	"systemd-app-plain.service":       "",
	"systemd-valkey-cache.service":    "",
	"systemd-valkey-sessions.service": "",
}

// Every golden of the renderer passes on the path its file has on a server,
// and a new one is not forgotten here.
func TestRenderedGoldensPass(t *testing.T) {
	files, err := filepath.Glob("../../render/testdata/*.golden")
	if err != nil || len(files) < 50 {
		t.Fatalf("%d goldens: %v", len(files), err)
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".golden")
		p, ok := goldenPaths[name]
		if !ok {
			t.Errorf("%s: which file of a server does it stand for?", name)
			continue
		}
		if p == "" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		// The mail goldens' uid of vmail is not the one of testdata/etc.
		content := strings.ReplaceAll(string(b), "1500", "990")
		if err := Check(p, []byte(content)); err != nil {
			t.Errorf("%s as %s: %v", name, p, err)
		}
	}
}
