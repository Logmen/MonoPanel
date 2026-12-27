package render

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func exampleSite(mode string) Site {
	return Site{
		Domain: "example.com", Aliases: []string{"www.example.com"}, Mode: mode, IP: "203.0.113.10", IPv6: "2001:db8::10",
		TLS: true, HTTP2: true, HTTP3: true, RedirectHTTPS: true, HSTS: true, RedirectWWW: "to_root", SecurityHeaders: true, RateLimit: 10, NoPHPPaths: []string{"upload/exchange"},
		CertPath: "/var/lib/monopanel/certs/example.com/fullchain.pem", KeyPath: "/var/lib/monopanel/certs/example.com/privkey.pem",
		Home: "/var/www/alex", Docroot: "/var/www/alex/data/www/example.com", LogDir: "/var/log/monopanel/sites/alex",
		IncludeDir: "monopanel/sites/example.com.d", ClientMaxBodySize: "64m", StaticByNginx: true,
		ApacheBackend: "127.100.3.233:81", ApacheBackendConf: "monopanel/apache/alex.conf", FPMSocket: "/run/monopanel/php/example.com.sock", ProxyTimeout: 150, RequestTimeout: 150,
	}
}

// exampleAccount is the Apache of alex (uid 1001) as apache.go hands it over.
func exampleAccount() ApacheAccount {
	return ApacheAccount{Login: "alex", Listen: "127.100.3.233:81", RunDir: "/run/monopanel-apache/alex", Home: "/var/www/alex",
		ErrorLog: "/var/log/monopanel/sites/alex/apache.error.log", SitesDir: "/etc/apache2/monopanel/accounts/alex/sites", Backend: "/etc/apache2/monopanel/accounts/alex/backend.conf"}
}

func examplePool() Pool {
	return Pool{
		Name: "example.com", User: "alex", Group: "alex", Socket: "/run/monopanel/php/example.com.sock", ListenOwner: "root", ListenGroup: "monopanel-web",
		PM: "ondemand", MaxChildren: 8, TerminateTimeout: 150, Home: "/var/www/alex", DataDir: "/var/www/alex/data",
		TmpDir: "/var/www/alex/data/tmp", LogDir: "/var/log/monopanel/sites/alex", BinDir: "/var/www/alex/data/bin",
		SendmailFrom: "noreply@example.com", DisableFunctions: DefaultDisableFunctions, OpenBasedir: true,
		Values: []KV{{"memory_limit", "256M"}, {"upload_max_filesize", "64M"}, {"post_max_size", "64M"}, {"max_execution_time", "120"}, {"date.timezone", "Europe/Moscow"}, {"display_errors", "Off"}},
	}
}

// examplePostfix is main.cf as renderMail hands it over on a Debian host
// with a certificate, a blocklist and DKIM on.
func examplePostfix() Postfix {
	return Postfix{
		Hostname: "mail.example.com", MapsDir: "/etc/postfix/monopanel", MailBase: "/var/mail/monopanel",
		MessageSizeBytes: 50 * 1024 * 1024, VmailUID: 1500, VmailGID: 1500,
		TLS: true, CertPath: "/var/lib/monopanel/certs/mail.example.com/fullchain.pem", KeyPath: "/var/lib/monopanel/certs/mail.example.com/privkey.pem",
		RBL: []string{"zen.spamhaus.org"}, Milters: "{ unix:/var/spool/postfix/private/monopanel-mailpolicy, default_action=tempfail }, local:/run/opendkim/opendkim.sock",
		CompatLevel: "3.6", MapType: "hash", CacheType: "btree", CA: "smtp_tls_CApath = /etc/ssl/certs", TLSProtocols: ">=TLSv1.2",
		TLSGroups:   &PostfixGroups{EECDH: "X25519MLKEM768 X25519 prime256v1 secp384r1", FFDHE: "ffdhe2048 ffdhe3072"},
		QuotaStatus: "private/quota-status",
	}
}

// exampleDovecot is dovecot.conf as renderMail hands it over, POP3 on.
func exampleDovecot() Dovecot {
	return Dovecot{
		Hostname: "mail.example.com", MailBase: "/var/mail/monopanel", UsersFile: "/etc/dovecot/monopanel/users", VmailUser: "vmail",
		VmailUID: 1500, VmailGID: 1500, TLS: true,
		CertPath: "/var/lib/monopanel/certs/mail.example.com/fullchain.pem", KeyPath: "/var/lib/monopanel/certs/mail.example.com/privkey.pem",
		POP3: true, Postmaster: "postmaster@mail.example.com", CurveList: "X25519MLKEM768:X25519:prime256v1:secp384r1",
	}
}

func exampleWebmail() Webmail {
	return Webmail{
		IP: "127.0.0.1", Port: 2096, ServerName: "example.com",
		CertPath: "/var/lib/monopanel/certs/example.com/fullchain.pem", KeyPath: "/var/lib/monopanel/certs/example.com/privkey.pem",
		Home: "/var/www/alex", Docroot: "/var/www/alex/data/www/example.com", LogDir: "/var/log/monopanel/sites/alex",
		Socket: "/run/monopanel/php/example.com.sock", ClientMaxBodySize: "64m", Cookies: testCookies,
	}
}

func TestGolden(t *testing.T) {
	r := New("")
	cases := []struct {
		golden string
		tmpl   string
		data   any
		must   []string
	}{
		{"nginx-main.conf", "nginx/nginx.conf.tmpl", NginxMain{User: "nginx"}, []string{"user  nginx;", "include /etc/nginx/monopanel/sites/*.conf;"}},
		{"nginx-ip-default.conf", "nginx/ip-default.conf.tmpl", IPDefault{IP: "203.0.113.10", TLS: true, HTTP3: true, CertPath: "/c.pem", KeyPath: "/k.pem", PanelHost: "panel.example.com", PanelPort: 8443}, []string{"quic reuseport", "default_server"}},
		{"nginx-ip-default-nocert.conf", "nginx/ip-default.conf.tmpl", IPDefault{IP: "[2001:db8::10]", TLS: true, PanelHost: "panel.example.com", PanelPort: 8443}, []string{"listen [2001:db8::10]:443 ssl default_server;", "ssl_reject_handshake on;", "listen [2001:db8::10]:80 default_server;"}},
		{"nginx-ip-default-nosni.conf", "nginx/ip-default.conf.tmpl", IPDefault{IP: "203.0.113.10", TLS: true, CertPath: "/c.pem", KeyPath: "/k.pem", NoSNISite: "kz.example.com"}, []string{"listen 203.0.113.10:443 ssl default_server;", "ssl_certificate     /c.pem;", "return 301 https://kz.example.com$request_uri;", `server_name "~[a-z]";`, "ssl_reject_handshake on;"}},
		{"nginx-site-fpm.conf", "nginx/site.conf.tmpl", exampleSite("fpm"), []string{"fastcgi_read_timeout 150s;\n        fastcgi_send_timeout 150s;\n        fastcgi_pass unix:/run/monopanel/php/example.com.sock;", "location ~ ^/[^/]+\\.php(?:/|$) {", "location ~ (?s)^/upload/exchange/.*\\.(?:php|phtml|phar)(?:/|$) { return 403; }", "disable_symlinks if_not_owner from=/var/www/alex;", "fastcgi_pass unix:/run/monopanel/php/example.com.sock;", "return 301 https://$host$request_uri;", "listen 203.0.113.10:443 quic;", "listen [2001:db8::10]:443 ssl;", "listen [2001:db8::10]:443 quic;", "if ($host = www.example.com)", "add_header Strict-Transport-Security \"max-age=31536000\" always;", "add_header X-Frame-Options SAMEORIGIN always;", "map $uri $mpz_example_com_a379a6f6eeafb9a5_key", "limit_req_zone $mpz_example_com_a379a6f6eeafb9a5_key zone=mpz_example_com_a379a6f6eeafb9a5:2m rate=10r/s;", "limit_req zone=mpz_example_com_a379a6f6eeafb9a5 burst=20 nodelay;", "limit_req_status 429;", "access_log /var/log/monopanel/sites/alex/example.com.access.log main;", "error_log  /var/log/monopanel/sites/alex/example.com.error.log;"}},
		{"nginx-site-proxy.conf", "nginx/site.conf.tmpl", func() Site { s := exampleSite("proxy"); s.Backend = "http://127.0.0.1:3000"; return s }(), []string{"proxy_pass http://127.0.0.1:3000;", "proxy-app.conf"}},
		// A backend in neither form, as an older panel may have stored one.
		{"nginx-site-proxy-refused.conf", "nginx/site.conf.tmpl", func() Site {
			s := exampleSite("proxy")
			s.Backend = "http://unix:/run/app.sock;x:"
			return s
		}(), []string{"location / { return 503; }"}},
		{"nginx-site-apache.conf", "nginx/site.conf.tmpl", exampleSite("apache"), []string{"proxy_pass http://127.100.3.233:81;", "try_files $uri @apache;",
			// The account's secret in both locations that proxy to its Apache,
			// at the level of the proxy headers, which wait as long as the
			// pool lets a request run.
			"    location / {\n        proxy_http_version 1.1;\n", "        proxy_read_timeout 150s;\n        proxy_send_timeout 150s;\n        proxy_redirect off;\n        include monopanel/apache/alex.conf;\n        proxy_pass http://127.100.3.233:81;\n    }\n",
			"    location @apache {\n        proxy_http_version 1.1;\n"}},
		{"apache-site.conf", "apache/site.conf.tmpl", func() Site {
			s := exampleSite("apache")
			s.IncludeDir = "/etc/apache2/monopanel/accounts/alex/sites/example.com.d"
			return s
		}(), []string{"<VirtualHost 127.100.3.233:81>", "ServerAlias www.example.com", "proxy:unix:/run/monopanel/php/example.com.sock|fcgi://localhost", "ProxyTimeout 150", "ErrorLog  /var/log/monopanel/sites/alex/example.com.apache.error.log", "CustomLog /var/log/monopanel/sites/alex/example.com.apache.access.log combined",
			"        AllowOverride All\n", "IncludeOptional /etc/apache2/monopanel/accounts/alex/sites/example.com.d/*.conf",
			// The shared folder: no .htaccess of the guest's read, no PHP from it.
			"    <Directory /var/www/alex/data/www/example.com/upload/exchange>\n        AllowOverride None\n        Require all denied\n    </Directory>\n",
			// Inherits the rewrite rule that refuses what nginx did not send.
			"\n    RewriteEngine On\n    DocumentRoot /var/www/alex/data/www/example.com\n"}},
		{"apache-account.conf", "apache/account.conf.tmpl", exampleAccount(), []string{"ServerRoot /etc/apache2\n", "PidFile /run/monopanel-apache/alex/httpd.pid\n", "DefaultRuntimeDir /run/monopanel-apache/alex\n",
			"Mutex file:/run/monopanel-apache/alex default\n", "User alex\nGroup alex\n", "Listen 127.100.3.233:81\n", "LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so\n",
			"LoadModule proxy_fcgi_module /usr/lib/apache2/modules/mod_proxy_fcgi.so\n", "ThreadsPerChild 16\n", "MaxRequestWorkers 64\n", "ErrorLog /var/log/monopanel/sites/alex/apache.error.log\n",
			"TypesConfig /etc/mime.types\n", "RemoteIPInternalProxy 127.0.0.1\n", "<Directory /var/www/alex>\n", "    AllowOverride All\n", "IncludeOptional /etc/apache2/monopanel/accounts/alex/sites/*.conf\n",
			// The check of nginx's secret at the top level, and the directories
			// with mod_rewrite off, which the virtual hosts switch on.
			"\nInclude /etc/apache2/monopanel/accounts/alex/backend.conf\n", "<Directory />\n    Options FollowSymLinks\n    AllowOverride None\n    RewriteEngine Off\n"}},
		{"mysql.cnf", "mysql/monopanel.cnf.tmpl", MySQLConf{RAMMB: 4096, NativePassword: true, Settings: []MySQLSetting{{Key: "bind-address", Value: "127.0.0.1"}, {Key: "innodb_buffer_pool_size", Value: "1024M"}, {Key: "innodb_strict_mode", Value: "OFF", Comment: []string{"Strict mode refuses oversized rows."}}, {Key: "disable_log_bin", Flag: true}, {Key: "sql_mode", Value: "''", Comment: []string{"set in the panel; the panel's value: NO_ENGINE_SUBSTITUTION"}}}}, []string{"innodb_buffer_pool_size = 1024M", "# Strict mode refuses oversized rows.\ninnodb_strict_mode = OFF", "\ndisable_log_bin\n", "sql_mode = ''", "mysql_native_password = ON"}},
		{"firewall.nft", "nftables/monopanel.nft.tmpl", Firewall{Policy: "drop", Except: []string{"ip saddr 198.51.100.4 tcp dport 8443 accept"}, Deny: []string{"ip saddr 203.0.113.7 drop", "tcp dport 8443 drop", "ip6 saddr 2001:db8:5::/48 drop"}, Cut: []string{"ip saddr 203.0.113.7 drop", "ip6 saddr 2001:db8:5::/48 drop"}, Denied4: []string{"203.0.113.7"}, Denied6: []string{"2001:db8:5::/48"}, Allow: []string{"tcp dport { 22, 80, 443, 8443 } accept"}}, []string{"policy drop;",
			// The denies that name an address hold for its open connections,
			// after the allows for an address and before every open
			// connection is let through.
			"    chain denied {\n        ip saddr 198.51.100.4 tcp dport 8443 accept\n        ip saddr 203.0.113.7 drop\n        ip6 saddr 2001:db8:5::/48 drop\n    }\n",
			"ct direction original ip saddr { 203.0.113.7 } jump denied\n        ct state established,related ct direction original ip6 saddr { 2001:db8:5::/48 } jump denied\n        ct state established,related accept\n",
			"meta l4proto ipv6-icmp accept", "ip6 daddr fe80::/10 udp dport 546 accept", "tcp dport { 22, 80, 443, 8443 } accept", "ip saddr 203.0.113.7 drop", "ip saddr 198.51.100.4 tcp dport 8443 accept"}},
		{"firewall-plain.nft", "nftables/monopanel.nft.tmpl", Firewall{Policy: "drop", Deny: []string{"tcp dport 8443 drop"}, Allow: []string{"tcp dport { 22, 80, 443, 8443 } accept"}}, []string{"    chain denied {\n    }\n", "@banned6 drop\n        ct state established,related accept\n"}},
		{"fail2ban-jail-mail.local", "fail2ban/jail.local.tmpl", Fail2ban{BanTime: "1h", FindTime: "10m", MaxRetry: 5, PanelPort: "8443", Mail: true, PostfixUID: 111, OwnAddresses: []string{"192.0.2.10", "2001:db8::10"}, IgnoreIPs: []string{"198.51.100.7"}}, []string{"[monopanel-dovecot]\nenabled = true\nport = 110,143,465,587,993,995,4190\nfilter = monopanel-dovecot\nbackend = systemd\njournalmatch = _SYSTEMD_UNIT=dovecot.service\n", "[monopanel-postfix]\n", "filter = monopanel-postfix[mode=auth]\nbackend = systemd\njournalmatch = _UID=111\n", "\nignoreip = 127.0.0.1/8 ::1 192.0.2.10 2001:db8::10 198.51.100.7\n"}},
		{"fail2ban-jail.local", "fail2ban/jail.local.tmpl", Fail2ban{BanTime: "1h", FindTime: "10m", MaxRetry: 5, PanelPort: "8443", Nginx: true, IgnoreIPs: []string{"198.51.100.7", "203.0.113.0/24"}, AccessLogs: []string{"/var/log/monopanel/sites/alex/shop.example.com.access.log"}, ErrorLogs: []string{"/var/log/monopanel/sites/alex/shop.example.com.error.log"}}, []string{"[monopanel]", "port = 8443", "enabled = true", "ignoreip = 127.0.0.1/8 ::1 198.51.100.7 203.0.113.0/24", "          /var/log/monopanel/sites/alex/shop.example.com.access.log"}},
		{"fail2ban-ports.conf", "fail2ban/ports.conf.tmpl", Fail2banPorts{SSHPort: "22,2222", WebPorts: "80,443,2096", WebProtocol: "tcp,udp"}, []string{"[sshd]\nport = 22,2222\n", "[nginx-http-auth]\nport = 80,443,2096\nprotocol = tcp,udp\n", "[nginx-botsearch]\nport = 80,443,2096\nprotocol = tcp,udp\n"}},
		{"crontab", "cron/crontab.tmpl", Crontab{Login: "alex", BinDir: "/var/www/alex/data/bin", Jobs: []CronLine{{Schedule: "*/5 * * * *", Command: "php cron.php", Enabled: true, Comment: "wp"}, {Schedule: "@daily", Command: "echo x", Enabled: false}}}, []string{"*/5 * * * * php cron.php  # wp", "#DISABLED# @daily echo x"}},
		{"php-ini.conf", "php/monopanel.ini.tmpl", PHPIni{Version: "8.4", Timezone: "Asia/Almaty", OpcacheMemory: 128, Global: []KV{{Key: "max_input_vars", Value: "10000"}, {Key: "memory_limit", Value: "512M"}}}, []string{"opcache.memory_consumption = 128", "date.timezone = Asia/Almaty", "\nmax_input_vars = 10000\nmemory_limit = 512M\n", "\nopcache.enable = 1\n", "\nopcache.validate_permission = 1\nopcache.validate_root = 1\n"}},
		// A PHP whose OPcache cannot check who may read a script.
		{"php-ini-no-opcache.conf", "php/monopanel.ini.tmpl", PHPIni{Version: "5.6", Timezone: "UTC", OpcacheMemory: 128, NoOpcache: true}, []string{"\nopcache.enable = 0\nopcache.enable_cli = 0\n"}},
		{"nginx-site-webmail-port.conf", "mail/webmail.conf.tmpl", exampleWebmail(), []string{"listen 127.0.0.1:2096 ssl;", "location ~ ^/[^/]+\\.php(?:/|$) {", "if (!-f $document_root$fastcgi_script_name) { return 404; }", "access_log /var/log/monopanel/sites/alex/webmail.access.log main;", "disable_symlinks if_not_owner from=/var/www/alex;"}},
		{"nginx-site-suspended.conf", "nginx/site-suspended.conf.tmpl", exampleSite("fpm"), []string{"return 503", "listen 203.0.113.10:443 ssl;", "The site is temporarily unavailable", "Сайт временно недоступен"}},
		{"site-index.html", "site/index.html.tmpl", Welcome{Domain: "example.com"}, []string{"<html lang=\"en\">", "A website is coming soon", "Скоро здесь будет сайт", "example.com", "prefers-reduced-motion"}},
		{"nginx-site-allow.conf", "nginx/site.conf.tmpl", func() Site {
			s := exampleSite("fpm")
			s.AllowFrom = []string{"203.0.113.0/24", "2001:db8::1"}
			return s
		}(), []string{"allow 203.0.113.0/24;", "allow 2001:db8::1;", "deny  all;"}},
		{"nginx-real-ip.conf", "nginx/real-ip.conf.tmpl", RealIP{Cloudflare: true, CloudflareRanges: CloudflareRanges}, []string{"set_real_ip_from 173.245.48.0/20;", "real_ip_header    CF-Connecting-IP;"}},
		// The command runs as typed: a % is no specifier (%%), and with an
		// env file mp app-exec, not systemd, expands its ${VAR} ($$).
		{"systemd-app.service", "systemd/app.service.tmpl", AppUnit{Login: "alex", Name: "web", Description: "gunicorn", Command: "/var/www/alex/data/venv/bin/gunicorn --bind 127.0.0.1:${PORT} --access-logformat %(h)s app:app", WorkDir: "/var/www/alex/data/www/app.example.com", EnvFile: "/var/www/alex/data/.env", PanelEnvFile: "/etc/monopanel/apps/monopanel-app-alex-web.env", Env: []string{"PORT=5000"}, Restart: "always", Binary: "/usr/bin/monopanel"}, []string{"Type=exec", "User=alex", "ExecStart=/usr/bin/monopanel app-exec --env-file /var/www/alex/data/.env --expand -- /var/www/alex/data/venv/bin/gunicorn --bind 127.0.0.1:$${PORT} --access-logformat %%(h)s app:app", "EnvironmentFile=/etc/monopanel/apps/monopanel-app-alex-web.env", "Restart=always", "\nOOMScoreAdjust=500\n", "\nTasksMax=15%\n"}},
		{"systemd-app-percent.service", "systemd/app.service.tmpl", AppUnit{Login: "alex", Name: "sale", Description: "50% off", Command: "/usr/bin/node /var/www/alex/data/app.js", WorkDir: "/var/www/alex/data", Restart: "always", Binary: "/usr/bin/monopanel"}, []string{"Description=MonoPanel app alex/sale — 50%% off"}},
		{"systemd-app-plain.service", "systemd/app.service.tmpl", AppUnit{Login: "alex", Name: "node", Command: "/usr/bin/node /var/www/alex/data/app.js --port ${PORT} --stamp %F", WorkDir: "/var/www/alex/data", PanelEnvFile: "/etc/monopanel/apps/monopanel-app-alex-node.env", Env: []string{"PORT=3000"}, Restart: "on-failure", Binary: "/usr/bin/monopanel"}, []string{"Type=exec", "ExecStart=/usr/bin/node /var/www/alex/data/app.js --port ${PORT} --stamp %%F", "Restart=on-failure"}},
		{"systemd-valkey-cache.service", "systemd/valkey.service.tmpl", ValkeyUnit{Login: "alex", Purpose: "cache", Name: "alex-cache", Engine: "valkey", Binary: "/usr/bin/valkey-server", Socket: "/run/monopanel-valkey/alex-cache/valkey.sock", DataDir: "/var/lib/monopanel-valkey/alex-cache", MemoryMB: 128, MemoryMax: 320}, []string{"User=alex", "ExecStart=/usr/bin/valkey-server --supervised systemd --daemonize no --port 0 \\", "--maxmemory-policy allkeys-lru --save \"\"", "RuntimeDirectory=monopanel-valkey/alex-cache", "MemoryMax=320M"}},
		{"systemd-valkey-sessions.service", "systemd/valkey.service.tmpl", ValkeyUnit{Login: "alex", Purpose: "sessions", Name: "alex-sessions", Engine: "redis", Binary: "/usr/bin/redis-server", Socket: "/run/monopanel-valkey/alex-sessions/valkey.sock", DataDir: "/var/lib/monopanel-valkey/alex-sessions", MemoryMB: 64, MemoryMax: 192, Sessions: true}, []string{"ExecStart=/usr/bin/redis-server --supervised systemd --daemonize no --port 0 \\", "--maxmemory-policy volatile-lru --save 60 1", "StateDirectory=monopanel-valkey/alex-sessions"}},
		{"php-fpm-pool-valkey.conf", "php-fpm/pool.conf.tmpl", func() Pool {
			p := examplePool()
			p.SessionSocket = "/run/monopanel-valkey/alex-sessions/valkey.sock"
			return p
		}(), []string{"php_value[session.save_handler] = redis", "php_value[session.save_path] = \"unix:///run/monopanel-valkey/alex-sessions/valkey.sock\""}},
		{"logrotate-sites", "logrotate/sites.tmpl", SiteLogrotate{NginxPID: "/run/nginx.pid", Accounts: []LogrotateAccount{
			{Login: "alex", LogDir: "/var/log/monopanel/sites/alex", ApachePID: "/run/monopanel-apache/alex/httpd.pid"},
			{Login: "shop", LogDir: "/var/log/monopanel/sites/shop", ApachePID: "/run/monopanel-apache/shop/httpd.pid"}}}, []string{
			"/var/log/monopanel/sites/alex/*.access.log /var/log/monopanel/sites/alex/*[!p].error.log /var/log/monopanel/sites/alex/*[!h]p.error.log /var/log/monopanel/sites/alex/*[!p]hp.error.log /var/log/monopanel/sites/alex/*[!.]php.error.log /var/log/monopanel/sites/alex/*.php.slow.log {",
			"create 0640 root alex", "\n/var/log/monopanel/sites/alex/*.php.error.log {", "create 0660 alex alex",
			"create 0640 root shop", "\n/var/log/monopanel/sites/shop/*.php.error.log {", "create 0660 shop shop",
			"kill -USR1 \"$(cat /run/nginx.pid)\"", "kill -USR1 \"$(cat /run/monopanel-apache/alex/httpd.pid)\"", "kill -USR1 \"$(cat /run/monopanel-apache/shop/httpd.pid)\""}},
		{"logrotate-sites-shared-apache", "logrotate/sites.tmpl", SiteLogrotate{NginxPID: "/run/nginx.pid", SharedApachePID: "/run/apache2/apache2.pid", Accounts: []LogrotateAccount{
			{Login: "alex", LogDir: "/var/log/monopanel/sites/alex", ApachePID: "/run/monopanel-apache/alex/httpd.pid"}}}, []string{
			"kill -USR1 \"$(cat /run/apache2/apache2.pid)\"", "kill -USR1 \"$(cat /run/monopanel-apache/alex/httpd.pid)\""}},
		{"logrotate-sites-nginx-only", "logrotate/sites.tmpl", SiteLogrotate{NginxPID: "/run/nginx.pid", Accounts: []LogrotateAccount{{Login: "alex", LogDir: "/var/log/monopanel/sites/alex"}}}, []string{
			"kill -USR1 \"$(cat /run/nginx.pid)\" 2>/dev/null || true\n\tendscript"}},
		// The php-fpm of an account's own: its pools alone, its log in the
		// journal, no pid file (systemd tells the masters apart).
		{"php-fpm-account.conf", "php-fpm/account.conf.tmpl", FPMAccount{Login: "alex", Version: "8.4", PoolDir: "/etc/php/8.4/fpm/monopanel/alex/pool.d"}, []string{"\n[global]\n", "\nerror_log = syslog\n", "\nprocess_control_timeout = 30s\n", "\ninclude = /etc/php/8.4/fpm/monopanel/alex/pool.d/*.conf\n"}},
		{"php-fpm-pool.conf", "php-fpm/pool.conf.tmpl", examplePool(), []string{"[example.com]", "listen.group = monopanel-web", "php_value[memory_limit] = 256M", "pm = ondemand", "slowlog = /var/log/monopanel/sites/alex/example.com.php.slow.log", "php_admin_value[error_log]         = /var/log/monopanel/sites/alex/example.com.php.error.log"}},
		// The mail server listening on every address, as every panel before
		// the listen setting rendered it: these golden files were written by
		// the templates of 0.9.15, and a host that never chose a mode must
		// get the same bytes after the upgrade (nothing reloads differently
		// at its first start) — but for main.cf's mydestination, which has
		// the host name since 0.9.16 where no account has it as a domain
		// (mail-main-myhostname.cf), and the guard of the host's own names
		// after reject_unauth_destination, which every host has since
		// 0.9.16: outside clients reach no local recipient of localhost,
		// localhost.localdomain or an address literal of the host
		// (hostname_recipients). Here the name is an account's domain.
		{"mail-main.cf", "mail/main.cf.tmpl", examplePostfix(), []string{"inet_interfaces = all\ninet_protocols = all\n",
			// The queue is root's to list and to have tried again: it names
			// every account's senders and recipients. Nothing here limits
			// who may send (authorized_submit_users).
			"\nauthorized_mailq_users = root\nauthorized_flush_users = root\n",
			"\nmydestination = localhost.localdomain, localhost\n", "\n    reject_unauth_destination\n    check_recipient_access regexp:/etc/postfix/monopanel/hostname_recipients\n    reject_unknown_recipient_domain\n"}},
		// The host name is no account's domain: system mail to root (root@
		// the host name, myorigin) is delivered here instead of going out
		// by SMTP to this very host, and outside clients reach none of the
		// name's local recipients but the postmaster (the same table's
		// lines for the name). Everything else is the public file's.
		{"mail-main-myhostname.cf", "mail/main.cf.tmpl", func() Postfix {
			p := examplePostfix()
			p.HostnameLocal, p.OwnAddresses = true, []string{"192.0.2.10", "[2001:db8::10]"}
			return p
		}(), []string{"\nsmtpd_client_auth_rate_limit = 60\nsmtpd_client_event_limit_exceptions = $mynetworks 192.0.2.10 [2001:db8::10]\n", "\nmyhostname = mail.example.com\nmyorigin = $myhostname\nmydestination = $myhostname, localhost.localdomain, localhost\n", "\n    reject_unauth_destination\n    check_recipient_access regexp:/etc/postfix/monopanel/hostname_recipients\n    reject_unknown_recipient_domain\n"}},
		{"mail-roundcube-visitor.php", "mail/roundcube_visitor.php.tmpl", RoundcubeVisitor{MailHost: "mail.example.com"}, []string{"MAIL_HOST = 'mail.example.com';"}},
		{"mail-dovecot.conf", "mail/dovecot.conf.tmpl", exampleDovecot(), []string{"\nlisten = *, ::\n"}},
		{"mail-dovecot24.conf", "mail/dovecot24.conf.tmpl", exampleDovecot(), []string{"\nlisten = *, ::\n"}},
		// listen=local: the loopback addresses alone, ::1 only where the
		// host has it. Everything else is the public file's.
		{"mail-main-local.cf", "mail/main.cf.tmpl", func() Postfix { p := examplePostfix(); p.LoopbackOnly = true; return p }(), []string{"inet_interfaces = loopback-only\ninet_protocols = all\n"}},
		{"mail-dovecot-local.conf", "mail/dovecot.conf.tmpl", func() Dovecot { d := exampleDovecot(); d.Listen = "127.0.0.1, ::1"; return d }(), []string{"\nlisten = 127.0.0.1, ::1\n"}},
		{"mail-dovecot-local-noipv6.conf", "mail/dovecot.conf.tmpl", func() Dovecot { d := exampleDovecot(); d.Listen = "127.0.0.1"; return d }(), []string{"\nlisten = 127.0.0.1\n"}},
		{"mail-dovecot24-local.conf", "mail/dovecot24.conf.tmpl", func() Dovecot { d := exampleDovecot(); d.Listen = "127.0.0.1, ::1"; return d }(), []string{"\nlisten = 127.0.0.1, ::1\n"}},
		// A host without IPv6 at all (ipv6.disable=1, or disable_ipv6 on
		// every interface): dovecot on every IPv4 address — it does not
		// start on "::" there —, postfix on IPv4 alone. Everything else is
		// the public files'.
		{"mail-main-noipv6.cf", "mail/main.cf.tmpl", func() Postfix { p := examplePostfix(); p.IPv4Only = true; return p }(), []string{"inet_interfaces = all\ninet_protocols = ipv4\n"}},
		{"mail-dovecot-noipv6.conf", "mail/dovecot.conf.tmpl", func() Dovecot { d := exampleDovecot(); d.Listen = "*"; return d }(), []string{"\nlisten = *\n"}},
		{"mail-dovecot24-noipv6.conf", "mail/dovecot24.conf.tmpl", func() Dovecot { d := exampleDovecot(); d.Listen = "*"; return d }(), []string{"\nlisten = *\n"}},
	}
	presets := []string{"nginx/presets/wordpress.conf.tmpl", "nginx/presets/joomla.conf.tmpl", "nginx/presets/bitrix.conf.tmpl", "nginx/presets/opencart.conf.tmpl", SiteUpstreamTemplate}
	// 1C-Bitrix's 600 s of max_execution_time: nginx waits the pool's 630 s
	// in both of its PHP locations, not the snippet's 300 s.
	bitrixTimeouts := "        fastcgi_read_timeout 630s;\n        fastcgi_send_timeout 630s;\n        fastcgi_pass unix:/run/monopanel/php/example.com.sock;\n"
	for _, pr := range []struct {
		id, must string
		timeout  int
	}{{"wordpress", "location = /xmlrpc.php", 150}, {"joomla", "location /api/ { try_files $uri $uri/ /api/index.php?$args; }", 150}, {"bitrix", bitrixTimeouts, 630}, {"opencart", "rewrite ^/(.+)$ /index.php?_route_=$1 last;", 150}} {
		pr := pr
		cases = append(cases, struct {
			golden string
			tmpl   string
			data   any
			must   []string
		}{"nginx-site-" + pr.id + ".conf", "nginx/site.conf.tmpl", func() Site { s := exampleSite("fpm"); s.Preset, s.RequestTimeout = pr.id, pr.timeout; return s }(), []string{pr.must, "fastcgi_pass unix:/run/monopanel/php/example.com.sock;", "add_header Strict-Transport-Security"}})
	}
	for _, c := range cases {
		t.Run(c.golden, func(t *testing.T) {
			got, err := r.RenderSet(c.tmpl, c.data, presets...)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(got, "<no value>") {
				t.Fatal("template rendered <no value>")
			}
			for _, m := range c.must {
				if !strings.Contains(got, m) {
					t.Errorf("missing %q in output:\n%s", m, got)
				}
			}
			path := filepath.Join("testdata", c.golden+".golden")
			if *update {
				os.MkdirAll("testdata", 0o755)
				os.WriteFile(path, []byte(got), 0o644)
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("golden missing (run go test ./internal/render -update): %v", err)
			}
			if string(want) != got {
				t.Errorf("output differs from %s:\n--- want\n%s\n--- got\n%s", path, want, got)
			}
		})
	}
}

// Every domain has a zone of its own for its rate limit: two that flatten
// alike keep apart, none has a name an older version gave, and the longest
// still fits the table nginx keeps its variables in (46 characters).
func TestRateZone(t *testing.T) {
	longest := strings.Repeat(strings.Repeat("a", 61)+"-b.", 3) + "example-host.com"
	seen := map[string]string{}
	for _, d := range []string{"a-b.com", "a.b.com", "a--b.com", "example.com", "x.example.com", "a-very-long-name-of-a-shop.example.com", "a-very-long-name-of-a-shop.example.net", longest, "z" + longest[1:]} {
		zone := Site{Domain: d}.RateZone()
		if other, taken := seen[zone]; taken {
			t.Errorf("%s and %s have one zone: %s", other, d, zone)
		}
		seen[zone] = d
		if n := len(zone + "_key"); n > 46 || strings.Trim(zone, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			t.Errorf("%s: %s_key is no variable nginx takes (%d characters)", d, zone, n)
		}
		if strings.HasPrefix(zone, "mp_") {
			t.Errorf("%s: %s may be the zone of a block an older version wrote", d, zone)
		}
	}
	if a, b := (Site{Domain: "a-b.com"}).FormerRateZone(), (Site{Domain: "a.b.com", KeepRateZone: true}).RateZone(); a != "mp_a_b_com" || b != a {
		t.Errorf("the names of before: %s, %s", a, b)
	}
}

func TestOverrideAndList(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "nginx"), 0o755)
	os.WriteFile(filepath.Join(dir, "nginx", "nginx.conf.tmpl"), []byte("custom {{ .User }}"), 0o644)
	r := New(dir)
	got, err := r.Render("nginx/nginx.conf.tmpl", NginxMain{User: "x"})
	if err != nil || got != "custom x" {
		t.Fatalf("override: %q %v", got, err)
	}
	if _, overridden, _ := r.Source("nginx/site.conf.tmpl"); overridden {
		t.Fatal("site template must not be overridden")
	}
	list, _ := r.List()
	if len(list) < 8 {
		t.Fatalf("list too short: %v", list)
	}
	sn, err := r.Snippets("nginx/snippets")
	if err != nil || sn["acme.conf"] == "" || sn["fastcgi.conf"] == "" {
		t.Fatalf("snippets: %v %v", sn, err)
	}
	// A site closed for addresses or with a password renews its certificate.
	if !strings.Contains(sn["acme.conf"], "\n    allow all;\n    auth_basic off;\n") {
		t.Errorf("the ACME path is not open to everybody:\n%s", sn["acme.conf"])
	}
	if _, err := r.Render("nginx/site.conf.tmpl", map[string]any{"Domain": "x"}); err == nil {
		t.Fatal("missing keys must error")
	}
}

// A value with a line break never reaches a configuration file: in each
// format the panel renders it would start a directive of its own. The error
// names the field.
func TestRenderRefusesLineBreaks(t *testing.T) {
	r := New("")
	presets := []string{"nginx/presets/wordpress.conf.tmpl", "nginx/presets/joomla.conf.tmpl", "nginx/presets/bitrix.conf.tmpl", "nginx/presets/opencart.conf.tmpl", SiteUpstreamTemplate}
	site := func(edit func(*Site)) Site { s := exampleSite("fpm"); edit(&s); return s }
	pool := func(edit func(*Pool)) Pool { p := examplePool(); edit(&p); return p }
	for _, c := range []struct {
		tmpl  string
		data  any
		field string
	}{
		{"nginx/site.conf.tmpl", site(func(s *Site) { s.ClientMaxBodySize = "1m;\naccess_log /etc/cron.d/x main" }), "Site.ClientMaxBodySize"},
		{"nginx/site.conf.tmpl", site(func(s *Site) { s.Aliases = []string{"www.example.com", "x.example.com;\r\nlisten 1"} }), "Site.Aliases[1]"},
		{"nginx/site.conf.tmpl", site(func(s *Site) { s.Docroot = "/var/www/alex/data/www/example.com\x00" }), "Site.Docroot"},
		{"apache/site.conf.tmpl", site(func(s *Site) { s.Domain = "example.com\nInclude /etc/shadow" }), "Site.Domain"},
		{"php-fpm/pool.conf.tmpl", pool(func(p *Pool) { p.Values = append(p.Values, KV{"memory_limit", "1G\nslowlog = /etc/cron.d/x"}) }), "Pool.Values[6].Value"},
		{"systemd/app.service.tmpl", &AppUnit{Login: "alex", Name: "web", Command: "/bin/true", WorkDir: "/var/www/alex/data", Restart: "always", Env: []string{"A=1\nExecStartPre=+/bin/sh"}}, "AppUnit.Env[0]"},
		{"cron/crontab.tmpl", Crontab{Login: "alex", BinDir: "/var/www/alex/data/bin", Jobs: []CronLine{{Schedule: "@daily", Command: "true", Comment: "x\n* * * * * id"}}}, "Crontab.Jobs[0].Comment"},
		{"mail/dovecot.conf.tmpl", Dovecot{Hostname: "mail.example.com\r", MailBase: "/var/mail", UsersFile: "/etc/dovecot/users", VmailUser: "vmail"}, "Dovecot.Hostname"},
	} {
		_, err := r.RenderSet(c.tmpl, c.data, presets...)
		if err == nil || !strings.Contains(err.Error(), c.field+" holds a line break") || !strings.Contains(err.Error(), c.tmpl) {
			t.Errorf("%s with a line break in %s: %v", c.tmpl, c.field, err)
		}
		if _, err := r.Render(c.tmpl, c.data); err == nil {
			t.Errorf("Render %s let %s through", c.tmpl, c.field)
		}
	}
	// Maps are walked too, keys included.
	if err := oneLineValues(map[string]string{"ok": "x", "bad\nkey": "y"}); err == nil || !strings.Contains(err.Error(), `data["bad\nkey"]`) {
		t.Errorf("map key: %v", err)
	}
	// Tabs and ordinary values stay as they were.
	if err := oneLineValues(CronLine{Schedule: "@daily", Command: "printf 'a\tb'", Enabled: true}); err != nil {
		t.Errorf("a tab is not a line break: %v", err)
	}
}

// What nginx answers 404 for in every site (snippets/deny-dotfiles.conf) an
// account's Apache refuses too, with the same expressions: any local process
// can ask the Apache straight, past nginx — another account's for a site's
// .env or .git/config.
func TestAccountApacheDeniesWhatNginxDenies(t *testing.T) {
	r := New("")
	snippet, _, err := r.Source("nginx/snippets/deny-dotfiles.conf")
	if err != nil {
		t.Fatal(err)
	}
	conf, err := r.Render("apache/account.conf.tmpl", exampleAccount())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(snippet), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "location" || (f[1] != "~" && f[1] != "~*") {
			continue
		}
		re := f[2]
		if f[1] == "~*" {
			re = "(?i)" + re
		}
		if want := "<LocationMatch \"" + re + "\">\n    Require all denied\n</LocationMatch>\n"; !strings.Contains(conf, want) {
			t.Errorf("the account's Apache lacks\n%s", want)
		}
		n++
	}
	if n == 0 {
		t.Fatal("no location of nginx's snippet read")
	}
}
