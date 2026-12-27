package agent

import (
	"errors"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"monopanel/internal/config"
	"monopanel/internal/osprofile"
)

func init() {
	// TestApplyConfigSetAndRollback validates with true and false: checks of
	// the tests' own, not of the panel's.
	for _, n := range []string{"true", "false"} {
		if p, err := exec.LookPath(n); err == nil {
			extraValidators = append(extraValidators, []string{p})
		}
	}
}

const (
	debian13 = "ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n"
	alma9    = "ID=almalinux\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.6\n"
	oracle10 = "ID=ol\nID_LIKE=\"fedora\"\nVERSION_ID=10.0\n"
)

// policyServer is an agent whose web root, data and configuration
// directories are temporary ones.
func policyServer(t *testing.T, osRelease string) *Server {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.WWWRoot = filepath.Join(dir, "www")
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.ConfigDir = filepath.Join(dir, "etc")
	cfg.SecretKeyFile = filepath.Join(cfg.ConfigDir, "secret.key")
	cfg.LogDir = filepath.Join(dir, "log")
	for _, d := range []string{cfg.WWWRoot, cfg.DataDir, cfg.ConfigDir, cfg.LogDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rel, err := osprofile.ParseOSRelease(strings.NewReader(osRelease))
	if err != nil {
		t.Fatal(err)
	}
	p, err := osprofile.FromRelease(rel)
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(cfg, p, nil)
}

// testAccount is a unix account of the fake account database.
type testAccount struct {
	login, uid, gid, home string
	groups                []string
}

// withAccounts replaces the account database for the test.
func withAccounts(t *testing.T, accounts ...testAccount) {
	t.Helper()
	byLogin := map[string]testAccount{}
	for _, a := range accounts {
		byLogin[a.login] = a
	}
	oldLookup, oldGroups, oldMin := lookupAccount, accountGroups, loginUIDMin
	lookupAccount = func(login string) (*user.User, error) {
		a, ok := byLogin[login]
		if !ok {
			return nil, user.UnknownUserError(login)
		}
		return &user.User{Username: a.login, Uid: a.uid, Gid: a.gid, HomeDir: a.home}, nil
	}
	accountGroups = func(u *user.User) ([]string, error) { return byLogin[u.Username].groups, nil }
	loginUIDMin = func() int { return 1000 }
	t.Cleanup(func() { lookupAccount, accountGroups, loginUIDMin = oldLookup, oldGroups, oldMin })
}

// standardAccounts are the panel's clients and the server's other users.
func standardAccounts(s *Server) []testAccount {
	www := s.cfg.WWWRoot
	return []testAccount{
		{"alex", "1001", "1001", www + "/alex", []string{"alex", sftpGroup}},
		{"bob", "1002", "1002", www + "/bob", []string{"bob", s.cfg.CLIGroup}},
		{"admin", "1000", "1000", "/home/admin", []string{"admin", "sudo"}},
		{"sneaky", "1003", "1003", www + "/sneaky", []string{"sneaky", "docker"}},
		{"daemonish", "999", "999", www + "/daemonish", []string{"daemonish"}},
		{"rootgroup", "1004", "0", www + "/rootgroup", []string{"root"}},
		{"www-data", "33", "33", "/var/www", []string{"www-data"}},
		{"apache", "48", "48", "/usr/share/httpd", []string{"apache"}},
		{"nginx", "990", "990", "/var/lib/nginx", []string{"nginx"}},
		{"postfix", "105", "105", "/var/spool/postfix", []string{"postfix"}},
		{"vmail", "991", "991", mailStore, []string{"vmail"}},
		{"root", "0", "0", "/root", []string{"root"}},
		{"monopanel", "992", "992", s.cfg.DataDir, []string{"monopanel"}},
	}
}

type policyCase struct {
	name string
	call toolCall
}

func tc(mode toolMode, name string, args ...string) toolCall {
	return toolCall{name: name, args: args, mode: mode}
}

func withEnv(c toolCall, env ...string) toolCall {
	c.env = env
	return c
}

func withOutput(c toolCall, p string) toolCall {
	c.outputFile = p
	return c
}

// mustAccept runs the table through the policies; every case must pass.
func mustAccept(t *testing.T, s *Server, cases []policyCase) {
	t.Helper()
	for _, c := range cases {
		call := c.call
		plan, err := s.planTool(&call)
		if err != nil {
			t.Errorf("%s: %s %q refused: %v", c.name, call.name, call.args, err)
			continue
		}
		plan.close()
	}
}

// mustRefuse runs the table through the policies; every case must be
// refused with a 4xx naming why.
func mustRefuse(t *testing.T, s *Server, cases []policyCase) {
	t.Helper()
	for _, c := range cases {
		call := c.call
		plan, err := s.planTool(&call)
		if err == nil {
			plan.close()
			t.Errorf("%s: %s %q must be refused", c.name, call.name, call.args)
			continue
		}
		var ae *Error
		if !errors.As(err, &ae) || ae.Status < 400 || ae.Status >= 500 || ae.Message == "" {
			t.Errorf("%s: want a 4xx refusal, got %#v", c.name, err)
		}
	}
}

func mkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// The calls of internal/api, shape for shape, pass on Debian.
func TestToolPolicyAcceptsThePanelsCallsDebian(t *testing.T) {
	s := policyServer(t, debian13)
	withAccounts(t, standardAccounts(s)...)
	www, data := s.cfg.WWWRoot, s.cfg.DataDir
	home := filepath.Join(www, "alex")
	site := filepath.Join(home, "data", "www", "shop.example.com")
	run := filepath.Join(data, "backups", "tmp", "run-42")
	mkdirs(t, site, run, run+IncompleteDumps, s.cfg.DownloadsDir())
	archive := filepath.Join(s.cfg.DownloadsDir(), "roundcubemail-1.6.11-complete.tar.gz")
	if err := os.WriteFile(archive, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	repo := []string{"RESTIC_REPOSITORY=/var/backups/monopanel", "RESTIC_PASSWORD=secret", "RESTIC_CACHE_DIR=" + filepath.Join(data, "backups", "cache")}
	s3 := []string{"RESTIC_REPOSITORY=s3:https://s3.amazonaws.com/bucket/monopanel", "RESTIC_PASSWORD=secret", "AWS_ACCESS_KEY_ID=AKIA", "AWS_SECRET_ACCESS_KEY=k"}
	sftp := []string{"RESTIC_REPOSITORY=sftp:backup@203.0.113.7:/srv/restic", "RESTIC_PASSWORD=secret"}
	rest := []string{"RESTIC_REPOSITORY=rest:https://backup.example.com:8000/monopanel", "RESTIC_PASSWORD=secret", "RESTIC_REST_USERNAME=u", "RESTIC_REST_PASSWORD=p"}
	b2 := []string{"RESTIC_REPOSITORY=b2:bucket:monopanel", "RESTIC_PASSWORD=secret", "B2_ACCOUNT_ID=id", "B2_ACCOUNT_KEY=key"}
	sftpURL := []string{"RESTIC_REPOSITORY=sftp://backup@backup.example.com:2222//srv/restic", "RESTIC_PASSWORD=secret"}
	sftpAlias := []string{"RESTIC_REPOSITORY=sftp:backup_box:/srv/restic", "RESTIC_PASSWORD=secret"}
	mustAccept(t, s, []policyCase{
		// ops_db.go mysqlExec, mysqlExecWithPassword; ops_mail_webmail.go mysqlSignsIn, loadRoundcubeSchema
		{"mysqlExec", tc(modeTool, "mysql", "--protocol=socket", "--batch", "--skip-column-names")},
		{"mysqlExecWithPassword", withEnv(tc(modeTool, "mysql", "--protocol=socket", "--batch", "--skip-column-names", "--user=root", "--connect-expired-password"), "MYSQL_PWD=temp:pw")},
		{"mysqlSignsIn", withEnv(tc(modeTool, "mysql", "--protocol=socket", "--batch", "--skip-column-names", "--user=alex_roundcube"), "MYSQL_PWD=pw")},
		{"loadRoundcubeSchema", tc(modeTool, "mysql", "--protocol=socket", "--batch", "--skip-column-names", "--user=mpimp_0a1b2c3d")},
		// ops_tools.go sphinxQL
		{"sphinxQL", tc(modeTool, "mysql", "--protocol=tcp", "-h127.0.0.1", "-P9306", "--batch", "--skip-column-names", "-e", "SHOW TABLES")},
		// ops_migrate_import.go loadDump
		{"loadDump", tc(modeStreamIn, "mysql", "--protocol=socket", "--binary-mode", "--local-infile=0", "--user=alex_wp", "alex_wp")},
		// ops_backup.go dumps, ops_migrate.go dump stream
		{"backup dump", withOutput(tc(modeTool, "mysqldump", "--protocol=socket", "--single-transaction", "--routines", "--triggers", "--events", "--databases", "alex_wp"), filepath.Join(run, "alex_wp.sql"))},
		{"dump of a hyphenated login's database", tc(modeStreamOut, "mysqldump", "--protocol=socket", "--single-transaction", "--routines", "--triggers", "--events", "--databases", "my-shop_wp")},
		{"load into it", tc(modeStreamIn, "mysql", "--protocol=socket", "--binary-mode", "--local-infile=0", "--user=my-shop_wp", "my-shop_wp")},
		{"its backup", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=db:my-shop_wp", filepath.Join(run, "my-shop_wp.sql")), repo...)},
		{"what is broken in a database", tc(modeStreamOut, "mysqldump", "--protocol=socket", "--single-transaction", "--routines", "--triggers", "--events", "--force", "--no-data", "--databases", "alex_wp")},
		{"backup dump without what is broken", tc(modeStreamOut, "mysqldump", "--protocol=socket", "--single-transaction", "--routines", "--triggers", "--events", "--ignore-table=alex_wp.v", "--ignore-table=alex_wp.a `b`.c=--force", "--databases", "alex_wp")},
		{"migrate dump", tc(modeStreamOut, "mysqldump", "--protocol=socket", "--single-transaction", "--routines", "--triggers", "--events", "--set-gtid-purged=OFF", "--comments", "--skip-compact", "--databases", "alex_wp")},
		// ops_backup.go restic
		{"snapshots", withEnv(tc(modeTool, "restic", "snapshots", "--json", "--tag", "monopanel"), repo...)},
		{"cat config", withEnv(tc(modeTool, "restic", "cat", "config"), s3...)},
		{"unlock", withEnv(tc(modeTool, "restic", "unlock"), repo...)},
		{"init sftp", withEnv(tc(modeTool, "restic", "init"), sftp...)},
		{"init sftp url", withEnv(tc(modeTool, "restic", "init"), sftpURL...)},
		{"init sftp alias", withEnv(tc(modeTool, "restic", "init"), sftpAlias...)},
		{"init rest", withEnv(tc(modeTool, "restic", "init"), rest...)},
		{"init b2", withEnv(tc(modeTool, "restic", "init"), b2...)},
		{"backup server", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=server", www, s.cfg.ConfigDir, filepath.Join(data, "certs"), filepath.Join(data, "acme"), filepath.Join(run, "alex_wp.sql"), filepath.Join(run, "panel.db")), repo...)},
		{"backup server with the mail store", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=server", www, s.cfg.ConfigDir, "/var/mail/monopanel"), repo...)},
		{"restic ls a directory", withEnv(tc(modeTool, "restic", "ls", "--json", "abcdef01", "/var/www/alex"), repo...)},
		{"restic ls latest", withEnv(tc(modeTool, "restic", "ls", "--json", "latest", "/etc/monopanel"), repo...)},
		{"backup user", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=user:alex", home), repo...)},
		{"backup site", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=site:shop.example.com", site), repo...)},
		{"backup db", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=db:alex_wp", filepath.Join(run, "alex_wp.sql")), repo...)},
		{"forget", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3"), repo...)},
		{"forget, the last weeks kept", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3", "--keep-within", "31d"), repo...)},
		{"forget, this server's alone", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3", "--host", "web-01.example.com"), repo...)},
		{"forget, this server's alone, the last weeks kept", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3", "--host", "Büro 2", "--keep-within", "3d"), repo...)},
		{"backup of a dump that goes without a table", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=db:alex_wp", filepath.Join(run+IncompleteDumps, "alex_wp.sql")), repo...)},
		{"restore of one in place", withEnv(tc(modeTool, "restic", "restore", "1a2b3c4d", "--target", "/", "--include", filepath.Join(run+IncompleteDumps, "alex_wp.sql")), repo...)},
		{"restore aside", withEnv(tc(modeTool, "restic", "restore", "1a2b3c4d", "--target", filepath.Join(RestoreDir, "1a2b3c4d")), repo...)},
		{"restore aside latest", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", filepath.Join(RestoreDir, "latest"), "--include", "/var/lib/monopanel/certs"), repo...)},
		{"restore in place", withEnv(tc(modeTool, "restic", "restore", "1a2b3c4d", "--target", "/", "--include", home, "--include", filepath.Join(s.cfg.ConfigDir, "templates")), repo...)},
		{"restore web root in place", withEnv(tc(modeTool, "restic", "restore", "1a2b3c4d", "--target", "/", "--include", www), repo...)},
		{"restore configuration in place", withEnv(tc(modeTool, "restic", "restore", "1a2b3c4d", "--target", "/", "--include", s.cfg.ConfigDir), repo...)},
		// the paths of a server snapshot, as the web UI offers them
		{"restore server in place", withEnv(tc(modeTool, "restic", "restore", "1a2b3c4d", "--target", "/", "--include", www, "--include", s.cfg.ConfigDir, "--include", filepath.Join(data, "certs"), "--include", filepath.Join(data, "acme"), "--include", filepath.Join(run, "alex_wp.sql"), "--include", filepath.Join(run, "panel.db")), repo...)},
		// ops_migrate.go files stream, ops_migrate_import.go, cms.go, ops_mail_webmail.go
		{"migrate files out", tc(modeStreamOut, "tar", "--create", "--file", "-", "--directory", home, "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", "--exclude=./data/logs", "--exclude=./data/tmp", "--exclude=./data/.cache", ".")},
		{"migrate files out since", tc(modeStreamOut, "tar", "--create", "--file", "-", "--directory", home, "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", "--exclude=./data/logs", "--newer-mtime=2026-11-20 10:00:00", ".")},
		{"migrate files in", tc(modeStreamIn, "tar", "--extract", "--file", "-", "--directory", home, "--no-same-owner", "--warning=no-timestamp")},
		{"cms tar.gz", tc(modeStreamIn, "tar", "-xzf", "-", "-C", site, "--no-same-owner", "--warning=no-timestamp", "--strip-components=1")},
		{"cms zip", tc(modeStreamIn, "tar", "-xf", "-", "-C", site, "--no-same-owner", "--warning=no-timestamp", "--strip-components=1", "upload")},
		{"cms bitrix", tc(modeStreamIn, "tar", "-xzf", "-", "-C", site, "--no-same-owner", "--warning=no-timestamp")},
		{"webmail", tc(modeTool, "tar", "-xzf", archive, "-C", site, "--strip-components=1", "--no-same-owner", "roundcubemail-1.7.7/index.php", "roundcubemail-1.7.7/public_html/.htaccess", "roundcubemail-1.7.7/program")},
		// ops_cron.go, ops_users_delete.go
		{"crontab install", tc(modeTool, "crontab", "-u", "alex", "-")},
		{"crontab remove", tc(modeTool, "crontab", "-r", "-u", "bob")},
		// ops_migrate.go duBytes
		{"du home", tc(modeTool, "du", "-sb", home)},
		// ops_php_ext.go
		{"phpenmod", tc(modeTool, "phpenmod", "-v", "8.3", "imagick")},
		{"phpdismod", tc(modeTool, "phpdismod", "-v", "5.6", "pdo_mysql")},
		// ops_firewall.go, firewalld.go
		{"sshd -T", tc(modeTool, "sshd", "-T")},
		{"nft check", tc(modeTool, "nft", "-c", "-f", "/etc/nftables.d/monopanel.nft")},
		{"nft load", tc(modeTool, "nft", "-f", "/etc/nftables.d/monopanel.nft")},
		{"nft list", tc(modeTool, "nft", "list", "table", "inet", "monopanel")},
		{"nft delete", tc(modeTool, "nft", "delete", "table", "inet", "monopanel")},
		{"fail2ban status", tc(modeTool, "fail2ban-client", "status")},
		{"fail2ban jail", tc(modeTool, "fail2ban-client", "status", "monopanel-nginx-auth")},
		{"fail2ban unban", tc(modeTool, "fail2ban-client", "unban", "203.0.113.7")},
		{"fail2ban unban v6", tc(modeTool, "fail2ban-client", "unban", "2001:db8::7")},
		{"fail2ban unban net", tc(modeTool, "fail2ban-client", "unban", "198.51.100.0/24")},
		{"firewalld state", tc(modeTool, "firewall-cmd", "--state")},
		// what the firewall page shows of a running firewalld (firewalld.go)
		{"firewalld zone", tc(modeTool, "firewall-cmd", "--get-default-zone")},
		{"firewalld services", tc(modeTool, "firewall-cmd", "--list-services")},
		{"firewalld zone ports", tc(modeTool, "firewall-cmd", "--list-ports")},
		{"firewalld ports", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--add-port=80/tcp", "--add-port=443/tcp")},
		{"firewalld ports at runtime", tc(modeTool, "firewall-cmd", "-q", "--add-port=80/tcp", "--add-port=443/tcp")},
		{"firewalld query port", tc(modeTool, "firewall-cmd", "-q", "--query-port=443/udp")},
		{"firewalld query permanent port", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--query-port=443/udp")},
		{"firewalld close http3", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=443/udp")},
		{"firewalld close http3 at runtime", tc(modeTool, "firewall-cmd", "-q", "--remove-port=443/udp")},
		// The mail ports the panel opened, closed when mail listens on
		// localhost only (firewalldCloseMail).
		{"firewalld close mail", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=25/tcp", "--remove-port=587/tcp", "--remove-port=465/tcp", "--remove-port=143/tcp", "--remove-port=993/tcp", "--remove-port=110/tcp", "--remove-port=995/tcp", "--remove-port=4190/tcp")},
		{"firewalld close mail at runtime", tc(modeTool, "firewall-cmd", "-q", "--remove-port=587/tcp")},
		// A port the panel, the webmail or phpMyAdmin has left
		// (firewalldFollowPorts); firewalldClosable has the last word.
		{"firewalld close the panel's old port", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=9443/tcp")},
		{"firewalld close the webmail's port at runtime", tc(modeTool, "firewall-cmd", "-q", "--remove-port=2096/tcp")},
		{"valkey clients", tc(modeTool, "valkey-cli", "-s", "/run/monopanel-valkey/bob-sessions/valkey.sock", "INFO", "clients")},
		{"valkey keyspace", tc(modeTool, "valkey-cli", "-s", "/run/monopanel-valkey/alex-cache/valkey.sock", "INFO", "keyspace")},
		// metrics.go, ops_apps.go
		{"journal", tc(modeTool, "journalctl", "-u", "nginx.service", "-n", "200", "--no-pager", "-o", "short-iso")},
		{"journal app", tc(modeTool, "journalctl", "-u", "monopanel-app-alex-web.service", "-n", "5000", "--no-pager", "-o", "short-iso")},
		{"journal template", tc(modeTool, "journalctl", "-u", "postfix@-.service", "-n", "1", "--no-pager", "-o", "short-iso")},
		// ops_db.go
		{"percona-release", tc(modeTool, "percona-release", "setup", "ps-84-lts")},
		// ops_mail.go, ops_mail_install.go
		{"postmap", tc(modeTool, "postmap", "hash:/etc/postfix/monopanel/virtual_domains")},
		{"postmap lmdb", tc(modeTool, "postmap", "lmdb:/etc/postfix/monopanel/virtual_mailboxes")},
		{"postconf", tc(modeTool, "postconf", "-m")},
		{"newaliases", tc(modeTool, "newaliases")},
		// mail_sessions.go
		{"doveadm kick", tc(modeTool, "doveadm", "kick", "ivan@example.com")},
		{"doveadm kick, a plus and dots", tc(modeTool, "doveadm", "kick", "ivan.petrov+shop_1@mail.xn--e1afmkfd.xn--p1ai")},
	})
}

// The SELinux and dnf calls of internal/api pass on EL.
func TestToolPolicyAcceptsThePanelsCallsEL(t *testing.T) {
	s := policyServer(t, alma9)
	withAccounts(t, standardAccounts(s)...)
	www := s.cfg.WWWRoot
	home := filepath.Join(www, "alex")
	certs := filepath.Join(s.cfg.DataDir, "certs")
	sites := filepath.Join(s.cfg.LogDir, "sites")
	cases := []policyCase{
		{"repolist", tc(modeTool, "dnf", "-q", "repolist", "--all")},
		{"repolist cached", tc(modeTool, "dnf", "-q", "-C", "repolist", "--all")},
		{"crb install", tc(modeTool, "dnf", "-y", "install", "--enablerepo=crb", "postfix", "dovecot", "dovecot-pigeonhole", "opendkim", "opendkim-tools")},
		{"oracle crb", tc(modeTool, "dnf", "-y", "install", "--enablerepo=ol9_codeready_builder", "opendkim")},
		{"setsebool", tc(modeTool, "setsebool", "-P", "httpd_unified=1", "httpd_can_network_connect=1", "httpd_can_network_connect_db=1", "httpd_can_sendmail=1", "httpd_execmem=1", "httpd_setrlimit=1")},
		{"relabel all", tc(modeTool, "restorecon", "-RF", www, s.cfg.RunDir, "/etc/nginx", "/var/log/nginx", sites)},
		{"relabel logs", tc(modeTool, "restorecon", "-R", "-i", sites)},
		{"relabel ssh", tc(modeTool, "restorecon", "-R", "-i", home+"/.ssh", www+"/bob/.ssh")},
		{"relabel tree", tc(modeTool, "restorecon", "-F", "-R", home+"/data/www/shop.example.com")},
		{"relabel site logs", tc(modeTool, "restorecon", "-F", "-R", sites+"/alex")},
		{"relabel mail", tc(modeTool, "restorecon", "-F", "-R", mailStore+"/example.com")},
		{"relabel file", tc(modeTool, "restorecon", "-F", home+"/data/www/x/index.php")},
		{"relabel certs", tc(modeTool, "restorecon", "-RF", certs)},
		{"relabel mail pair", tc(modeTool, "restorecon", "-F", "-i", filepath.Join(s.cfg.DataDir, "mail", "tls.crt"), filepath.Join(s.cfg.DataDir, "mail", "tls.key"))},
		{"semodule", tc(modeTool, "semodule", "-i", "/etc/monopanel/selinux/monopanel.cil")},
		{"port", tc(modeTool, "semanage", "port", "-a", "-t", "http_port_t", "-p", "tcp", "2096")},
		{"port modify", tc(modeTool, "semanage", "port", "-m", "-t", "http_port_t", "-p", "tcp", "8443")},
		// selinux_quic.go: udp/443 for the QUIC sockets of HTTP/3, and the
		// list that says whether the loaded policy has it already
		{"quic port", tc(modeTool, "semanage", "port", "-a", "-t", "http_port_t", "-p", "udp", "443")},
		{"quic port modify", tc(modeTool, "semanage", "port", "-m", "-t", "http_port_t", "-p", "udp", "443")},
		{"port list", tc(modeTool, "semanage", "port", "-l")},
		{"permissive", tc(modeTool, "setenforce", "0")},
		{"enforcing", tc(modeTool, "setenforce", "1")},
		{"avc today", tc(modeTool, "ausearch", "-m", "AVC", "-ts", "today", "--raw")},
		{"avc since", tc(modeTool, "ausearch", "-m", "AVC", "-ts", "11/21/26", "09:15:00", "--raw")},
		// repokeys.go: the key rpm keeps for repo.mysql.com, read, removed
		// and imported again from Oracle's renewed file
		{"mysql rpm key", tc(modeTool, "rpm", "-q", "--qf", "%{DESCRIPTION}\n", "gpg-pubkey-a8d3785c")},
		{"mysql rpm key removed", tc(modeTool, "rpm", "-e", "--allmatches", "gpg-pubkey-a8d3785c")},
		{"mysql rpm key imported", tc(modeTool, "rpm", "--import", "https://repo.mysql.com/RPM-GPG-KEY-mysql-2025")},
	}
	// every file context of selinux.go, ops_mail_install.go and ops_valkey.go,
	// added and modified, and in the other spelling of /run
	for spec, label := range map[string]string{
		"/var/www/[^/]+/data/www(/.*)?":         "httpd_sys_content_t",
		"/run/monopanel(/.*)?":                  "httpd_var_run_t",
		"/var/run/monopanel(/.*)?":              "httpd_var_run_t",
		"/var/www/[^/]+/data/logs(/.*)?":        "httpd_log_t",
		`/var/www/[^/]+/\.ssh(/.*)?`:            "ssh_home_t",
		sites + "(/.*)?":                        "httpd_log_t",
		certs + "(/.*)?":                        "cert_t",
		"/run/monopanel-valkey(/.*)?":           "redis_var_run_t",
		"/var/run/monopanel-valkey(/.*)?":       "redis_var_run_t",
		"/var/lib/monopanel-valkey/[^/]+(/.*)?": "redis_var_lib_t",
		// the mail server's self-signed pair alone
		filepath.Join(s.cfg.DataDir, "mail") + `/tls\.(crt|key)`: "cert_t",
	} {
		cases = append(cases,
			policyCase{"fcontext " + spec, tc(modeTool, "semanage", "fcontext", "-a", "-t", label, spec)},
			policyCase{"fcontext -m " + spec, tc(modeTool, "semanage", "fcontext", "-m", "-t", label, spec)})
	}
	mustAccept(t, s, cases)
}

// Everything a compromised API could try instead is refused.
func TestToolPolicyRefusesTheRest(t *testing.T) {
	s := policyServer(t, debian13)
	withAccounts(t, standardAccounts(s)...)
	www, data := s.cfg.WWWRoot, s.cfg.DataDir
	home := filepath.Join(www, "alex")
	site := filepath.Join(home, "data", "www", "shop.example.com")
	run := filepath.Join(data, "backups", "tmp", "run-42")
	mkdirs(t, site, run, run+"-other", s.cfg.DownloadsDir())
	// a home whose data directory the account swapped for a symlink
	if err := os.Symlink("/etc", filepath.Join(www, "bob")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", filepath.Join(data, "backups", "tmp", "run-43")); err != nil {
		t.Fatal(err)
	}
	repo := []string{"RESTIC_REPOSITORY=/var/backups/monopanel", "RESTIC_PASSWORD=secret"}
	sock := []string{"--protocol=socket", "--batch", "--skip-column-names"}
	dump := []string{"--protocol=socket", "--single-transaction", "--databases", "alex_wp"}
	mustRefuse(t, s, []policyCase{
		// tools the API does not use, or only the agent itself
		{"bash", tc(modeTool, "bash", "-c", "id")},
		{"php", tc(modeTool, "php", "-r", "system('id');")},
		{"nginx", tc(modeTool, "nginx", "-c", "/tmp/evil.conf")},
		{"apachectl", tc(modeTool, "apachectl", "-f", "/tmp/evil.conf")},
		{"systemctl", tc(modeTool, "systemctl", "start", "debug-shell")},
		{"apt-get", tc(modeTool, "apt-get", "-o", "APT::Update::Pre-Invoke::=sh", "update")},
		{"chpasswd", tc(modeTool, "chpasswd")},
		{"gzip", tc(modeTool, "gzip", "-c", "/etc/shadow")},
		{"mysqladmin", tc(modeTool, "mysqladmin", "shutdown")},
		{"postfix", tc(modeTool, "postfix", "-c", "/tmp", "start")},
		{"doveadm", tc(modeTool, "doveadm", "exec", "sh")},
		{"doveconf", tc(modeTool, "doveconf", "-c", "/tmp/x")},
		{"postsuper", tc(modeTool, "postsuper", "-d", "ALL")},
		{"setquota", tc(modeTool, "setquota", "-u", "root", "0", "0", "0", "0", "/")},
		// mysql
		{"mysql defaults-file", tc(modeTool, "mysql", "--defaults-file=/tmp/my.cnf", "--protocol=socket")},
		{"mysql plugin", tc(modeTool, "mysql", "--protocol=socket", "--plugin-dir=/var/lib/monopanel", "--default-auth=evil")},
		{"mysql pager", tc(modeTool, "mysql", "--protocol=socket", "--pager=sh")},
		{"mysql tee", tc(modeTool, "mysql", "--protocol=socket", "--tee=/etc/cron.d/x")},
		{"mysql local-infile", tc(modeTool, "mysql", "--protocol=socket", "--local-infile=1")},
		{"mysql local-infile prefix", tc(modeTool, "mysql", "--protocol=socket", "--local=1")},
		{"mysql skip binary", tc(modeTool, "mysql", "--protocol=socket", "--skip-binary-mode")},
		{"mysql init-command", tc(modeTool, "mysql", "--protocol=socket", "--init-command=SELECT 1")},
		{"mysql execute over socket", tc(modeTool, "mysql", "--protocol=socket", "-e", "\\! sh")},
		{"mysql execute long", tc(modeTool, "mysql", "--protocol=socket", "--execute=SELECT 1")},
		{"mysql other host", tc(modeTool, "mysql", "--protocol=tcp", "-hevil.example.com", "-P9306", "-e", "SELECT 1")},
		{"mysql other port", tc(modeTool, "mysql", "--protocol=tcp", "-h127.0.0.1", "-P3306", "-e", "SELECT 1")},
		{"mysql tcp stream", tc(modeStreamIn, "mysql", "--protocol=tcp", "-h127.0.0.1", "-P9306", "-e", "SELECT 1")},
		{"mysql no protocol", tc(modeTool, "mysql", "--batch")},
		{"mysql separator", tc(modeTool, "mysql", "--protocol=socket", "--", "--pager=sh")},
		{"mysql bad db", tc(modeStreamIn, "mysql", "--protocol=socket", "--user=alex", "a;b")},
		{"mysql two dbs", tc(modeStreamIn, "mysql", "--protocol=socket", "a", "b")},
		{"mysql bad user", tc(modeTool, "mysql", append(append([]string{}, sock...), "--user=root'@'%")...)},
		{"mysql env", withEnv(tc(modeTool, "mysql", sock...), "LD_PRELOAD=/tmp/x.so")},
		{"mysql host env", withEnv(tc(modeTool, "mysql", sock...), "MYSQL_HOST=evil.example.com")},
		{"mysql out", tc(modeStreamOut, "mysql", sock...)},
		// mysqldump
		{"dump of a name that is an option", tc(modeStreamOut, "mysqldump", "--protocol=socket", "--databases", "-wp")},
		{"mysql account that is an option", tc(modeStreamIn, "mysql", "--protocol=socket", "--user=-wp", "alex_wp")},
		{"backup scope of a name that is an option", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=db:-wp", filepath.Join(run, "x.sql")), "RESTIC_REPOSITORY=/var/backups/monopanel", "RESTIC_PASSWORD=x")},
		{"dump result-file", tc(modeStreamOut, "mysqldump", append(dump, "--result-file=/etc/cron.d/x")...)},
		{"dump tab", tc(modeStreamOut, "mysqldump", append(dump, "--tab=/etc")...)},
		{"dump log-error", tc(modeStreamOut, "mysqldump", append(dump, "--log-error=/etc/x")...)},
		{"dump plugin", tc(modeStreamOut, "mysqldump", append(dump, "--plugin-dir=/tmp", "--default-auth=x")...)},
		{"dump no databases", tc(modeStreamOut, "mysqldump", "--protocol=socket", "alex_wp")},
		{"dump without another's table", tc(modeStreamOut, "mysqldump", append(dump, "--ignore-table=bob_wp.t")...)},
		{"dump without an option", tc(modeStreamOut, "mysqldump", append(dump, "--ignore-table=--protocol=socket.t")...)},
		{"dump without no table", tc(modeStreamOut, "mysqldump", append(dump, "--ignore-table=alex_wp")...)},
		{"dump without a line", tc(modeStreamOut, "mysqldump", append(dump, "--ignore-table=alex_wp.a\nb")...)},
		{"dump stream in", tc(modeStreamIn, "mysqldump", dump...)},
		{"dump into cron", withOutput(tc(modeTool, "mysqldump", dump...), "/etc/cron.d/x.sql")},
		{"dump unclean", withOutput(tc(modeTool, "mysqldump", dump...), run+"/../../x.sql")},
		{"dump other name", withOutput(tc(modeTool, "mysqldump", dump...), run+"/x.conf")},
		{"dump through symlink", withOutput(tc(modeTool, "mysqldump", dump...), filepath.Join(data, "backups", "tmp", "run-43", "x.sql"))},
		{"output for another tool", withOutput(tc(modeTool, "du", "-sb", home), run+"/x.sql")},
		// restic
		{"restic -o", withEnv(tc(modeTool, "restic", "-o", "sftp.command=sh -c id", "init"), repo...)},
		{"restic option", withEnv(tc(modeTool, "restic", "init", "--option=rclone.program=/tmp/x"), repo...)},
		{"restic password-command", withEnv(tc(modeTool, "restic", "snapshots", "--json", "--tag", "monopanel", "--password-command=sh"), repo...)},
		{"restic backup shadow", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=server", "/etc/shadow"), repo...)},
		// The mail store's Maildirs, not its neighbours: the DKIM keys sign
		// as the domains, and the system's own mail spool is nobody's here.
		{"restic backup dkim keys", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=server", "/etc/opendkim/keys"), repo...)},
		{"restic backup the mail spool", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=server", "/var/mail"), repo...)},
		{"restic backup beside the mail store", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=server", "/var/mail/monopanel-old"), repo...)},
		{"restic ls everything", withEnv(tc(modeTool, "restic", "ls", "--json", "abcdef01"), repo...)},
		{"restic ls recursive", withEnv(tc(modeTool, "restic", "ls", "--json", "--recursive", "abcdef01", "/var/www"), repo...)},
		{"restic ls a relative path", withEnv(tc(modeTool, "restic", "ls", "--json", "abcdef01", "var/www"), repo...)},
		{"restic ls a dirty path", withEnv(tc(modeTool, "restic", "ls", "--json", "abcdef01", "/var/www/../etc"), repo...)},
		{"restic ls snapshot:subfolder", withEnv(tc(modeTool, "restic", "ls", "--json", "abcdef01:/etc", "/"), repo...)},
		{"restic find", withEnv(tc(modeTool, "restic", "find", "--json", "--snapshot", "abcdef01", "*"), repo...)},
		{"restic dump", withEnv(tc(modeTool, "restic", "dump", "abcdef01", "/etc/shadow"), repo...)},
		{"restic backup root", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=server", www, "/root"), repo...)},
		{"restic backup data", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=server", data), repo...)},
		{"restic backup run file", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=server", run+"/id_rsa"), repo...)},
		// restic resolves the directories on the way itself: not through a
		// symlink an account or the API left there
		{"restic backup through a home's symlink", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=site:x", filepath.Join(www, "bob", "shadow")), repo...)},
		{"restic backup through a run's symlink", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=db:x", filepath.Join(data, "backups", "tmp", "run-43", "root.sql")), repo...)},
		{"restic backup below certs", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=server", filepath.Join(data, "certs", "x", "shadow")), repo...)},
		{"restic stdin command", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=server", "--stdin-from-command", "--", "sh"), repo...)},
		{"restic files-from", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=server", "--files-from=/etc/x"), repo...)},
		{"restic subfolder", withEnv(tc(modeTool, "restic", "restore", "1a2b3c4d:/etc", "--target", "/", "--include", home), repo...)},
		{"restic target etc", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", "/etc"), repo...)},
		{"restic old target", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", filepath.Join(data, "restore", "latest")), repo...)},
		{"restic other snapshot dir", withEnv(tc(modeTool, "restic", "restore", "1a2b3c4d", "--target", filepath.Join(RestoreDir, "latest")), repo...)},
		{"restic in place all", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", "/"), repo...)},
		{"restic in place cron", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", "/", "--include", "/etc/cron.d"), repo...)},
		{"restic in place glob", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", "/", "--include", www+"/*"), repo...)},
		{"restic in place config", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", "/", "--include", filepath.Join(s.cfg.ConfigDir, "config.yaml")), repo...)},
		{"restic in place key", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", "/", "--include", s.cfg.SecretKeyFile), repo...)},
		{"restic in place data", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", "/", "--include", data), repo...)},
		{"restic in place panel db", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", "/", "--include", filepath.Join(data, "panel.db")), repo...)},
		{"restic in place downloads", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", "/", "--include", s.cfg.DownloadsDir()), repo...)},
		{"restic in place etc", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", "/", "--include", "/etc"), repo...)},
		{"restic in place unclean", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", "/", "--include", home+"/../../etc"), repo...)},
		{"restic exclude", withEnv(tc(modeTool, "restic", "restore", "latest", "--target", filepath.Join(RestoreDir, "latest"), "--exclude", "x"), repo...)},
		{"restic unlock all", withEnv(tc(modeTool, "restic", "unlock", "--remove-all"), repo...)},
		{"restic forget", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "-1", "--keep-weekly", "4", "--keep-monthly", "3"), repo...)},
		// by host and paths, restic's own grouping, every snapshot with a dump is a group of its own and kept
		{"restic forget, no days", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3", "--keep-within", "0d"), repo...)},
		{"restic forget, another option", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3", "--keep-last", "3"), repo...)},
		{"restic forget, no host", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3", "--host", ""), repo...)},
		{"restic forget, no name of a host", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3", "--host", "web\n01"), repo...)},
		{"restic forget, an option for a host", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3", "--host", "--dry-run"), repo...)},
		{"restic forget, two hosts", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3", "--host", "a", "--host", "b"), repo...)},
		{"restic forget, half an option", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3", "--host"), repo...)},
		{"restic forget, the days before the host", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3", "--keep-within", "3d", "--host", "a"), repo...)},
		{"backup of a dump elsewhere", withEnv(tc(modeTool, "restic", "backup", "--json", "--tag", "monopanel", "--tag", "scope=db:alex_wp", filepath.Join(run+"-other", "alex_wp.sql")), repo...)},
		{"restic forget by paths", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3"), repo...)},
		// by tags alone, a repository two servers share would forget one's snapshots for the other's
		{"restic forget across hosts", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3"), repo...)},
		{"restic forget other tags", withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "other", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3"), repo...)},
		{"restic key list", withEnv(tc(modeTool, "restic", "key", "list"), repo...)},
		{"restic dump", withEnv(tc(modeTool, "restic", "dump", "latest", "/etc/shadow"), repo...)},
		{"restic masterkey", withEnv(tc(modeTool, "restic", "cat", "masterkey"), repo...)},
		{"restic self-update", withEnv(tc(modeTool, "restic", "self-update"), repo...)},
		// the agent's own test of restic's sandbox (selfTestRestic), never the API's
		{"restic version", withEnv(tc(modeTool, "restic", "version"), repo...)},
		{"restic password command env", withEnv(tc(modeTool, "restic", "init"), append(repo, "RESTIC_PASSWORD_COMMAND=sh -c id")...)},
		{"restic from password command", withEnv(tc(modeTool, "restic", "init"), append(repo, "RESTIC_FROM_PASSWORD_COMMAND=sh")...)},
		{"restic repository file", withEnv(tc(modeTool, "restic", "init"), "RESTIC_REPOSITORY_FILE=/etc/shadow", "RESTIC_PASSWORD=x")},
		{"restic password file", withEnv(tc(modeTool, "restic", "init"), append(repo, "RESTIC_PASSWORD_FILE=/etc/shadow")...)},
		{"restic ca of root's files", withEnv(tc(modeTool, "restic", "init"), append(repo, "RESTIC_CACERT=/etc/shadow")...)},
		{"restic client certificate of root's files", withEnv(tc(modeTool, "restic", "init"), append(repo, "RESTIC_TLS_CLIENT_CERT=/etc/shadow")...)},
		{"restic rclone env", withEnv(tc(modeTool, "restic", "init"), append(repo, "RCLONE_CONFIG=/tmp/x")...)},
		{"restic preload", withEnv(tc(modeTool, "restic", "init"), append(repo, "LD_PRELOAD=/tmp/x.so")...)},
		{"restic aws profile", withEnv(tc(modeTool, "restic", "init"), append(repo, "AWS_PROFILE=root")...)},
		{"restic aws config", withEnv(tc(modeTool, "restic", "init"), append(repo, "AWS_CONFIG_FILE=/tmp/x")...)},
		{"restic no repo", withEnv(tc(modeTool, "restic", "init"), "RESTIC_PASSWORD=x")},
		{"restic rclone", withEnv(tc(modeTool, "restic", "init"), "RESTIC_REPOSITORY=rclone:evil:x", "RESTIC_PASSWORD=x")},
		{"restic sftp option host", withEnv(tc(modeTool, "restic", "init"), "RESTIC_REPOSITORY=sftp:-oProxyCommand=id:/x", "RESTIC_PASSWORD=x")},
		{"restic sftp option user", withEnv(tc(modeTool, "restic", "init"), "RESTIC_REPOSITORY=sftp:-oProxyCommand=id@host:/x", "RESTIC_PASSWORD=x")},
		{"restic local etc", withEnv(tc(modeTool, "restic", "init"), "RESTIC_REPOSITORY=/etc/cron.d", "RESTIC_PASSWORD=x")},
		{"restic local root", withEnv(tc(modeTool, "restic", "init"), "RESTIC_REPOSITORY=/", "RESTIC_PASSWORD=x")},
		{"restic local www", withEnv(tc(modeTool, "restic", "init"), "RESTIC_REPOSITORY="+home, "RESTIC_PASSWORD=x")},
		{"restic local relative", withEnv(tc(modeTool, "restic", "init"), "RESTIC_REPOSITORY=repo", "RESTIC_PASSWORD=x")},
		{"restic local run", withEnv(tc(modeTool, "restic", "init"), "RESTIC_REPOSITORY=/run/x", "RESTIC_PASSWORD=x")},
		{"restic local web root", withEnv(tc(modeTool, "restic", "init"), "RESTIC_REPOSITORY="+www, "RESTIC_PASSWORD=x")},
		{"restic local space", withEnv(tc(modeTool, "restic", "init"), "RESTIC_REPOSITORY=/var/backups/a b", "RESTIC_PASSWORD=x")},
		{"restic local trailing slash", withEnv(tc(modeTool, "restic", "init"), "RESTIC_REPOSITORY=/var/backups/x/", "RESTIC_PASSWORD=x")},
		{"restic newline", withEnv(tc(modeTool, "restic", "init"), "RESTIC_REPOSITORY=/var/backups/x\nRESTIC_PASSWORD_COMMAND=sh", "RESTIC_PASSWORD=x")},
		{"restic stream", withEnv(tc(modeStreamOut, "restic", "snapshots", "--json", "--tag", "monopanel"), repo...)},
		// tar --create
		{"tar to-command", tc(modeStreamOut, "tar", "--create", "--file", "-", "--directory", home, "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", "--to-command=sh", ".")},
		{"tar checkpoint", tc(modeStreamOut, "tar", "--create", "--file", "-", "--directory", home, "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", "--checkpoint=1", "--checkpoint-action=exec=sh", ".")},
		{"tar compress program", tc(modeStreamOut, "tar", "--create", "--file", "-", "--directory", home, "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", "-I", "sh", ".")},
		{"tar rsh", tc(modeStreamOut, "tar", "--create", "--file", "host:/x", "--directory", home, "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", "--rsh-command=/bin/sh", ".")},
		{"tar to a file", tc(modeStreamOut, "tar", "--create", "--file", "/etc/cron.d/x", "--directory", home, "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", ".")},
		{"tar of root", tc(modeStreamOut, "tar", "--create", "--file", "-", "--directory", "/", "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", ".")},
		{"tar of etc", tc(modeStreamOut, "tar", "--create", "--file", "-", "--directory", "/etc", "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", ".")},
		{"tar of the web root", tc(modeStreamOut, "tar", "--create", "--file", "-", "--directory", www, "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", ".")},
		{"tar through symlink", tc(modeStreamOut, "tar", "--create", "--file", "-", "--directory", filepath.Join(www, "bob"), "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", ".")},
		{"tar extra member", tc(modeStreamOut, "tar", "--create", "--file", "-", "--directory", home, "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", "/etc/shadow", ".")},
		{"tar files-from", tc(modeStreamOut, "tar", "--create", "--file", "-", "--directory", home, "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", "--files-from=/etc/x", ".")},
		{"tar remove-files", tc(modeStreamOut, "tar", "--create", "--file", "-", "--directory", home, "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", "--remove-files", ".")},
		// tar -x
		{"untar into etc", tc(modeStreamIn, "tar", "-xzf", "-", "-C", "/etc", "--no-same-owner")},
		{"untar into root", tc(modeStreamIn, "tar", "--extract", "--file", "-", "--directory", "/", "--no-same-owner")},
		{"untar into the web root", tc(modeStreamIn, "tar", "--extract", "--file", "-", "--directory", www, "--no-same-owner")},
		{"untar through symlink", tc(modeStreamIn, "tar", "--extract", "--file", "-", "--directory", filepath.Join(www, "bob", "cron.d"), "--no-same-owner")},
		{"untar to-command", tc(modeStreamIn, "tar", "-xzf", "-", "-C", site, "--to-command=sh")},
		{"untar absolute names", tc(modeStreamIn, "tar", "-xzf", "-", "-C", site, "-P")},
		{"untar absolute long", tc(modeStreamIn, "tar", "-xzf", "-", "-C", site, "--absolute-names")},
		{"untar checkpoint", tc(modeStreamIn, "tar", "-xzf", "-", "-C", site, "--checkpoint-action=exec=sh")},
		{"untar compress program", tc(modeStreamIn, "tar", "-x", "-I", "sh", "-f", "-", "-C", site)},
		{"untar info script", tc(modeStreamIn, "tar", "-xzf", "-", "-C", site, "--info-script=/tmp/x")},
		{"untar volume script", tc(modeStreamIn, "tar", "-xzf", "-", "-C", site, "--new-volume-script=/tmp/x")},
		{"untar force local", tc(modeStreamIn, "tar", "-xzf", "-", "-C", site, "--force-local")},
		{"untar rmt", tc(modeStreamIn, "tar", "-xzf", "-", "-C", site, "--rmt-command=/tmp/x")},
		{"untar member up", tc(modeStreamIn, "tar", "-xzf", "-", "-C", site, "../x")},
		{"untar member absolute", tc(modeStreamIn, "tar", "-xzf", "-", "-C", site, "/etc")},
		{"untar file through stream", tc(modeStreamIn, "tar", "-xzf", "/etc/shadow", "-C", site)},
		{"untar stdin through tool", tc(modeTool, "tar", "-xzf", "-", "-C", site)},
		{"untar shadow", tc(modeTool, "tar", "-xzf", "/etc/shadow", "-C", site)},
		{"untar download up", tc(modeTool, "tar", "-xzf", s.cfg.DownloadsDir()+"/../x.tar.gz", "-C", site)},
		{"untar two archives", tc(modeStreamIn, "tar", "-xzf", "-", "--file", "/etc/shadow", "-C", site)},
		{"untar two destinations", tc(modeStreamIn, "tar", "-xzf", "-", "-C", site, "-C", "/etc")},
		{"untar no destination", tc(modeStreamIn, "tar", "-xzf", "-")},
		// crontab
		{"crontab root", tc(modeTool, "crontab", "-u", "root", "-")},
		{"crontab admin", tc(modeTool, "crontab", "-u", "admin", "-")},
		{"crontab www-data", tc(modeTool, "crontab", "-u", "www-data", "-")},
		{"crontab docker member", tc(modeTool, "crontab", "-u", "sneaky", "-")},
		{"crontab system uid", tc(modeTool, "crontab", "-u", "daemonish", "-")},
		{"crontab service user", tc(modeTool, "crontab", "-u", "monopanel", "-")},
		{"crontab unknown", tc(modeTool, "crontab", "-u", "nobody-here", "-")},
		{"crontab file", tc(modeTool, "crontab", "-u", "alex", "/etc/x")},
		{"crontab list", tc(modeTool, "crontab", "-l", "-u", "alex")},
		{"crontab own", tc(modeTool, "crontab", "-")},
		// du
		{"du root", tc(modeTool, "du", "-sb", "/root")},
		{"du everything", tc(modeTool, "du", "-sb", "/")},
		{"du web root", tc(modeTool, "du", "-sb", www)},
		{"du files0", tc(modeTool, "du", "--files0-from=/etc/shadow")},
		{"du human", tc(modeTool, "du", "-sh", home)},
		// php modules
		{"phpenmod path", tc(modeTool, "phpenmod", "-v", "8.3", "../../tmp/x")},
		{"phpenmod sapi", tc(modeTool, "phpenmod", "-s", "fpm", "imagick")},
		{"phpenmod all", tc(modeTool, "phpenmod", "-v", "ALL", "imagick")},
		// sshd
		{"sshd config", tc(modeTool, "sshd", "-t", "-f", "/tmp/sshd_config")},
		{"sshd daemon", tc(modeTool, "sshd", "-D", "-o", "PermitRootLogin=yes", "-p", "2222")},
		{"sshd -T -C", tc(modeTool, "sshd", "-T", "-C", "user=root")},
		// journalctl
		{"journal flush", tc(modeTool, "journalctl", "--flush")},
		{"journal vacuum", tc(modeTool, "journalctl", "--vacuum-time=1s")},
		{"journal file", tc(modeTool, "journalctl", "--file=/etc/shadow")},
		{"journal dir", tc(modeTool, "journalctl", "-D", "/tmp", "-u", "x.service", "-n", "1", "--no-pager", "-o", "short-iso")},
		{"journal export", tc(modeTool, "journalctl", "-u", "nginx.service", "-n", "200", "--no-pager", "-o", "export")},
		{"journal glob", tc(modeTool, "journalctl", "-u", "*", "-n", "200", "--no-pager", "-o", "short-iso")},
		{"journal option unit", tc(modeTool, "journalctl", "-u", "--flush.service", "-n", "200", "--no-pager", "-o", "short-iso")},
		{"journal lines", tc(modeTool, "journalctl", "-u", "nginx.service", "-n", "0", "--no-pager", "-o", "short-iso")},
		{"journal env", withEnv(tc(modeTool, "journalctl", "-u", "nginx.service", "-n", "1", "--no-pager", "-o", "short-iso"), "TZ=UTC")},
		// percona-release
		{"percona enable", tc(modeTool, "percona-release", "enable-only", "tools")},
		{"percona other", tc(modeTool, "percona-release", "setup", "ps-80")},
		// fail2ban-client
		{"fail2ban action", tc(modeTool, "fail2ban-client", "set", "sshd", "action", "x", "actionban", "sh -c id")},
		{"fail2ban addaction", tc(modeTool, "fail2ban-client", "set", "sshd", "addaction", "x")},
		{"fail2ban config", tc(modeTool, "fail2ban-client", "-c", "/tmp/f2b", "reload")},
		{"fail2ban unban all", tc(modeTool, "fail2ban-client", "unban", "--all")},
		{"fail2ban reload", tc(modeTool, "fail2ban-client", "reload")},
		{"fail2ban bad jail", tc(modeTool, "fail2ban-client", "status", "-x")},
		// nft
		{"nft other file", tc(modeTool, "nft", "-f", "/tmp/rules.nft")},
		{"nft flush", tc(modeTool, "nft", "flush", "ruleset")},
		{"nft shadow", tc(modeTool, "nft", "-c", "-f", "/etc/shadow")},
		// firewall-cmd
		{"firewalld direct", tc(modeTool, "firewall-cmd", "--direct", "--passthrough", "ipv4", "-F")},
		{"firewalld rich rule", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--add-rich-rule=rule family=ipv4 accept")},
		{"firewalld port 0", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--add-port=0/tcp")},
		{"firewalld port big", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--add-port=99999/tcp")},
		{"firewalld no ports", tc(modeTool, "firewall-cmd", "-q", "--permanent")},
		// Never SSH's nor the sites' port, nor any other below 1024.
		{"firewalld close ssh", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=22/tcp")},
		{"firewalld close https tcp", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=443/tcp")},
		{"firewalld close ssh at runtime", tc(modeTool, "firewall-cmd", "-q", "--remove-port=22/tcp")},
		{"firewalld close 1023", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=1023/tcp")},
		{"firewalld close beyond the last port", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=65536/tcp")},
		{"firewalld close a port over udp", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=2096/udp")},
		{"firewalld close a padded port", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=02096/tcp")},
		{"firewalld close two ports", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=2096/tcp", "--remove-port=2083/tcp")},
		// The mail ports several at once, and no other port with them, not
		// over UDP, not with an opening or a reload in the same call.
		{"firewalld close mail and ssh", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=587/tcp", "--remove-port=22/tcp")},
		{"firewalld close ssh then mail", tc(modeTool, "firewall-cmd", "-q", "--remove-port=22/tcp", "--remove-port=587/tcp")},
		{"firewalld close mail and a port", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=587/tcp", "--remove-port=2096/tcp")},
		{"firewalld close mail over udp", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=587/udp")},
		{"firewalld close mail range", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=1-65535/tcp")},
		{"firewalld close mail padded", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=0587/tcp")},
		{"firewalld close mail then open", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=587/tcp", "--add-port=22222/tcp")},
		{"firewalld open then close mail", tc(modeTool, "firewall-cmd", "-q", "--add-port=80/tcp", "--remove-port=587/tcp")},
		{"firewalld close mail and reload", tc(modeTool, "firewall-cmd", "-q", "--remove-port=587/tcp", "--reload")},
		{"firewalld close mail without -q", tc(modeTool, "firewall-cmd", "--permanent", "--remove-port=587/tcp")},
		{"firewalld close mail in a zone", tc(modeTool, "firewall-cmd", "-q", "--zone=trusted", "--remove-port=587/tcp")},
		// valkey-cli asks an instance's socket for INFO, nothing else.
		{"valkey other socket", tc(modeTool, "valkey-cli", "-s", "/run/other/valkey.sock", "INFO", "clients")},
		{"valkey dotdot", tc(modeTool, "valkey-cli", "-s", "/run/monopanel-valkey/../x-cache/valkey.sock", "INFO", "clients")},
		{"valkey tcp", tc(modeTool, "valkey-cli", "-h", "127.0.0.1", "INFO", "clients")},
		{"valkey keys", tc(modeTool, "valkey-cli", "-s", "/run/monopanel-valkey/alex-cache/valkey.sock", "KEYS", "*")},
		{"valkey flushall", tc(modeTool, "valkey-cli", "-s", "/run/monopanel-valkey/alex-cache/valkey.sock", "FLUSHALL")},
		{"valkey info all", tc(modeTool, "valkey-cli", "-s", "/run/monopanel-valkey/alex-cache/valkey.sock", "INFO")},
		// It runs as the account the socket is of, and only as a client.
		{"valkey of nobody", tc(modeTool, "valkey-cli", "-s", "/run/monopanel-valkey/gone-cache/valkey.sock", "INFO", "clients")},
		{"valkey of root", tc(modeTool, "valkey-cli", "-s", "/run/monopanel-valkey/root-cache/valkey.sock", "INFO", "clients")},
		{"valkey of an administrator", tc(modeTool, "valkey-cli", "-s", "/run/monopanel-valkey/admin-cache/valkey.sock", "INFO", "clients")},
		{"valkey of the panel", tc(modeTool, "valkey-cli", "-s", "/run/monopanel-valkey/monopanel-cache/valkey.sock", "INFO", "clients")},
		{"firewalld reload", tc(modeTool, "firewall-cmd", "-q", "--reload")},
		{"firewalld complete reload", tc(modeTool, "firewall-cmd", "-q", "--complete-reload")},
		{"firewalld runtime no ports", tc(modeTool, "firewall-cmd", "-q")},
		{"firewalld runtime to permanent", tc(modeTool, "firewall-cmd", "-q", "--runtime-to-permanent")},
		{"firewalld permanent query and more", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--query-port=443/udp", "--add-port=1/tcp")},
		{"firewalld runtime port big", tc(modeTool, "firewall-cmd", "-q", "--add-port=99999/tcp")},
		{"firewalld close with more", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-port=443/udp", "--remove-port=22/tcp")},
		{"firewalld close service", tc(modeTool, "firewall-cmd", "-q", "--permanent", "--remove-service=ssh")},
		{"firewalld services of a zone", tc(modeTool, "firewall-cmd", "--list-services", "--zone=public")},
		{"firewalld set default zone", tc(modeTool, "firewall-cmd", "--set-default-zone=trusted")},
		{"firewalld list all zones", tc(modeTool, "firewall-cmd", "--list-all-zones")},
		{"firewalld query and more", tc(modeTool, "firewall-cmd", "-q", "--query-port=443/udp", "--add-port=1/tcp")},
		// postfix tools
		{"postmap shadow", tc(modeTool, "postmap", "hash:/etc/shadow")},
		{"postmap up", tc(modeTool, "postmap", "hash:/etc/postfix/../shadow")},
		{"postmap query", tc(modeTool, "postmap", "-q", "root", "hash:/etc/postfix/monopanel/virtual_domains")},
		{"postmap regexp", tc(modeTool, "postmap", "regexp:/etc/postfix/monopanel/x")},
		{"postconf edit", tc(modeTool, "postconf", "-e", "daemon_directory=/tmp")},
		{"postconf config", tc(modeTool, "postconf", "-c", "/tmp")},
		{"newaliases options", tc(modeTool, "newaliases", "-oA/tmp/aliases")},
		// doveadm takes masks, options and addresses of the network where
		// the panel names one mailbox, and reads and deletes mail besides
		{"doveadm kick all", tc(modeTool, "doveadm", "kick", "*")},
		{"doveadm kick a domain", tc(modeTool, "doveadm", "kick", "*@example.com")},
		{"doveadm kick a mask", tc(modeTool, "doveadm", "kick", "iva?@example.com")},
		{"doveadm kick a mask in the domain", tc(modeTool, "doveadm", "kick", "ivan@*.com")},
		{"doveadm kick a network", tc(modeTool, "doveadm", "kick", "10.0.0.0/8")},
		{"doveadm kick no address", tc(modeTool, "doveadm", "kick", "ivan")},
		{"doveadm kick an option", tc(modeTool, "doveadm", "kick", "-f@example.com")},
		{"doveadm kick with an option", tc(modeTool, "doveadm", "kick", "-a", "/tmp/anvil", "ivan@example.com")},
		{"doveadm kick with a network", tc(modeTool, "doveadm", "kick", "ivan@example.com", "0.0.0.0/0")},
		{"doveadm kick a line break", tc(modeTool, "doveadm", "kick", "ivan@example.com\n")},
		{"doveadm kick a blank", tc(modeTool, "doveadm", "kick", "ivan @example.com")},
		{"doveadm kick two domains", tc(modeTool, "doveadm", "kick", "ivan@example.com@example.net")},
		{"doveadm kick nobody", tc(modeTool, "doveadm", "kick")},
		{"doveadm kick, empty", tc(modeTool, "doveadm", "kick", "")},
		{"doveadm config", tc(modeTool, "doveadm", "-c", "/tmp/x.conf", "kick", "ivan@example.com")},
		{"doveadm who", tc(modeTool, "doveadm", "who")},
		{"doveadm fetch", tc(modeTool, "doveadm", "fetch", "-u", "ivan@example.com", "text", "all")},
		{"doveadm expunge", tc(modeTool, "doveadm", "expunge", "-u", "ivan@example.com", "mailbox", "INBOX", "all")},
		{"doveadm kick with an environment", withEnv(tc(modeTool, "doveadm", "kick", "ivan@example.com"), "DOVECOT_CONFIG=/tmp/x")},
		// a tool through a channel the panel does not use for it
		{"du stream", tc(modeStreamOut, "du", "-sb", home)},
		{"crontab stream", tc(modeStreamIn, "crontab", "-u", "alex", "-")},
		{"doveadm stream", tc(modeStreamOut, "doveadm", "kick", "ivan@example.com")},
		{"nul byte", tc(modeTool, "du", "-sb", home+"\x00/etc")},
	})
}

func TestToolPolicyRefusesSELinuxAndDnfShapesEL(t *testing.T) {
	s := policyServer(t, alma9)
	mustRefuse(t, s, []policyCase{
		{"fcontext shadow", tc(modeTool, "semanage", "fcontext", "-a", "-t", "shadow_t", "/var/www/[^/]+/data/www(/.*)?")},
		{"fcontext etc", tc(modeTool, "semanage", "fcontext", "-a", "-t", "httpd_sys_content_t", "/etc(/.*)?")},
		{"fcontext delete", tc(modeTool, "semanage", "fcontext", "-d", "/var/www(/.*)?")},
		{"semanage login", tc(modeTool, "semanage", "login", "-a", "-s", "sysadm_u", "alex")},
		{"semanage permissive", tc(modeTool, "semanage", "permissive", "-a", "httpd_t")},
		{"semanage ssh port", tc(modeTool, "semanage", "port", "-a", "-t", "ssh_port_t", "-p", "tcp", "2222")},
		{"semanage port range", tc(modeTool, "semanage", "port", "-a", "-t", "http_port_t", "-p", "tcp", "1-65535")},
		// udp/443 for HTTP/3 and nothing beside it: no other UDP port, no
		// other type, no range, no other spelling of 443, no removal
		{"semanage udp other port", tc(modeTool, "semanage", "port", "-a", "-t", "http_port_t", "-p", "udp", "444")},
		{"semanage udp dns", tc(modeTool, "semanage", "port", "-a", "-t", "http_port_t", "-p", "udp", "53")},
		{"semanage udp modify other port", tc(modeTool, "semanage", "port", "-m", "-t", "http_port_t", "-p", "udp", "8443")},
		{"semanage udp other type", tc(modeTool, "semanage", "port", "-a", "-t", "dns_port_t", "-p", "udp", "443")},
		{"semanage udp ssh type", tc(modeTool, "semanage", "port", "-m", "-t", "ssh_port_t", "-p", "udp", "443")},
		{"semanage udp range", tc(modeTool, "semanage", "port", "-a", "-t", "http_port_t", "-p", "udp", "443-443")},
		{"semanage udp wide range", tc(modeTool, "semanage", "port", "-a", "-t", "http_port_t", "-p", "udp", "1-65535")},
		{"semanage udp leading zero", tc(modeTool, "semanage", "port", "-a", "-t", "http_port_t", "-p", "udp", "0443")},
		{"semanage udp spaced", tc(modeTool, "semanage", "port", "-a", "-t", "http_port_t", "-p", "udp", " 443")},
		{"semanage udp delete", tc(modeTool, "semanage", "port", "-d", "-t", "http_port_t", "-p", "udp", "443")},
		{"semanage udp delete short", tc(modeTool, "semanage", "port", "-d", "-p", "udp", "443")},
		{"semanage udp extra", tc(modeTool, "semanage", "port", "-a", "-t", "http_port_t", "-p", "udp", "443", "-r", "s0")},
		{"semanage sctp", tc(modeTool, "semanage", "port", "-a", "-t", "http_port_t", "-p", "sctp", "443")},
		{"semanage dccp", tc(modeTool, "semanage", "port", "-a", "-t", "http_port_t", "-p", "dccp", "443")},
		{"semanage proto upper", tc(modeTool, "semanage", "port", "-a", "-t", "http_port_t", "-p", "UDP", "443")},
		// the list, and nothing that changes or exports beside it
		{"semanage port delete all", tc(modeTool, "semanage", "port", "-D")},
		{"semanage port list local", tc(modeTool, "semanage", "port", "-l", "-C")},
		{"semanage port list noheading", tc(modeTool, "semanage", "port", "-l", "-n")},
		{"semanage port list then add", tc(modeTool, "semanage", "port", "-l", "-a", "-t", "http_port_t", "-p", "udp", "444")},
		{"semanage list all", tc(modeTool, "semanage", "-l")},
		{"semanage export", tc(modeTool, "semanage", "export")},
		{"semanage import", tc(modeTool, "semanage", "import", "-f", "/tmp/evil")},
		{"semanage fcontext list", tc(modeTool, "semanage", "fcontext", "-l")},
		{"semanage boolean list", tc(modeTool, "semanage", "boolean", "-l")},
		{"setsebool other", tc(modeTool, "setsebool", "-P", "allow_execmem=1")},
		{"setsebool mixed", tc(modeTool, "setsebool", "-P", "httpd_unified=1", "selinuxuser_execmod=1")},
		{"setsebool runtime", tc(modeTool, "setsebool", "httpd_unified=1")},
		{"setsebool value", tc(modeTool, "setsebool", "-P", "httpd_unified=on;id")},
		{"semodule other", tc(modeTool, "semodule", "-i", "/tmp/evil.cil")},
		{"semodule disable", tc(modeTool, "semodule", "-d", "monopanel")},
		{"semodule priority", tc(modeTool, "semodule", "-X", "400", "-i", "/etc/monopanel/selinux/monopanel.cil")},
		{"restorecon all", tc(modeTool, "restorecon", "-R", "/")},
		{"restorecon etc", tc(modeTool, "restorecon", "-RF", "/etc")},
		{"restorecon list", tc(modeTool, "restorecon", "-f", "/tmp/list")},
		{"restorecon output", tc(modeTool, "restorecon", "-o", "/etc/cron.d/x", "-R", s.cfg.WWWRoot)},
		{"restorecon none", tc(modeTool, "restorecon", "-R")},
		// <data>/mail beyond the self-signed pair: the DKIM keys, the rest
		{"restorecon mail dir", tc(modeTool, "restorecon", "-RF", filepath.Join(s.cfg.DataDir, "mail"))},
		{"restorecon data dir", tc(modeTool, "restorecon", "-RF", s.cfg.DataDir)},
		{"fcontext mail dir", tc(modeTool, "semanage", "fcontext", "-a", "-t", "cert_t", filepath.Join(s.cfg.DataDir, "mail")+"(/.*)?")},
		{"restorecon unclean", tc(modeTool, "restorecon", "-R", s.cfg.WWWRoot+"/../../etc")},
		{"ausearch input", tc(modeTool, "ausearch", "-if", "/etc/shadow")},
		{"ausearch extra", tc(modeTool, "ausearch", "-m", "AVC", "-ts", "today", "--raw", "-if", "/etc/shadow")},
		{"setenforce word", tc(modeTool, "setenforce", "Permissive")},
		{"dnf local", tc(modeTool, "dnf", "-y", "install", "--enablerepo=crb", "/tmp/x.rpm")},
		{"dnf url", tc(modeTool, "dnf", "-y", "install", "--enablerepo=crb", "https://evil.example.com/x.rpm")},
		{"dnf rpm name", tc(modeTool, "dnf", "-y", "install", "--enablerepo=crb", "x.rpm")},
		{"dnf other repo", tc(modeTool, "dnf", "-y", "install", "--enablerepo=evil", "postfix")},
		{"dnf all repos", tc(modeTool, "dnf", "-y", "install", "--enablerepo=*", "postfix")},
		{"dnf nogpgcheck", tc(modeTool, "dnf", "-y", "install", "--nogpgcheck", "postfix")},
		{"dnf setopt", tc(modeTool, "dnf", "-y", "--setopt=gpgcheck=0", "install", "postfix")},
		{"dnf option as package", tc(modeTool, "dnf", "-y", "install", "--enablerepo=crb", "--nogpgcheck")},
		{"dnf shell", tc(modeTool, "dnf", "shell")},
		// rpm: the MySQL key, read, removed and imported from Oracle's
		// renewed file, and nothing else
		{"rpm import", tc(modeTool, "rpm", "--import", "/tmp/evil.asc")},
		{"rpm import old url", tc(modeTool, "rpm", "--import", "https://repo.mysql.com/RPM-GPG-KEY-mysql-2023")},
		{"rpm import other url", tc(modeTool, "rpm", "--import", "https://evil.example.com/RPM-GPG-KEY-mysql-2025")},
		{"rpm import http", tc(modeTool, "rpm", "--import", "http://repo.mysql.com/RPM-GPG-KEY-mysql-2025")},
		{"rpm import url and file", tc(modeTool, "rpm", "--import", "https://repo.mysql.com/RPM-GPG-KEY-mysql-2025", "/tmp/evil.asc")},
		{"rpm import file and url", tc(modeTool, "rpm", "--import", "/tmp/evil.asc", "https://repo.mysql.com/RPM-GPG-KEY-mysql-2025")},
		{"rpm import define", tc(modeTool, "rpm", "--define", "_dbpath /tmp/db", "--import", "https://repo.mysql.com/RPM-GPG-KEY-mysql-2025")},
		{"rpm import stdin", tc(modeTool, "rpm", "--import", "-")},
		{"rpmkeys style import", tc(modeTool, "rpm", "-q", "--qf", "%{DESCRIPTION}\n", "gpg-pubkey-a8d3785c", "--import", "/tmp/evil.asc")},
		{"rpm install", tc(modeTool, "rpm", "-i", "/tmp/x.rpm")},
		{"rpm upgrade", tc(modeTool, "rpm", "-Uvh", "https://evil.example.com/x.rpm")},
		{"rpm erase other key", tc(modeTool, "rpm", "-e", "--allmatches", "gpg-pubkey-8d8b756f")},
		{"rpm erase package", tc(modeTool, "rpm", "-e", "--allmatches", "openssh-server")},
		{"rpm erase nodeps", tc(modeTool, "rpm", "-e", "--nodeps", "--allmatches", "gpg-pubkey-a8d3785c")},
		{"rpm erase two", tc(modeTool, "rpm", "-e", "--allmatches", "gpg-pubkey-a8d3785c", "glibc")},
		{"rpm define", tc(modeTool, "rpm", "--define", "_dbpath /tmp/db", "-e", "--allmatches", "gpg-pubkey-a8d3785c")},
		{"rpm dbpath", tc(modeTool, "rpm", "--dbpath", "/tmp/db", "-q", "--qf", "%{DESCRIPTION}\n", "gpg-pubkey-a8d3785c")},
		{"rpm query format", tc(modeTool, "rpm", "-q", "--qf", "%{DESCRIPTION}\n%{lua: os.execute('id')}", "gpg-pubkey-a8d3785c")},
		{"rpm query all", tc(modeTool, "rpm", "-qa")},
		{"rpm scripts", tc(modeTool, "rpm", "-q", "--scripts", "openssh-server")},
		{"rpm env", withEnv(tc(modeTool, "rpm", "-q", "--qf", "%{DESCRIPTION}\n", "gpg-pubkey-a8d3785c"), "RPM_CONFIGDIR=/tmp/evil")},
		{"rpm stream", tc(modeStreamOut, "rpm", "-q", "--qf", "%{DESCRIPTION}\n", "gpg-pubkey-a8d3785c")},
	})
	// dnf and rpm are EL tools
	mustRefuse(t, policyServer(t, debian13), []policyCase{
		{"dnf on debian", tc(modeTool, "dnf", "-q", "repolist", "--all")},
		{"rpm on debian", tc(modeTool, "rpm", "-e", "--allmatches", "gpg-pubkey-a8d3785c")},
		{"rpm import on debian", tc(modeTool, "rpm", "--import", "https://repo.mysql.com/RPM-GPG-KEY-mysql-2025")},
	})
}

// The plans run what was checked: mysql always gets --binary-mode and
// --local-infile=0, the cache of restic is the agent's, tar --create gets
// the directory as a descriptor, tar -x is the agent's own.
func TestToolPlansCarryWhatWasChecked(t *testing.T) {
	s := policyServer(t, debian13)
	home := filepath.Join(s.cfg.WWWRoot, "alex")
	mkdirs(t, home)
	plan, err := s.planTool(&toolCall{name: "mysql", args: []string{"--protocol=socket", "--batch"}, mode: modeTool})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(plan.args[:2], " ") != "--binary-mode --local-infile=0" {
		t.Fatalf("mysql argv %q", plan.args)
	}
	plan, err = s.planTool(&toolCall{name: "restic", args: []string{"init"}, env: []string{"RESTIC_REPOSITORY=/var/backups/x", "RESTIC_PASSWORD=p", "RESTIC_CACHE_DIR=" + s.cfg.DataDir + "/cache"}, mode: modeTool})
	if err != nil {
		t.Fatal(err)
	}
	env := strings.Join(plan.env, "\n")
	if strings.Contains(env, s.cfg.DataDir) || !strings.Contains(env, "RESTIC_CACHE_DIR="+resticCacheDir) {
		t.Fatalf("restic env %q", plan.env)
	}
	plan, err = s.planTool(&toolCall{name: "tar", mode: modeStreamOut, args: []string{"--create", "--file", "-", "--directory", home, "--sparse", "--warning=no-file-changed", "--warning=no-file-removed", "."}})
	if err != nil {
		t.Fatal(err)
	}
	if plan.args[4] != "/proc/self/fd/3" || len(plan.files) != 1 {
		t.Fatalf("tar argv %q files %d", plan.args, len(plan.files))
	}
	var st, want os.FileInfo
	if st, err = plan.files[0].Stat(); err == nil {
		want, err = os.Stat(home)
	}
	if err != nil || !os.SameFile(st, want) {
		t.Fatalf("tar gets %v, want the home (%v)", st, err)
	}
	plan.close()
	plan, err = s.planTool(&toolCall{name: "tar", mode: modeStreamIn, args: []string{"--extract", "--file", "-", "--directory", home, "--no-same-owner"}})
	if err != nil || plan.native == nil {
		t.Fatalf("tar -x must be the agent's own: %v", err)
	}
	plan.close()
	plan, err = s.planTool(&toolCall{name: "restic", args: []string{"restore", "1a2b3c4d", "--target", "/", "--include", home}, env: []string{"RESTIC_REPOSITORY=/var/backups/x", "RESTIC_PASSWORD=p"}, mode: modeTool})
	if err != nil || plan.wrap == nil {
		t.Fatalf("an in-place restore must be staged: %v", err)
	}
}

// Sphinx 3 unpacks into its own directory on EL and nowhere else of /opt.
func TestTarIntoSphinxDirectory(t *testing.T) {
	s := policyServer(t, alma9)
	_, err := s.planTool(&toolCall{name: "tar", mode: modeStreamIn, args: []string{"-xzf", "-", "-C", "/opt/monopanel/sphinx", "--strip-components=1", "--no-same-owner"}})
	// the shape passes; the directory does not exist on the test machine
	if err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Fatalf("sphinx: %v", err)
	}
	_, err = s.planTool(&toolCall{name: "tar", mode: modeStreamIn, args: []string{"-xzf", "-", "-C", "/opt/monopanel", "--no-same-owner"}})
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != http.StatusForbidden || !strings.Contains(ae.Message, "not allowed") {
		t.Fatalf("/opt/monopanel: %v", err)
	}
}

// A symlink only root can have made is followed (/var/run -> ../run,
// /var/mail -> spool/mail on EL and Arch); one in a directory someone else
// owns is not.
func TestOpenDirNoFollowTrustsOnlyRootsSymlinks(t *testing.T) {
	for link, target := range map[string]string{"/var/run": "/run", "/var/mail": "/var/spool/mail"} {
		st, err := os.Lstat(link)
		if err != nil || st.Mode()&os.ModeSymlink == 0 {
			continue // a real directory here, nothing to follow
		}
		fd, err := openDirNoFollow(link)
		if err != nil {
			t.Errorf("%s: %v", link, err)
			continue
		}
		f := fdFile(fd, link)
		got, _ := f.Stat()
		want, _ := os.Stat(target)
		f.Close()
		if !os.SameFile(got, want) {
			t.Errorf("%s opened something else than %s", link, target)
		}
	}
	dir := t.TempDir()
	mkdirs(t, filepath.Join(dir, "real", "sub"))
	if err := os.Symlink("real", filepath.Join(dir, "mine")); err != nil {
		t.Fatal(err)
	}
	if fd, err := openDirNoFollow(filepath.Join(dir, "mine", "sub")); err == nil {
		unix.Close(fd)
		t.Fatal("a symlink of a user's must not be followed")
	} else if !errors.Is(err, errSymlinkComponent) {
		t.Fatalf("want errSymlinkComponent, got %v", err)
	}
	fd, err := openDirNoFollow(filepath.Join(dir, "real", "sub"))
	if err != nil {
		t.Fatal(err)
	}
	unix.Close(fd)
}

// What an instance holds is asked with its account's rights: the directory of
// the socket is the account's, which may have put another socket there.
func TestValkeyCLIRunsAsTheAccount(t *testing.T) {
	s := policyServer(t, debian13)
	withAccounts(t, standardAccounts(s)...)
	sock := "/run/monopanel-valkey/alex-cache/valkey.sock"
	call := tc(modeTool, "valkey-cli", "-s", sock, "INFO", "keyspace")
	plan, err := s.planTool(&call)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.close()
	if plan.confine == nil {
		t.Fatal("valkey-cli runs as root")
	}
	run, err := plan.confine(t.Context(), "/usr/bin/valkey-cli", plan.args, nil)
	if err != nil {
		t.Fatal(err)
	}
	run.done()
	self, _ := os.Executable()
	want := []string{"helper", "--uid", "1001", "--gid", "1001", "--no-new-privs", "--", "/usr/bin/valkey-cli", "-s", sock, "INFO", "keyspace"}
	if run.path != self || !slices.Equal(run.args, want) {
		t.Errorf("%s %q, want %q", run.path, run.args, want)
	}
}
