package render

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// NginxMain feeds nginx/nginx.conf.tmpl.
type NginxMain struct {
	User string
}

// IPDefault feeds nginx/ip-default.conf.tmpl (one per IP address).
type IPDefault struct {
	IP string
	// TLS adds the port 443 block that refuses unknown names
	// (ssl_reject_handshake: it needs no certificate, CertPath is optional);
	// HTTP3 gives it the address's QUIC socket with reuseport, which nginx
	// takes once per address and port.
	TLS      bool
	HTTP3    bool
	CertPath string
	KeyPath  string
	// NoSNISite is the site whose certificate (CertPath) a TLS client
	// without SNI gets on the address — a reverse proxy that connects by IP
	// sends none; its Host then picks the site. A name no site has is still
	// refused when it comes as SNI.
	NoSNISite string
	// PanelHost and PanelPort make http://<panel host>/ lead to the panel.
	PanelHost string
	PanelPort int
}

// Site feeds nginx/site.conf.tmpl and apache/site.conf.tmpl.
type Site struct {
	Domain            string
	Aliases           []string
	Mode              string // fpm | apache
	IP                string
	TLS               bool
	HTTP2             bool
	HTTP3             bool
	RedirectHTTPS     bool
	RedirectWWW       string // none | to_www | to_root
	CertPath          string
	KeyPath           string
	Home              string // the account's home: nginx follows a symlink below it, the docroot's own path included, only to what the link's owner owns
	Docroot           string
	LogDir            string // <log_dir>/sites/<login>: root's, never in the account's home
	IncludeDir        string
	ClientMaxBodySize string
	StaticByNginx     bool
	ApacheBackend     string
	ApacheBackendConf string // the header nginx proves itself to the owner's Apache with: monopanel/apache/<login>.conf, root's
	FPMSocket         string
	ProxyTimeout      int      // Apache's ProxyTimeout to the pool, in seconds: a little over the pool's request_terminate_timeout
	RequestTimeout    int      // how long nginx waits for PHP (FastCGI, or the account's Apache), in seconds: a little over ProxyTimeout
	Backend           string   // a proxy site's, in one of the forms of CheckBackend: any other is left out of the render
	AllowFrom         []string // IPs/CIDRs allowed to open the site; empty = everyone
	HSTS              bool     // send Strict-Transport-Security (TLS + forced HTTPS)
	Preset            string   // wordpress | joomla | bitrix | opencart | "" (generic php-fpm locations)
	IPv6              string   // the host's IPv6 the site also listens on; empty = IPv4 only
	SecurityHeaders   bool     // X-Content-Type-Options, X-Frame-Options, Referrer-Policy on every response
	RateLimit         int      // requests per second from one address on dynamic pages; 0 = no limit
	KeepRateZone      bool     // the limit's zone keeps its name of before 0.9.18: directives of the administrator's own refer to it
	NoPHPPaths        []string // docroot-relative folders where PHP is never executed (shared folders of other accounts)
}

// SiteLogName is what the names of a site's log files begin with: its
// domain, and an underscore behind one that ends as the names of the logs'
// kinds begin (<domain>.php.error.log, <domain>.apache.access.log). The
// error log nginx has for x.php would otherwise bear the name of PHP's log
// of the site x, which is the account's to write, and be handled as one. No
// domain has an underscore, so what follows it tells the kind of every log.
func SiteLogName(domain string) string {
	if strings.HasSuffix(domain, ".php") || strings.HasSuffix(domain, ".apache") {
		return domain + "_"
	}
	return domain
}

// LogName begins the names of the site's logs in LogDir.
func (s Site) LogName() string { return SiteLogName(s.Domain) }

// UpstreamTimeout is RequestTimeout, or the 300 s every site waited before
// 0.9.14 when a caller leaves it unset: never 0, which nginx would take for
// no time at all.
func (s Site) UpstreamTimeout() int {
	if s.RequestTimeout > 0 {
		return s.RequestTimeout
	}
	return 300
}

// SiteUpstreamTemplate defines the blocks a site's server block passes PHP
// requests with (fastcgi, proxy-apache): read with nginx/site.conf.tmpl.
const SiteUpstreamTemplate = "nginx/site-upstream.tmpl"

// Plain is the site as seen by its :80 server: no TLS-only headers.
func (s Site) Plain() Site {
	s.TLS, s.HTTP3, s.HSTS = false, false, false
	return s
}

// RateZone names the limit_req zone and its key variable. A variable of nginx
// takes letters, digits and underscores, so the domain is flattened, and
// a-b.com and a.b.com come to the same: a digest of the whole name keeps them
// apart, for nginx refuses a configuration with one zone defined twice. The
// domain is cut short because the table nginx keeps its variables in has no
// room for a name of more than 46 characters (variables_hash_bucket_size).
// No name begins as the ones of FormerRateZone do, so a block that an older
// version wrote stays valid beside the ones of this version.
func (s Site) RateZone() string {
	if s.KeepRateZone {
		return s.FormerRateZone()
	}
	sum := sha256.Sum256([]byte(strings.ToLower(s.Domain)))
	flat := flatDomain(s.Domain)
	return "mpz_" + flat[:min(len(flat), rateZoneDomain)] + "_" + hex.EncodeToString(sum[:8])
}

// rateZoneDomain is how much of the domain RateZone has room for: with what
// is around it and the _key of the variable, 46 characters at most.
const rateZoneDomain = 20

// FormerRateZone is what the versions before 0.9.18 called the zone.
func (s Site) FormerRateZone() string { return "mp_" + flatDomain(s.Domain) }

// flatDomain is the domain with an underscore for every character that the
// name of a variable of nginx may not have.
func flatDomain(domain string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, strings.ToLower(domain))
}

// RateBurst is how many requests above the rate one address may make at
// once before nginx answers 429: a page loads a handful of dynamic requests
// together, so the burst is twice the rate and never below ten.
func (s Site) RateBurst() int {
	if b := s.RateLimit * 2; b > 10 {
		return b
	}
	return 10
}

// ServerNames joins the domain and its aliases for server_name.
func (s Site) ServerNames() string {
	return strings.Join(append([]string{s.Domain}, s.Aliases...), " ")
}

// ApacheAccount feeds apache/account.conf.tmpl: the whole configuration of
// an account's Apache (monopanel-apache@<login>.service), whose children run
// as the account.
type ApacheAccount struct {
	Login    string // User and Group
	Listen   string // the account's loopback address, port 81
	RunDir   string // the unit's runtime directory: pid file, lock files
	Home     string // the account's home, where .htaccess may set anything
	ErrorLog string // the Apache's own log in the account's directory of the site log tree
	SitesDir string // sites/<domain>.conf, one virtual host per site
	Backend  string // backend.conf: what nginx does not send is refused (root's, 0600)
}

// PHPIni feeds php/monopanel.ini.tmpl.
type PHPIni struct {
	Version       string
	Timezone      string
	OpcacheMemory int
	// ShortOpenTag opens <? for the copy CLI reads (see phpIniFiles).
	ShortOpenTag bool
	// NoOpcache switches OPcache off: php-fpm's copy of a PHP build whose
	// OPcache cannot check who may read a script it holds.
	NoOpcache bool
	// Global is the server-wide layer (mp php ini set) besides the keys above:
	// the pools get it as php_value, CLI and cron only from this file.
	Global []KV
}

// Welcome feeds site/index.html.tmpl (placeholder page for an empty docroot;
// deliberately shows nothing but the domain).
type Welcome struct {
	Domain string
}

// KV is an ordered php_value entry.
type KV struct {
	Key   string
	Value string
}

// FPMAccount feeds php-fpm/account.conf.tmpl: the php-fpm.conf of the
// php-fpm an account has of its own on a PHP branch
// (monopanel-php<branch>-fpm@<login>.service).
type FPMAccount struct {
	Login   string
	Version string // the PHP branch
	PoolDir string // the account's pool files, one per site
}

// Pool feeds php-fpm/pool.conf.tmpl.
type Pool struct {
	Name             string
	User             string
	Group            string
	Socket           string
	ListenOwner      string // root; the account in Apache mode, where its own Apache connects
	ListenGroup      string // nginx's
	PM               string // ondemand | dynamic | static
	MaxChildren      int
	StartServers     int
	MinSpare         int
	MaxSpare         int
	TerminateTimeout int
	Home             string
	DataDir          string
	TmpDir           string
	LogDir           string // <log_dir>/sites/<login>: the slow log (php-fpm's master) and the PHP error log
	BinDir           string
	SendmailFrom     string
	DisableFunctions string
	Values           []KV
	// SessionSocket, when set, sends PHP sessions to the account's Valkey
	// sessions instance instead of files in TmpDir.
	SessionSocket string
	// OpenBasedir confines PHP to the site's data directory; Bitrix asks for
	// it to be off (its checker flags it, updates and modules reach outside).
	OpenBasedir bool
}

// LogName begins the names of the pool's logs in LogDir.
func (p Pool) LogName() string { return SiteLogName(p.Name) }

// DefaultDisableFunctions is the per-site default; "allow exec" clears it.
const DefaultDisableFunctions = "passthru,shell_exec,system,proc_open,popen,pcntl_exec,pcntl_fork"

// MySQLConf feeds mysql/monopanel.cnf.tmpl.
type MySQLConf struct {
	RAMMB          int
	Settings       []MySQLSetting
	NativePassword bool
}

// MySQLSetting is one line of the [mysqld] section: the panel's own value or
// one the administrator set in the panel.
type MySQLSetting struct {
	Key   string
	Value string
	// Flag is an option without a value (disable_log_bin).
	Flag bool
	// Comment lines are printed above the setting, without the leading "# ".
	Comment []string
}

// Memcached feeds memcached/memcached.conf.tmpl (Debian) and
// memcached/sysconfig.tmpl (EL).
type Memcached struct {
	MemoryMB int
	MaxConn  int
	Listen   string
	User     string
}

// Sphinx feeds sphinx/sphinx.conf.tmpl and sphinx/manticore.conf.tmpl: the
// Bitrix real-time index and a local SphinxQL listener.
type Sphinx struct {
	Index   string
	Listen  string
	DataDir string
	LogDir  string
	PidFile string
	// For the systemd unit of the sphinxsearch.com build on EL.
	User       string
	InstallDir string
	ConfFile   string
}

// Firewall feeds nftables/monopanel.nft.tmpl: pre-rendered rule lines.
type Firewall struct {
	Policy string
	Except []string // per-source allows: checked before any deny
	Deny   []string
	Allow  []string // port-wide allows next to the always-open ports
	// Cut are the denies that name a source, a part of Deny: they hold for
	// the connections that are open already too. Denied4 and Denied6 are
	// their sources, none inside another, as an interval set takes them.
	Cut     []string
	Denied4 []string
	Denied6 []string
}

// Fail2ban feeds fail2ban/jail.local.tmpl.
type Fail2ban struct {
	BanTime   string
	FindTime  string
	MaxRetry  int
	PanelPort string
	Nginx     bool
	IgnoreIPs []string
	// OwnAddresses are the host's own addresses besides loopback, never
	// banned: its sites sign in to its mailboxes from them.
	OwnAddresses []string
	// Mail adds the jails for the sign-ins to the mailboxes, where the
	// panel's mail server is; PostfixUID is the uid its smtpd logs as, 0
	// when the host has none.
	Mail       bool
	PostfixUID int
	// AccessLogs are the sites' own nginx access logs, which the jail for
	// scanners reads besides the shared one.
	AccessLogs []string
	// ErrorLogs is always empty since 0.9.18, when the panel's jails stopped
	// reading error logs; an override of the template may name it.
	ErrorLogs []string
}

// Fail2banPorts feeds fail2ban/ports.conf.tmpl.
type Fail2banPorts struct {
	// SSHPort is what a ban for SSH closes: the ports sshd answers on
	// ("22,2222"), or every port while they are not known.
	SSHPort string
	// WebPorts and WebProtocol are what the nginx jails close: 80, 443, the
	// webmail's and phpMyAdmin's ports, udp too while a site serves HTTP/3.
	WebPorts    string
	WebProtocol string
}

// Crontab feeds cron/crontab.tmpl.
type Crontab struct {
	Login  string
	BinDir string
	Jobs   []CronLine
}

// CronLine is one crontab entry.
type CronLine struct {
	Schedule string
	Command  string
	Enabled  bool
	Comment  string
}

// SiteLogrotate feeds logrotate/sites.tmpl: the rotation of the site logs in
// the root-owned tree <log_dir>/sites, two stanzas per account (the servers'
// logs, the PHP error log).
type SiteLogrotate struct {
	Accounts []LogrotateAccount
	NginxPID string
	// SharedApachePID is the pid file of the distribution's Apache while it
	// still serves sites of 0.8.19 and older that have not moved to their
	// accounts' own; empty otherwise.
	SharedApachePID string
}

// LogrotateAccount is an account and its directory of site logs,
// <log_dir>/sites/<login>.
type LogrotateAccount struct {
	Login  string
	LogDir string
	// ApachePID is the pid file of the account's Apache, which writes the
	// Apache logs of its sites; empty where Apache is not installed.
	ApachePID string
}

// AppUnit feeds systemd/app.service.tmpl.
type AppUnit struct {
	Login       string
	Name        string
	Description string
	Command     string
	WorkDir     string
	EnvFile     string
	// PanelEnvFile holds Env (root-only): a unit's Environment= lines are
	// readable by every local user, in the unit file and over D-Bus
	// (systemctl show), an EnvironmentFile's content by root alone. Env stays
	// for templates overridden before the file existed.
	PanelEnvFile string
	Env          []string
	Restart      string
	// Binary is the panel's own binary, which reads EnvFile as the account
	// (mp app-exec) before it execs Command.
	Binary string
}

// ExecCommand is Command as ExecStart= carries it, so that it runs as typed:
// systemd reads every % in a command line as a specifier — date +%F would
// not load ("Invalid slot"), %s would turn into the account's shell — so a %
// is written %%. A $ stays systemd's variable reference (${PORT}, $PORT as a
// word of its own, $$ for a $), with the app's variables; but with an env
// file systemd would expand it before mp app-exec has read the file, and
// a variable set there alone would come out empty: then a $ is written $$,
// and mp app-exec --expand expands the command by systemd's rules once it
// has the file's variables too.
func (u AppUnit) ExecCommand() string {
	c := strings.ReplaceAll(u.Command, "%", "%%")
	if u.EnvFile != "" {
		c = strings.ReplaceAll(c, "$", "$$")
	}
	return c
}

// UnitDescription is Description as Description= carries it: systemd reads a
// % there as a specifier too (a "50% off" made the line fail and dropped it),
// so a % is written %%.
func (u AppUnit) UnitDescription() string {
	return strings.ReplaceAll(u.Description, "%", "%%")
}

// ValkeyUnit feeds systemd/valkey.service.tmpl: one Valkey (or Redis)
// instance of an account, configured entirely on its command line. The cache
// evicts any key and keeps nothing on disk; the sessions instance evicts only
// keys with a TTL and saves a snapshot, so a restart signs nobody out.
type ValkeyUnit struct {
	Login     string
	Purpose   string
	Name      string // <login>-<purpose>: the runtime and state directories
	Engine    string // valkey | redis
	Binary    string
	Socket    string
	DataDir   string
	MemoryMB  int
	MemoryMax int // MB, for systemd: room for the snapshot fork
	Sessions  bool
}

// RealIP feeds nginx/real-ip.conf.tmpl.
type RealIP struct {
	Cloudflare       bool
	CloudflareRanges []string
	From             []string
}

// CloudflareRanges are the edge networks published at https://www.cloudflare.com/ips/.
var CloudflareRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
	"190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

// Postfix feeds mail/main.cf.tmpl.
type Postfix struct {
	Hostname string
	// HostnameLocal makes the mail server's host name a local destination
	// (mydestination = $myhostname, …): what postfix qualifies with it
	// (myorigin) — root and the other local recipients of cron, of the
	// system's programs — is delivered on this host, through /etc/aliases.
	// Without it postfix sent that mail by SMTP to the name, which is
	// this very host: "loops back to myself", a bounce, and system mail
	// to root never arrived. False while the name is an account's domain
	// — a mail domain of the panel, a site or a site's alias of that
	// very name —, whose mail goes where the domain's goes: postfix must
	// not find a domain both in mydestination and in the virtual
	// domains, and a site's domain gets its mail at its MX. With it,
	// smtpd refuses the name's local recipients to outside clients but
	// the postmaster (the hostname_recipients table in MapsDir, which
	// main.cf reads whatever the host name, for localhost,
	// localhost.localdomain and the host's address literals): root, the
	// system's aliases and every account's login would take mail from the
	// internet otherwise, the name being in the banner.
	HostnameLocal    bool
	MapsDir          string
	MailBase         string
	MessageSizeBytes int64
	VmailUID         int
	VmailGID         int
	TLS              bool
	CertPath         string
	KeyPath          string
	RBL              []string
	// OwnAddresses are the host's own addresses besides loopback, which the
	// limits per client address leave out: 192.0.2.10, [2001:db8::10].
	OwnAddresses []string
	// Milters are smtpd_milters and non_smtpd_milters: the panel's mail
	// policy first, with default_action=tempfail of its own, then opendkim
	// when DKIM is on.
	Milters string
	// CompatLevel is "3.6", or "2" for Postfix older than 3.6.
	CompatLevel string
	// MapType is hash or lmdb, CacheType btree or lmdb: what this postfix is
	// built with.
	MapType   string
	CacheType string
	// CA is the smtp_tls_CApath / smtp_tls_CAfile line of this OS.
	CA string
	// TLSProtocols is the protocol list: ">=TLSv1.2", or the exclusion form
	// for Postfix older than 3.6, which does not know the comparison syntax
	// and switches TLS off altogether on it.
	TLSProtocols string
	// TLSGroups are the key exchange groups (tls_eecdh_auto_curves and
	// tls_ffdhe_auto_groups) where the panel sets them; nil writes nothing
	// and Postfix keeps its own defaults.
	TLSGroups *PostfixGroups
	// LoopbackOnly binds smtpd to the loopback addresses alone
	// (inet_interfaces = loopback-only: 127.0.0.1, and ::1 where the host
	// has it — Postfix takes the addresses the loopback interface carries):
	// the mail setting listen=local. Sendmail and pickup do not listen at
	// all and keep working; false is every address, as before the setting.
	LoopbackOnly bool
	// IPv4Only is inet_protocols = ipv4, for a host without IPv6 at all
	// (ipv6.disable=1, or disable_ipv6 on every interface): with all, every
	// postfix command there warns "disabling IPv6 name/address support".
	// False is all, as before.
	IPv4Only bool
	// QuotaStatus is the socket of dovecot's quota-status service, a path in
	// the queue directory: smtpd asks it whether a mailbox has room. Empty
	// when the dovecot.conf rendered with this one has no such service (an
	// override from before 0.9.18): asking nobody would hold up every
	// recipient.
	QuotaStatus string
}

// PostfixGroups are Postfix's key exchange groups. Both parameters are
// global: smtpd and the smtp client use them.
type PostfixGroups struct {
	EECDH string
	FFDHE string
}

// PostfixMaster feeds mail/master.cf.tmpl. Port25 is off on hosts where
// something else already owns the SMTP port.
type PostfixMaster struct {
	MapsDir string
	TLS     bool
	Port25  bool
	// PickupCleanup is the cleanup service local submissions go through,
	// PickupDaemonName its {daemon_name}, PickupHeaderChecks its
	// header_checks table (the mail policy's, internal/mailpolicy).
	PickupCleanup      string
	PickupDaemonName   string
	PickupHeaderChecks string
}

// Dovecot feeds mail/dovecot.conf.tmpl (2.3 syntax).
type Dovecot struct {
	Hostname   string
	MailBase   string
	UsersFile  string
	VmailUser  string
	VmailUID   int
	VmailGID   int
	TLS        bool
	CertPath   string
	KeyPath    string
	POP3       bool
	Postmaster string
	// CurveList is ssl_curve_list (the key exchange groups); "" writes
	// none and dovecot takes the library's defaults.
	CurveList string
	// Listen is dovecot's listen: "" is every address ("*, ::", as before
	// the mail setting listen), "*" every IPv4 one, for a host without IPv6
	// at all; the setting listen=local names the loopback addresses the
	// host has ("127.0.0.1, ::1", or "127.0.0.1" where it has no IPv6 —
	// dovecot fails to start on an address it cannot bind).
	Listen string
}

// OpenDKIM feeds mail/opendkim.conf.tmpl.
type OpenDKIM struct {
	Socket       string
	KeyTable     string
	SigningTable string
	TrustedHosts string
}

// Roundcube feeds mail/roundcube.inc.php.tmpl.
type Roundcube struct {
	DSN         string
	IMAPHost    string
	SMTPHost    string
	SieveHost   string
	VerifyPeer  bool
	SupportURL  string
	ProductName string
	DESKey      string
	Domain      string
	TempDir     string
	Plugins     []string
}

// RoundcubeVisitor feeds mail/roundcube_visitor.php.tmpl, the panel's own
// plugin of the webmail.
type RoundcubeVisitor struct {
	// MailHost is the mail server as config.inc.php names it, in lower case:
	// a host name or localhost.
	MailHost string
}

// Webmail feeds mail/webmail.conf.tmpl: Roundcube on a port of the mail host,
// so a webmail needs no DNS record of its own.
type Webmail struct {
	IP                string
	Port              int
	ServerName        string
	CertPath          string
	KeyPath           string
	Home              string // the site owner's home, as Site.Home
	Docroot           string
	LogDir            string // the site owner's <log_dir>/sites/<login>
	Socket            string
	ClientMaxBodySize string
	Cookies           CookieFilter // the cookies PHP gets
}

// PhpMyAdmin feeds the templates of phpmyadmin/: the nginx server block on
// its port, its php-fpm pool, config.inc.php and the panel's sign-in script.
type PhpMyAdmin struct {
	// nginx
	Port       int
	ServerName string
	CertPath   string
	KeyPath    string
	Docroot    string
	Socket     string // the pool's socket
	// the pool
	Name             string
	User             string
	ListenGroup      string
	Tree             string
	StateDir         string
	RunDir           string
	DisableFunctions string
	// config.inc.php
	Secret      string // blowfish_secret, 64 hex digits
	MySQLSocket string
	// the sign-in script
	TicketDir string
	LogoutDir string
}
