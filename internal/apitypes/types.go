// Package apitypes holds the request/response bodies shared by the API
// server, the Go CLI client and (via OpenAPI) the TypeScript client.
package apitypes

import (
	"time"

	"monopanel/internal/acme"
	"monopanel/internal/jobs"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
	"monopanel/internal/sysinfo"
	"monopanel/internal/systemd"
)

// Health is the public liveness answer.
type Health struct {
	Status  string    `json:"status"`
	Version string    `json:"version,omitempty" doc:"Panel version; only for an authenticated caller"`
	Time    time.Time `json:"time"`
}

// Principal is the authenticated caller.
type Principal struct {
	UserID int64    `json:"user_id,omitempty"`
	Login  string   `json:"login"`
	Role   string   `json:"role"`
	Via    string   `json:"via"` // peercred | token | session
	Scopes []string `json:"scopes,omitempty"`
	// The API token the request came with (via token), as GET /tokens lists
	// it: mp whoami names it, so a script's token can be found and revoked.
	TokenID   int64  `json:"token_id,omitempty" doc:"ID of the API token the request came with (via token)"`
	TokenName string `json:"token_name,omitempty" doc:"Name of that API token"`
}

// PanelStatus describes the panel process.
type PanelStatus struct {
	Version       string         `json:"version"`
	UptimeSeconds float64        `json:"uptime_seconds"`
	SchemaVersion int            `json:"schema_version"`
	Jobs          map[string]int `json:"jobs"`
	Users         map[string]int `json:"users"`
	AgentOK       bool           `json:"agent_ok"`
	AgentVersion  string         `json:"agent_version,omitempty"`
	AgentError    string         `json:"agent_error,omitempty"`
	// ListenVia is where the HTTPS listener came from: the socket unit that
	// keeps the port bound while the API restarts, or the API's own, which
	// leaves the port free then. Empty before the API listens.
	ListenVia string `json:"listen_via,omitempty" enum:"socket,itself" doc:"Where the HTTPS port comes from: socket (monopanel-api.socket, bound while the API restarts) or itself (the API's own listener)"`
}

// The values of PanelStatus.ListenVia.
const (
	ListenViaSocket = "socket"
	ListenViaItself = "itself"
)

// SystemStatus is the dashboard payload.
type SystemStatus struct {
	Panel    PanelStatus      `json:"panel"`
	Host     *sysinfo.Info    `json:"host,omitempty"`
	Services []systemd.Status `json:"services,omitempty"`
}

// LoginRequest is the login form.
type LoginRequest struct {
	Login    string `json:"login" minLength:"1" maxLength:"64"`
	Password string `json:"password" minLength:"1" maxLength:"1024"`
	Code     string `json:"totp_code,omitempty" maxLength:"8" doc:"Required when 2FA is enabled (error detail: totp_required)"`
}

// LoginResponse returns who you are.
type LoginResponse struct {
	Principal Principal   `json:"principal"`
	User      *store.User `json:"user"`
}

// CreateUserRequest creates a panel account and its unix user.
type CreateUserRequest struct {
	Login    string `json:"login" pattern:"^[a-z_][a-z0-9_-]{0,31}$" doc:"Unix-compatible login"`
	Password string `json:"password,omitempty" minLength:"8" maxLength:"1024"`
	Email    string `json:"email,omitempty" format:"email"`
	Role     string `json:"role,omitempty" enum:"admin,user" default:"user"`
	Shell    bool   `json:"shell,omitempty" doc:"Allow SSH shell (otherwise SFTP only)"`
	QuotaMB  *int   `json:"quota_mb,omitempty" minimum:"0"`
}

// UserWithJob is returned by create: the record plus the provisioning job.
type UserWithJob struct {
	User  *store.User `json:"user"`
	JobID int64       `json:"job_id,omitempty"`
}

// CreateTokenRequest mints an API token.
type CreateTokenRequest struct {
	Name          string   `json:"name" minLength:"1" maxLength:"64"`
	User          string   `json:"user,omitempty" pattern:"^[a-z_][a-z0-9_-]{0,31}$" doc:"Account the token acts as; another account for administrators only (an ordinary account may name only itself). Root on the local socket has no account of its own: without this the single administrator is used."`
	Scopes        []string `json:"scopes,omitempty"`
	ExpiresInDays int      `json:"expires_in_days,omitempty" minimum:"0" maximum:"3650"`
	// CurrentPassword guards what outlives a browser session.
	CurrentPassword string `json:"current_password,omitempty" maxLength:"1024" doc:"Your current password: required when a browser session makes the token, a command in the web console included; not over the local socket and not with an API token"`
}

// CreateTokenResponse returns the plaintext token exactly once.
type CreateTokenResponse struct {
	Token  string          `json:"token"`
	Record *store.APIToken `json:"record"`
}

// ServiceActionRequest acts on a unit.
type ServiceActionRequest struct {
	Action string `json:"action" enum:"start,stop,reload,restart,reload-or-restart,enable,disable"`
}

// StackComponent describes one installable component.
type StackComponent struct {
	Name      string          `json:"name"`
	Installed bool            `json:"installed"`
	Version   string          `json:"version,omitempty"`
	Service   *systemd.Status `json:"service,omitempty"`
	// Kind groups the listing: web, db, php, security, tool.
	Kind string `json:"kind,omitempty"`
	// Removable components can be uninstalled from the panel (the tools).
	Removable bool `json:"removable,omitempty"`
	// Instances counts the servers of a component that runs one per account
	// (Apache: monopanel-apache@<login>, one for each account with sites in
	// Apache mode) and how many of them run. Service is empty then, but
	// while the move of an upgrade onto the accounts' Apaches has not
	// finished: it is the shared apache2.service that still serves the sites
	// that wait (Instances.Waiting).
	Instances *StackInstances `json:"instances,omitempty"`
	// Upgrade is the update its repositories offer (mp stack upgrade).
	Upgrade *StackUpgrade `json:"upgrade,omitempty"`
}

// UpgradeComponent is how mp stack upgrade names the row's component, the
// one that installs its update and restarts its service after a check:
// nginx, apache, php or db; "" for a row it does not upgrade (fail2ban, the
// tools), whose service on a replaced binary only a restart by hand brings
// onto the new one. The web UI's Stack page maps the rows the same way.
func (c StackComponent) UpgradeComponent() string {
	switch {
	case c.Upgrade != nil:
		return c.Upgrade.Component
	case c.Name == "nginx" || c.Name == "apache":
		return c.Name
	case c.Kind == "php":
		return "php"
	case c.Kind == "db":
		return "db"
	}
	return ""
}

// StackInstances is how many of a component's per-account servers run;
// Replaced, how many of the running ones on a binary an upgrade replaced
// (they run the old code until mp stack upgrade restarts them); Waiting,
// how many sites wait for the move of an upgrade onto their accounts'
// Apaches — an account all of whose sites wait has no Apache yet, and is
// not in Total.
type StackInstances struct {
	Running  int `json:"running"`
	Total    int `json:"total"`
	Replaced int `json:"replaced,omitempty"`
	Waiting  int `json:"waiting,omitempty" doc:"Sites that wait for the move of an upgrade onto their accounts' Apaches; the shared apache2.service serves them (the row's service)"`
}

// StackInstallRequest installs a component.
type StackInstallRequest struct {
	Component string `json:"component" enum:"nginx,apache,percona,mysql,fail2ban,memcached,jpegoptim,git,composer,sphinx,valkey"`
}

// MemcachedSettings is the panel's memcached configuration.
type MemcachedSettings struct {
	Installed      bool `json:"installed"`
	MemoryMB       int  `json:"memory_mb" minimum:"16" maximum:"65536" doc:"Cache size in MB (-m)"`
	MaxConnections int  `json:"max_connections" minimum:"64" maximum:"65536" doc:"Simultaneous connections (-c)"`
}

// MemcachedUpdate changes the memcached configuration.
type MemcachedUpdate struct {
	MemoryMB       int `json:"memory_mb" minimum:"16" maximum:"65536" doc:"Cache size in MB (-m)"`
	MaxConnections int `json:"max_connections" minimum:"64" maximum:"65536" doc:"Simultaneous connections (-c)"`
}

// What became of the table that holds the accounts to the lists of the
// shared services (ServiceAccess.Table).
const (
	AccessTableLoaded   = "loaded"
	AccessTableMissing  = "missing"
	AccessTableOutdated = "outdated"
	AccessTableUnknown  = "unknown"
)

// ServiceAccess tells which accounts connect to a service all of them share.
type ServiceAccess struct {
	Service   string `json:"service" enum:"memcached,sphinx"`
	Installed bool   `json:"installed"`
	Address   string `json:"address" doc:"Where sites find it, e.g. 127.0.0.1:11211"`
	// Accounts share everything in the service: it has no passwords.
	Accounts []string `json:"accounts" doc:"Accounts that may connect; each of them reads and changes everything in it"`
	Others   []string `json:"others" doc:"The other hosting accounts: their connections are refused"`
	// Table tells whether the server holds the accounts to the list.
	Table      string `json:"table,omitempty" enum:"loaded,missing,outdated,unknown" doc:"The nftables table that refuses the others: loaded; missing — everybody connects; outdated — made for other accounts than there are now; unknown — nft did not answer (table_error)"`
	TableError string `json:"table_error,omitempty"`
	Refused    int64  `json:"refused,omitempty" doc:"Connections of accounts not on the list refused since the table was loaded"`
}

// ServiceAccessChange puts accounts on the list of a shared service and
// takes others off it.
type ServiceAccessChange struct {
	Allow []string `json:"allow,omitempty" maxItems:"1000" doc:"Logins of accounts that may connect from now on"`
	Deny  []string `json:"deny,omitempty" maxItems:"1000" doc:"Logins of accounts that may no longer: their open connections are reset"`
}

// JobRef points at an asynchronous job.
type JobRef struct {
	JobID int64 `json:"job_id"`
}

// JobEvent is the SSE payload.
type JobEvent = jobs.Event

// IssueCertificateRequest orders an ACME certificate (HTTP-01).
type IssueCertificateRequest struct {
	Names     []string `json:"names" minItems:"1" maxItems:"100" doc:"Hostnames; the first one names the certificate"`
	Email     string   `json:"email,omitempty" format:"email" doc:"ACME account contact; remembered for later orders"`
	Staging   bool     `json:"staging,omitempty" doc:"Use the Let's Encrypt staging directory (untrusted test certificates)"`
	Directory string   `json:"directory,omitempty" format:"uri" doc:"Custom ACME directory URL"`
	KeyType   string   `json:"key_type,omitempty" enum:"ec384,rsa3072,rsa4096,ec256,rsa2048" default:"ec384" doc:"Key of the certificate: ECDSA P-384 (default), RSA-3072 or RSA-4096 — the minimum is ECDSA P-384 / RSA-3072. ec256 and rsa2048 are accepted for older integrations and ordered as ec384 and rsa3072"`
	AutoRenew *bool    `json:"auto_renew,omitempty"`
	DNS       string   `json:"dns,omitempty" doc:"DNS provider name for DNS-01 (required for wildcards)"`
	CA        string   `json:"ca,omitempty" doc:"Certificate authority: letsencrypt, letsencrypt-staging or the name of one added with its keys (GET /ssl/authorities). Empty: the one this certificate is renewed at already, else the default. Not together with staging or directory"`
}

// Authority is a certificate authority that takes orders with the keys of a
// subscription (ACME external account binding), as Sectigo does. The key is
// stored encrypted and never returned.
type Authority struct {
	store.Authority
	Default      bool     `json:"default" doc:"New certificates are ordered here"`
	Certificates []string `json:"certificates" doc:"Certificates ordered here and renewed here"`
}

// Authorities lists the certificate authorities added with their keys, and
// says where new certificates are ordered.
type Authorities struct {
	Default     string      `json:"default" doc:"CA of new certificates: letsencrypt or the name of an authority"`
	Authorities []Authority `json:"authorities"`
}

// AuthorityRequest adds a certificate authority: its ACME directory and the
// keys of the subscription, which the panel proves by making its account at
// the CA before it stores anything.
type AuthorityRequest struct {
	Name         string `json:"name" pattern:"^[a-z0-9][a-z0-9_-]{0,31}$" doc:"Name in the panel, e.g. sectigo"`
	DirectoryURL string `json:"directory_url,omitempty" format:"uri" doc:"ACME directory (Server URL); https://acme.sectigo.com/v2/DV when empty"`
	EABKeyID     string `json:"eab_kid" maxLength:"512" doc:"EAB key id (EAB MAC ID)"`
	EABKey       string `json:"eab_hmac_key" maxLength:"4096" doc:"EAB key (EAB MAC key), base64; stored encrypted, never returned"`
	Email        string `json:"email,omitempty" format:"email" doc:"ACME account contact; remembered for later orders"`
	Default      bool   `json:"default,omitempty" doc:"Order new certificates here"`
}

// AuthorityKeysRequest puts other keys in the place of an authority's: the
// panel makes a new account with them.
type AuthorityKeysRequest struct {
	EABKeyID string `json:"eab_kid" maxLength:"512" doc:"EAB key id (EAB MAC ID)"`
	EABKey   string `json:"eab_hmac_key" maxLength:"4096" doc:"EAB key (EAB MAC key), base64; stored encrypted, never returned"`
	Email    string `json:"email,omitempty" format:"email" doc:"ACME account contact; remembered for later orders"`
}

// AuthorityDefaultRequest chooses where new certificates are ordered.
type AuthorityDefaultRequest struct {
	Default string `json:"default" doc:"letsencrypt or the name of an authority"`
}

// DNSProviderRequest registers DNS API credentials for DNS-01.
type DNSProviderRequest struct {
	Name        string            `json:"name" pattern:"^[a-z0-9][a-z0-9_-]{0,31}$"`
	Type        string            `json:"type" doc:"cloudflare, hetzner, digitalocean, gandiv5, desec, namecheap, rfc2136"`
	Credentials map[string]string `json:"credentials" doc:"environment variables of the lego provider"`
}

// CertificateWithJob is returned by issue/renew.
type CertificateWithJob struct {
	Certificate *store.Certificate `json:"certificate"`
	JobID       int64              `json:"job_id"`
}

// TLSInfo describes the certificate the panel itself serves on :8443.
// Source "acme" is a stored certificate of the hostname — issued through
// ACME or imported alike (PanelTLS.Record.Kind tells which); "selfsigned"
// is the panel's fallback.
type TLSInfo struct {
	Hostname    string        `json:"hostname"`
	Source      string        `json:"source"` // acme | selfsigned
	Certificate acme.CertInfo `json:"certificate"`
}

// PanelTLS is the panel's own certificate: what it serves now, the stored
// record behind it (an order in progress, an error) and the DNS providers
// available for DNS-01.
type PanelTLS struct {
	TLSInfo
	Record       *store.Certificate `json:"record,omitempty" doc:"Stored certificate named after the panel hostname, if any"`
	DNSProviders []string           `json:"dns_providers"`
}

// PanelTLSIssueRequest orders a certificate for the panel hostname.
type PanelTLSIssueRequest struct {
	Email   string `json:"email,omitempty" format:"email" doc:"ACME account contact; remembered for later orders"`
	Staging bool   `json:"staging,omitempty" doc:"Let's Encrypt staging directory (untrusted test certificate)"`
	DNS     string `json:"dns,omitempty" doc:"DNS provider name for DNS-01; without it HTTP-01 via the nginx webroot"`
	KeyType string `json:"key_type,omitempty" enum:"ec384,rsa3072,rsa4096,ec256,rsa2048" default:"ec384" doc:"Key of the certificate: ECDSA P-384 (default), RSA-3072 or RSA-4096; ec256 and rsa2048 are ordered as ec384 and rsa3072"`
	CA      string `json:"ca,omitempty" doc:"Certificate authority: letsencrypt, letsencrypt-staging or the name of one added with its keys. Empty: the one the certificate is renewed at already, else the default. Not together with staging"`
}

// TLSPolicy is the server-wide key exchange and certificate policy (GET
// /ssl/policy): the switch of hybrid post-quantum key exchange, what it does
// on each endpoint of this host, the certificate minimum and how many
// certificates are still below it.
type TLSPolicy struct {
	PostQuantum  bool          `json:"post_quantum" doc:"Hybrid post-quantum key exchange first (X25519MLKEM768 for TLS, mlkem768x25519 / sntrup761x25519 for SSH) wherever the host can do it"`
	EarlyRenewal bool          `json:"early_renewal" doc:"Renew ACME certificates below the minimum ahead of time, a few at a time"`
	Minimum      string        `json:"minimum" doc:"The certificate minimum (read-only)"`
	Endpoints    []TLSEndpoint `json:"endpoints"`
	// The certificates whose key is below the minimum: all of them; the
	// ACME ones the panel renews ahead of time — valid, more than 30 days
	// from their end (of which EarlyFailed were not renewed on the last try
	// of the past week — a name that did not point here, or an order that
	// failed — and wait a week); the ACME ones within 30 days of their end,
	// which the ordinary renewal takes at the minimum (of which
	// RenewSoonFailed failed on the last try); the imported ones that only
	// a stronger import replaces.
	BelowMinimum         int `json:"below_minimum"`
	WaitingEarlyRenewal  int `json:"waiting_early_renewal"`
	EarlyFailed          int `json:"early_failed"`
	RenewSoon            int `json:"renew_soon" doc:"ACME certificates below the minimum within 30 days of their end: the ordinary renewal orders them at the minimum"`
	RenewSoonFailed      int `json:"renew_soon_failed" doc:"Of renew_soon, those whose last renewal failed (mp ssl list says why)"`
	ImportedBelowMinimum int `json:"imported_below_minimum"`
}

// TLSEndpoint is the key exchange of one kind of server on this host.
// State: active (the hybrid is offered first), off (the switch is off;
// Reason own when the server offers a hybrid of its own, in Group),
// unavailable (the host cannot: Reason openssl, postfix, openssh, fips or
// policy, with Version and Upgrade), not_installed, refused (the service
// did not take the panel's list, or offers no hybrid although it should:
// Detail says why; Reason pending when no apply has put the panel's list in
// effect yet, restart when nginx's master runs an older OpenSSL than the
// one on disk and has to be restarted, reload when nginx's master refuses
// its configuration on reload for another reason, which its error log
// names and which a restart would not cure).
type TLSEndpoint struct {
	Name    string `json:"name" enum:"nginx,smtp,imap,panel,ssh"`
	State   string `json:"state" enum:"active,off,unavailable,not_installed,refused"`
	Group   string `json:"group,omitempty" doc:"The hybrid offered first, or what the server offers instead"`
	Reason  string `json:"reason,omitempty" doc:"Why unavailable: openssl, postfix, openssh, fips or policy; for off: own (the server offers a hybrid itself); for refused: pending (not applied yet), restart (restart nginx first), reload (nginx refuses its configuration on reload: its error log first, no restart) or not_reloaded (sshd was not reloaded after the panel took its list back and offers that list until it is)"`
	Version string `json:"version,omitempty" doc:"The version the reason is about"`
	Upgrade string `json:"upgrade,omitempty" doc:"The release of this OS that brings what is missing"`
	Detail  string `json:"detail,omitempty"`
}

// TLSPolicyUpdate changes the policy (PUT /ssl/policy); a field left out
// stays as it is.
type TLSPolicyUpdate struct {
	PostQuantum  *bool `json:"post_quantum,omitempty" doc:"On or off; giving it applies the policy again (a job), also to retry after a refusal"`
	EarlyRenewal *bool `json:"early_renewal,omitempty"`
}

// TLSPolicyChange is the answer to a change: the policy, and the job that
// applies the key exchange to the servers (0 when there is none).
type TLSPolicyChange struct {
	Policy TLSPolicy `json:"policy"`
	JobID  int64     `json:"job_id,omitempty"`
}

// PanelTLSImportRequest installs an existing certificate for the panel hostname.
type PanelTLSImportRequest struct {
	Certificate string `json:"certificate" minLength:"1" doc:"PEM: leaf certificate followed by intermediates"`
	PrivateKey  string `json:"private_key" minLength:"1" doc:"PEM private key"`
}

// SiteTLSIssueRequest orders a certificate for a site (domain and aliases).
type SiteTLSIssueRequest struct {
	Staging bool   `json:"staging,omitempty" doc:"Let's Encrypt staging directory (untrusted test certificate)"`
	DNS     string `json:"dns,omitempty" doc:"DNS provider name for DNS-01; without it HTTP-01 via the nginx webroot"`
	Email   string `json:"email,omitempty" format:"email"`
	CA      string `json:"ca,omitempty" doc:"Certificate authority: letsencrypt, letsencrypt-staging or the name of one added with its keys. Empty: the one the certificate is renewed at already, else the default. Not together with staging"`
}

// PHPInstallRequest installs a PHP branch.
type PHPInstallRequest struct {
	Version string `json:"version" pattern:"^[578]\\.[0-9]$" doc:"Branch such as 8.4"`
}

// PHPVersions lists installed branches and the availability matrix.
type PHPVersions struct {
	Installed []*store.PHPVersion        `json:"installed"`
	Available []osprofile.PHPVersionInfo `json:"available"`
}

// SiteRequest creates a site. Unset optional fields take panel defaults.
type SiteRequest struct {
	Domain          string            `json:"domain" doc:"Primary hostname"`
	User            string            `json:"user,omitempty" doc:"Owner login: an administrator names the account; an ordinary account gets its own, and naming another one is refused (403)"`
	Aliases         []string          `json:"aliases,omitempty"`
	WWW             bool              `json:"www,omitempty" doc:"Add www.<domain> alias"`
	Mode            string            `json:"mode,omitempty" enum:"fpm,apache,proxy"`
	Backend         string            `json:"backend,omitempty" doc:"proxy mode: http://127.0.0.1:PORT or http://unix:/path.sock: — a socket in the account's home; only an administrator names one elsewhere, or the port of a service the accounts share (memcached, Sphinx)"`
	PHPVersion      string            `json:"php_version,omitempty"`
	Docroot         string            `json:"docroot,omitempty" doc:"Subdirectory of the site root, e.g. public"`
	IP              string            `json:"ip,omitempty"`
	IPv6            string            `json:"ipv6,omitempty" doc:"IPv6 address of this host the site also listens on; none = IPv4 only; unset = the host's first global IPv6, if any"`
	SSL             string            `json:"ssl,omitempty" enum:"auto,none"`
	HTTP2           *bool             `json:"http2,omitempty"`
	HTTP3           *bool             `json:"http3,omitempty"`
	RedirectHTTPS   *bool             `json:"redirect_https,omitempty"`
	RedirectWWW     string            `json:"redirect_www,omitempty" enum:"none,to_www,to_root"`
	StaticByNginx   *bool             `json:"static_by_nginx,omitempty"`
	FPMPM           string            `json:"fpm_pm,omitempty" enum:"ondemand,dynamic,static"`
	FPMMaxChildren  int               `json:"fpm_max_children,omitempty" minimum:"1" maximum:"512"`
	PHPIni          map[string]string `json:"php_ini,omitempty"`
	AllowExec       *bool             `json:"allow_exec,omitempty"`
	ClientMaxBody   string            `json:"client_max_body,omitempty" pattern:"^[0-9]+[kKmMgG]?$"`
	SecurityHeaders *bool             `json:"security_headers,omitempty" doc:"Send X-Content-Type-Options, X-Frame-Options and Referrer-Policy"`
	RateLimit       *int              `json:"rate_limit,omitempty" minimum:"0" maximum:"10000" doc:"Requests per second from one address on dynamic pages; 0 = no limit"`
	AllowFrom       []string          `json:"allow_from,omitempty" maxItems:"64" doc:"Only these IPs/CIDRs may open the site (empty = everyone); ACME challenges stay reachable"`
	Preset          string            `json:"preset,omitempty" doc:"CMS preset: wordpress, joomla, bitrix, opencart (empty = generic php-fpm)"`
}

// SiteUpdateRequest patches a site; every field is optional.
type SiteUpdateRequest struct {
	Aliases         *[]string         `json:"aliases,omitempty"`
	Mode            string            `json:"mode,omitempty" enum:"fpm,apache,proxy"`
	Backend         string            `json:"backend,omitempty"`
	PHPVersion      string            `json:"php_version,omitempty"`
	Docroot         *string           `json:"docroot,omitempty"`
	IP              string            `json:"ip,omitempty"`
	IPv6            *string           `json:"ipv6,omitempty" doc:"IPv6 address of this host the site also listens on; \"\" or none = IPv4 only"`
	SSL             string            `json:"ssl,omitempty" enum:"auto,none"`
	HTTP2           *bool             `json:"http2,omitempty"`
	HTTP3           *bool             `json:"http3,omitempty"`
	RedirectHTTPS   *bool             `json:"redirect_https,omitempty"`
	RedirectWWW     string            `json:"redirect_www,omitempty" enum:"none,to_www,to_root"`
	StaticByNginx   *bool             `json:"static_by_nginx,omitempty"`
	FPMPM           string            `json:"fpm_pm,omitempty" enum:"ondemand,dynamic,static"`
	FPMMaxChildren  int               `json:"fpm_max_children,omitempty" minimum:"1" maximum:"512"`
	PHPIni          map[string]string `json:"php_ini,omitempty" doc:"Merged into the site ini; empty value removes a key"`
	AllowExec       *bool             `json:"allow_exec,omitempty"`
	ClientMaxBody   string            `json:"client_max_body,omitempty" pattern:"^[0-9]+[kKmMgG]?$"`
	AllowFrom       *[]string         `json:"allow_from,omitempty" maxItems:"64" doc:"Replace the IP allow-list; [] opens the site to everyone"`
	SecurityHeaders *bool             `json:"security_headers,omitempty" doc:"Send X-Content-Type-Options, X-Frame-Options and Referrer-Policy"`
	RateLimit       *int              `json:"rate_limit,omitempty" minimum:"0" maximum:"10000" doc:"Requests per second from one address on dynamic pages; 0 = no limit"`
	Preset          *string           `json:"preset,omitempty" doc:"CMS preset: wordpress, joomla, bitrix, opencart or \"\" for generic"`
	SessionStore    string            `json:"session_store,omitempty" enum:"files,valkey" doc:"Where PHP keeps sessions: files in the account's tmp, or its Valkey sessions instance (needs the redis extension of the site's PHP)"`
	Certificate     string            `json:"certificate,omitempty" maxLength:"253" doc:"Administrators: serve this certificate (id or name) and keep it — one issued or renewed later for the site's names does not take its place; auto lets the panel choose again"`
	DefaultTLS      *bool             `json:"default_tls,omitempty" doc:"Administrators: TLS clients without SNI on the site's address (a reverse proxy that connects by IP) get this site's certificate, and their Host header picks the site; one site per address — setting it takes it off the others"`
}

// SiteMoveIPRequest moves the sites of one address to another: after the
// host's address changed, nginx cannot bind the old one, and one site at a
// time does not pass the configuration check while the others still name it.
type SiteMoveIPRequest struct {
	From string `json:"from,omitempty" doc:"Address the sites listen on now; empty = every address this host no longer has"`
	To   string `json:"to" doc:"Address of this host the sites move to"`
}

// SiteMoveIPResponse lists the sites being moved.
type SiteMoveIPResponse struct {
	JobID int64    `json:"job_id"`
	Sites []string `json:"sites"`
}

// SiteWithJob is returned by mutations.
type SiteWithJob struct {
	Site  *store.Site `json:"site"`
	JobID int64       `json:"job_id,omitempty"`
}

// DatabaseRequest creates a database with its primary account.
type DatabaseRequest struct {
	Name       string `json:"name" pattern:"^[a-z0-9_]{1,24}$" doc:"Suffix; the full name is <login>_<name>"`
	User       string `json:"user,omitempty" doc:"Owner login: an administrator names the account; an ordinary account gets its own, and naming another one is refused (403)"`
	Password   string `json:"password,omitempty" minLength:"8" maxLength:"128"`
	LegacyAuth *bool  `json:"legacy_auth,omitempty" doc:"Use mysql_native_password (PHP < 7.4); default: auto by the owner's sites"`
	Remote     bool   `json:"remote,omitempty" doc:"Also allow connections from other hosts: not supported yet (MySQL listens on localhost only), the request is refused"`
	Site       string `json:"site,omitempty" doc:"Link the database with this site of the owner (its domain): the site then counts the database's size; it changes nothing else, a backup of the site takes every database of its account"`
}

// DatabaseUpdateRequest changes what the panel records about a database.
type DatabaseUpdateRequest struct {
	Site *string `json:"site,omitempty" doc:"The site of the database's owner (its domain) the database belongs to, for the site's size; empty unlinks it, absent leaves it as it is"`
}

// DatabaseResponse returns the database and, once, the generated password.
type DatabaseResponse struct {
	Database *store.Database `json:"database"`
	Password string          `json:"password,omitempty"`
	DSN      string          `json:"dsn,omitempty"`
	// Rekeyed: databases-create found the owner's database already there and
	// set the new password on its accounts; the old one no longer works.
	Rekeyed bool `json:"rekeyed,omitempty" doc:"The owner's database existed already: its accounts got the new password, and the old one no longer works"`
}

// DBAdoptRequest names a MySQL account to record as one of a database's.
type DBAdoptRequest struct {
	Account string `json:"account" pattern:"^[A-Za-z0-9_.$-]{1,32}@[A-Za-z0-9_.%:-]{1,255}$" doc:"The MySQL account as name@host, e.g. bitrix0@localhost (mp doctor and the database list name the unrecorded ones)"`
}

// PasswordRequest sets a new password (generated when empty).
type PasswordRequest struct {
	Password string `json:"password,omitempty" minLength:"8" maxLength:"128"`
}

// DBEngineStatus describes the database server.
type DBEngineStatus struct {
	Installed bool              `json:"installed"`
	Instance  *store.DBInstance `json:"instance,omitempty"`
	Service   *systemd.Status   `json:"service,omitempty"`
	Databases int               `json:"databases"`
}

// CronRequest adds a cron job.
type CronRequest struct {
	Schedule string `json:"schedule" minLength:"1" maxLength:"64" doc:"5-field cron expression (minute hour day-of-month month day-of-week: numbers, jan-dec, sun-sat, *, ranges, lists, steps after * or a range) or @reboot, @yearly, @annually, @monthly, @weekly, @daily, @midnight, @hourly"`
	Command  string `json:"command" minLength:"1" maxLength:"998" doc:"One line, without control characters; with the comment behind it (\"  # \" and the comment) at most 998 bytes, which the cron of Debian and Ubuntu reads after the schedule"`
	Comment  string `json:"comment,omitempty" maxLength:"120" doc:"One line, without control characters"`
	Enabled  *bool  `json:"enabled,omitempty"`
}

// CronUpdateRequest edits a cron job.
type CronUpdateRequest struct {
	Schedule string  `json:"schedule,omitempty" maxLength:"64" doc:"As in cron-create"`
	Command  string  `json:"command,omitempty" maxLength:"1000" doc:"One line, without control characters; a new or changed command is held to cron-create's limit, at most 998 bytes together with the comment. Up to 1000 characters pass the schema: older versions stored that much, and such a job sent back unchanged — rescheduled or switched off — is not refused"`
	Comment  *string `json:"comment,omitempty" maxLength:"120" doc:"One line, without control characters; empty removes it"`
	Enabled  *bool   `json:"enabled,omitempty"`
}

// SSHClientHeader carries, over the local socket, the address of the SSH
// session mp runs in: the API sees no address there, and the firewall's guard
// against a lockout has to know which one the administrator would lose.
const SSHClientHeader = "X-MonoPanel-SSH-Client"

// FirewallRuleRequest adds an allow/deny rule.
type FirewallRuleRequest struct {
	Kind    string `json:"kind" enum:"allow,deny"`
	Proto   string `json:"proto,omitempty" enum:"tcp,udp,any"`
	Port    string `json:"port,omitempty" doc:"N or N-M, 1-65535 with N<=M; a rule needs a port or a source"`
	Source  string `json:"source,omitempty" doc:"IP or CIDR (not loopback); a rule needs a port or a source"`
	Comment string `json:"comment,omitempty" maxLength:"120"`
}

// BanRequest bans or unbans an address.
type BanRequest struct {
	IP string `json:"ip" minLength:"1"`
}

// JailStatus is one fail2ban jail.
type JailStatus struct {
	Name   string   `json:"name"`
	Banned int      `json:"banned"`
	Total  int      `json:"total"`
	IPs    []string `json:"ips,omitempty"`
}

// Fail2banStatus summarises fail2ban.
type Fail2banStatus struct {
	Installed bool         `json:"installed"`
	Running   bool         `json:"running"`
	Jails     []JailStatus `json:"jails"`
	Trusted   []string     `json:"trusted" doc:"Addresses and networks fail2ban never bans (ignoreip), besides loopback; the same list as the top-level trusted"`
}

// The states of the panel's nftables table (FirewallStatus.Table).
const (
	FirewallTableOff      = "off"
	FirewallTableLoaded   = "loaded"
	FirewallTableMissing  = "missing"
	FirewallTableChanged  = "changed"
	FirewallTableOutdated = "outdated"
	FirewallTableUnknown  = "unknown"
)

// FirewallStatus is the firewall page.
type FirewallStatus struct {
	Enabled bool `json:"enabled"`
	Active  bool `json:"active" doc:"nftables table currently loaded"`
	// Table says more than Active: monopanel-firewall.service stays active
	// also when something else emptied nft's rules after it.
	Table     string `json:"table" enum:"off,loaded,missing,changed,outdated,unknown" doc:"The panel's nftables table: off (the firewall is off), loaded (as the panel wrote it), missing (the firewall is on, but its table is gone: nft flush ruleset ran, or nftables.service was stopped; the host is not filtered), changed (its rules were changed by hand), outdated (made by other rules, ports or an older version than now), unknown (nft did not say). POST /firewall/apply loads the current one"`
	PanelPort int    `json:"panel_port"`
	SSHPorts  []int  `json:"ssh_ports" doc:"The ports sshd answers on, by its configuration and by what listens; the last known ones while the host does not tell (ssh_ports_error)"`
	// SSHPortsError is there while the host does not tell sshd's ports.
	SSHPortsError string                `json:"ssh_ports_error,omitempty" doc:"Why the ports sshd answers on cannot be told now; the last known ones stay open and guarded, and with none known the table is not loaded"`
	Rules         []*store.FirewallRule `json:"rules"`
	Restricted    []RestrictedPort      `json:"restricted,omitempty" doc:"always-open and service ports a source-less deny closes to everyone but the listed sources"`
	// ServicePorts are open besides SSH, 80, 443 and the panel's port; the
	// table opens them while their component is there.
	ServicePorts []ServicePort `json:"service_ports" doc:"Ports the panel's table opens besides SSH, 80, 443 and the panel, while what needs them is installed: mail, webmail, phpmyadmin, http3 (udp/443 while a site serves HTTP/3)"`
	// Skipped are stored rules the table leaves out: nft would refuse them
	// (and with them the whole table), or they match every packet.
	Skipped []SkippedRule `json:"skipped" doc:"Stored rules the table leaves out, with the reason (rules older versions accepted: a port above 65535, a reversed range, neither port nor source); delete and add them again"`
	// Excepted are the denies with a source (bans among them) that allows
	// with a source, checked before every deny, let a part of through.
	Excepted []ExceptedDeny `json:"excepted" doc:"Deny rules with a source (bans among them) that allow rules with a source let a part of through: allows with a source are checked before every deny, so where their sources, ports and protocols overlap the deny's, that traffic still gets in"`
	// Trusted is here as well as in Fail2ban: the list is kept while fail2ban
	// is not installed and applies once it is, and fail2ban is absent then.
	Trusted  []string        `json:"trusted" doc:"Addresses and networks fail2ban never bans (ignoreip), besides loopback; kept and shown also while fail2ban is not installed (mp firewall trust). A manual ban still blocks them. Wrong passwords from elsewhere do not close the sign-in to the panel from them"`
	Fail2ban *Fail2banStatus `json:"fail2ban,omitempty"`
	// Firewalld is there while firewalld runs: with the panel's table off it
	// is what filters the host.
	Firewalld *FirewalldStatus `json:"firewalld,omitempty" doc:"firewalld while it runs (read-only): it filters the host while the panel's table is off; mp firewall enable stops it, and mp firewall disable starts one the panel stopped"`
	// Warning is there in the answer of an action that went through but for
	// a part of it.
	Warning string `json:"warning,omitempty" doc:"What an action could not do although it went through: disable, when the firewalld the panel had stopped did not take over again"`
}

// ServicePort is a port the panel opens for one of its components.
type ServicePort struct {
	Service string `json:"service" enum:"mail,webmail,phpmyadmin,http3"`
	Port    int    `json:"port"`
	Proto   string `json:"proto" enum:"tcp,udp"`
}

// SkippedRule is a stored rule the table leaves out.
type SkippedRule struct {
	ID      int64  `json:"id"`
	Problem string `json:"problem"`
}

// ExceptedDeny is a deny with a source and the allows with a source that let
// a part of what it denies in.
type ExceptedDeny struct {
	ID     int64   `json:"id" doc:"The deny rule"`
	Allows []int64 `json:"allows" doc:"The allow rules with a source checked before it that let a part of what it denies in"`
}

// FirewalldStatus is what a running firewalld filters with: its default zone
// with the services and ports open in it now (runtime).
type FirewalldStatus struct {
	Zone     string   `json:"zone"`
	Services []string `json:"services"`
	Ports    []string `json:"ports"`
}

// RestrictedPort is an always-open port (SSH, 80, 443, the panel, a service
// port) that a deny without a source has closed; only the listed sources
// still get in. So do denies of every address of a family, alone or
// together: Family names it while the other one is open.
type RestrictedPort struct {
	Port    int      `json:"port"`
	Sources []string `json:"sources"`
	Family  string   `json:"family,omitempty" enum:"ipv4,ipv6" doc:"Set when the port is closed over one of the two only"`
}

// Metrics is a time series of host metrics.
type Metrics struct {
	Range       string               `json:"range"`
	StepSeconds int64                `json:"step_seconds"`
	Points      []*store.MetricPoint `json:"points"`
}

// LogTail is the tail of a log.
type LogTail struct {
	Path    string   `json:"path"`
	Size    int64    `json:"size,omitempty"`
	Lines   []string `json:"lines"`
	Missing bool     `json:"missing,omitempty" doc:"The log file does not exist (yet): nothing wrote it"`
}

// Check is one doctor result.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status" enum:"ok,warn,fail"`
	Detail string `json:"detail,omitempty"`
	// Action names what the panel can do about the finding, for a button in
	// the UI: site.fix (Target: the domain, or * for every site),
	// selinux.enforcing, or stack.upgrade (Target: the component, nginx,
	// php, apache or db — an update waiting, or a service on the binary an
	// upgrade replaced, which mp stack upgrade restarts after its check).
	Action string `json:"action,omitempty"`
	Target string `json:"target,omitempty"`
}

// SELinuxStatus is the host's SELinux state: the live mode and the one
// /etc/selinux/config sets for the next boot. The panel offers permissive
// (labels stay, denials only get logged); "disabled" needs a kernel
// parameter and is not the panel's business.
type SELinuxStatus struct {
	Supported  bool   `json:"supported" doc:"SELinux is present on this host"`
	Mode       string `json:"mode" doc:"enforcing, permissive or disabled (live)"`
	Configured string `json:"configured,omitempty" doc:"SELINUX= in /etc/selinux/config, applied at boot"`
	Warning    string `json:"warning,omitempty" doc:"What permissive costs: to show before switching to it and while it is on"`
}

// SELinuxRequest switches the mode, now and for the next boot.
type SELinuxRequest struct {
	Mode string `json:"mode" enum:"enforcing,permissive"`
}

// Doctor is the health report.
type Doctor struct {
	Summary string  `json:"summary"`
	Checks  []Check `json:"checks"`
}

// BackupTargetRequest registers a restic repository.
type BackupTargetRequest struct {
	Name       string            `json:"name" pattern:"^[a-z0-9][a-z0-9_-]{0,31}$" doc:"not digits alone: a number names a target by its id"`
	Type       string            `json:"type" enum:"local,sftp,s3,b2,rest"`
	Repository string            `json:"repository" minLength:"1" doc:"restic repository: /path, sftp:user@host:/path, s3:https://…/bucket, b2:bucket, rest:https://…"`
	Password   string            `json:"password,omitempty" doc:"repository password (generated when empty; keep it!)"`
	Env        map[string]string `json:"env,omitempty" doc:"credentials such as AWS_ACCESS_KEY_ID"`
	// The retention: a field left out is the default (7 daily, 4 weekly, 3
	// monthly); 0/0/0 is refused, as an update refuses it — retention with
	// nothing to keep would forget every snapshot.
	KeepDaily   *int   `json:"keep_daily,omitempty" minimum:"0" maximum:"365" doc:"daily snapshots to keep (7 when left out; not all three 0)"`
	KeepWeekly  *int   `json:"keep_weekly,omitempty" minimum:"0" maximum:"104" doc:"weekly snapshots to keep (4 when left out)"`
	KeepMonthly *int   `json:"keep_monthly,omitempty" minimum:"0" maximum:"120" doc:"monthly snapshots to keep (3 when left out)"`
	Schedule    string `json:"schedule,omitempty" maxLength:"32" doc:"daily HH:MM, weekly <mon…sun> HH:MM (the server's time; daily alone is daily 03:00), or empty for by hand only"`
	// ScheduleScope is what the schedule backs up, as backups-run takes it.
	ScheduleScope string `json:"schedule_scope,omitempty" maxLength:"300" doc:"what the schedule backs up: server (the default), user:<login>, site:<domain> or db:<name>"`
}

// BackupTargetUpdate changes what a target keeps, when it runs and the
// variables its storage is reached with; a field left out stays.
type BackupTargetUpdate struct {
	Schedule      *string `json:"schedule,omitempty" maxLength:"32" doc:"daily HH:MM, weekly <mon…sun> HH:MM (the server's time), or none for by hand only"`
	ScheduleScope *string `json:"schedule_scope,omitempty" maxLength:"300" doc:"what the schedule backs up: server, user:<login>, site:<domain> or db:<name>"`
	KeepDaily     *int    `json:"keep_daily,omitempty" minimum:"0" maximum:"365"`
	KeepWeekly    *int    `json:"keep_weekly,omitempty" minimum:"0" maximum:"104"`
	KeepMonthly   *int    `json:"keep_monthly,omitempty" minimum:"0" maximum:"120"`
	// Env changes the variables named in it and leaves the others: a new
	// key of the storage, or another place of a certificate, needs neither
	// the repository's password nor the other secrets once more.
	Env map[string]string `json:"env,omitempty" doc:"variables to set, such as AWS_SECRET_ACCESS_KEY; an empty value removes one, those not named stay"`
}

// BackupTargetResponse returns the target and, once, a generated password.
type BackupTargetResponse struct {
	Target   *store.BackupTarget `json:"target"`
	Password string              `json:"password,omitempty"`
}

// BackupRunRequest starts a backup.
type BackupRunRequest struct {
	Target string `json:"target" minLength:"1" doc:"target name or id"`
	Scope  string `json:"scope,omitempty" doc:"server | user:<login> | site:<domain> | db:<name>"`
}

// RestoreRequest restores a snapshot.
type RestoreRequest struct {
	Target   string   `json:"target" minLength:"1"`
	Snapshot string   `json:"snapshot" pattern:"^([0-9a-f]{8,64}|latest)$" doc:"a snapshot's id, 8 of its characters at least, or latest: the newest snapshot this server's panel made in the repository (with a scope, the newest that holds it)"`
	Include  []string `json:"include,omitempty" doc:"paths to restore (all when empty)"`
	InPlace  bool     `json:"in_place,omitempty" doc:"restore to / (requires include or a scope; the web root and the panel's configuration only); otherwise to /var/lib/monopanel-agent/restore/<snapshot>"`
	// Scope restores a part of the snapshot by what it is rather than by
	// its paths; not with include.
	Scope string `json:"scope,omitempty" maxLength:"300" doc:"what to restore: user:<login> (the home and the account's databases), site:<domain> (the site's files), db:<name> (the database); in place a database is loaded back, aside its dump lands as a file; server or empty is the whole snapshot (aside only)"`
}

// SnapshotEntry is one entry of a directory of a snapshot.
type SnapshotEntry struct {
	Name  string `json:"name"`
	Type  string `json:"type" doc:"dir, file or symlink"`
	Path  string `json:"path"`
	Size  int64  `json:"size,omitempty"`
	MTime string `json:"mtime,omitempty" doc:"the modification time; an entry without one has no size known either"`
}

// SnapshotListing is what a directory of a snapshot holds; at its top, the
// snapshot's own paths.
type SnapshotListing struct {
	Path      string          `json:"path"`
	Entries   []SnapshotEntry `json:"entries"`
	Truncated bool            `json:"truncated,omitempty" doc:"the directory has more entries than came back: name what is not shown by its path"`
}

// Snapshot is a restic snapshot.
type Snapshot struct {
	ID       string   `json:"id"`
	ShortID  string   `json:"short_id"`
	Time     string   `json:"time"`
	Hostname string   `json:"hostname"`
	Paths    []string `json:"paths"`
	Tags     []string `json:"tags"`
	LeftOut  []string `json:"left_out,omitempty" doc:"What the snapshot goes without: paths that would have kept the backup far longer than what is there explains (files of holes, hard links, clones) — one that ends in / stands for all that was in the directory — and the damaged tables of its databases"`
}

// TOTPSetup returns a freshly generated secret.
type TOTPSetup struct {
	Secret string `json:"secret"`
	URL    string `json:"url" doc:"otpauth:// URL for authenticator apps (render as QR)"`
}

// TOTPSetupRequest starts setting 2FA up.
type TOTPSetupRequest struct {
	Password string `json:"password,omitempty" maxLength:"1024" doc:"Your current password: required over a browser session or an API token (not over the local socket, where the system already knows who you are)"`
}

// TOTPCode confirms a code.
type TOTPCode struct {
	Code string `json:"code" minLength:"6" maxLength:"8"`
}

// TOTPDisable turns 2FA off.
type TOTPDisable struct {
	Password string `json:"password" minLength:"1"`
}

// TOTPStatus reports whether 2FA is on.
type TOTPStatus struct {
	Enabled bool `json:"enabled"`
	WasOff  bool `json:"was_off,omitempty" doc:"Answer to a reset: the account had no 2FA, nothing changed"`
}

// Webhook is a subscriber.
type Webhook struct {
	ID        string   `json:"id"`
	URL       string   `json:"url"`
	Secret    string   `json:"secret,omitempty" doc:"The signing secret, in the create response only and only when the panel generated it (shown once)"`
	Events    []string `json:"events"`
	CreatedAt string   `json:"created_at"`
}

// WebhookRequest adds a subscriber.
type WebhookRequest struct {
	URL    string   `json:"url" format:"uri"`
	Secret string   `json:"secret,omitempty" maxLength:"128"`
	Events []string `json:"events,omitempty" doc:"job.done, job.failed, <job type>.done|failed (site.apply.done, cert.issue.failed), a prefix with .* (backup.run.*) or *; a name no job raises is refused; none means *"`
}

// FileEntry is a directory entry.
type FileEntry struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	ModTime string `json:"mtime"`
	Target  string `json:"target,omitempty"`
}

// FileList is a directory listing.
type FileList struct {
	User    string      `json:"user"`
	Home    string      `json:"home"`
	Path    string      `json:"path"`
	Entries []FileEntry `json:"entries"`
}

// FileOpRequest is a file manager operation.
type FileOpRequest struct {
	User  string   `json:"user,omitempty"`
	Op    string   `json:"op" enum:"mkdir,touch,rm,mv,chmod,extract,size"`
	Path  string   `json:"path" minLength:"1"`
	Paths []string `json:"paths,omitempty" doc:"extra paths for rm"`
	Dest  string   `json:"dest,omitempty"`
	Mode  string   `json:"mode,omitempty" pattern:"^[0-7]{3,4}$"`
	Force bool     `json:"force,omitempty" doc:"For touch: overwrite an existing file with an empty one"`
}

// FileOpResult reports success and a value where the operation has one.
type FileOpResult struct {
	OK bool `json:"ok"`
	// Value is always there for size (0 for an empty directory, a missing
	// path is an error), extract and an upload.
	Value *int64 `json:"value,omitempty" doc:"size: bytes at and below the path; extract: files written; upload: bytes written"`
	// Extract says what an extraction made and what it left out.
	Extract *FileExtract `json:"extract,omitempty"`
}

// FileExtract is what an extraction did. An archive with an entry that
// would land outside the destination, or one that cannot be read to its end,
// is refused before anything is written.
type FileExtract struct {
	Files        int `json:"files" doc:"regular files written"`
	Dirs         int `json:"dirs" doc:"directory entries of the archive"`
	SkippedLinks int `json:"skipped_links" doc:"symbolic and hard links in the archive: never created"`
	SkippedOther int `json:"skipped_other" doc:"devices, FIFOs and other special entries: never created"`
}

// WayLink is a symlink on the way from an account's home to a directory of
// its, as the account sees it (monopanel fsop links).
type WayLink struct {
	Path   string `json:"path"`   // where the link is, the links before it resolved
	Target string `json:"target"` // what it leads to in the end
	Owner  int    `json:"owner"`  // the link's own uid
	// TargetOwner is the uid of what it leads to, -1 when the account cannot
	// reach that.
	TargetOwner int `json:"target_owner"`
}

// UserUpdateRequest changes account settings.
type UserUpdateRequest struct {
	Email    string `json:"email,omitempty" format:"email"`
	Shell    *bool  `json:"shell,omitempty" doc:"SSH shell (true) or SFTP-only chroot (false)"`
	Password string `json:"password,omitempty" minLength:"8" maxLength:"1024" doc:"panel and SFTP/SSH password"`
	// CurrentPassword guards your own password: a stolen browser session or
	// token must not set a new one (and with it turn two-factor sign-in off).
	CurrentPassword string `json:"current_password,omitempty" maxLength:"1024" doc:"Your current password: required when you change your own password over a browser session or an API token (not over the local socket, where the system already knows who you are)"`
	Status          string `json:"status,omitempty" enum:"active,suspended"`
}

// ShareRequest gives an account a folder of another account's site over
// SFTP: a bind mount into the guest's home plus ACLs on the folder.
type ShareRequest struct {
	Site  string `json:"site" doc:"Domain of the site whose folder is shared"`
	Path  string `json:"path" minLength:"1" maxLength:"200" doc:"Folder inside the site's docroot, e.g. kaspy or upload/exchange; created if missing"`
	Name  string `json:"name,omitempty" pattern:"^[a-z0-9][a-z0-9_-]{0,31}$" doc:"Folder name in the guest's home (default: the last path segment)"`
	NoPHP bool   `json:"no_php,omitempty" doc:"Never execute PHP from this folder on the site (recommended for file exchange)"`
	Entry bool   `json:"entry,omitempty" doc:"SFTP sign-in lands in this folder instead of the home (one per account)"`
}

// ShareUpdate changes a shared folder's settings.
type ShareUpdate struct {
	Entry bool `json:"entry" doc:"SFTP sign-in lands in this folder (true) or in the home (false)"`
}

// ShareStatus is a share with whether its mount is active.
type ShareStatus struct {
	Share      *store.Share `json:"share"`
	Mounted    bool         `json:"mounted"`
	PHPDenied  bool         `json:"php_denied" doc:"nginx keeps PHP in the folder from running now, as no_php asks for: a folder given with no_php is mounted once it does"`
	Where      string       `json:"where,omitempty" doc:"Path of the folder as the guest sees it, in its home"`
	MountPoint string       `json:"mount_point,omitempty" doc:"Where the folder is mounted: the same path for an SFTP-only guest (its home is root's), <www_root>/.shares/<guest>/<name> for a guest with a shell, whose home holds a symlink to it"`
	Target     string       `json:"target,omitempty" doc:"The site folder behind it"`
	JobID      int64        `json:"job_id,omitempty" doc:"Site re-apply job when no_php changed the nginx config: over once a new folder is answered as mounted, still going on where the answer is 202 and mounted is false"`
}

// AppRequest creates an app service: a systemd unit that runs a long-lived
// program (gunicorn, a Node server, a bot) under the user's unix account.
// The owner is the account in the path (/users/{login}/apps).
type AppRequest struct {
	Name        string   `json:"name" pattern:"^[a-z0-9][a-z0-9_-]{0,31}$"`
	Description string   `json:"description,omitempty" maxLength:"120"`
	Command     string   `json:"command" minLength:"1" maxLength:"1000" doc:"Absolute path of the executable followed by its arguments"`
	WorkDir     string   `json:"workdir,omitempty" doc:"Working directory inside the home (default ~/data)"`
	EnvFile     string   `json:"env_file,omitempty" doc:"EnvironmentFile inside the home"`
	Env         []string `json:"env,omitempty" maxItems:"64" doc:"KEY=value pairs"`
	Restart     string   `json:"restart,omitempty" enum:"always,on-failure,no" default:"always"`
	Enabled     *bool    `json:"enabled,omitempty" doc:"Start now and at boot (default true)"`
}

// AppUpdateRequest edits an app; every field is optional.
type AppUpdateRequest struct {
	Description *string   `json:"description,omitempty"`
	Command     string    `json:"command,omitempty" maxLength:"1000"`
	WorkDir     *string   `json:"workdir,omitempty"`
	EnvFile     *string   `json:"env_file,omitempty"`
	Env         *[]string `json:"env,omitempty" maxItems:"64" doc:"Replaces the whole list"`
	Restart     string    `json:"restart,omitempty" enum:"always,on-failure,no"`
	Enabled     *bool     `json:"enabled,omitempty"`
}

// AppStatus is an app with the live state of its unit.
type AppStatus struct {
	App     *store.App      `json:"app"`
	Service *systemd.Status `json:"service,omitempty"`
}

// ValkeyRequest creates the cache or sessions instance of an account, or
// changes its memory.
type ValkeyRequest struct {
	MemoryMB int  `json:"memory_mb,omitempty" minimum:"16" maximum:"8192" doc:"Memory limit in MB; 128 for the cache and 64 for sessions when omitted on create"`
	Force    bool `json:"force,omitempty" doc:"An administrator's word for more than an account gives an instance on this server (max_memory_mb of the list); an account is refused with it too"`
}

// ValkeyStatus is an instance with its live state and the socket to connect to.
type ValkeyStatus struct {
	Instance *store.ValkeyInstance `json:"instance"`
	Service  *systemd.Status       `json:"service,omitempty"`
	Socket   string                `json:"socket" doc:"Unix socket, reachable only by the account (mode 600); no password"`
}

// ValkeyList lists the instances and names the server behind them.
type ValkeyList struct {
	Engine    string          `json:"engine,omitempty" doc:"valkey, or redis where the repositories have no Valkey; empty until mp stack install valkey"`
	Instances []*ValkeyStatus `json:"instances"`
	// MaxMemoryMB bounds what an account sets, not what an instance has.
	MaxMemoryMB int `json:"max_memory_mb,omitempty" doc:"The most memory an account gives one of its instances on this server: an eighth of the server's, at least 128 MB; an administrator gives more with force"`
}

// ImportCertificateRequest installs an existing certificate. Let's Encrypt
// certificates are renewed through ACME when due unless auto_renew is false.
type ImportCertificateRequest struct {
	Name        string   `json:"name,omitempty" doc:"Primary hostname (default: certificate subject)"`
	Certificate string   `json:"certificate" minLength:"1" doc:"PEM: leaf certificate followed by intermediates"`
	PrivateKey  string   `json:"private_key" minLength:"1" doc:"PEM private key"`
	AutoRenew   *bool    `json:"auto_renew,omitempty" doc:"Re-issue via Let's Encrypt 30 days before expiry (default: yes for Let's Encrypt certificates)"`
	Sites       []string `json:"sites,omitempty" maxItems:"256" doc:"Sites that serve it and keep it (as PATCH /sites/{domain} certificate); without them it goes to the sites it covers that have no valid certificate of their own"`
}

// RealIPSettings tells nginx which proxies may set the real client address.
type RealIPSettings struct {
	Cloudflare bool     `json:"cloudflare" doc:"Trust Cloudflare's published ranges (CF-Connecting-IP)"`
	From       []string `json:"from,omitempty" maxItems:"64" doc:"Additional trusted proxies (IP or CIDR); X-Forwarded-For is then honoured recursively"`
}

// SiteNginx shows the generated server block and the custom include of a site.
type SiteNginx struct {
	ConfigPath string   `json:"config_path" doc:"Generated file (read-only, rewritten on every apply)"`
	Generated  string   `json:"generated"`
	IncludeDir string   `json:"include_dir" doc:"Every *.conf here is included inside server {}"`
	CustomPath string   `json:"custom_path" doc:"The file edited through the panel"`
	Custom     string   `json:"custom"`
	Others     []string `json:"others" doc:"Other include files present in the directory"`
}

// SiteNginxRequest replaces the custom directives of a site.
type SiteNginxRequest struct {
	Custom string `json:"custom" maxLength:"65536" doc:"nginx directives inside server {}; empty removes the file"`
}

// PHPValue is one effective php.ini value of a site.
type PHPValue struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Source string `json:"source" enum:"default,global,preset,site" doc:"default: the panel; global: set for the whole server; preset: the site's CMS preset; site: set for this site"`
}

// SitePHP lists the PHP settings the panel writes into a site's pool, the
// layers folded (a value PHP cannot read is left out, the layer below
// applies); a .user.ini in the docroot may still change php_value ones.
type SitePHP struct {
	Version  string     `json:"version"`
	PoolPath string     `json:"pool_path"`
	Socket   string     `json:"socket"`
	Allowed  []string   `json:"allowed" doc:"Keys accepted in php_ini"`
	Values   []PHPValue `json:"values"`
}

// DBParam is one MySQL server setting with its source: default — the panel's
// value for this host, custom — set by the administrator.
type DBParam struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Source string `json:"source" enum:"default,custom"`
}

// DBConfig lists the MySQL server settings the panel writes.
type DBConfig struct {
	Allowed []string  `json:"allowed" doc:"Keys the administrator may set"`
	Values  []DBParam `json:"values"`
	RAMMB   int       `json:"ram_mb" doc:"Host memory the panel's defaults are sized for"`
}

// DBConfigRequest changes MySQL server settings; an empty value removes the
// key so the panel's value applies again, ” sets an empty value (sql_mode).
type DBConfigRequest struct {
	Settings map[string]string `json:"settings"`
}

// GlobalPHP is the server-wide php.ini layer: what every site inherits
// unless its preset or the site itself sets the key.
type GlobalPHP struct {
	Allowed []string   `json:"allowed" doc:"Keys accepted in php_ini"`
	Values  []PHPValue `json:"values" doc:"Effective server-wide values: the panel's own (default) and the ones set globally (global)"`
}

// GlobalPHPRequest changes server-wide php.ini values; an empty value
// removes the key, so the panel's default applies again.
type GlobalPHPRequest struct {
	PHPIni map[string]string `json:"php_ini"`
}

// GlobalPHPResult is the new global layer and the jobs re-applying the sites.
type GlobalPHPResult struct {
	Settings GlobalPHP `json:"settings"`
	Jobs     []int64   `json:"jobs" doc:"site.apply jobs, one per PHP site"`
}

// SitePreset describes a CMS preset selectable when creating a site.
type SitePreset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// UpdateSettings says where the panel looks for new versions of itself.
type UpdateSettings struct {
	Repo        string `json:"repo" doc:"Release repository as owner/name"`
	RepoBuiltIn bool   `json:"repo_builtin" doc:"The repository comes from the panel build, not from the settings"`
	API         string `json:"api,omitempty" doc:"Repository API URL (for GitHub Enterprise); empty means api.github.com"`
	Channel     string `json:"channel" doc:"stable: releases only; beta: pre-releases too"`
	HasToken    bool   `json:"has_token" doc:"An access token is stored (required for a private repository)"`
	CheckHours  int    `json:"check_hours" doc:"How often to check for updates, in hours; 0 means never"`
	AutoApply   bool   `json:"auto_apply" doc:"Install an update as soon as it is found, without confirmation"`
}

// UpdateSettingsRequest changes them. Omitted fields keep their value.
type UpdateSettingsRequest struct {
	Repo       string `json:"repo,omitempty" maxLength:"140" doc:"owner/name; \"-\" turns update checks off"`
	API        string `json:"api,omitempty" maxLength:"200" doc:"Repository API URL; \"-\" restores api.github.com. A token stored for another address or repository is removed; a token needs https"`
	Channel    string `json:"channel,omitempty" enum:"stable,beta"`
	Token      string `json:"token,omitempty" maxLength:"512" doc:"Repository access token; stored encrypted"`
	ClearToken bool   `json:"clear_token,omitempty" doc:"Remove the stored token"`
	CheckHours *int   `json:"check_hours,omitempty" minimum:"0" maximum:"720"`
	AutoApply  *bool  `json:"auto_apply,omitempty"`
}

// UpdateAttempt is the outcome of the last installation, read back from disk
// after the panel restarted itself.
type UpdateAttempt struct {
	Status   string     `json:"status" doc:"installing, done, failed or rolled-back"`
	From     string     `json:"from,omitempty"`
	To       string     `json:"to,omitempty"`
	Started  *time.Time `json:"started,omitempty"`
	Finished *time.Time `json:"finished,omitempty"`
	Error    string     `json:"error,omitempty"`
	Log      string     `json:"log,omitempty"`
	// Reinstall: the rollback put the previous binary back, while the
	// package database keeps To, whose package scripts ran.
	Reinstall bool `json:"reinstall,omitempty" doc:"The install rolled back after the package manager had installed To, which the package database still lists while the previous version runs: installing To again (update-apply) installs it once more, and the automatic update does not retry it"`
}

// UpdateStatus is what the panel knows about its own version.
type UpdateStatus struct {
	Current     string         `json:"current"`
	Latest      string         `json:"latest,omitempty"`
	Tag         string         `json:"tag,omitempty"`
	Notes       string         `json:"notes,omitempty"`
	PublishedAt *time.Time     `json:"published_at,omitempty"`
	Available   bool           `json:"available" doc:"Latest is newer than the current version"`
	KeyPinned   bool           `json:"key_pinned" doc:"Release signatures are checked"`
	KeySource   string         `json:"key_source,omitempty" doc:"Where the release key comes from: builtin (compiled into the panel) or config (update.public_key)"`
	Settings    UpdateSettings `json:"settings"`
	CheckedAt   *time.Time     `json:"checked_at,omitempty"`
	LastError   string         `json:"last_error,omitempty"`
	LastAttempt *UpdateAttempt `json:"last_attempt,omitempty"`
	// TemplatesRefused is the newer release the check before the install
	// refused: template overrides do not fit it.
	TemplatesRefused *UpdateRefusal `json:"templates_refused,omitempty" doc:"A newer release the update did not install because template overrides in templates_dir do not fit it; force_templates installs it anyway"`
}

// UpdateRefusal is a release the update refused to install, and why.
type UpdateRefusal struct {
	Version  string    `json:"version"`
	At       time.Time `json:"at"`
	Problems []string  `json:"problems" doc:"The overrides that do not fit the release: the template, the line, the field and the type"`
}

// UpdateApplyRequest installs a version; empty means the latest one.
type UpdateApplyRequest struct {
	Version string `json:"version,omitempty" maxLength:"64" doc:"Version or tag; the latest in the channel by default"`
	// ForceTemplates installs although a template override does not fit the
	// new version: the check before the install refuses it otherwise.
	ForceTemplates bool `json:"force_templates,omitempty" doc:"Install even when a template override in templates_dir does not fit the new version (the subsystem it configures then fails to apply until the override is ported); the automatic update never does"`
}

// PHPExtension is one module of a branch: it exists (a package installed it)
// and is either loaded by php-fpm or switched off.
type PHPExtension struct {
	Name string `json:"name"`
	// Enabled is the switch: php-fpm's conf.d links the ini (Debian), its
	// extension line is live (EL). An extension enabled and not installed
	// is one whose module is gone: php-fpm cannot load it.
	Enabled  bool `json:"enabled"`
	Critical bool `json:"critical,omitempty" doc:"A typical site stops working without it"`
	// Installed means the module is there: false for an extension the
	// branch's repository offers but nobody installed yet, and for one whose
	// ini is there and its module not (Missing); switching it on installs
	// Package first.
	Installed bool   `json:"installed"`
	Package   string `json:"package,omitempty"`
	// Missing is the module file the extension's ini loads, which is not
	// there: its package was removed and left the ini (apt-get remove
	// without purge), or the file was deleted.
	Missing string `json:"missing,omitempty" doc:"The module file the extension's ini loads and that is not there (its package was removed and left the ini): php-fpm cannot load it; switching the extension on installs package first, and with no package it is refused"`
	// BuiltIn is compiled into PHP itself (opcache from 8.5): always on,
	// there is nothing to switch.
	BuiltIn bool `json:"built_in,omitempty" doc:"Compiled into PHP (opcache from 8.5): always on, it cannot be switched on or off"`
	// SharedCache is an extension whose cache every account of the branch
	// shares (apcu): the panel installs it only on request.
	SharedCache bool `json:"shared_cache,omitempty" doc:"Its cache is common to the sites of every account on the branch (apcu): a site can read and change what the others keep there; the panel installs it only on request"`
}

// PHPExtensions is the extension list of one branch.
type PHPExtensions struct {
	Version    string         `json:"version"`
	Extensions []PHPExtension `json:"extensions"`
}

// PHPExtensionRequest switches one extension on or off for the whole branch.
type PHPExtensionRequest struct {
	Name    string `json:"name" pattern:"^[a-z0-9_]{2,32}$"`
	Enabled bool   `json:"enabled"`
}

// MailStatus is the mail page payload.
type MailStatus struct {
	Installed bool       `json:"installed"`
	Hostname  string     `json:"hostname,omitempty"`
	Domains   int        `json:"domains"`
	Mailboxes int        `json:"mailboxes"`
	Aliases   int        `json:"aliases"`
	TLS       string     `json:"tls,omitempty" doc:"acme | selfsigned | none"`
	CertName  string     `json:"cert_name,omitempty"`
	CertUntil *time.Time `json:"cert_until,omitempty"`
	POP3      bool       `json:"pop3"`
	DKIM      bool       `json:"dkim"`
	Port25    bool       `json:"port25"`
	Listen    string     `json:"listen" enum:"public,local" doc:"Where postfix and dovecot listen: public — every address; local — 127.0.0.1 and ::1 only (the sites send through sendmail and 127.0.0.1:25, no port is opened in the firewall)"`
	MaxSizeMB int        `json:"max_size_mb"`
	SendLimit int        `json:"send_limit" doc:"Recipients the mail of one account may have within an hour, over all its mailboxes and sites; 0 — no limit"`
	// BlockDirectSMTP: the accounts' programs reach other hosts' port 25
	// only through this mail server.
	BlockDirectSMTP bool              `json:"block_direct_smtp" doc:"Only root and postfix connect to port 25 of other hosts; the accounts' mail goes through this server's postfix, where the mail policy looks at it"`
	RBL             []string          `json:"rbl,omitempty"`
	Webmail         string            `json:"webmail,omitempty"`
	WebmailURL      string            `json:"webmail_url,omitempty"`
	WebmailPort     int               `json:"webmail_port,omitempty"`
	Versions        map[string]string `json:"versions,omitempty"`
	Services        []systemd.Status  `json:"services,omitempty"`
	// Ports lists the listeners the panel expects and whether they answer.
	Ports []MailPort `json:"ports,omitempty"`
	// Warnings are things an administrator has to fix by hand.
	Warnings []string `json:"warnings,omitempty"`
	// WebmailCookies are the cookies the webmail's PHP gets besides
	// Roundcube's own.
	WebmailCookies []string `json:"webmail_cookies,omitempty"`
	// WebmailUser is the account the webmail runs in, WebmailOwn whether the
	// panel made it for the webmail, WebmailShared what else runs there and
	// so reads the webmail's configuration. All three are the
	// administrator's to know.
	WebmailUser   string             `json:"webmail_user,omitempty" doc:"The account the webmail runs in (administrators only)"`
	WebmailOwn    bool               `json:"webmail_own,omitempty" doc:"The panel made that account for the webmail alone (administrators only)"`
	WebmailShared *WebmailNeighbours `json:"webmail_shared,omitempty" doc:"What else that account has: it can read the webmail's configuration; absent when the webmail has the account to itself (administrators only)"`
}

// WebmailNeighbours is what the webmail's account has besides the webmail.
type WebmailNeighbours struct {
	Sites []string `json:"sites,omitempty"`
	Apps  []string `json:"apps,omitempty"`
	Shell bool     `json:"shell,omitempty"`
}

// MailPort is one mail listener. Managed says whether the panel's settings
// promise this port: an open port that is not managed belongs to somebody else.
type MailPort struct {
	Port    int    `json:"port"`
	Name    string `json:"name"`
	Open    bool   `json:"open"`
	Managed bool   `json:"managed"`
	Owner   string `json:"owner,omitempty"`
}

// MailSettingsRequest changes the server-wide mail settings.
type MailSettingsRequest struct {
	Hostname        string    `json:"hostname,omitempty" doc:"Mail server hostname (MX, HELO, certificate name)"`
	MaxSizeMB       int       `json:"max_size_mb,omitempty" minimum:"1" maximum:"512"`
	SendLimit       *int      `json:"send_limit,omitempty" minimum:"0" maximum:"1000000" doc:"Recipients the mail of one account may have within an hour, over all its mailboxes and sites; past it mail is answered 451 and waits. 0 — no limit"`
	POP3            *bool     `json:"pop3,omitempty"`
	DKIM            *bool     `json:"dkim,omitempty"`
	Port25          *bool     `json:"port25,omitempty" doc:"Accept mail on port 25"`
	BlockDirectSMTP *bool     `json:"block_direct_smtp,omitempty" doc:"Let only root and postfix connect to port 25 of other hosts. An account's program could otherwise send past the mail policy, from this server's address and any domain that names it in SPF. A site that speaks to an outside relay on port 25 stops sending; ports 465 and 587 stay open"`
	RBL             *[]string `json:"rbl,omitempty" maxItems:"8" doc:"Blocklists for incoming mail, e.g. zen.spamhaus.org"`
	// WebmailPort публикует вебпочту на порту почтового хоста; 0 выключает.
	WebmailPort *int `json:"webmail_port,omitempty" minimum:"0" maximum:"65535"`
	// Listen: localhost only suits a host whose domains are all send-only;
	// it is refused while mail is received here.
	Listen string `json:"listen,omitempty" enum:"public,local" doc:"Where postfix and dovecot listen: public — every address; local — 127.0.0.1 and ::1 only, for a host whose domains are all send-only (refused while a domain receives mail here or a mailbox or alias exists)"`
	// SharedName: such a hostname is refused otherwise.
	SharedName bool `json:"shared_name,omitempty" doc:"Take hostname although an ordinary account has that very name, as a site, an alias or a mail domain"`
	// WebmailCookies: a browser sends the webmail the cookies of everything
	// on its host name; its PHP gets Roundcube's own and these.
	WebmailCookies *[]string `json:"webmail_cookies,omitempty" maxItems:"16" doc:"Cookies the webmail's PHP gets besides Roundcube's own, for plugins added by hand; an empty list clears them"`
}

// MailInstallRequest installs the mail stack.
type MailInstallRequest struct {
	Hostname string `json:"hostname,omitempty" doc:"Mail server hostname; the host's FQDN by default"`
	POP3     *bool  `json:"pop3,omitempty"`
	Listen   string `json:"listen,omitempty" enum:"public,local" doc:"Where postfix and dovecot listen (as in the mail settings); the current setting by default, public on a new server"`
	// SharedName: such a name is refused otherwise.
	SharedName bool `json:"shared_name,omitempty" doc:"Take the name although an ordinary account has it, as a site, an alias or a mail domain"`
}

// SharedName is where the refusal of a host name for the panel or its mail
// server that ordinary accounts have (shared_name) names them in the error
// details.
const SharedName = "shared_name"

// The refusal of a mail domain that an ordinary account has not shown to be
// its own yet carries the TXT record to publish in the error details, under
// these locations. The status is what public DNS said: missing, mismatch (the
// record has another value) or unknown (no answer).
const (
	MailProofName   = "proof.name"
	MailProofValue  = "proof.value"
	MailProofStatus = "proof.status"
)

// MailDomainRequest adds a mail domain.
type MailDomainRequest struct {
	Name    string `json:"name" doc:"Domain, e.g. example.com"`
	User    string `json:"user,omitempty" doc:"Owner (required for administrators; an ordinary account may name only itself)"`
	DKIM    *bool  `json:"dkim,omitempty" doc:"Generate a DKIM key (default: yes)"`
	Lenient bool   `json:"lenient,omitempty" doc:"Lenient domain: accept mail even from misconfigured senders"`
	// SendOnly: the domain's mail is received elsewhere (MX at a mail
	// provider); this server only signs and sends the sites' mail.
	SendOnly bool `json:"send_only,omitempty" doc:"Send only: another server receives the domain's mail; this one signs (DKIM) and sends, and has no mailboxes or aliases for it"`
}

// MailDomainUpdateRequest patches a mail domain.
type MailDomainUpdateRequest struct {
	Active  *bool `json:"active,omitempty"`
	Lenient *bool `json:"lenient,omitempty" doc:"Accept the domain's mail without HELO and sender domain checks (lenient domain)"`
	// SendOnly switches the domain between receiving here and sending only.
	SendOnly *bool `json:"send_only,omitempty" doc:"Send only: another server receives the domain's mail (needs a domain without mailboxes and aliases)"`
}

// MailboxRequest creates a mailbox.
type MailboxRequest struct {
	Address  string `json:"address" doc:"user@example.com"`
	Password string `json:"password,omitempty" minLength:"8" maxLength:"1024" doc:"Generated when empty"`
	Name     string `json:"name,omitempty" maxLength:"128"`
	QuotaMB  *int   `json:"quota_mb,omitempty" minimum:"0" maximum:"1048576" doc:"Quota in MB; 0 means no limit, omitted means 1024"`
}

// MailboxUpdateRequest patches a mailbox.
type MailboxUpdateRequest struct {
	Password string  `json:"password,omitempty" minLength:"8" maxLength:"1024"`
	Name     *string `json:"name,omitempty" maxLength:"128"`
	QuotaMB  *int    `json:"quota_mb,omitempty" minimum:"0" maximum:"1048576"`
	Active   *bool   `json:"active,omitempty"`
}

// MailboxResponse returns a mailbox and, once, a generated password.
type MailboxResponse struct {
	Mailbox  *store.Mailbox `json:"mailbox"`
	Password string         `json:"password,omitempty"`
	IMAP     string         `json:"imap,omitempty"`
	SMTP     string         `json:"smtp,omitempty"`
}

// MailAliasRequest creates or changes an alias.
type MailAliasRequest struct {
	Address      string   `json:"address" doc:"info@example.com or @example.com (catch-all)"`
	Destinations []string `json:"destinations" minItems:"1" maxItems:"32" doc:"Full addresses (user@example.com); a repeat is folded into the first"`
}

// MailDNS is what the domain needs in DNS and what is published now.
type MailDNS struct {
	Domain   string   `json:"domain"`
	Hostname string   `json:"hostname"`
	IPv4     []string `json:"ipv4,omitempty" doc:"The server's public IPv4 addresses the records name (its private ones are left out)"`
	// BehindNAT: the server has private IPv4 addresses only, so the address
	// its records need is the public one its provider forwards to it, which
	// the panel cannot see: the A and PTR records name none.
	BehindNAT bool            `json:"behind_nat,omitempty" doc:"The server has private addresses only: the A and PTR records need the public address forwarded to it"`
	Records   []MailDNSRecord `json:"records"`
	OK        bool            `json:"ok"`
}

// MailDNSRecord is one required record with the live answer.
type MailDNSRecord struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	Found    string `json:"found,omitempty"`
	Status   string `json:"status" doc:"ok | missing | mismatch | unknown"`
	Required bool   `json:"required"`
	Note     string `json:"note,omitempty"`
	// Warning is what to know or fix about the record whatever its status:
	// an MX that reaches this server under another name works (ok), and so
	// does a DMARC record whose reports go to an address this server
	// refuses.
	Warning string `json:"warning,omitempty" doc:"What to know or fix about the record, whatever its status"`
}

// WebmailRequest installs Roundcube as a site of the panel.
type WebmailRequest struct {
	Domain     string `json:"domain" doc:"Domain of the webmail site, e.g. webmail.example.com"`
	User       string `json:"user,omitempty" doc:"Account a new webmail goes into; left out, the panel makes one for the webmail alone. A webmail that is there stays in its account"`
	OwnAccount bool   `json:"own_account,omitempty" doc:"Move the webmail of that domain out of the account it runs in into one of its own, with its contacts and settings; not together with user"`
	PHPVersion string `json:"php_version,omitempty"`
	// Port публикует вебпочту ещё и на порту почтового хоста — тогда для неё
	// не нужны ни своя запись в DNS, ни свой сертификат.
	Port *int `json:"port,omitempty" minimum:"0" maximum:"65535" doc:"Also serve the webmail on this port of the mail host; 0 takes it off its port, left out keeps what is set"`
}

// WebmailJob is the job that installs the webmail, and whose it will be.
type WebmailJob struct {
	JobID int64 `json:"job_id"`
	// User is the account the webmail goes into; "" while the job is yet to
	// make one for it. Own: the panel made it, or will, for the webmail.
	User   string             `json:"user,omitempty" doc:"The account the webmail goes into; absent when the job makes one for it"`
	Own    bool               `json:"own,omitempty" doc:"That account is the webmail's own: the panel makes it for the webmail alone"`
	Shared *WebmailNeighbours `json:"shared,omitempty" doc:"What else that account has: it can read the webmail's configuration"`
}

// MigrationBundle is what one panel hands to another: the declarative state
// of an account. Files and database dumps travel separately as streams — this
// is the part that tells the receiving panel what to build.
type MigrationBundle struct {
	Panel     string    `json:"panel" doc:"Version of the source panel"`
	Hostname  string    `json:"hostname"`
	Family    string    `json:"family" doc:"OS family of the source: debian | rhel"`
	Scope     string    `json:"scope" doc:"user:<login>"`
	Generated time.Time `json:"generated"`

	User         *store.User             `json:"user"`
	Sites        []*store.Site           `json:"sites"`
	SiteNginx    map[string]string       `json:"site_nginx,omitempty" doc:"Custom nginx directives per site"`
	Databases    []*store.Database       `json:"databases"`
	Cron         []*store.CronJob        `json:"cron"`
	Apps         []*store.App            `json:"apps"`
	Valkey       []*store.ValkeyInstance `json:"valkey,omitempty" doc:"The account's Valkey instances: settings only; cache and session data are not moved"`
	MailDomains  []*store.MailDomain     `json:"mail_domains"`
	Mailboxes    []*store.Mailbox        `json:"mailboxes"`
	MailAliases  []*store.MailAlias      `json:"mail_aliases"`
	Certificates []MigrationCert         `json:"certificates"`

	// DatabaseSites says every database names the site it belongs to by
	// its domain (store.Database.Site; none when empty), as a MonoPanel of
	// 0.9.16 or later does: the receiving panel links each one with that
	// site and with no other. An older source names none, and there a
	// database goes with the site whose CMS installer made it
	// (cms_database), as the upgrade to 0.9.16 links them on a server.
	DatabaseSites bool `json:"database_sites,omitempty" doc:"Each database names its site (databases[].site, by domain; none when empty): a MonoPanel of 0.9.16 or later. In a plan, databases[].site is the site here the database will be linked with"`

	// DatabaseGrants is what each account of the databases may do in its
	// database: the receiving panel gives it that and no more. A source that
	// does not say it, an older MonoPanel, gets its accounts all rights.
	DatabaseGrants []MigrationDBGrant `json:"database_grants,omitempty" doc:"The rights of the database accounts, one entry per database and account. Absent: the source does not say, and each account arrives with all rights on its database"`

	// TOTPEnabled tells whether the account signs in with a one-time code as
	// well. The secret of it does not move: the receiving panel says that the
	// password alone signs the account in there. Nil is a source that does
	// not say, an older MonoPanel or another panel.
	TOTPEnabled *bool `json:"totp_enabled,omitempty" doc:"Two-factor sign-in is on for the account; it is not moved, so the account signs in on the new panel with the password alone until it is set up again. Absent: the source does not say"`

	// Secrets travel only over an authenticated channel and only when the
	// receiving side asks for the full state: без них пришлось бы менять всем
	// пароли, а с ними переезд остаётся незаметным для пользователей.
	Secrets *MigrationSecrets `json:"secrets,omitempty"`

	Sizes MigrationSizes `json:"sizes"`
	Notes []string       `json:"notes,omitempty" doc:"What is not moved and why"`
}

// MigrationDBGrant is what one database account may do in one database.
type MigrationDBGrant struct {
	Database   string   `json:"database"`
	Account    string   `json:"account" doc:"name@host"`
	Privileges []string `json:"privileges" doc:"Its rights on the database, as GRANT names them: ALL PRIVILEGES for all of them, none when empty"`
	Left       []string `json:"left,omitempty" doc:"Rights it has besides those on the whole database, which are not moved: server | tables | routines | roles | grant_option | proxy | other"`
}

// MigrationSecrets carries hashes, never plaintext: панель и сама не знает
// паролей своих пользователей.
type MigrationSecrets struct {
	PanelPassword string            `json:"panel_password,omitempty" doc:"argon2id hash of the panel password"`
	UnixShadow    string            `json:"unix_shadow,omitempty" doc:"Unix password hash from shadow"`
	Mailboxes     map[string]string `json:"mailboxes,omitempty" doc:"Address → {BLF-CRYPT} hash"`
	DKIM          map[string]string `json:"dkim,omitempty" doc:"Domain → PEM private key"`
	DBUsers       map[string]string `json:"db_users,omitempty" doc:"'user'@'host' → MySQL authentication string"`
}

// MigrationCert is a certificate with its files, so HTTPS не рвётся в момент
// переключения DNS: ACME сможет выпустить свой только после него.
type MigrationCert struct {
	Name      string     `json:"name"`
	Names     []string   `json:"names"`
	Kind      string     `json:"kind"`
	AutoRenew bool       `json:"auto_renew"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
	// CA and DirectoryURL say where the source renews one it orders with
	// the keys of a subscription: the authority's name there and its ACME
	// directory. The keys are the server's, they do not travel. Empty for
	// any other certificate.
	CA           string `json:"ca,omitempty"`
	DirectoryURL string `json:"directory_url,omitempty"`
	// Files says the source can hand the PEM over; the plan carries no
	// secrets, so Cert/Key are empty there even when the files exist.
	Files bool   `json:"files"`
	Cert  string `json:"cert,omitempty"`
	Key   string `json:"key,omitempty"`
}

// MigrationSizes is what the receiving side needs to know before it starts.
type MigrationSizes struct {
	FilesBytes int64            `json:"files_bytes"`
	MailBytes  int64            `json:"mail_bytes"`
	Databases  map[string]int64 `json:"databases,omitempty"`
}

// MigrationGrantRequest opens a source panel for one migration.
type MigrationGrantRequest struct {
	Scope string `json:"scope" doc:"user:<login>"`
	Hours int    `json:"hours,omitempty" minimum:"1" maximum:"168" doc:"Token lifetime in hours, 24 by default"`
	// CurrentPassword is asked for as for any other token (CreateTokenRequest).
	CurrentPassword string `json:"current_password,omitempty" maxLength:"1024" doc:"Your current password: required when a browser session asks, a command in the web console included; not over the local socket and not with an API token"`
}

// MigrationGrantResponse is shown once: the token is stored hashed.
type MigrationGrantResponse struct {
	Token     string    `json:"token"`
	Scope     string    `json:"scope"`
	ExpiresAt time.Time `json:"expires_at"`
	Command   string    `json:"command" doc:"Command for the target panel; it asks for the token (or reads it from stdin)"`
}

// The refusal to send a password to a source whose ssh host key nobody has
// confirmed carries that key in the error details, under these locations: its
// SHA256 fingerprint and its kind as ssh-keygen names it (ED25519). Repeating
// the request with the fingerprint as host_key confirms it.
const (
	MigrationHostKey     = "source.host_key"
	MigrationHostKeyKind = "source.host_key_kind"
)

// MigrationSourceRequest points the target panel at a source: another
// MonoPanel over its API, or a foreign panel read over ssh.
type MigrationSourceRequest struct {
	// Panel names the adapter: monopanel (default), fastpanel, bitrixvm.
	Panel  string `json:"panel,omitempty" enum:"monopanel,fastpanel,bitrixvm" doc:"Where to migrate from: monopanel (default) | fastpanel | bitrixvm"`
	Source string `json:"source" doc:"MonoPanel: https://source-panel:8443; foreign panels: root@host[:port]"`
	Token  string `json:"token,omitempty" doc:"Token issued by the source (MonoPanel)"`
	Scope  string `json:"scope,omitempty" doc:"user:<login>; user:bitrix by default for BitrixVM"`
	As     string `json:"as,omitempty" pattern:"^[a-z_][a-z0-9_-]{0,31}$" doc:"Use a different login here if this one is taken"`
	// Insecure принимает самоподписанный сертификат источника: у переезжающей
	// панели он часто ещё не выпущен.
	Insecure bool `json:"insecure,omitempty"`
	// Доступ по ssh для чужих панелей: пароль root и/или приватный ключ PEM.
	// В задачу они попадают зашифрованными и стираются из неё, когда она закончилась.
	Password string `json:"password,omitempty" doc:"SSH password (foreign panels); it goes only to a server whose key host_key confirms"`
	Key      string `json:"key,omitempty" doc:"SSH private key in PEM (foreign panels)"`
	// HostKey is the source's ssh host key as an administrator has confirmed
	// it: every connection of the move takes this key and no other. The plan
	// names the key it met (MigrationPlan.HostKey); a password needs one
	// confirmed before anything is sent (MigrationHostKey).
	HostKey string `json:"host_key,omitempty" pattern:"^(SHA256:[A-Za-z0-9+/]{43})?$" doc:"Foreign panels: SHA256 fingerprint of the source's ssh host key, as ssh-keygen -lf prints it there; every connection of the move accepts this key only. Required with password"`
	// Domain даёт имя основному сайту BitrixVM: в его nginx стоит server_name _.
	Domain string `json:"domain,omitempty" doc:"BitrixVM: domain of the main site if its nginx config has none"`
}

// MigrationPlan is the dry-run: что приедет и что этому мешает.
type MigrationPlan struct {
	Bundle    *MigrationBundle `json:"bundle"`
	Login     string           `json:"login" doc:"The login the account gets here"`
	Conflicts []MigrationIssue `json:"conflicts"`
	Warnings  []MigrationIssue `json:"warnings"`
	OK        bool             `json:"ok" doc:"The migration can start"`
	// HostKey is the ssh host key the plan was read from: sent with the run
	// (MigrationSourceRequest.HostKey), it ties the move to this server.
	HostKey string `json:"host_key,omitempty" doc:"Foreign panels: SHA256 fingerprint of the ssh host key the source answered with; send it as host_key with the run"`
}

// MigrationIssue is one thing that blocks or complicates the move.
type MigrationIssue struct {
	Kind   string `json:"kind" doc:"user | site | database | php | mail | disk | cert"`
	Target string `json:"target,omitempty"`
	Text   string `json:"text"`
	Fix    string `json:"fix,omitempty"`
}

// CMSInfo describes a CMS the panel installs into a site: the distribution
// is downloaded from its vendor, unpacked into the docroot and set up with
// the CMS's own installer; the site gets the matching preset.
type CMSInfo struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Preset   string   `json:"preset"`
	Source   string   `json:"source" doc:"Where the distribution is downloaded from"`
	Editions []string `json:"editions,omitempty" doc:"Bitrix: the trial editions (start by default)"`
	Notes    string   `json:"notes,omitempty"`
}

// CMSInstallRequest installs a CMS into an existing site. The administrator
// password must satisfy every CMS at once: 12–20 characters.
type CMSInstallRequest struct {
	CMS           string `json:"cms" enum:"wordpress,joomla,opencart,bitrix"`
	Title         string `json:"title,omitempty" maxLength:"120" doc:"Site name; the domain when empty"`
	AdminLogin    string `json:"admin_login,omitempty" pattern:"^[a-zA-Z0-9_.-]{1,60}$" doc:"admin when empty"`
	AdminPassword string `json:"admin_password,omitempty" minLength:"12" maxLength:"20" doc:"Generated and shown once when empty"`
	AdminEmail    string `json:"admin_email,omitempty" maxLength:"254" doc:"The owner's e-mail, else admin@<domain>"`
	Edition       string `json:"edition,omitempty" enum:"start,standard,small_business,business" doc:"Bitrix: the trial edition to download (start when empty)"`
	Solution      string `json:"solution,omitempty" maxLength:"120" doc:"Bitrix: clean (the marketplace's clean install, default), demo (the demo site bundled with the edition) or a marketplace solution id"`
	Force         bool   `json:"force,omitempty" doc:"Install into a docroot that is not empty: its files are removed first. The database is emptied only when it is the one the panel made for this site's same CMS; otherwise the CMS gets a new database and no other is touched"`
}

// CMSInstallResult is what the caller needs to keep: the job and the
// administrator credentials, shown once — the job log never carries them.
type CMSInstallResult struct {
	JobID         int64  `json:"job_id"`
	CMS           string `json:"cms"`
	AdminURL      string `json:"admin_url"`
	AdminLogin    string `json:"admin_login"`
	AdminPassword string `json:"admin_password,omitempty"`
	AdminEmail    string `json:"admin_email"`
	Database      string `json:"database"`
}

// ConsoleRequest is one mp command for the web console: the arguments after
// "mp", run with the caller's rights.
type ConsoleRequest struct {
	Args []string `json:"args" minItems:"1" maxItems:"64" doc:"The arguments after mp, e.g. [\"site\", \"list\"]"`
	Lang string   `json:"lang,omitempty" doc:"Language of the command's own texts, ru or en (the interface's); English by default"`
}

// PanelConfig is the part of /etc/monopanel/config.yaml the panel shows and
// lets an administrator change from any client (GET/PUT /system/config). The
// release trust anchor (update.public_key) is deliberately not here: it is
// changed only with `mp update trust` as root on the server.
type PanelConfig struct {
	Path        string `json:"path" doc:"The configuration file"`
	Hostname    string `json:"hostname" doc:"web.hostname: the panel's own name (certificate, links)"`
	Listen      string `json:"listen" doc:"web.listen: address and port of the panel's HTTPS listener, e.g. :8443"`
	LogLevel    string `json:"log_level" enum:"debug,info,warn,error" doc:"log.level"`
	LogFormat   string `json:"log_format" enum:"text,json" doc:"log.format"`
	JobsWorkers int    `json:"jobs_workers" doc:"jobs.workers: how many jobs run at once"`
	// How long what is over stays in the database; 0 is for ever.
	JobsKeepDays  int `json:"jobs_keep_days" doc:"jobs.keep_days: how many days the record of a finished job is kept, 0 for ever"`
	AuditKeepDays int `json:"audit_keep_days" doc:"log.audit_keep_days: how many days the database keeps the audit log, 0 for ever; audit_file has its own rotation"`
	// Read-only context.
	DataDir      string `json:"data_dir"`
	TemplatesDir string `json:"templates_dir"`
	// AuditFile is where the audit log is mirrored as JSON lines (log.audit_file
	// as the running monopanel-api has it): empty when switched off with "none".
	AuditFile string `json:"audit_file" doc:"log.audit_file in effect: the JSON-lines copy of the audit log; empty when switched off (none)"`
	KeyPinned bool   `json:"key_pinned" doc:"A release key is set (change it with mp update trust on the server)"`
	// RestartPending: the file differs from what the running API process
	// loaded, so the change takes effect after monopanel-api restarts.
	RestartPending bool `json:"restart_pending"`
	// What the running API process uses, which differs from hostname and
	// listen while a change waits for the restart.
	RunningHostname string `json:"running_hostname" doc:"web.hostname of the running API process"`
	RunningListen   string `json:"running_listen" doc:"web.listen of the running API process"`
}

// PanelConfigUpdate changes config.yaml; omitted fields keep their value.
type PanelConfigUpdate struct {
	Hostname    *string `json:"hostname,omitempty" maxLength:"253" doc:"web.hostname; empty clears it (the panel is then reached by IP)"`
	Listen      *string `json:"listen,omitempty" maxLength:"64" doc:"web.listen, e.g. :8443 or 203.0.113.5:8443"`
	LogLevel    *string `json:"log_level,omitempty" enum:"debug,info,warn,error"`
	LogFormat   *string `json:"log_format,omitempty" enum:"text,json"`
	JobsWorkers *int    `json:"jobs_workers,omitempty" minimum:"1" maximum:"64"`
	// 0, or 30 and more (config.MinKeepDays).
	JobsKeepDays  *int `json:"jobs_keep_days,omitempty" minimum:"0" maximum:"3650" doc:"jobs.keep_days: 30 to 3650, or 0 to keep finished jobs for ever"`
	AuditKeepDays *int `json:"audit_keep_days,omitempty" minimum:"0" maximum:"3650" doc:"log.audit_keep_days: 30 to 3650, or 0 to keep the audit log for ever"`
	// Restart restarts monopanel-api right after the answer, so the change
	// takes effect; the client should reconnect a few seconds later.
	Restart bool `json:"restart,omitempty"`
	// SharedName: such a hostname is refused otherwise.
	SharedName bool `json:"shared_name,omitempty" doc:"Take hostname although an ordinary account has that very name, as a site, an alias or a mail domain: what browsers keep for the panel goes to its site too"`
}

// PanelConfigResult is the configuration after a change.
type PanelConfigResult struct {
	Config    PanelConfig `json:"config"`
	Restarted bool        `json:"restarted" doc:"monopanel-api restarts right after this answer"`
}

// TemplateInfo is one configuration template the panel renders, and whether an
// administrator overrides it with a file in templates_dir.
type TemplateInfo struct {
	Name     string `json:"name" doc:"e.g. nginx/site.conf.tmpl"`
	Override bool   `json:"override" doc:"A file with this name in templates_dir replaces the built-in template"`
	Path     string `json:"path,omitempty" doc:"The override file, when there is one"`
	// Fit is how an override fits this version; empty for a built-in.
	Fit string `json:"fit,omitempty" enum:"ok,misfit,base_changed,base_unknown" doc:"For an override: misfit — it does not fit this version (problems say where), and every render of it fails; base_changed — it fits, but the built-in it was copied from has changed since (mp config templates diff); base_unknown — it fits, and no monopanel-base line says what it was copied from; ok — it fits and was copied from this version's built-in"`
	// Problems say why an override does not fit: the file and line, the
	// field and the type the panel renders the template with.
	Problems []string `json:"problems,omitempty" doc:"Why the override does not fit, e.g. mail/main.cf.tmpl:89: field .Milter does not exist in render.Postfix"`
	// BaseVersion is the version whose built-in the override was copied from.
	BaseVersion string `json:"base_version,omitempty" doc:"The version whose built-in the override was copied from (its monopanel-base line)"`
}

// TemplateList is GET /system/templates.
type TemplateList struct {
	Dir       string         `json:"dir" doc:"templates_dir"`
	Templates []TemplateInfo `json:"templates"`
}

// PhpMyAdminStatus is the panel's phpMyAdmin: whether it is installed, the
// release, the port and the address it answers at.
type PhpMyAdminStatus struct {
	Installed bool `json:"installed"`
	// Version is the installed release, Pinned the one this panel installs
	// (an install or the next start moves to it).
	Version    string `json:"version,omitempty"`
	Pinned     string `json:"pinned"`
	Port       int    `json:"port,omitempty"`
	URL        string `json:"url,omitempty"`
	PHPVersion string `json:"php_version,omitempty"`
	// Sessions counts the temporary accounts of the panel's button still
	// alive (administrators only).
	Sessions int `json:"sessions,omitempty"`
}

// PhpMyAdminInstallRequest installs phpMyAdmin, or moves it to another
// port or PHP branch.
type PhpMyAdminInstallRequest struct {
	// Port 0 keeps the current port (2083 for a new install).
	Port       int    `json:"port,omitempty" minimum:"0" maximum:"65535" doc:"Port of phpMyAdmin on the panel's name and certificate; 0 keeps the current one (2083 at first)"`
	PHPVersion string `json:"php_version,omitempty" doc:"PHP branch of its pool; by default the newest installed one it runs on"`
}

// PhpMyAdminSignon is the panel's button: a one-time address that signs
// in to phpMyAdmin at once, into one database.
type PhpMyAdminSignon struct {
	URL      string    `json:"url" doc:"Open within a minute; it works once"`
	Database string    `json:"database"`
	User     string    `json:"user" doc:"The temporary MySQL account, granted on this database only"`
	Expires  time.Time `json:"expires" doc:"When the temporary account goes, unless its session signs out first"`
}
