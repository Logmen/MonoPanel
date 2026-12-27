package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
)

// Site statuses and modes.
const (
	SitePending   = "pending"
	SiteActive    = "active"
	SiteSuspended = "suspended"
	SiteError     = "error"
	SiteDeleting  = "deleting"

	ModeFPM    = "fpm"
	ModeApache = "apache"
	ModeProxy  = "proxy"
)

// Site is a hosted website: one nginx server block and one php-fpm pool.
type Site struct {
	ID             int64             `json:"id"`
	UserID         int64             `json:"user_id"`
	Domain         string            `json:"domain"`
	Aliases        []string          `json:"aliases"`
	Mode           string            `json:"mode"`
	PHPVersion     string            `json:"php_version"`
	Docroot        string            `json:"docroot"`
	IP             string            `json:"ip"`
	IPv6           string            `json:"ipv6"`
	HTTP2          bool              `json:"http2"`
	HTTP3          bool              `json:"http3"`
	SSL            string            `json:"ssl"`
	RedirectHTTPS  bool              `json:"redirect_https"`
	RedirectWWW    string            `json:"redirect_www"`
	StaticByNginx  bool              `json:"static_by_nginx"`
	FPMPM          string            `json:"fpm_pm"`
	FPMMaxChildren int               `json:"fpm_max_children"`
	PHPIni         map[string]string `json:"php_ini"`
	AllowExec      bool              `json:"allow_exec"`
	ClientMaxBody  string            `json:"client_max_body"`
	CertificateID  *int64            `json:"certificate_id,omitempty"`
	// CertPinned: the certificate was given by hand and stays (the column
	// cert_pinned says why).
	CertPinned bool `json:"cert_pinned,omitempty"`
	// DefaultTLS: a TLS client without SNI on the site's address gets its
	// certificate (one site per address; the column default_tls says why).
	DefaultTLS bool     `json:"default_tls,omitempty"`
	Backend    string   `json:"backend,omitempty"`
	AllowFrom  []string `json:"allow_from"`
	// SecurityHeaders adds X-Content-Type-Options, X-Frame-Options and
	// Referrer-Policy to every response; RateLimit caps requests per second
	// from one address on dynamic pages (0 — no limit).
	SecurityHeaders bool   `json:"security_headers"`
	RateLimit       int    `json:"rate_limit"`
	Preset          string `json:"preset"`
	// CMS the panel installed here (mp cms install), its version and when.
	CMS        string `json:"cms"`
	CMSVersion string `json:"cms_version,omitempty"`
	CMSAt      string `json:"cms_at,omitempty"`
	// CMSDatabase is the database that install made: a forced reinstall
	// empties only this one.
	CMSDatabase string `json:"cms_database,omitempty"`
	// CMSInstall is the install of a CMS that has not finished, nil for
	// none. The site is closed to visitors meanwhile (CMSInstall.Closed).
	CMSInstall *CMSInstall `json:"cms_install,omitempty" doc:"The install of a CMS that has not finished (read-only): the site answers its visitors with 403 until it has, or until the files it left are gone"`
	// SessionStore is where PHP keeps the site's sessions: "" — files in the
	// account's tmp, SessionStoreValkey — the account's sessions instance.
	SessionStore string `json:"session_store"`
	Status       string `json:"status"`
	// Suspended is an administrator's suspension, a fact apart from how the
	// site's last apply ended: while it stands the status is suspended, or
	// deleting for a site on its way out, and LastError says what went wrong
	// with the last job of it, if anything. Only an administrator's
	// unsuspend takes it off. It is written with the status: SiteSuspended
	// gives it.
	Suspended bool   `json:"-"`
	LastError string `json:"last_error,omitempty"`
	CreatedAt Time   `json:"created_at"`
	UpdatedAt Time   `json:"updated_at"`
	// Login is the owner's login (joined, read-only).
	Login string `json:"login,omitempty"`
	// Home is the owner's home directory (joined, read-only): the site's
	// tree is <home>/data/www/<domain>. Empty for an account without its
	// unix user yet.
	Home string `json:"home,omitempty" doc:"The owner's home directory (read-only); the site's files are in <home>/data/www/<domain>"`

	// FilesBytes is what the site's tree, <home>/data/www/<domain>, takes
	// on disk as du -sb measured it at FilesMeasuredAt; nil until it is
	// measured. The API measures it in the background (site_sizes.go).
	FilesBytes      *int64     `json:"files_bytes,omitempty" doc:"What the site's directory <home>/data/www/<domain> takes, in bytes, as measured at files_measured_at (read-only); absent until it is measured"`
	FilesMeasuredAt *time.Time `json:"files_measured_at,omitempty" doc:"When files_bytes was measured (read-only); the panel measures each site's directory again once an hour, at the idle priority"`
	// The rest the API fills in; none of it is stored.
	//
	// FilesMeasuring: a measuring of the tree is under way, and its result
	// replaces files_bytes once it is done. FilesError is why the last one
	// failed.
	FilesMeasuring bool   `json:"files_measuring,omitempty" doc:"The site's directory is being measured now (read-only)"`
	FilesError     string `json:"files_error,omitempty" doc:"Why the last measuring of the site's directory failed (read-only)"`
	// Databases are the databases linked with the site (mp db set --site),
	// with their sizes; DatabasesBytes is their sum.
	Databases      []*SiteDatabase `json:"databases,omitempty" doc:"The databases linked with the site, with their sizes (read-only; mp db set --site links one)"`
	DatabasesBytes int64           `json:"databases_bytes,omitempty" doc:"The sum of the sizes of the linked databases (read-only)"`
	// TotalBytes is the files and the linked databases together, once the
	// files are measured.
	TotalBytes *int64 `json:"total_bytes,omitempty" doc:"files_bytes and databases_bytes together (read-only); absent while the files are not measured"`
	// LogsBytes is what the site's logs take in the log directory, the
	// rotated ones too (the site's page only).
	LogsBytes *int64 `json:"logs_bytes,omitempty" doc:"What the site's logs take in the panel's log directory, rotated ones included (read-only; GET /sites/{domain} only)"`
}

// CMSInstall is an install of a CMS whose files may be in a site's docroot
// without its installer having finished: one under way, one a restart of the
// panel broke off, or one that failed and whose files did not go.
type CMSInstall struct {
	// JobID is the site.cms job, 0 for an install that came with a migration.
	JobID int64  `json:"job_id,omitempty"`
	CMS   string `json:"cms"`
	// Docroot is where the files are, from the account's home.
	Docroot string `json:"docroot"`
	// Database is the database the install made; one the site had before is
	// not named.
	Database string `json:"database,omitempty"`
	// Installed says that the CMS is there and recorded on the site, which
	// has only to be opened yet.
	Installed bool `json:"installed,omitempty" doc:"The CMS is installed, and the site is being opened to visitors"`
}

// Closed tells whether the site is closed to visitors for the install.
func (c *CMSInstall) Closed() bool { return c != nil && !c.Installed }

// column is the install as the column cms_install holds it.
func (c *CMSInstall) column() string {
	if c == nil {
		return ""
	}
	b, _ := json.Marshal(c)
	return string(b)
}

// SiteDatabase is a database linked with a site, as the site shows it.
type SiteDatabase struct {
	Name      string `json:"name"`
	SizeBytes int64  `json:"size_bytes"`
	// Missing: MySQL no longer has it (dropped outside the panel).
	Missing bool `json:"missing,omitempty"`
}

const siteCols = `s.id, s.user_id, s.domain, s.aliases, s.mode, s.php_version, s.docroot, s.ip, s.http2, s.http3, s.ssl, s.redirect_https, s.redirect_www, s.static_by_nginx, s.fpm_pm, s.fpm_max_children, s.php_ini, s.allow_exec, s.client_max_body, s.certificate_id, s.status, s.last_error, s.created_at, s.updated_at, u.login, s.backend, s.allow_from, s.preset, s.cms, s.cms_version, s.cms_at, s.cms_database, s.session_store, s.ipv6, s.security_headers, s.rate_limit, s.cert_pinned, s.default_tls, COALESCE(u.home,''), s.files_bytes, s.files_measured_at, s.suspended, s.cms_install`
const siteFrom = ` FROM sites s JOIN users u ON u.id = s.user_id`

func scanSite(sc scanner) (*Site, error) {
	var s Site
	var aliases, ini, allow, created, updated, install string
	var http2, http3, redir, static, exec, headers, pinned, defTLS, suspended int
	var cert, files sql.NullInt64
	var measured sql.NullString
	if err := sc.Scan(&s.ID, &s.UserID, &s.Domain, &aliases, &s.Mode, &s.PHPVersion, &s.Docroot, &s.IP, &http2, &http3, &s.SSL, &redir, &s.RedirectWWW, &static, &s.FPMPM, &s.FPMMaxChildren, &ini, &exec, &s.ClientMaxBody, &cert, &s.Status, &s.LastError, &created, &updated, &s.Login, &s.Backend, &allow, &s.Preset, &s.CMS, &s.CMSVersion, &s.CMSAt, &s.CMSDatabase, &s.SessionStore, &s.IPv6, &headers, &s.RateLimit, &pinned, &defTLS, &s.Home, &files, &measured, &suspended, &install); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(aliases), &s.Aliases)
	if s.Aliases == nil {
		s.Aliases = []string{}
	}
	_ = json.Unmarshal([]byte(allow), &s.AllowFrom)
	if s.AllowFrom == nil {
		s.AllowFrom = []string{}
	}
	_ = json.Unmarshal([]byte(ini), &s.PHPIni)
	if s.PHPIni == nil {
		s.PHPIni = map[string]string{}
	}
	s.HTTP2, s.HTTP3, s.RedirectHTTPS, s.StaticByNginx, s.AllowExec, s.SecurityHeaders, s.CertPinned, s.DefaultTLS = http2 != 0, http3 != 0, redir != 0, static != 0, exec != 0, headers != 0, pinned != 0, defTLS != 0
	s.Suspended = suspended != 0
	if install != "" {
		// One that cannot be read is an install all the same: the site stays
		// closed.
		s.CMSInstall = &CMSInstall{}
		_ = json.Unmarshal([]byte(install), s.CMSInstall)
	}
	if cert.Valid {
		v := cert.Int64
		s.CertificateID = &v
	}
	s.CreatedAt, s.UpdatedAt = Time(parseTime(created)), Time(parseTime(updated))
	if files.Valid {
		n := files.Int64
		s.FilesBytes = &n
		s.FilesMeasuredAt = parseTimePtr(measured)
	}
	return &s, nil
}

// CreateSite inserts a site.
func (d *DB) CreateSite(ctx context.Context, s *Site) error {
	if s.Aliases == nil {
		s.Aliases = []string{}
	}
	if s.PHPIni == nil {
		s.PHPIni = map[string]string{}
	}
	if s.Mode == "" {
		s.Mode = ModeFPM
	}
	if s.SSL == "" {
		s.SSL = "auto"
	}
	if s.RedirectWWW == "" {
		s.RedirectWWW = "none"
	}
	if s.FPMPM == "" {
		s.FPMPM = "ondemand"
	}
	if s.FPMMaxChildren <= 0 {
		s.FPMMaxChildren = 8
	}
	if s.ClientMaxBody == "" {
		s.ClientMaxBody = "64m"
	}
	if s.Status == "" {
		s.Status = SitePending
	}
	s.Suspended = s.suspended()
	if s.AllowFrom == nil {
		s.AllowFrom = []string{}
	}
	aliases, _ := json.Marshal(s.Aliases)
	ini, _ := json.Marshal(s.PHPIni)
	allow, _ := json.Marshal(s.AllowFrom)
	ts := now()
	err := d.sql.QueryRowContext(ctx, `INSERT INTO sites(user_id, domain, aliases, mode, php_version, docroot, ip, http2, http3, ssl, redirect_https, redirect_www, static_by_nginx, fpm_pm, fpm_max_children, php_ini, allow_exec, client_max_body, certificate_id, backend, allow_from, preset, cms, cms_version, cms_at, cms_database, cms_install, session_store, ipv6, security_headers, rate_limit, cert_pinned, suspended, status, last_error, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`,
		s.UserID, s.Domain, string(aliases), s.Mode, s.PHPVersion, s.Docroot, s.IP, boolInt(s.HTTP2), boolInt(s.HTTP3), s.SSL, boolInt(s.RedirectHTTPS), s.RedirectWWW, boolInt(s.StaticByNginx), s.FPMPM, s.FPMMaxChildren, string(ini), boolInt(s.AllowExec), s.ClientMaxBody, nullInt64Ptr(s.CertificateID), s.Backend, string(allow), s.Preset, s.CMS, s.CMSVersion, s.CMSAt, s.CMSDatabase, s.CMSInstall.column(), s.SessionStore, s.IPv6, boolInt(s.SecurityHeaders), s.RateLimit, boolInt(s.CertPinned), boolInt(s.Suspended), s.Status, s.LastError, ts, ts).Scan(&s.ID)
	if err != nil {
		if isUnique(err) {
			return ErrExists
		}
		return err
	}
	s.CreatedAt = Time(parseTime(ts))
	s.UpdatedAt = s.CreatedAt
	return nil
}

// Clone is a copy of the site that shares nothing with it: the site as a
// caller read it, kept aside before the caller changes it
// (UpdateSiteChanges). An empty list or map stays empty.
func (s *Site) Clone() *Site {
	c := *s
	c.Aliases = slices.Clone(s.Aliases)
	c.AllowFrom = slices.Clone(s.AllowFrom)
	c.PHPIni = maps.Clone(s.PHPIni)
	if s.CertificateID != nil {
		id := *s.CertificateID
		c.CertificateID = &id
	}
	if s.CMSInstall != nil {
		in := *s.CMSInstall
		c.CMSInstall = &in
	}
	if s.FilesBytes != nil {
		n := *s.FilesBytes
		c.FilesBytes = &n
	}
	if s.FilesMeasuredAt != nil {
		at := *s.FilesMeasuredAt
		c.FilesMeasuredAt = &at
	}
	if s.TotalBytes != nil {
		n := *s.TotalBytes
		c.TotalBytes = &n
	}
	if s.LogsBytes != nil {
		n := *s.LogsBytes
		c.LogsBytes = &n
	}
	if s.Databases != nil {
		c.Databases = make([]*SiteDatabase, 0, len(s.Databases))
		for _, db := range s.Databases {
			d := *db
			c.Databases = append(c.Databases, &d)
		}
	}
	return &c
}

// suspended is the mark of a suspension that goes with s's status: that of
// a site being removed is the one it had.
func (s *Site) suspended() bool {
	return s.Status == SiteSuspended || (s.Status == SiteDeleting && s.Suspended)
}

// siteColumn is one mutable column of a site with its value as stored.
type siteColumn struct {
	name  string
	value any
}

// siteColumns are the mutable columns of a site with s's values, in one
// order: what UpdateSite writes and what UpdateSiteChanges compares. A list
// or a map that is not there is the empty one, as the store keeps it:
// compared as "null" against "[]", the aliases of a site without any would
// differ from themselves, and every change of the site would write the
// aliases it read over one added meanwhile.
func siteColumns(s *Site) []siteColumn {
	aliases, _ := json.Marshal(orEmpty(s.Aliases))
	ini := []byte("{}")
	if len(s.PHPIni) > 0 {
		ini, _ = json.Marshal(s.PHPIni)
	}
	allow, _ := json.Marshal(orEmpty(s.AllowFrom))
	return []siteColumn{
		{"aliases", string(aliases)}, {"mode", s.Mode}, {"php_version", s.PHPVersion}, {"docroot", s.Docroot}, {"ip", s.IP},
		{"http2", boolInt(s.HTTP2)}, {"http3", boolInt(s.HTTP3)}, {"ssl", s.SSL}, {"redirect_https", boolInt(s.RedirectHTTPS)},
		{"redirect_www", s.RedirectWWW}, {"static_by_nginx", boolInt(s.StaticByNginx)}, {"fpm_pm", s.FPMPM},
		{"fpm_max_children", s.FPMMaxChildren}, {"php_ini", string(ini)}, {"allow_exec", boolInt(s.AllowExec)},
		{"client_max_body", s.ClientMaxBody}, {"certificate_id", nullInt64Ptr(s.CertificateID)}, {"cert_pinned", boolInt(s.CertPinned)}, {"default_tls", boolInt(s.DefaultTLS)}, {"backend", s.Backend},
		{"allow_from", string(allow)}, {"preset", s.Preset}, {"cms", s.CMS}, {"cms_version", s.CMSVersion}, {"cms_at", s.CMSAt},
		{"cms_database", s.CMSDatabase}, {"cms_install", s.CMSInstall.column()}, {"session_store", s.SessionStore}, {"ipv6", s.IPv6},
		{"security_headers", boolInt(s.SecurityHeaders)}, {"rate_limit", s.RateLimit}, {"suspended", boolInt(s.suspended())}, {"status", s.Status}, {"last_error", s.LastError},
	}
}

// updateSiteColumns writes the assignments given, and updated_at, into the
// site id; ErrNotFound when there is no such site.
func (d *DB) updateSiteColumns(ctx context.Context, id int64, set []string, args []any) error {
	set = append(set, "updated_at=?")
	args = append(args, now(), id)
	res, err := d.sql.ExecContext(ctx, `UPDATE sites SET `+strings.Join(set, ", ")+` WHERE id=?`, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateSite writes every mutable field.
func (d *DB) UpdateSite(ctx context.Context, s *Site) error {
	if s.AllowFrom == nil {
		s.AllowFrom = []string{}
	}
	var set []string
	var args []any
	for _, c := range siteColumns(s) {
		set, args = append(set, c.name+"=?"), append(args, c.value)
	}
	return d.updateSiteColumns(ctx, s.ID, set, args)
}

// orEmpty is list, or the empty list for none.
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// UpdateSiteChanges writes the fields of s that differ from was — the site
// as the caller read it, kept aside (Clone) before the change — and leaves
// every other column as it is now. A request or a job that read the site,
// changed a field and wrote the whole row back would put back what changed
// beside it meanwhile: the address sites.move-ip gave the site, a change
// asked for at the same time — lost for good, the next apply renders the
// row as it is. A list or a map is one column: two changes of the same one
// at once still end with the later.
//
// Nothing goes onto a site being removed (ErrBeingRemoved): its removal is
// queued and must find the site as its mark left it, and whoever asked for
// the change must hear that it did not go in. The way back from a failure,
// error to pending, is the one change of status a change of the site makes
// of itself: it goes in only while the site is still failed — a suspension
// given meanwhile stays. A status asked for (a suspension, its end) goes in
// over any other. A site gone meanwhile is ErrNotFound.
//
// The aliases of a site that was not suspended when it was read go in only
// while it still is not (ErrSuspended): a suspended site keeps its names —
// its account may not serve them from another site —, and the check for that
// was made on the site as read. So does an address, while default_tls is as
// it was read (ErrChanged): only an administrator moves the site that has
// it.
func (d *DB) UpdateSiteChanges(ctx context.Context, was, s *Site) error {
	return d.updateSiteChanges(ctx, was, s, false)
}

// UpdateSiteChangesIfOwnerStays is UpdateSiteChanges for a change a request
// asks for: nothing goes in while the site's account is being removed
// either (ErrBeingRemoved). The account's removal marks the account, not
// its sites, and takes them with it: a change written meanwhile would be
// answered as accepted and its apply queued for nothing. A job that records
// what it made under the site's lock — a CMS install the account's removal
// waits for — writes with UpdateSiteChanges: the removal comes after it and
// takes what it made.
func (d *DB) UpdateSiteChangesIfOwnerStays(ctx context.Context, was, s *Site) error {
	return d.updateSiteChanges(ctx, was, s, true)
}

func (d *DB) updateSiteChanges(ctx context.Context, was, s *Site, ownerStays bool) error {
	before := siteColumns(was)
	var set []string
	var args []any
	for i, c := range siteColumns(s) {
		switch {
		case c.name == "suspended": // with the status, below
		case c.value == before[i].value:
		case c.name == "status" && was.Status == SiteError && s.Status == SitePending:
			set, args = append(set, "status=CASE WHEN status=? THEN ? ELSE status END"), append(args, SiteError, SitePending)
		case c.name == "status":
			// A suspension given meanwhile, which the end of another goes
			// over, takes its mark with it.
			set, args = append(set, "status=?", "suspended=?"), append(args, c.value, boolInt(s.suspended()))
		default:
			set, args = append(set, c.name+"=?"), append(args, c.value)
		}
	}
	set = append(set, "updated_at=?")
	args = append(args, now(), s.ID, SiteDeleting)
	where := `id=? AND status<>?`
	names := !was.Suspended && !slices.Equal(was.Aliases, s.Aliases)
	if names {
		where += ` AND suspended=0`
	}
	moves := was.IP != s.IP || was.IPv6 != s.IPv6
	if moves {
		where += ` AND default_tls=?`
		args = append(args, boolInt(was.DefaultTLS))
	}
	if ownerStays {
		where += ` AND NOT EXISTS (SELECT 1 FROM users WHERE users.id=sites.user_id AND users.status=?)`
		args = append(args, UserDeleting)
	}
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if was.Docroot != s.Docroot {
		if err := keepShareFolders(ctx, tx, s.ID); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `UPDATE sites SET `+strings.Join(set, ", ")+` WHERE `+where, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return tx.Commit()
	}
	if err := tx.Rollback(); err != nil {
		return err
	}
	cur, err := d.GetSite(ctx, s.ID)
	switch {
	case err != nil:
		return err
	case cur.Status == SiteDeleting:
	case names && cur.Suspended:
		return ErrSuspended
	case moves && cur.DefaultTLS != was.DefaultTLS:
		return ErrChanged
	}
	return ErrBeingRemoved
}

// MarkSiteDeleting marks a site being removed and changes nothing else of
// its row: what another request changed meanwhile stays, as the removal
// finds it. A site marked already is marked again — its removal asked for
// once more, say after the panel stopped before it queued the first. A
// suspended site keeps its suspension: should the removal fail, the site is
// suspended again (SetSiteStatusFrom).
func (d *DB) MarkSiteDeleting(ctx context.Context, id int64) error {
	res, err := d.sql.ExecContext(ctx, `UPDATE sites SET status=?, updated_at=? WHERE id=?`, SiteDeleting, now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkSiteRemoval is MarkSiteDeleting that tells the status the site had:
// what a removal cancelled in the queue puts back (UndoSiteRemoval).
func (d *DB) MarkSiteRemoval(ctx context.Context, id int64) (was string, err error) {
	return d.markRemoval(ctx, "sites", id, SiteDeleting)
}

// MarkSiteRemovalUnlessSuspended is MarkSiteRemoval for a removal the site's
// own account asks for: a suspended site is an administrator's to remove
// (ErrSuspended). Its account could make it again right after, live.
func (d *DB) MarkSiteRemovalUnlessSuspended(ctx context.Context, id int64) (was string, err error) {
	for {
		s, err := d.GetSite(ctx, id)
		if err != nil {
			return "", err
		}
		if s.Suspended {
			return "", ErrSuspended
		}
		res, err := d.sql.ExecContext(ctx, `UPDATE sites SET status=?, updated_at=? WHERE id=? AND status=? AND suspended=0`, SiteDeleting, now(), id, s.Status)
		if err != nil {
			return "", err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			return s.Status, nil
		}
	}
}

// UndoSiteRemoval gives a site marked being removed the status it had
// before; one no longer marked keeps the status it has.
func (d *DB) UndoSiteRemoval(ctx context.Context, id int64, was string) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE sites SET status=?, updated_at=? WHERE id=? AND status=?`, was, now(), id, SiteDeleting)
	return err
}

// markRemoval marks a row of the table being removed and returns the status
// it had at that moment: a suspension that comes between the read and the
// mark is read again, not lost.
func (d *DB) markRemoval(ctx context.Context, table string, id int64, deleting string) (was string, err error) {
	for {
		err := d.sql.QueryRowContext(ctx, `SELECT status FROM `+table+` WHERE id=?`, id).Scan(&was)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
		res, err := d.sql.ExecContext(ctx, `UPDATE `+table+` SET status=?, updated_at=? WHERE id=? AND status=?`, deleting, now(), id, was)
		if err != nil {
			return "", err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			return was, nil
		}
	}
}

// SaveAppliedSite stores what a site.apply decided and nothing else: the
// address it took for a site without one (unless one was set meanwhile), the
// certificate it serves (withCert; unless the site's certificate changed from
// fromCert, the one the apply read, meanwhile — given by hand or let go with
// mp site set --cert), the status and the error. The other
// fields stay as they are now: a change made while the apply ran is the next
// apply's to render, not to be overwritten with what this one read. The
// status and the error, too, go in only while the status is still from, the
// one the apply read at its start: a suspension, its end or a removal asked
// for meanwhile has its own job queued, which waits for this apply and then
// reads the site — it must find what was asked for, not what this apply
// decided from the status before. No apply lifts a suspension.
func (d *DB) SaveAppliedSite(ctx context.Context, s *Site, from string, withCert bool, fromCert *int64) error {
	// SQLite evaluates every expression of SET on the row as it was: both
	// CASEs see the status before this update.
	res, err := d.sql.ExecContext(ctx, `UPDATE sites SET ip=CASE WHEN ip='' THEN ? ELSE ip END, certificate_id=CASE WHEN ? AND certificate_id IS ? THEN ? ELSE certificate_id END,
		status=CASE WHEN status=? AND suspended=0 THEN ? ELSE status END, last_error=CASE WHEN status=? THEN ? ELSE last_error END, updated_at=? WHERE id=?`,
		s.IP, boolInt(withCert), nullInt64Ptr(fromCert), nullInt64Ptr(s.CertificateID), from, s.Status, from, s.LastError, now(), s.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetSiteStatus updates status and error only, whatever they were: the
// suspension follows the status, but for a site being removed, which keeps
// the one it had.
func (d *DB) SetSiteStatus(ctx context.Context, id int64, status, lastError string) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE sites SET suspended=CASE ? WHEN ? THEN 1 WHEN ? THEN suspended ELSE 0 END, status=?, last_error=?, updated_at=? WHERE id=?`,
		status, SiteSuspended, SiteDeleting, status, lastError, now(), id)
	return err
}

// SetSiteStatusFrom writes how a job of the site ended, while the status is
// still from, the one the job read at its start (SaveAppliedSite says why).
// A suspended site stays suspended, with the error: the failure of an apply
// of its stub, or of its removal, is no end of the suspension.
func (d *DB) SetSiteStatusFrom(ctx context.Context, id int64, from, status, lastError string) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE sites SET status=CASE WHEN suspended<>0 THEN ? ELSE ? END, last_error=?, updated_at=? WHERE id=? AND status=?`,
		SiteSuspended, status, lastError, now(), id, from)
	return err
}

// settleSuspensions brings the mark of a suspension and the status together
// where a panel from before the mark wrote the status alone: an update that
// was taken back leaves the schema as it is, and the older panel runs on it
// for a while. A site it suspended is marked, one it brought back is not, and
// one whose apply failed under it is suspended still.
func (d *DB) settleSuspensions(ctx context.Context) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE sites SET suspended=CASE WHEN status IN (?,?) THEN 0 ELSE 1 END, status=CASE WHEN status=? THEN ? ELSE status END
		WHERE (status=? AND suspended=0) OR (status IN (?,?,?) AND suspended<>0)`,
		SiteActive, SitePending, SiteError, SiteSuspended, SiteSuspended, SiteActive, SitePending, SiteError)
	return err
}

// ForgottenSuspensions are the sites that are not suspended, by id, though
// the last word of the administrators on them, by the audit log since the
// site was made, is a suspension.
func (d *DB) ForgottenSuspensions(ctx context.Context) (map[int64]bool, error) {
	// The log is read once: the few entries asked for, in their order.
	rows, err := d.sql.QueryContext(ctx, `SELECT s.id, a.action FROM audit_log AS a JOIN sites AS s ON s.domain=a.target
		WHERE a.action IN ('site.suspend','site.unsuspend') AND a.result='ok' AND s.suspended=0 AND s.status IN (?,?,?)
			AND julianday(a.ts) >= julianday(s.created_at)
		ORDER BY a.id`, SiteActive, SitePending, SiteError)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		var action string
		if err := rows.Scan(&id, &action); err != nil {
			return nil, err
		}
		if action == "site.suspend" {
			out[id] = true
		} else {
			delete(out, id)
		}
	}
	return out, rows.Err()
}

// MoveSiteIP puts a site that listens on from onto to, and changes nothing
// else of the row but a status of error, which goes back to pending: the
// site comes back on the new address with its next apply. A change made to
// the site meanwhile (mp site set) stays; a site no longer on from, or one
// being removed, is left as it is. It tells whether the site moved.
func (d *DB) MoveSiteIP(ctx context.Context, id int64, from, to string) (bool, error) {
	res, err := d.sql.ExecContext(ctx, `UPDATE sites SET ip=?, status=CASE WHEN status=? THEN ? ELSE status END, updated_at=? WHERE id=? AND ip=? AND status<>?`,
		to, SiteError, SitePending, now(), id, from, SiteDeleting)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// MoveSiteToAccount gives a site to another account: the row alone. Its
// files, and what of the servers runs it as the account it leaves, are the
// caller's to see to. What the row says of the other account goes: its
// sessions in that account's Valkey, and the databases of that account linked
// with it. A status of error goes back to pending, as with MoveSiteIP. A site
// that is not from's any more is ErrOtherAccount; one being removed, or given
// to an account that is, ErrBeingRemoved.
func (d *DB) MoveSiteToAccount(ctx context.Context, id, from, to int64) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	ts := now()
	res, err := tx.ExecContext(ctx, `UPDATE sites SET user_id=?, session_store='', status=CASE WHEN status=? THEN ? ELSE status END, updated_at=?
		WHERE id=? AND user_id=? AND status<>? AND EXISTS (SELECT 1 FROM users WHERE users.id=? AND users.status<>?)`,
		to, SiteError, SitePending, ts, id, from, SiteDeleting, to, UserDeleting)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		var owner int64
		if err := tx.QueryRowContext(ctx, `SELECT user_id FROM sites WHERE id=?`, id).Scan(&owner); errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if owner != from {
			return ErrOtherAccount
		}
		return ErrBeingRemoved
	}
	if _, err := tx.ExecContext(ctx, `UPDATE databases SET site_id=NULL, updated_at=? WHERE site_id=? AND user_id<>?`, ts, id, to); err != nil {
		return err
	}
	return tx.Commit()
}

// GetSite returns a site by id.
func (d *DB) GetSite(ctx context.Context, id int64) (*Site, error) {
	return scanSite(d.sql.QueryRowContext(ctx, `SELECT `+siteCols+siteFrom+` WHERE s.id=?`, id))
}

// GetSiteByDomain returns a site by domain.
func (d *DB) GetSiteByDomain(ctx context.Context, domain string) (*Site, error) {
	return scanSite(d.sql.QueryRowContext(ctx, `SELECT `+siteCols+siteFrom+` WHERE s.domain=?`, domain))
}

// ListSites returns sites, optionally for one user (0 = all).
func (d *DB) ListSites(ctx context.Context, userID int64) ([]*Site, error) {
	var rows *sql.Rows
	var err error
	if userID > 0 {
		rows, err = d.sql.QueryContext(ctx, `SELECT `+siteCols+siteFrom+` WHERE s.user_id=? ORDER BY s.domain`, userID)
	} else {
		rows, err = d.sql.QueryContext(ctx, `SELECT `+siteCols+siteFrom+` ORDER BY s.domain`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Site
	for rows.Next() {
		s, err := scanSite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// FindSitesByName returns sites whose domain or alias equals name.
func (d *DB) FindSitesByName(ctx context.Context, name string) ([]*Site, error) {
	all, err := d.ListSites(ctx, 0)
	if err != nil {
		return nil, err
	}
	var out []*Site
	for _, s := range all {
		if s.Domain == name {
			out = append(out, s)
			continue
		}
		for _, a := range s.Aliases {
			if a == name {
				out = append(out, s)
				break
			}
		}
	}
	return out, nil
}

// DeleteSite removes the row.
func (d *DB) DeleteSite(ctx context.Context, id int64) error {
	res, err := d.sql.ExecContext(ctx, `DELETE FROM sites WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetSiteFilesSize records what the site's tree measured, and when. It is
// a measurement, not a change of the site: updated_at stays. The row must
// still be that site: SQLite gives the newest row's id to the next row
// once that row is gone, and a measuring takes minutes, so a site made
// meanwhile under the id of the one measured, another account's maybe, is
// left alone (ErrNotFound).
func (d *DB) SetSiteFilesSize(ctx context.Context, site *Site, bytes int64, at time.Time) error {
	res, err := d.sql.ExecContext(ctx, `UPDATE sites SET files_bytes=?, files_measured_at=? WHERE id=? AND domain=? AND user_id=?`, bytes, timePtrStr(&at), site.ID, site.Domain, site.UserID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// YieldDefaultTLS takes default_tls off a site that came to an address with
// a site for the clients without SNI already: one site per address answers
// them, and the address keeps the one it was given. It tells whether it did.
func (d *DB) YieldDefaultTLS(ctx context.Context, id int64) (bool, error) {
	res, err := d.sql.ExecContext(ctx, `UPDATE sites SET default_tls=0, updated_at=? WHERE id=? AND default_tls<>0
		AND EXISTS (SELECT 1 FROM sites AS other WHERE other.ip=sites.ip AND other.id<>sites.id AND other.default_tls<>0)`, now(), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ClearDefaultTLS takes default_tls off the other sites of an address: one
// site per address answers the clients without SNI.
func (d *DB) ClearDefaultTLS(ctx context.Context, ip string, except int64) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE sites SET default_tls=0, updated_at=? WHERE ip=? AND id<>? AND default_tls<>0`, now(), ip, except)
	return err
}
