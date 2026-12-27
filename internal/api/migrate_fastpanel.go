package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"modernc.org/sqlite" // FASTPANEL's own database is SQLite; read with the same driver the panel uses

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// FASTPANEL 2 держит всё состояние в SQLite (/usr/local/fastpanel2/app/db/
// fastpanel2.db): аккаунты (panel_account), сайты (site — index_dir там
// абсолютный docroot, virtualhost_aliases, website_backends — какой PHP их
// обслуживает), базы (db, database_user, datbases_users) и сертификаты
// (certificate: загруженные лежат текстом в базе, Let's Encrypt — файлами в
// /var/www/httpd-cert/<имя>.crt|.key). Cron панель пишет в crontab
// пользователя. Раскладка на диске совпадает с нашей:
// /var/www/<login>/data/www/<домен>, так что файлы едут без переименований.
// Пароли баз панель хранит зашифрованными — вместо них берём хеши из SHOW
// CREATE USER, как и между двумя MonoPanel. Пароль самой панели у FASTPANEL —
// unix-пароль (PAM), он приезжает хешем shadow и работает для SFTP; пароль
// веб-панели задают заново.

const (
	fastpanelDB    = "/usr/local/fastpanel2/app/db/fastpanel2.db"
	fastpanelCerts = "/var/www/httpd-cert"
)

// What the panel takes of FASTPANEL's database: the file itself, which goes
// to the disk, the text its rows bring into memory, and the time of one query.
// The file is the source's down to its schema: a view in the place of a table
// has no end to count on. Variables, so a test need not go that far.
var (
	maxFastpanelDB     int64 = 1 << 30
	maxFastpanelText   int64 = 64 << 20
	fastpanelQueryTime       = 30 * time.Second
)

// maxFastpanelValue is the longest single value read from it: a rendered
// nginx configuration, a certificate with its chain.
const maxFastpanelValue = 4 << 20

// sqliteLimitLength is SQLITE_LIMIT_LENGTH: the longest string or blob a
// connection makes or reads.
const sqliteLimitLength = 0

// bigTemp is where a large temporary file goes: /tmp is memory on several
// systems, /var/tmp is the disk. The unit's PrivateTmp gives the panel one of
// its own, which goes with the service.
const bigTemp = "/var/tmp"

type fastpanelSource struct {
	foreignSource
	db    *sql.Conn
	pool  *sql.DB
	dbDir string
	text  int64 // what take counted
	// broken is why the database could not be read to the end: too much text,
	// or a query without an end. Some readers take what they cannot read for
	// what is not there, so bundle asks at the end.
	broken  error
	account *fpAccount
	sites   []*fpSite
}

type fpAccount struct {
	id       int64
	login    string
	home     string
	shell    bool
	quotaMB  *int
	dataRoot string // /var/www/<login>
	status   string
}

// fastpanelOff says whether a site or an account of FASTPANEL is switched
// off: it arrives suspended. FASTPANEL writes disabled, disabled_by_admin and
// disabled_by_reseller; an account its administrator switched off has the
// second, and so has every site of it. The other words are no more than a
// guess. A status that is none of these and not active is passed on in words.
func fastpanelOff(status string) bool {
	status = strings.ToLower(strings.TrimSpace(status))
	return strings.HasPrefix(status, "disabled") || slices.Contains([]string{"inactive", "suspended", "blocked", "locked", "off", "stopped", "deactivated", "paused"}, status)
}

type fpSite struct {
	id        int64
	domain    string
	aliases   []string
	indexDir  string // docroot relative to the site dir ("" = the site dir)
	php       string
	mode      string
	backend   string
	https     bool
	http2     bool
	certID    int64
	status    string
	manual    bool // configs edited by hand in the panel
	password  bool // closed with an HTTP password (http_auth)
	asks      bool // its nginx config asks for a password somewhere
	allowFrom []string
	siteDir   string // /var/www/<login>/data/www/<domain> on the old server
	docroot   string // absolute, on the old server
}

func (s *Server) openFastpanel(ctx context.Context, req apitypes.MigrationSourceRequest) (migrateSource, error) {
	conn, err := dialSource(ctx, req)
	if err != nil {
		return nil, err
	}
	if !conn.exists(ctx, fastpanelDB) {
		conn.close()
		return nil, huma.Error422UnprocessableEntity("FASTPANEL not found on " + req.Source + ": " + fastpanelDB + " is missing")
	}
	src := &fastpanelSource{foreignSource: foreignSource{s: s, conn: conn, req: req}}
	if err := src.fetchDB(ctx); err != nil {
		src.close()
		return nil, huma.Error502BadGateway(cleanErr(err).Error())
	}
	if req.Scope == "" || scopeLogin(req.Scope) == "" {
		logins := src.accounts(ctx)
		src.close()
		return nil, huma.Error422UnprocessableEntity("name the account to move: --scope user:<login>; the source has: " + logins)
	}
	src.login = scopeLogin(req.Scope)
	if req.As != "" {
		src.login = req.As
	}
	src.home = path.Join(s.cfg.WWWRoot, src.login)
	return src, nil
}

// fetchDB takes a consistent copy of the panel database (python's backup
// API replays the WAL), so the rest reads locally.
func (f *fastpanelSource) fetchDB(ctx context.Context) error {
	script := `import shutil,sqlite3,sys,os,tempfile
src=sqlite3.connect("file:` + fastpanelDB + `?mode=ro",uri=True)
fd,p=tempfile.mkstemp()
os.close(fd)
dst=sqlite3.connect(p)
src.backup(dst)
dst.close()
copy=open(p,"rb")
os.unlink(p)
shutil.copyfileobj(copy,sys.stdout.buffer)`
	dir, err := os.MkdirTemp(bigTemp, "mp-fastpanel-")
	if err != nil {
		dir, err = os.MkdirTemp("", "mp-fastpanel-")
	}
	if err != nil {
		return err
	}
	f.dbDir = dir // removed by close
	file := filepath.Join(dir, "fastpanel2.db")
	if err := f.copyTo(ctx, file, "python3 -c "+shq(script)); errors.Is(err, errFastpanelDBSize) {
		return err
	} else if err != nil {
		// No python: take the file as it lies there; its newest rows may
		// still be in the WAL.
		if rerr := f.copyTo(ctx, file, "cat -- "+shq(fastpanelDB)); errors.Is(rerr, errFastpanelDBSize) {
			return rerr
		} else if rerr != nil {
			return fmt.Errorf("the FASTPANEL database cannot be read: %w", err)
		}
	}
	// The schema is not to be trusted: its views call no function that does
	// anything but compute.
	pool, err := sql.Open("sqlite", "file:"+file+"?mode=ro&_pragma=trusted_schema(0)")
	if err != nil {
		return err
	}
	f.pool = pool
	// One connection for everything: the limit is the connection's own.
	if f.db, err = pool.Conn(ctx); err == nil {
		if _, err = sqlite.Limit(f.db, sqliteLimitLength, maxFastpanelValue); err == nil {
			err = f.db.PingContext(ctx)
		}
	}
	if err != nil {
		return fmt.Errorf("FASTPANEL database: %w", err)
	}
	return nil
}

var errFastpanelDBSize = errors.New("the FASTPANEL database is larger than the panel takes")

// copyTo writes what a command of the old server prints into a file here, as
// it comes and up to maxFastpanelDB.
func (f *fastpanelSource) copyTo(ctx context.Context, file, cmd string) error {
	out, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	body, err := f.conn.stream(ctx, cmd)
	if err != nil {
		return err
	}
	defer body.Close()
	n, err := io.Copy(out, io.LimitReader(body, maxFastpanelDB+1))
	if n > maxFastpanelDB {
		return fmt.Errorf("%w (%d MB)", errFastpanelDBSize, maxFastpanelDB>>20)
	}
	if err != nil {
		return err
	}
	return out.Close()
}

func (f *fastpanelSource) close() {
	if f.db != nil {
		f.db.Close() //nolint:errcheck // a copy that was only read
	}
	if f.pool != nil {
		f.pool.Close()
	}
	if f.dbDir != "" {
		os.RemoveAll(f.dbDir) //nolint:errcheck // the unit's own /var/tmp goes with the unit at the latest
	}
	f.foreignSource.close()
}

// take counts text read from the panel database against what it may bring;
// a row costs something even when it is empty.
func (f *fastpanelSource) take(values ...string) error {
	f.text += 64
	for _, v := range values {
		f.text += int64(len(v))
	}
	if f.text > maxFastpanelText && f.broken == nil {
		f.broken = fmt.Errorf("the FASTPANEL database lists more than %d MB of sites, databases and certificates: not an account's settings", maxFastpanelText>>20)
	}
	return f.broken
}

// timely gives a query its time; done, with what it ended with, says when
// that was not enough.
func (f *fastpanelSource) timely(ctx context.Context) (qctx context.Context, done func(error) error) {
	qctx, cancel := context.WithTimeout(ctx, fastpanelQueryTime)
	return qctx, func(err error) error {
		defer cancel()
		if err != nil && qctx.Err() != nil && ctx.Err() == nil {
			f.broken = fmt.Errorf("a query of the FASTPANEL database did not end in %s: its tables are not what FASTPANEL makes", fastpanelQueryTime)
			return f.broken
		}
		return err
	}
}

// accounts names the logins of the source for a message.
func (f *fastpanelSource) accounts(ctx context.Context) string {
	logins, err := f.strings(ctx, `SELECT username FROM panel_account ORDER BY username`)
	if err != nil {
		return "(" + said(err.Error()) + ")"
	}
	more := ""
	if n := len(logins); n > maxLoginsNamed {
		logins, more = logins[:maxLoginsNamed], fmt.Sprintf(" and %d more", n-maxLoginsNamed)
	}
	for i, l := range logins {
		logins[i] = shown(l)
	}
	return strings.Join(logins, ", ") + more
}

// maxLoginsNamed is how many of the source's logins a message lists.
const maxLoginsNamed = 100

// rows runs a query against the panel database and gives each row to scan.
func (f *fastpanelSource) rows(ctx context.Context, scan func(*sql.Rows) error, query string, args ...any) (err error) {
	ctx, done := f.timely(ctx)
	defer func() { err = done(err) }()
	rows, err := f.db.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// row reads the one row of a query into dst.
func (f *fastpanelSource) row(ctx context.Context, dst []any, query string, args ...any) error {
	ctx, done := f.timely(ctx)
	return done(f.db.QueryRowContext(ctx, query, args...).Scan(dst...))
}

// strings runs a one-column query against the panel database.
func (f *fastpanelSource) strings(ctx context.Context, query string, args ...any) ([]string, error) {
	var out []string
	err := f.rows(ctx, func(rows *sql.Rows) error {
		var v string
		if err := rows.Scan(&v); err != nil {
			return err
		}
		out = append(out, v)
		return f.take(v)
	}, query, args...)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// idNames runs an (id, name) query against the panel database.
func (f *fastpanelSource) idNames(ctx context.Context, query string, args ...any) (ids []int64, names []string, err error) {
	err = f.rows(ctx, func(rows *sql.Rows) error {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		ids, names = append(ids, id), append(names, name)
		return f.take(name)
	}, query, args...)
	if err != nil {
		return nil, nil, err
	}
	return ids, names, nil
}

// inventory reads the account and its sites from the panel database.
func (f *fastpanelSource) inventory(ctx context.Context) error {
	if f.account != nil {
		return nil
	}
	login := scopeLogin(f.req.Scope)
	acc := &fpAccount{login: login}
	var ssh int
	var quota sql.NullInt64
	err := f.row(ctx, []any{&acc.id, &acc.home, &ssh, &quota}, `SELECT id, COALESCE(home_dir,''), COALESCE(ssh_access,0), COALESCE(quota_value,0) FROM panel_account WHERE username=?`, login)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("FASTPANEL has no account %s; it has: %s", shown(login), f.accounts(ctx))
	}
	if err != nil {
		return err
	}
	acc.shell = ssh != 0
	// Not every FASTPANEL has the column: without it the account is not
	// known to be suspended, and arrives active.
	if err := f.row(ctx, []any{&acc.status}, `SELECT COALESCE(status,'') FROM panel_account WHERE id=?`, acc.id); err != nil && f.broken != nil {
		return f.broken
	}
	if err := f.take(acc.status); err != nil {
		return err
	}
	if quota.Valid && quota.Int64 > 0 {
		mb := int(quota.Int64 >> 20)
		acc.quotaMB = &mb
	}
	acc.dataRoot = strings.TrimSuffix(acc.home, "/data")
	if acc.home == "" {
		acc.home = "/var/www/" + login + "/data"
		acc.dataRoot = "/var/www/" + login
	}
	f.account = acc
	cliPHP := f.phpVersion(ctx, "php")
	err = f.rows(ctx, func(rows *sql.Rows) error {
		site := &fpSite{}
		var https, http2, manual int
		var indexDir string
		if err := rows.Scan(&site.id, &site.domain, &indexDir, &https, &http2, &site.certID, &site.status, &manual); err != nil {
			return err
		}
		if err := f.take(site.domain, indexDir, site.status); err != nil {
			return err
		}
		site.https, site.http2, site.manual = https != 0, http2 != 0, manual != 0
		site.domain = strings.ToLower(site.domain)
		site.siteDir = path.Join(acc.home, "www", site.domain)
		// index_dir is the absolute docroot; ours is relative to the site dir.
		site.docroot = site.siteDir
		if indexDir = strings.TrimRight(strings.TrimSpace(indexDir), "/"); indexDir != "" {
			site.docroot = indexDir
			if rel := strings.TrimPrefix(indexDir, site.siteDir); rel != indexDir {
				site.indexDir = strings.Trim(rel, "/")
			} else if !strings.HasPrefix(indexDir, "/") {
				site.indexDir = strings.Trim(indexDir, "/")
				site.docroot = path.Join(site.siteDir, site.indexDir)
			}
		}
		f.sites = append(f.sites, site)
		return nil
	}, `SELECT id, domain, COALESCE(index_dir,''), COALESCE(https_redirect,0), COALESCE(http2,1), COALESCE(certificate_id,0), COALESCE(status,''), COALESCE(manual_changes,0) FROM site WHERE owner_id=? ORDER BY lower(domain)`, acc.id)
	if err != nil {
		return err
	}
	for _, site := range f.sites {
		if names, err := f.strings(ctx, `SELECT name FROM virtualhost_aliases WHERE site_id=? ORDER BY name`, site.id); err == nil {
			site.aliases = append(site.aliases, names...)
		} else if f.broken != nil {
			return f.broken // a panel without the table has no aliases
		}
		_, site.aliases = hostDomains(append([]string{site.domain}, site.aliases...))
		site.mode, site.php, site.backend = store.ModeFPM, "", ""
		var handler, version, kind, addr string
		var port int
		err := f.row(ctx, []any{&handler, &version, &kind, &addr, &port}, `SELECT COALESCE(handler,''), COALESCE(handler_version,''), COALESCE(type,''), COALESCE(addr,''), COALESCE(port,0) FROM website_backends WHERE frontend_id=? ORDER BY main DESC, id LIMIT 1`, site.id)
		if err == nil {
			if err := f.take(version, addr); err != nil {
				return err
			}
			// php_fpm is nginx → PHP-FPM like ours; fcgi and mod_php mean
			// Apache behind nginx.
			switch {
			case strings.Contains(handler, "apache") || strings.Contains(handler, "mod_php") || handler == "fcgi":
				site.mode = store.ModeApache
			case kind == "proxy" && addr != "" && port > 0:
				site.mode, site.backend = store.ModeProxy, fmt.Sprintf("http://%s:%d", addr, port)
			}
			site.php = normalizePHPBranch(version)
		}
		if site.php == "" && site.mode != store.ModeProxy {
			site.php = cliPHP
		}
		var password int
		if err := f.row(ctx, []any{&password}, `SELECT COALESCE(http_auth,0) FROM site WHERE id=?`, site.id); err != nil && f.broken != nil {
			return f.broken // a panel without the column closes no site so
		}
		frontend := f.renderedNginx(ctx, site)
		site.password, site.asks = password != 0, closesSite(frontend, true)
		site.allowFrom = allowFromNginx(frontend)
	}
	if login != f.login {
		f.rewrites = [][2]string{{acc.home + "/", f.home + "/data/"}, {acc.dataRoot + "/", f.home + "/"}}
		for _, site := range f.sites {
			f.configs = append(f.configs, cmsConfigs("data/www/"+site.domain)...)
		}
	}
	return nil
}

// normalizePHPBranch turns "8.2", "82", "php8.2-fpm" into "8.2".
func normalizePHPBranch(v string) string {
	v = strings.TrimSpace(strings.ToLower(v))
	v = strings.TrimPrefix(v, "php")
	v = strings.TrimSuffix(v, "-fpm")
	if len(v) == 2 && !strings.Contains(v, ".") {
		v = v[:1] + "." + v[1:]
	}
	if len(v) == 3 && !strings.Contains(v, ".") {
		v = v[:1] + "." + v[1:]
	}
	if parts := strings.Split(v, "."); len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	return ""
}

func (f *fastpanelSource) bundle(ctx context.Context, _ string, withSecrets bool) (*apitypes.MigrationBundle, error) {
	if err := f.inventory(ctx); err != nil {
		return nil, err
	}
	acc := f.account
	_, shell, hash, err := f.unixAccount(ctx, acc.login)
	if err != nil {
		return nil, err
	}
	hostname, _, _ := f.conn.exec(ctx, "hostname -f 2>/dev/null || hostname")
	version, _, _ := f.conn.exec(ctx, "dpkg-query -W -f='${Version}' fastpanel2 2>/dev/null || rpm -q --qf '%{VERSION}' fastpanel2 2>/dev/null")
	family := "debian"
	if f.conn.exists(ctx, "/etc/redhat-release") {
		family = "rhel"
	}
	out := &apitypes.MigrationBundle{
		Panel: strings.TrimSpace("FASTPANEL " + strings.TrimSpace(version)), Hostname: strings.TrimSpace(hostname), Family: family, Scope: "user:" + acc.login,
		Generated: time.Now().UTC(), SiteNginx: map[string]string{}, Sizes: apitypes.MigrationSizes{Databases: map[string]int64{}},
		Certificates: []apitypes.MigrationCert{}, Notes: []string{f.fingerprintNote()},
	}
	out.User = &store.User{Login: acc.login, Role: store.RoleUser, Shell: acc.shell && shell != "" && !strings.HasSuffix(shell, "nologin"), QuotaMB: acc.quotaMB, Home: acc.home}
	switch {
	case fastpanelOff(acc.status):
		out.User.Status = store.UserSuspended // the plan says so (vetAccount)
	case acc.status != "" && acc.status != "active" && acc.status != "enabled":
		out.Notes = append(out.Notes, fmt.Sprintf("the account %s has the status %s in FASTPANEL", shown(acc.login), shown(acc.status)))
	}
	var plain map[string]string
	if withSecrets {
		plain = map[string]string{}
	}
	for _, site := range f.sites {
		row := newForeignSite(site.domain, site.aliases, site.php)
		row.Mode, row.Backend, row.Docroot, row.RedirectHTTPS, row.HTTP2 = site.mode, site.backend, site.indexDir, site.https, site.http2
		row.AllowFrom = site.allowFrom
		row.Preset, row.CMS = f.detectCMS(ctx, site.docroot)
		if row.Preset == presetBitrix {
			row.ClientMaxBody = "256m"
		}
		switch {
		case fastpanelOff(site.status):
			row.Status = store.SiteSuspended // the plan says so (vetSites)
		case site.status != "" && site.status != "active" && site.status != "enabled":
			out.Notes = append(out.Notes, fmt.Sprintf("site %s has the status %s in FASTPANEL", shown(site.domain), shown(site.status)))
		}
		if site.manual {
			out.Notes = append(out.Notes, fmt.Sprintf("site %s: its nginx configs were edited by hand in FASTPANEL; compare them after the move", shown(site.domain)))
		}
		switch {
		case site.password:
			// FASTPANEL keeps the logins in the docroot, so they come with
			// the files; the directives wait for a person like any other
			// (vetCustomNginx).
			out.SiteNginx[site.domain] = "# FASTPANEL closed the site with a password; its logins came with the site's files.\n" +
				"auth_basic \"closed site\";\nauth_basic_user_file " + path.Join(f.home, "data", "www", site.domain, site.indexDir, fastpanelLogins) + ";\n"
		case site.asks:
			out.Notes = append(out.Notes, fmt.Sprintf("site %s: its nginx config in FASTPANEL asks for a password (auth_basic), which does not come along: here everybody can open what it closes", shown(site.domain)))
		}
		if len(site.allowFrom) > 0 {
			out.Notes = append(out.Notes, fmt.Sprintf("site %s: the nginx allow-list becomes allow_from (%s)", shown(site.domain), strings.Join(site.allowFrom, ", ")))
		}
		out.Sites = append(out.Sites, row)
		out.Sizes.FilesBytes += f.duBytes(ctx, site.siteDir)
		if site.certID > 0 {
			if mc, ok := f.certificate(ctx, site.certID, site.domain, withSecrets); ok {
				out.Certificates = append(out.Certificates, mc)
			}
		}
	}
	dbs, err := f.databases(ctx, acc.id, plain)
	if err != nil {
		return nil, err
	}
	out.Databases = dbs
	out.DatabaseGrants = databaseGrants(dbs, func(name, host string) ([]string, error) { return f.showGrants(ctx, name, host) })
	for _, d := range dbs {
		out.Sizes.Databases[d.Name] = d.SizeBytes
	}
	out.Cron = f.crontab(ctx, acc.login)
	out.Notes = append(out.Notes, cronNotes(out.Cron)...)
	if n := f.mailboxCount(ctx, acc.id); n > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("account mailboxes: %d; FASTPANEL mail is not moved, create the mailboxes here again", n))
	}
	out.Notes = append(out.Notes,
		"data/www moves whole; logs, tmp and php-bin stay behind",
		"the account has no web-panel password (FASTPANEL signs people in with the unix password): mp user set "+f.login+" --generate")
	if withSecrets {
		out.Secrets = &apitypes.MigrationSecrets{UnixShadow: hash, DBUsers: plain, Mailboxes: map[string]string{}, DKIM: map[string]string{}}
	}
	if err := errors.Join(f.broken, f.conn.tooMuch()); err != nil {
		return nil, err
	}
	return out, nil
}

// databases lists the account's databases with their users; withSecrets
// (plain != nil) also collects the CREATE USER statements.
func (f *fastpanelSource) databases(ctx context.Context, ownerID int64, plain map[string]string) ([]*store.Database, error) {
	ids, names, err := f.idNames(ctx, `SELECT id, name FROM db WHERE owner_id=? ORDER BY name`, ownerID)
	if err != nil {
		return nil, err
	}
	sites := f.databaseSites(ctx, ownerID)
	var out []*store.Database
	for i, name := range names {
		d, err := f.databaseRow(ctx, name)
		if err != nil {
			return nil, err
		}
		d.Site = sites[ids[i]]
		logins, err := f.strings(ctx, `SELECT u.login FROM database_user u JOIN datbases_users du ON du.user_id=u.id WHERE du.database_id=? ORDER BY u.login`, ids[i])
		if err == nil {
			for _, l := range logins {
				accs, err := f.dbAccounts(ctx, l)
				if err != nil {
					return nil, err
				}
				d.Users = append(d.Users, accs...)
				if plain != nil {
					for _, acc := range accs {
						plain[acc.Name+"@"+acc.Host] = f.createUser(ctx, acc, "")
					}
				}
			}
		}
		out = append(out, d)
	}
	return out, nil
}

// databaseSites maps the account's databases to the domains of the sites
// FASTPANEL links them with (db.site_id). A site of the account is named as
// the inventory names it, the domain it arrives under; a site of another
// owner by its own domain, in lower case: it does not arrive, and the plan
// says so. A panel without the column links none, and its databases arrive
// without a site.
func (f *fastpanelSource) databaseSites(ctx context.Context, ownerID int64) map[int64]string {
	out := map[int64]string{}
	arriving := make(map[int64]string, len(f.sites))
	for _, site := range f.sites {
		arriving[site.id] = site.domain
	}
	err := f.rows(ctx, func(rows *sql.Rows) error {
		var id, site int64
		var domain string
		if err := rows.Scan(&id, &site, &domain); err != nil {
			return nil //nolint:nilerr // a row of another shape links nothing
		}
		if own, ok := arriving[site]; ok {
			domain = own
		}
		if domain = strings.ToLower(strings.TrimSpace(domain)); domain != "" {
			out[id] = domain
		}
		return f.take(domain)
	}, `SELECT d.id, s.id, COALESCE(s.domain,'') FROM db d JOIN site s ON s.id=d.site_id WHERE d.owner_id=?`, ownerID)
	if err != nil {
		// A read that broke off links none rather than some.
		return map[int64]string{}
	}
	return out
}

// certificate reads one certificate row. An uploaded certificate ("exists")
// sits as PEM text in the database; a Let's Encrypt one only on disk, as
// /var/www/httpd-cert/<name>.crt and .key.
func (f *fastpanelSource) certificate(ctx context.Context, id int64, domain string, withSecrets bool) (apitypes.MigrationCert, bool) {
	var name, cert, chain, key, kind string
	var enabled int
	err := f.row(ctx, []any{&name, &cert, &chain, &key, &kind, &enabled}, `SELECT COALESCE(name,''), COALESCE(certificate,''), COALESCE(chain,''), COALESCE(private_key,''), COALESCE(type,''), COALESCE(enabled,1) FROM certificate WHERE id=?`, id)
	if err != nil || enabled == 0 || f.take(name, cert, chain, key) != nil {
		return apitypes.MigrationCert{}, false
	}
	if strings.TrimSpace(cert) == "" && name != "" {
		cert, _ = f.conn.readFile(ctx, path.Join(fastpanelCerts, name+".crt"))
		key, _ = f.conn.readFile(ctx, path.Join(fastpanelCerts, name+".key"))
		chain = ""
	}
	full := strings.TrimSpace(cert)
	if c := strings.TrimSpace(chain); c != "" && !strings.Contains(full, c) {
		full += "\n" + c
	}
	mc, ok := certificateFromPEM(domain, full, key, withSecrets)
	if ok && strings.Contains(strings.ToLower(kind), "let") {
		mc.Kind, mc.AutoRenew = store.CertKindACME, true
	}
	return mc, ok
}

// renderedNginx returns the server block FASTPANEL generated for the site
// (virtualhost_configuration.frontend): not something to carry over as is,
// but the allow-list inside it is worth keeping.
func (f *fastpanelSource) renderedNginx(ctx context.Context, site *fpSite) string {
	var frontend sql.NullString
	if err := f.row(ctx, []any{&frontend}, `SELECT frontend FROM virtualhost_configuration WHERE virtualhost_id=?`, site.id); err != nil || !frontend.Valid {
		return ""
	}
	return frontend.String
}

// fastpanelLogins is the file in a site's docroot with the logins of its HTTP
// password.
const fastpanelLogins = ".httpauth"

var nginxAllowRe = regexp.MustCompile(`(?m)^\s*allow\s+([0-9a-fA-F.:/]+)\s*;`)

// allowFromNginx collects the allow directives of a server block that ends
// in deny all: the site was closed to everyone else, keep it that way.
func allowFromNginx(text string) []string {
	if !regexp.MustCompile(`(?m)^\s*deny\s+all\s*;`).MatchString(text) {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range nginxAllowRe.FindAllStringSubmatch(text, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

func (f *fastpanelSource) mailboxCount(ctx context.Context, ownerID int64) int {
	var n int
	f.row(ctx, []any{&n}, `SELECT COUNT(*) FROM mailboxes WHERE owner_id=?`, ownerID) //nolint:errcheck // счётчик только для заметки
	return n
}

// files streams data/www of the account: the layout matches ours.
func (f *fastpanelSource) files(ctx context.Context, req migrateFilesRequest) (io.ReadCloser, error) {
	if req.part != "home" {
		return nil, fmt.Errorf("FASTPANEL: the %s part is not moved", req.part)
	}
	if err := f.inventory(ctx); err != nil {
		return nil, err
	}
	members := []string{"www"}
	transforms := []string{tarRename("www", "data/www", "S")}
	transforms = append(transforms, f.symlinkTransforms()...)
	return f.tarStream(ctx, f.account.home, members, transforms, nil)
}
