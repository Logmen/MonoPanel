package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

// Адаптеры чужих панелей (docs/07 §6). Каждый читает свой источник по ssh и
// отдаёт тот же MigrationBundle, что и MonoPanel: дальше импорт общий, и
// проверка конфликтов работает одинаково. Здесь — то, что у адаптеров общее:
// MySQL старого сервера, crontab, shadow, сертификаты, tar и правка путей.

// foreignSource is the part the ssh adapters share.
type foreignSource struct {
	s    *Server
	conn *sshConn
	req  apitypes.MigrationSourceRequest
	// login and home are what the account gets on this server; the adapters
	// need them to rewrite absolute paths of the old one.
	login string
	home  string
	// mysql is the client invocation that works on the old server (found once).
	mysql string
	// rewrites maps old absolute paths to new ones, longest prefix first.
	rewrites [][2]string
	// configs lists files (relative to home) whose old paths get rewritten
	// once they landed here.
	configs []string
}

func (f *foreignSource) close() { f.conn.close() }

// finish has nothing to give back: root's key or password is the person's.
func (f *foreignSource) finish(context.Context, *jobs.Context) {}

// note on the fingerprint: the plan shows it so the administrator can
// compare it with what the old server prints.
func (f *foreignSource) fingerprintNote() string {
	return "source ssh host key fingerprint: " + f.conn.fingerprint
}

// hostKey is the ssh host key the old server answered with.
func (f *foreignSource) hostKey() string { return f.conn.fingerprint }

// sourceHostKey is the ssh host key of a source read over ssh, "" for any
// other.
func sourceHostKey(src migrateSource) string {
	if s, ok := src.(interface{ hostKey() string }); ok {
		return s.hostKey()
	}
	return ""
}

// dialSource connects to a foreign panel's server for a request of the API. A
// refusal to send the password carries the key to confirm in its details, for
// the client to show and to send back as host_key.
func dialSource(ctx context.Context, req apitypes.MigrationSourceRequest) (*sshConn, error) {
	conn, err := dialSSH(ctx, req.Source, req.Password, req.Key, req.HostKey)
	var held *hostKeyUnconfirmed
	switch {
	case errors.As(err, &held):
		return nil, huma.Error422UnprocessableEntity(held.Error(),
			&huma.ErrorDetail{Location: apitypes.MigrationHostKey, Message: "the fingerprint to confirm", Value: held.key.fingerprint},
			&huma.ErrorDetail{Location: apitypes.MigrationHostKeyKind, Message: "the kind of the key", Value: held.key.kind})
	case err != nil:
		return nil, huma.Error502BadGateway(cleanErr(err).Error())
	}
	return conn, nil
}

// ------------------------------------------------------------- MySQL ----

// findMySQL picks a mysql client invocation that authenticates on the old
// server: root's ~/.my.cnf (BitrixVM, FASTPANEL write it), Debian's
// maintenance account, or nothing at all with unix_socket auth.
func (f *foreignSource) findMySQL(ctx context.Context) error {
	for _, c := range []string{"mysql", "mysql --defaults-extra-file=/etc/mysql/debian.cnf", "mariadb"} {
		if _, code, err := f.conn.exec(ctx, c+" -N -B -e 'SELECT 1' 2>/dev/null"); err == nil && code == 0 {
			f.mysql = c
			return nil
		}
	}
	return sourceMySQLError(f.clientError(ctx))
}

// clientError is the first line the old server's mysql client printed when
// it could not get in: what tells a server that is down from one that
// refused root.
func (f *foreignSource) clientError(ctx context.Context) string {
	out, _, err := f.conn.exec(ctx, "mysql -N -B -e 'SELECT 1' 2>&1 | head -1")
	if err != nil {
		return ""
	}
	return said(out)
}

// sourceMySQLError names why the old server's MySQL took no queries. A
// server that does not run (a crash, a host rebooted with a stale socket
// lock) answers 2002/2003: asking for root's password then sent the
// administrator after the wrong thing.
func sourceMySQLError(client string) error {
	if strings.Contains(client, "ERROR 2002") || strings.Contains(client, "ERROR 2003") || strings.Contains(client, "Can't connect to") {
		return fmt.Errorf("MySQL on the source does not answer (%s): start it there and run the plan again", client)
	}
	msg := "no MySQL access as root on the source: /root/.my.cnf with the root password is required"
	if client != "" {
		msg += " (the client said: " + client + ")"
	}
	return errors.New(msg)
}

// query runs SQL through the old server's client and returns rows of
// tab-separated fields. The session's sql_mode is set there as here: the
// old server's own is anybody's guess.
func (f *foreignSource) query(ctx context.Context, sql string) ([][]string, error) {
	if f.mysql == "" {
		if err := f.findMySQL(ctx); err != nil {
			return nil, err
		}
	}
	out, _, err := f.conn.exec(ctx, f.mysql+" -N -B --raw -e "+shq(sqlSession+sql))
	if err != nil {
		return nil, fmt.Errorf("mysql: %w", err)
	}
	var rows [][]string
	for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if l == "" {
			continue
		}
		rows = append(rows, strings.Split(l, "\t"))
	}
	return rows, nil
}

// databaseRow describes a database the way the bundle carries it, with the
// size read from information_schema.
func (f *foreignSource) databaseRow(ctx context.Context, name string) (*store.Database, error) {
	d := &store.Database{Name: name, Charset: "utf8mb4"}
	rows, err := f.query(ctx, fmt.Sprintf("SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=%s", sqlString(name)))
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("no database %s on the source", shown(name))
	}
	if len(rows[0]) == 2 {
		d.Charset, d.Collation = rows[0][0], rows[0][1]
	}
	if rows, err := f.query(ctx, fmt.Sprintf("SELECT COALESCE(SUM(data_length+index_length),0) FROM information_schema.TABLES WHERE table_schema=%s", sqlString(name))); err == nil && len(rows) == 1 {
		d.SizeBytes, _ = strconv.ParseInt(rows[0][0], 10, 64)
	}
	return d, nil
}

// dbAccounts lists 'user'@'host' pairs of one login on the old server.
func (f *foreignSource) dbAccounts(ctx context.Context, login string) ([]*store.DBUser, error) {
	rows, err := f.query(ctx, fmt.Sprintf("SELECT host, plugin FROM mysql.user WHERE user=%s ORDER BY host", sqlString(login)))
	if err != nil {
		return nil, err
	}
	var accs []*store.DBUser
	for _, r := range rows {
		if len(r) < 1 {
			continue
		}
		acc := &store.DBUser{Name: login, Host: r[0]}
		if len(r) > 1 {
			acc.AuthPlugin = r[1]
		}
		accs = append(accs, acc)
	}
	return accs, nil
}

// createUser returns the CREATE USER statement with the password hash, the
// way SHOW CREATE USER prints it; plain says the password is known and the
// statement is built from it instead — that works on any server.
//
// An account whose name or host the import refuses (vetDatabases) is not
// asked about: its statement would go nowhere.
func (f *foreignSource) createUser(ctx context.Context, acc *store.DBUser, plain string) string {
	if !migrateDBUserRe.MatchString(acc.Name) || !migrateDBHostRe.MatchString(acc.Host) {
		return ""
	}
	if plain != "" {
		return fmt.Sprintf("CREATE USER IF NOT EXISTS %s IDENTIFIED BY %s", sqlAccount(acc.Name, acc.Host), sqlString(plain))
	}
	show := "SHOW CREATE USER " + sqlAccount(acc.Name, acc.Host)
	rows, err := f.query(ctx, "SET SESSION print_identified_with_as_hex = ON; "+show)
	if err != nil {
		rows, err = f.query(ctx, show)
	}
	if err != nil || len(rows) == 0 || len(rows[0]) == 0 {
		return ""
	}
	return strings.Replace(rows[0][0], "CREATE USER ", "CREATE USER IF NOT EXISTS ", 1)
}

func (f *foreignSource) dump(ctx context.Context, _, db string) (io.ReadCloser, error) {
	if f.mysql == "" {
		if err := f.findMySQL(ctx); err != nil {
			return nil, err
		}
	}
	cmd := strings.Replace(strings.Replace(f.mysql, "mysql", "mysqldump", 1), "mariadb", "mariadb-dump", 1)
	// --comments and --skip-compact: the last line of a whole dump is a
	// comment, and an option file of the old server may switch those off.
	return f.conn.stream(ctx, cmd+" --comments --skip-compact --single-transaction --quick --routines --triggers --events --databases "+shq(db))
}

// ------------------------------------------------------------- files ----

// tarStream starts tar on the old server for the given members (relative
// to dir), rewriting names and symlink targets with the sed expressions of
// transforms. Exit status 1 ("file changed as we read it") is a live site,
// not a failure (sshStream.outcome).
func (f *foreignSource) tarStream(ctx context.Context, dir string, members, transforms, excludes []string) (io.ReadCloser, error) {
	cmd := "tar -C " + shq(dir) + " --warning=no-file-changed --warning=no-file-removed"
	for _, e := range excludes {
		cmd += " --exclude=" + shq(e)
	}
	for _, t := range transforms {
		cmd += " --transform=" + shq(t)
	}
	cmd += " -cf - --"
	for _, m := range members {
		cmd += " " + shq(m)
	}
	return f.conn.stream(ctx, cmd)
}

// rewriteText replaces every old path inside a text (a config file, a cron
// command).
func (f *foreignSource) rewriteText(text string) string { return rewritePaths(text, f.rewrites) }

// rewritePaths replaces old absolute paths with new ones in a text: a path
// followed by a slash, a quote, a blank, ; or : — not a longer name that
// merely starts the same way. The import uses it too, for the home of an
// account that arrives under another login.
func rewritePaths(text string, rewrites [][2]string) string {
	for _, r := range rewrites {
		old := strings.TrimSuffix(r[0], "/")
		to := strings.TrimSuffix(r[1], "/")
		text = strings.ReplaceAll(text, old+"/", to+"/")
		text = regexp.MustCompile(regexp.QuoteMeta(old)+`(["'\s;:])`).ReplaceAllString(text, to+"$1")
		if strings.HasSuffix(text, old) {
			text = strings.TrimSuffix(text, old) + to
		}
	}
	return text
}

// symlinkTransforms turns the rewrite map into tar --transform expressions
// for symlink targets only (flag R): member names are placed by the adapter
// itself.
func (f *foreignSource) symlinkTransforms() []string {
	var out []string
	for _, r := range f.rewrites {
		out = append(out, tarRename(strings.TrimSuffix(r[0], "/"), strings.TrimSuffix(r[1], "/"), "R"))
	}
	return out
}

// tarRename builds one sed expression for tar --transform that maps the
// path from (and everything under it) onto to; flags is R for symlink
// targets only, S for member names only.
func tarRename(from, to, flags string) string {
	return "s|^" + sedPattern(from) + "\\(/\\|$\\)|" + sedReplacement(to) + "\\1|" + flags
}

// sedPattern quotes a literal path for the left side of s|||.
func sedPattern(s string) string {
	return strings.NewReplacer("\\", "\\\\", "|", "\\|", ".", "\\.", "*", "\\*", "[", "\\[", "]", "\\]", "^", "\\^", "$", "\\$").Replace(s)
}

// sedReplacement quotes a literal path for the right side: only the
// delimiter, & and backslash mean anything there.
func sedReplacement(s string) string {
	return strings.NewReplacer("\\", "\\\\", "|", "\\|", "&", "\\&").Replace(s)
}

// settle rewrites the old server's paths in the config files that came
// with the sites. Runs as the client through fsop, so nothing outside the
// home can be touched.
func (f *foreignSource) settle(ctx context.Context, jc *jobs.Context, u *store.User) error {
	if f.req.Panel == "bitrixvm" {
		f.settleDocRoots(ctx, jc, u)
	}
	if len(f.rewrites) == 0 || len(f.configs) == 0 {
		return nil
	}
	var fixed []string
	for _, rel := range f.configs {
		raw, err := f.s.fsop(ctx, u, nil, "read", rel)
		if err != nil {
			continue
		}
		text := f.rewriteText(string(raw))
		if text == string(raw) {
			continue
		}
		// The names come from the old server's site list: one line each in
		// the log, whatever they hold.
		if _, err := f.s.fsop(ctx, u, []byte(text), "write", rel); err != nil {
			jc.Logf("%s: paths not rewritten: %s", shown(rel), shown(err.Error()))
			continue
		}
		fixed = append(fixed, shown(rel))
	}
	if len(fixed) > 0 {
		jc.Logf("old server paths rewritten in: %s", strings.Join(fixed, ", "))
	}
	return nil
}

// bitrixLangRe is a site id of 1C-Bitrix (b_lang.LID: two characters, s1).
var bitrixLangRe = regexp.MustCompile(`^[A-Za-z0-9_]{1,8}$`)

// settleDocRoots rewrites the old server's paths in b_lang.DOC_ROOT of the
// account's databases. A multisite 1C-Bitrix takes the document root of each
// site from there, and /home/bitrix/ext_www/<site> is nowhere on this server
// (new.qaj.kz, 25.11.2026). A database without b_lang is not a Bitrix one and
// is left alone; the values are plain paths, rewritten as in the config files.
func (f *foreignSource) settleDocRoots(ctx context.Context, jc *jobs.Context, u *store.User) {
	dbs, err := f.s.db.ListDatabases(ctx, u.ID)
	if err != nil || len(f.rewrites) == 0 {
		return
	}
	for _, d := range dbs {
		// The table, not a view the old server's database has in its place.
		table := "`" + strings.ReplaceAll(d.Name, "`", "``") + "`.b_lang " + tableOnly
		out, err := f.s.mysqlExec(ctx, "SELECT LID, DOC_ROOT FROM "+table+" WHERE DOC_ROOT LIKE "+sqlString(bitrixHome+"%")+";")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			lid, root, ok := strings.Cut(line, "\t")
			if !ok || !bitrixLangRe.MatchString(lid) {
				continue
			}
			to := rewritePaths(root, f.rewrites)
			if to == root {
				continue
			}
			sql := fmt.Sprintf("UPDATE %s SET DOC_ROOT=%s WHERE LID=%s AND DOC_ROOT=%s;", table, sqlString(to), sqlString(lid), sqlString(root))
			if _, err := f.s.mysqlExec(ctx, sql); err != nil {
				jc.Logf("warning: database %s: b_lang.DOC_ROOT of site %s stays %s: %v", d.Name, lid, shown(root), cleanErr(err))
				continue
			}
			jc.Logf("database %s: b_lang.DOC_ROOT of site %s: %s → %s", d.Name, lid, shown(root), shown(to))
		}
	}
}

// ------------------------------------------------------------ system ----

// unixAccount reads the passwd and shadow entries of a login.
func (f *foreignSource) unixAccount(ctx context.Context, login string) (home, shell, hash string, err error) {
	out, _, err := f.conn.exec(ctx, "getent passwd "+shq(login))
	if err != nil {
		return "", "", "", fmt.Errorf("no unix user %s on the source", shown(login))
	}
	fields := strings.Split(strings.TrimSpace(out), ":")
	if len(fields) >= 7 {
		home, shell = fields[5], fields[6]
	}
	if out, _, err := f.conn.exec(ctx, "getent shadow "+shq(login)); err == nil {
		if sf := strings.Split(strings.TrimSpace(out), ":"); len(sf) >= 2 && len(sf[1]) > 2 {
			hash = sf[1]
		}
	}
	return home, shell, hash, nil
}

// crontab reads a user's crontab and turns it into jobs; commands get their
// paths rewritten.
func (f *foreignSource) crontab(ctx context.Context, login string) []*store.CronJob {
	out, _, err := f.conn.exec(ctx, "crontab -l -u "+shq(login)+" 2>/dev/null")
	if err != nil {
		return nil
	}
	return f.parseCrontab(out)
}

var (
	cronLineRe = regexp.MustCompile(`^(@\w+|(?:\S+\s+){4}\S+)\s+(.+)$`)
	// A line of /etc/crontab or /etc/cron.d names the user between the
	// schedule and the command.
	sysCronLineRe = regexp.MustCompile(`^(@\w+|(?:\S+\s+){4}\S+)\s+(\S+)\s+(.+)$`)
)

// cronEntry is one job line of a crontab as the old server has it.
type cronEntry struct {
	schedule, command, comment string
	// user runs the job: only the system crontabs say it.
	user string
}

// cronEntries splits a user's crontab into jobs; the comment right above a
// line belongs to it, variable assignments are dropped.
func cronEntries(text string) []cronEntry { return parseCronText(text, false) }

// systemCronEntries splits /etc/crontab or a file of /etc/cron.d into jobs,
// each with the user it runs as.
func systemCronEntries(text string) []cronEntry { return parseCronText(text, true) }

func parseCronText(text string, system bool) []cronEntry {
	var out []cronEntry
	comment := ""
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "":
			comment = ""
			continue
		case strings.HasPrefix(l, "#"):
			comment = strings.TrimSpace(strings.TrimPrefix(l, "#"))
			continue
		case strings.Contains(l, "=") && !strings.ContainsAny(strings.SplitN(l, "=", 2)[0], " \t*"):
			continue // PATH=… and friends
		}
		if system {
			if m := sysCronLineRe.FindStringSubmatch(l); m != nil {
				out = append(out, cronEntry{schedule: m[1], user: m[2], command: m[3], comment: comment})
			}
			comment = ""
			continue
		}
		m := cronLineRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		out = append(out, cronEntry{schedule: m[1], command: m[2], comment: comment})
		comment = ""
	}
	return out
}

func (f *foreignSource) parseCrontab(text string) []*store.CronJob {
	var jobs []*store.CronJob
	for _, e := range cronEntries(text) {
		jobs = append(jobs, f.cronJob(e))
	}
	return jobs
}

// cronJob turns an old line into a job here: paths rewritten, and a line
// that looks like a planted payload arrives switched off.
func (f *foreignSource) cronJob(e cronEntry) *store.CronJob {
	j := &store.CronJob{Schedule: e.schedule, Command: f.rewriteText(e.command), Comment: cronComment(e.comment), Enabled: true}
	if suspiciousCron(e.command) {
		j.Enabled = false
		j.Comment = cronComment(cronSuspectMark, e.comment)
	}
	return j
}

const cronSuspectMark = "disabled during migration: looks like a planted backdoor"

// cronCommentMax is the length the API allows a cron comment (CronRequest).
const cronCommentMax = 120

// cronComment joins the notes the adapters put on a job with what the old
// crontab said above it, and keeps the result within what the panel takes
// for a comment: one line, at most cronCommentMax characters. The comment is
// only a label, so it is shortened rather than the job refused for it; the
// mark the adapter adds comes first and survives the cut.
func cronComment(parts ...string) string {
	var kept []string
	for _, p := range parts {
		if p = strings.TrimSpace(cleanText(p, false)); p != "" {
			kept = append(kept, p)
		}
	}
	s := strings.Join(kept, "; ")
	if r := []rune(s); len(r) > cronCommentMax {
		s = string(r[:cronCommentMax-1]) + "…"
	}
	return s
}

var (
	// A binary run straight from a world-writable directory.
	cronTmpExecRe = regexp.MustCompile(`(?:^|[;&|(]\s*)(?:(?:nohup|nice|perl|python[0-9.]*|sh|bash|php[0-9.]*)\s+)*(?:/tmp|/var/tmp|/dev/shm)/`)
	// A script fetched and piped into a shell, or an encoded one.
	cronFetchRe = regexp.MustCompile(`(?:curl|wget)\b[^|]*\|\s*(?:ba)?sh\b|base64\s+(?:-d|--decode)`)
)

// suspiciousCron says whether a cron command looks like what an intruder
// leaves behind rather than like site maintenance.
func suspiciousCron(cmd string) bool {
	return cronTmpExecRe.MatchString(cmd) || cronFetchRe.MatchString(cmd)
}

// cronNotes lists the jobs switched off on the way, for the plan. The mark
// is not always first: a job from BitrixVM's root crontab says so before it.
func cronNotes(jobs []*store.CronJob) []string {
	var out []string
	for _, j := range jobs {
		if !j.Enabled && strings.Contains(j.Comment, cronSuspectMark) {
			out = append(out, fmt.Sprintf("cron job \"%s %s\" looks like a planted backdoor (runs something from /tmp or pipes a downloaded script into a shell): it will arrive disabled; check the source for a break-in", j.Schedule, j.Command))
		}
	}
	return out
}

// phpVersion asks the old server's CLI PHP for its branch.
func (f *foreignSource) phpVersion(ctx context.Context, bin string) string {
	if bin == "" {
		bin = "php"
	}
	out, _, err := f.conn.exec(ctx, bin+" -r 'echo PHP_MAJOR_VERSION.\".\".PHP_MINOR_VERSION;' 2>/dev/null")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// detectCMS looks at the files of a docroot: the preset gives the site the
// nginx rules it had on the old server without anyone writing them again.
func (f *foreignSource) detectCMS(ctx context.Context, docroot string) (preset, cms string) {
	checks := []struct{ file, preset, cms string }{
		{"bitrix/modules/main/classes", presetBitrix, "bitrix"},
		{"wp-includes/version.php", presetWordPress, "wordpress"},
		{"administrator/manifests/files/joomla.xml", presetJoomla, "joomla"},
		{"system/startup.php", presetOpenCart, "opencart"},
	}
	for _, c := range checks {
		if f.conn.exists(ctx, docroot+"/"+c.file) {
			return c.preset, c.cms
		}
	}
	return "", ""
}

// cmsConfigs lists the config files under a site dir (relative to home)
// worth a path rewrite.
func cmsConfigs(siteRel string) []string {
	var out []string
	for _, c := range []string{"wp-config.php", "configuration.php", "config.php", "admin/config.php", "bitrix/.settings.php", "bitrix/.settings_extra.php", "bitrix/php_interface/dbconn.php", ".htaccess"} {
		out = append(out, siteRel+"/"+c)
	}
	return out
}

// duBytes sizes a directory on the old server.
func (f *foreignSource) duBytes(ctx context.Context, dir string) int64 {
	out, _, err := f.conn.exec(ctx, "du -sb -- "+shq(dir)+" 2>/dev/null")
	if err != nil {
		return 0
	}
	if fields := strings.Fields(out); len(fields) > 0 {
		n, _ := strconv.ParseInt(fields[0], 10, 64)
		return n
	}
	return 0
}

// ------------------------------------------------------ certificates ----

// certificateFromPEM validates a certificate that came with a site and
// builds the bundle entry; self-signed and expired ones are left behind
// (the target issues its own after the DNS switch).
func certificateFromPEM(name, certPEM, keyPEM string, withSecrets bool) (apitypes.MigrationCert, bool) {
	certPEM, keyPEM = strings.TrimSpace(certPEM), strings.TrimSpace(keyPEM)
	if certPEM == "" || keyPEM == "" {
		return apitypes.MigrationCert{}, false
	}
	info, err := acme.ParseCertificatePEM([]byte(certPEM + "\n"))
	if err != nil || info.SelfSigned || time.Now().After(info.NotAfter) {
		return apitypes.MigrationCert{}, false
	}
	na := info.NotAfter
	mc := apitypes.MigrationCert{Name: name, Names: info.Names, Kind: store.CertKindCustom, NotAfter: &na, Files: true}
	if strings.Contains(strings.ToLower(info.Issuer+" "+info.IssuerOrg), "let's encrypt") {
		mc.Kind, mc.AutoRenew = store.CertKindACME, true
	}
	if withSecrets {
		mc.Cert, mc.Key = certPEM+"\n", keyPEM+"\n"
	}
	return mc, true
}

// ----------------------------------------------------------- helpers ----

// hostDomains splits an nginx server_name into the main name and aliases;
// www. of the main name is folded into the site (the panel serves it itself).
func hostDomains(names []string) (string, []string) {
	var clean []string
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || n == "_" || strings.ContainsAny(n, "*~$") || seen[n] {
			continue
		}
		seen[n] = true
		clean = append(clean, n)
	}
	if len(clean) == 0 {
		return "", nil
	}
	main := clean[0]
	for _, n := range clean {
		if !strings.HasPrefix(n, "www.") {
			main = n
			break
		}
	}
	var aliases []string
	for _, n := range clean {
		if n != main && n != "www."+main {
			aliases = append(aliases, n)
		}
	}
	sort.Strings(aliases)
	return main, aliases
}

// newForeignSite fills the defaults a site created through the API gets.
func newForeignSite(domain string, aliases []string, php string) *store.Site {
	return &store.Site{
		Domain: domain, Aliases: aliases, Mode: store.ModeFPM, PHPVersion: php, SSL: "auto",
		HTTP2: true, RedirectHTTPS: true, StaticByNginx: true, Status: store.SitePending, PHPIni: map[string]string{},
	}
}

// scopeLogin returns the login of user:<login>.
func scopeLogin(scope string) string {
	return strings.TrimPrefix(strings.TrimSpace(scope), "user:")
}
