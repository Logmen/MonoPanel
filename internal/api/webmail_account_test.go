package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os/user"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/agent/agenttest"
	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

// accountsMySQL plays a MySQL server that has the databases of several
// accounts: it runs what the panel sends it statement by statement and stops
// at the first that fails, as the client does. A table is its content; of
// Roundcube's, system holds the schema's version and users the server the
// webmail's users are known by. rows are the values the webmail serialized:
// the settings in users and the data in searches, by the row's id.
type accountsMySQL struct {
	mu       sync.Mutex
	dbs      map[string]map[string]string // database → table → content
	views    map[string][]string          // by database, as the three below
	triggers map[string][]string
	routines map[string][]string
	events   map[string][]string
	rows     map[string]map[int]string
	users    map[string]int    // how many signed in, by database
	grants   map[string]string // the database an account has, by account
	// remade are lines of information_schema about tables somebody made over:
	// they come in the place of Roundcube's own (made).
	remade []string
	// parents are tables that another one has a foreign key into.
	parents []string
	// asRoot are the views a statement of root's went through: what the
	// account wrote into them ran with root's rights. swapped are tables that
	// the account has a view in the place of as soon as they are made.
	asRoot  []string
	swapped []string
	// as is the account of the batch that runs, "" for root.
	as       string
	longest  int               // answer about rows
	accounts map[string]string // MySQL account on localhost → password
	batches  []string
	// refuses has the statement that contains the key fail with the value;
	// lost runs it all the same: only the answer is.
	refuses map[string]string
	lost    bool
}

var (
	mysqlQuoted   = regexp.MustCompile("`((?:[^`]|``)+)`")
	mysqlString   = regexp.MustCompile(`'((?:[^'\\]|\\.|'')*)'`)
	mysqlRenameRe = regexp.MustCompile("^`([^`]+)`\\.`([^`]+)` TO `([^`]+)`\\.`([^`]+)`$")
	mysqlPageRe   = regexp.MustCompile("^SELECT id, IF\\(size > ([0-9]+), '', HEX\\(value\\)\\) FROM .* FROM `([^`]+)`\\.`([^`]+)` WHERE `(?:user_id|search_id)` > ([0-9]+) AND `(?:preferences|data)` <> '' .* LIMIT ([0-9]+)\\) AS next\\) AS page WHERE upto <= ([0-9]+) ORDER BY id$")
	mysqlChangeRe = regexp.MustCompile("^(?:UPDATE `([^`]+)`\\.`users` SET `preferences` = (?:NULL|X'([0-9a-f]*)') WHERE `user_id`|DELETE FROM `([^`]+)`\\.`searches` WHERE `search_id`) = ([0-9]+)$")
)

// mysqlSocketAuth stands for the password of an account that signs in by its
// unix user, root.
const mysqlSocketAuth = "auth_socket AS root"

func (m *accountsMySQL) hook(req agent.ToolRequest) *agent.ToolResponse {
	if req.Name != "mysql" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.as = ""
	for _, a := range req.Args {
		if user, ok := strings.CutPrefix(a, "--user="); ok {
			pw, ok := m.accounts[user]
			if ok && pw == mysqlSocketAuth && len(req.Env) == 0 {
				m.as = user
				break
			}
			if ok && pw != mysqlSocketAuth && slices.Contains(req.Env, "MYSQL_PWD="+pw) {
				return &agent.ToolResponse{Output: "1\n"}
			}
			return &agent.ToolResponse{ExitCode: 1, Output: "ERROR 1045 (28000): Access denied for user '" + user + "'@'localhost' (using password: YES)"}
		}
	}
	batch := batchSQL(req)
	m.batches = append(m.batches, batch)
	var out strings.Builder
	use, rows := "", 0
	for _, stmt := range strings.Split(batch, ";\n") {
		if stmt = strings.TrimSuffix(strings.TrimSpace(stmt), ";"); stmt == "" {
			continue
		}
		for part, msg := range m.refuses {
			if strings.Contains(stmt, part) && !m.lost {
				return &agent.ToolResponse{ExitCode: 1, Output: msg}
			}
		}
		answer, err := m.run(stmt, &use, &rows)
		for part, msg := range m.refuses {
			if strings.Contains(stmt, part) {
				err = fmt.Errorf("%s", msg)
			}
		}
		if err != nil {
			return &agent.ToolResponse{ExitCode: 1, Output: err.Error()}
		}
		out.WriteString(answer)
	}
	return &agent.ToolResponse{Output: out.String()}
}

func (m *accountsMySQL) run(stmt string, use *string, rows *int) (string, error) {
	quoted, literals := []string{}, []string{}
	for _, q := range mysqlQuoted.FindAllStringSubmatch(stmt, -1) {
		quoted = append(quoted, q[1])
	}
	for _, q := range mysqlString.FindAllStringSubmatch(stmt, -1) {
		literals = append(literals, sqlUnquote(q[1]))
	}
	lines := func(names []string) string {
		if len(names) == 0 {
			return ""
		}
		slices.Sort(names)
		return strings.Join(names, "\n") + "\n"
	}
	has := func(re string) bool { return regexp.MustCompile(`(?i)` + re).MatchString(stmt) }
	if m.as != "" && !has("^(SET|USE|CREATE TABLE|INSERT INTO) ") {
		return "", fmt.Errorf("ERROR 1142 (42000): command denied to user '%s'@'localhost'", m.as)
	}
	switch {
	case has(`^USE `):
		if *use = quoted[0]; m.as != "" && m.grants[m.as] != *use {
			return "", fmt.Errorf("ERROR 1044 (42000): Access denied for user '%s'@'localhost' to database '%s'", m.as, *use)
		}
	case has(`^CREATE TABLE `):
		db := m.dbs[*use]
		if db == nil {
			return "", fmt.Errorf("ERROR 1049 (42000): Unknown database '%s'", *use)
		}
		if _, ok := db[quoted[0]]; ok {
			return "", fmt.Errorf("ERROR 1050 (42S01): Table '%s' already exists", quoted[0])
		}
		if db[quoted[0]] = "new"; slices.Contains(m.swapped, quoted[0]) {
			delete(db, quoted[0])
			m.views[*use] = append(m.views[*use], quoted[0])
		}
	case has("^INSERT INTO `system`"):
		if err := m.through(stmt, *use, "system"); err != nil {
			return "", err
		}
		m.dbs[*use]["system"] = literals[1]
	case has(`^CREATE DATABASE IF NOT EXISTS`):
		if m.dbs[quoted[0]] == nil {
			m.dbs[quoted[0]] = map[string]string{}
		}
	case has(`^DROP DATABASE IF EXISTS`):
		delete(m.dbs, quoted[0])
	case has(`^SELECT 'schema' FROM information_schema\.SCHEMATA`):
		if m.dbs[literals[1]] != nil {
			return "schema\n", nil
		}
	case has(`^SELECT 'schema', s\.SCHEMA_NAME`): // dbInventorySQL
		list := []string{"schema\tinformation_schema\t0"}
		for name := range m.dbs {
			list = append(list, "schema\t"+name+"\t1024")
		}
		return lines(list), nil
	case has(`^SELECT 'grant', Db`):
	case has(`FROM mysql\.db g `):
		var grants [][2]string
		for user, db := range m.grants {
			if _, ok := m.accounts[user]; ok {
				grants = append(grants, [2]string{user, strings.ReplaceAll(db, "_", `\_`)})
			}
		}
		if answer := grantsAnswer(stmt+";", grants, func(db string) bool { return m.dbs[db] != nil }); answer != nil {
			return answer.Output, nil
		}
		return "", fmt.Errorf("the test's MySQL does not know: %s", stmt)
	case has(`^REVOKE ALL PRIVILEGES ON `):
		if m.grants[literals[0]] == strings.ReplaceAll(quoted[0], `\_`, "_") {
			delete(m.grants, literals[0])
		}
	case has(`^SELECT 'account' FROM mysql\.user`):
		if _, ok := m.accounts[literals[1]]; ok {
			return "account\n", nil
		}
	case has(`^SELECT COUNT\(\*\) FROM mysql\.user`):
		if _, ok := m.accounts[literals[0]]; ok {
			return "1\n", nil
		}
		return "0\n", nil
	case has(`FROM information_schema\.TRIGGERS`):
		return lines(slices.Clone(m.triggers[literals[0]])), nil
	case has(`FROM information_schema\.ROUTINES`):
		return lines(slices.Clone(m.routines[literals[0]])), nil
	case has(`FROM information_schema\.EVENTS`):
		return lines(slices.Clone(m.events[literals[0]])), nil
	case has(`^SELECT 'Roundcube'$`):
		return "Roundcube\n", nil
	case has(`^SELECT '(table|key|column)', TABLE_NAME`):
		about, in := literals[0], literals[1:]
		if about == "column" {
			in = in[1:] // LOCATE('unsigned', …)
		}
		return lines(m.made(about, in[0], in[1:])), nil
	case has(`^SELECT COUNT\(\*\) FROM information_schema\.TABLES`):
		return fmt.Sprintf("%d\n", len(m.dbs[literals[0]])), nil
	case has(`FROM information_schema\.TABLES`):
		names := slices.Collect(maps.Keys(m.dbs[literals[0]]))
		if !has(`TABLE_TYPE = 'BASE TABLE'`) {
			names = append(names, m.views[literals[0]]...)
		}
		return lines(names), nil
	case has("^SELECT `value` FROM"):
		if err := m.through(stmt, quoted[1], quoted[2]); err != nil {
			return "", err
		}
		return m.dbs[quoted[1]]["system"] + "\n", nil
	case has(`^RENAME TABLE `):
		// All of it, or nothing.
		moves := strings.Split(strings.TrimPrefix(stmt, "RENAME TABLE "), ", ")
		for _, mv := range moves {
			t := mysqlRenameRe.FindStringSubmatch(mv)
			if t == nil {
				return "", fmt.Errorf("ERROR 1064 (42000): You have an error in your SQL syntax near '%s'", mv)
			}
			if _, ok := m.dbs[t[1]][t[2]]; !ok {
				return "", fmt.Errorf("ERROR 1146 (42S02): Table '%s.%s' doesn't exist", t[1], t[2])
			}
			if m.dbs[t[3]] == nil {
				return "", fmt.Errorf("ERROR 1049 (42000): Unknown database '%s'", t[3])
			}
			if _, ok := m.dbs[t[3]][t[4]]; ok {
				return "", fmt.Errorf("ERROR 1050 (42S01): Table '%s' already exists", t[4])
			}
			if len(m.triggers[t[1]]) > 0 {
				return "", fmt.Errorf("ERROR 1435 (HY000): Trigger in wrong schema")
			}
		}
		for _, mv := range moves {
			t := mysqlRenameRe.FindStringSubmatch(mv)
			m.dbs[t[3]][t[4]] = m.dbs[t[1]][t[2]]
			delete(m.dbs[t[1]], t[2])
		}
	case mysqlPageRe.MatchString(stmt):
		p := mysqlPageRe.FindStringSubmatch(stmt)
		if _, ok := m.dbs[p[2]][p[3]]; !ok {
			return "", fmt.Errorf("ERROR 1146 (42S02): Table '%s.%s' doesn't exist", p[2], p[3])
		}
		num := func(s string) int { n, _ := strconv.Atoi(s); return n }
		var page []string
		upto := 0
		for _, id := range slices.Sorted(maps.Keys(m.rows[p[3]])) {
			value := m.rows[p[3]][id]
			if id <= num(p[4]) || value == "" {
				continue
			}
			if upto += min(len(value), num(p[1])); upto > num(p[6]) || len(page) == num(p[5]) {
				break
			}
			if len(value) > num(p[1]) {
				value = ""
			}
			page = append(page, fmt.Sprintf("%d\t%X\n", id, value))
		}
		answer := strings.Join(page, "")
		m.longest = max(m.longest, len(answer))
		return answer, nil
	case mysqlChangeRe.MatchString(stmt):
		c := mysqlChangeRe.FindStringSubmatch(stmt)
		id, _ := strconv.Atoi(c[4])
		if c[3] != "" {
			delete(m.rows["searches"], id)
			break
		}
		value, err := hex.DecodeString(c[2])
		if err != nil {
			return "", err
		}
		m.rows["users"][id] = string(value)
	case has(`^UPDATE IGNORE`):
		if err := m.through(stmt, quoted[0], quoted[1]); err != nil {
			return "", err
		}
		if *rows = 0; m.dbs[quoted[0]][quoted[1]] == literals[1] {
			m.dbs[quoted[0]][quoted[1]], *rows = literals[0], 1
		}
	case has(`^SELECT ROW_COUNT`):
		return fmt.Sprintf("%d\n", *rows), nil
	case has(`^TRUNCATE TABLE`):
		if _, ok := m.dbs[quoted[0]][quoted[1]]; !ok {
			return "", fmt.Errorf("ERROR 1146 (42S02): Table '%s.%s' doesn't exist", quoted[0], quoted[1])
		}
		if slices.Contains(m.parents, quoted[1]) && !strings.Contains(m.batches[len(m.batches)-1], "SET SESSION foreign_key_checks = 0;\n") {
			return "", fmt.Errorf("ERROR 1701 (42000): Cannot truncate a table referenced in a foreign key constraint")
		}
		m.dbs[quoted[0]][quoted[1]] = ""
	case has(`^CREATE USER IF NOT EXISTS`):
		if _, ok := m.accounts[literals[0]]; !ok {
			m.accounts[literals[0]] = literals[2]
		}
	case has(`^CREATE USER .* IDENTIFIED WITH auth_socket AS 'root'$`):
		m.accounts[literals[0]] = mysqlSocketAuth
	case has(`^GRANT ALL PRIVILEGES ON `):
		m.grants[literals[0]] = strings.ReplaceAll(quoted[0], `\_`, "_")
	case has("^SELECT COUNT\\(\\*\\) FROM `"):
		if err := m.through(stmt, quoted[0], quoted[1]); err != nil {
			return "", err
		}
		return fmt.Sprintf("%d\n", m.users[quoted[0]]), nil
	case has(`^ALTER USER`):
		if _, ok := m.accounts[literals[0]]; !ok {
			return "", fmt.Errorf("ERROR 1396 (HY000): Operation ALTER USER failed for '%s'@'localhost'", literals[0])
		}
		m.accounts[literals[0]] = literals[2]
	case has(`^DROP USER IF EXISTS`):
		delete(m.accounts, literals[0])
	case has(`^(SET|GRANT|FLUSH) |^START TRANSACTION$|^COMMIT$`):
	default:
		return "", fmt.Errorf("the test's MySQL does not know: %s", stmt)
	}
	return "", nil
}

// through is a statement that names a table where the account has a view:
// MySQL refuses it with an index hint, and without one runs what is in the
// view, with the rights of whoever the statement is from.
func (m *accountsMySQL) through(stmt, db, name string) error {
	if !slices.Contains(m.views[db], name) {
		return nil
	}
	if strings.Contains(stmt, "FORCE INDEX (PRIMARY)") {
		return fmt.Errorf("ERROR 1176 (42000): Key 'PRIMARY' doesn't exist in table '%s'", name)
	}
	if m.as != "" {
		return fmt.Errorf("ERROR 1142 (42000): command denied to user '%s'@'localhost'", m.as)
	}
	m.asRoot = append(m.asRoot, name)
	return nil
}

// made is what information_schema says of those tables: as Roundcube makes
// them, but for the lines of remade. MySQL and MariaDB each have their own
// way to say that a column has no default, or an empty one.
func (m *accountsMySQL) made(about, db string, names []string) []string {
	var out []string
	add := func(subject int, line string) {
		if about != strings.SplitN(line, "\t", 2)[0] {
			return
		}
		start := strings.Join(strings.Split(line, "\t")[:subject], "\t") + "\t"
		for _, l := range m.remade {
			if strings.HasPrefix(l, start) {
				line = l
			}
		}
		out = append(out, line)
	}
	for name := range m.dbs[db] {
		if !slices.Contains(names, name) {
			continue
		}
		add(2, "table\t"+name+"\tBASE TABLE\tInnoDB")
		if name != "users" && name != "session" && name != "system" {
			add(2, "key\t"+name+"\t"+db)
		}
		if id := webmailOwnTables[name]; id != "" {
			add(3, "column\t"+name+"\t"+id+"\tint\t1\tPRI\tNULL\tauto_increment\tNULL")
		}
		add(3, "column\t"+name+"\tcreated\tdatetime\t0\t\tNULL\tDEFAULT_GENERATED\t1000-01-")
		add(3, "column\t"+name+"\tpreferences\tlongtext\t0\t\tutf8mb4\t\tNULL")
		add(3, "column\t"+name+"\torganization\tvarchar\t0\t\tutf8mb3\t\t")
		add(3, "column\t"+name+"\tbcc\tvarchar\t0\t\tutf8mb4\t\t''")
	}
	return out
}

func (m *accountsMySQL) with(fn func(m *accountsMySQL)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fn(m)
}

func (m *accountsMySQL) tables(db string) map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.dbs[db])
}

func (m *accountsMySQL) refuse(part, msg string) {
	m.with(func(m *accountsMySQL) {
		if m.refuses = nil; part != "" {
			m.refuses = map[string]string{part: msg}
		}
	})
}

// newWebmailAccounts is newWebmailFixture with accountsMySQL behind the
// agent, files that stay where the panel wrote them, and none of the
// machine's own accounts in the way.
func newWebmailAccounts(t *testing.T) (*siteFixture, *accountsMySQL, *ownerSide) {
	t.Helper()
	f, _, home := newWebmailFixture(t)
	my := &accountsMySQL{dbs: map[string]map[string]string{}, views: map[string][]string{}, triggers: map[string][]string{}, rows: map[string]map[int]string{}, accounts: map[string]string{}, grants: map[string]string{}}
	f.agent.ToolHook = my.hook
	f.agent.StatWritten = true
	systemAccounts(t)
	return f, my, home
}

// systemAccounts has the host know these unix users and groups (group:name)
// and no others.
func systemAccounts(t *testing.T, names ...string) {
	t.Helper()
	prevUser, prevGroup := lookupSystemUser, lookupSystemGroup
	t.Cleanup(func() { lookupSystemUser, lookupSystemGroup = prevUser, prevGroup })
	lookupSystemUser = func(name string) (*user.User, error) {
		if slices.Contains(names, name) {
			return &user.User{Username: name, Uid: "1900"}, nil
		}
		return nil, user.UnknownUserError(name)
	}
	lookupSystemGroup = func(name string) (*user.Group, error) {
		if slices.Contains(names, "group:"+name) {
			return &user.Group{Name: name, Gid: "1900"}, nil
		}
		return nil, user.UnknownGroupError(name)
	}
}

func webmailConfig(login, domain string) string {
	return "/var/www/" + login + "/data/www/" + domain + "/config/config.inc.php"
}

// webmailDone posts mp mail webmail, waits for what follows and has the
// accounts read the files the panel left them. It answers what the request
// was answered and the job.
func webmailDone(t *testing.T, f *siteFixture, home *ownerSide, body map[string]any) (apitypes.WebmailJob, *store.Job) {
	t.Helper()
	answer, job := webmailRan(t, f, home, body)
	if job.Status != store.JobDone {
		t.Fatalf("%v: %s %s\n%s", body, job.Status, job.Error, job.Log)
	}
	return answer, job
}

func webmailRan(t *testing.T, f *siteFixture, home *ownerSide, body map[string]any) (apitypes.WebmailJob, *store.Job) {
	t.Helper()
	before := writtenAtHome(f)
	var answer apitypes.WebmailJob
	f.call(http.MethodPost, "/mail/webmail", body, http.StatusAccepted, &answer)
	job := f.waitJob(answer.JobID)
	f.settle()
	home.with(func(o *ownerSide) {
		for p, content := range writtenAtHome(f) {
			if content != before[p] {
				o.files[p] = content
			}
		}
	})
	return answer, job
}

// writtenAtHome are the files the panel wrote into the homes, by the
// account and the path in its home.
func writtenAtHome(f *siteFixture) map[string]string {
	out := map[string]string{}
	for _, p := range f.agent.Files() {
		rest, ok := strings.CutPrefix(p, "/var/www/")
		if login, rel, found := strings.Cut(rest, "/"); ok && found {
			out[login+":"+rel], _ = f.agent.File(p)
		}
	}
	return out
}

// configured are the values of a config.inc.php the tests ask about.
func configured(t *testing.T, f *siteFixture, file string) roundcubeKept {
	t.Helper()
	conf, ok := f.agent.File(file)
	if !ok {
		t.Fatalf("%s is not written; files: %v", file, f.agent.Files())
	}
	return parseRoundcubeConfig(conf)
}

// A webmail nobody named an account for gets one of its own: no shell, no
// password, nothing else in it. The same command, without an account again,
// reinstalls it there, and a webmail installed after its site was removed
// goes into the same account.
func TestWebmailGetsAnAccountOfItsOwn(t *testing.T) {
	f, my, home := newWebmailAccounts(t)
	answer, job := webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com"})
	if answer.User != "" || !answer.Own || answer.Shared != nil {
		t.Errorf("the answer names an account that is yet to be made: %+v", answer)
	}
	own, err := f.db.GetUserByLogin(f.ctx, "webmail")
	if err != nil {
		t.Fatalf("no account for the webmail: %v\n%s", err, job.Log)
	}
	if own.Role != store.RoleUser || own.PasswordHash != "" || own.Shell || own.Email != "" || own.UnixUID == nil || own.Status != store.UserActive {
		t.Errorf("the webmail's account: %+v", own)
	}
	made := false
	for _, c := range f.agent.Calls() {
		var req agent.EnsureUnixUserRequest
		if c.Path == "/v1/user/ensure" && json.Unmarshal(c.Body, &req) == nil && req.Login == "webmail" {
			made = true
			if req.Shell != "/usr/sbin/nologin" || req.System {
				t.Errorf("the unix user: %+v", req)
			}
		}
		if strings.HasPrefix(c.Path, "/v1/user/password") && strings.Contains(string(c.Body), "webmail") {
			t.Errorf("a password was set: %s", c.Path)
		}
	}
	if !made {
		t.Error("no unix user was made")
	}
	site, err := f.db.GetSiteByDomain(f.ctx, "webmail.example.com")
	if err != nil || site.UserID != own.ID {
		t.Fatalf("the webmail's site: %+v %v", site, err)
	}
	if db, err := f.db.GetDatabaseByName(f.ctx, "webmail_roundcube"); err != nil || db.UserID != own.ID {
		t.Errorf("the webmail's database: %+v %v", db, err)
	}
	conf := configured(t, f, webmailConfig("webmail", "webmail.example.com"))
	if conf.dbName != "webmail_roundcube" || conf.dbPassword != my.accounts["webmail_roundcube"] {
		t.Errorf("the configuration: %+v", conf)
	}
	if spec, _ := f.agent.FileSpec(webmailConfig("webmail", "webmail.example.com")); spec.Owner != "webmail" || spec.Mode != 0o640 {
		t.Errorf("config.inc.php is %s's, mode %o", spec.Owner, spec.Mode)
	}
	if !strings.Contains(job.Log, "account webmail made for the webmail alone") {
		t.Errorf("the log does not name the account:\n%s", job.Log)
	}
	var st apitypes.MailStatus
	f.call(http.MethodGet, "/mail", nil, http.StatusOK, &st)
	if st.WebmailUser != "webmail" || !st.WebmailOwn || st.WebmailShared != nil {
		t.Errorf("the status: %q %v %+v", st.WebmailUser, st.WebmailOwn, st.WebmailShared)
	}
	if line := f.doctorCheck("webmail account"); line != "" {
		t.Errorf("the doctor: %s", line)
	}

	users := func() []string {
		t.Helper()
		list, err := f.db.ListUsers(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, u := range list {
			if strings.HasPrefix(u.Login, "webmail") {
				out = append(out, u.Login)
			}
		}
		return out
	}
	my.with(func(m *accountsMySQL) { m.dbs["webmail_roundcube"]["users"] = "everybody" })
	for _, body := range []map[string]any{
		{"domain": "webmail.example.com"},
		{"domain": "webmail.example.com", "own_account": true},
		{"domain": "webmail.example.com", "user": "webmail"},
	} {
		answer, job = webmailDone(t, f, home, body)
		if answer.User != "webmail" || !answer.Own || answer.Shared != nil || !strings.Contains(job.Log, "is the webmail: reinstalling it") {
			t.Errorf("%v: %+v\n%s", body, answer, job.Log)
		}
		if got := configured(t, f, webmailConfig("webmail", "webmail.example.com")); got.dbPassword != conf.dbPassword || got.desKey != conf.desKey {
			t.Errorf("%v: the password or the key changed", body)
		}
	}
	if got := users(); len(got) != 1 {
		t.Errorf("accounts after the reinstalls: %v", got)
	}

	f.deleteSite("webmail.example.com")
	f.settle()
	answer, _ = webmailDone(t, f, home, map[string]any{"domain": "mail2.example.com"})
	if got := users(); len(got) != 1 || answer.User != "webmail" {
		t.Errorf("the account was not used again: %v, %+v", got, answer)
	}
	if got := my.tables("webmail_roundcube")["users"]; got != "everybody" {
		t.Errorf("the contacts: %q", got)
	}
}

// The webmail's account takes a login nobody has: not in the panel, not on
// the server, not a home or a database somebody left behind.
func TestWebmailAccountTakesAFreeLogin(t *testing.T) {
	f, my, home := newWebmailAccounts(t)
	systemAccounts(t, "webmail2", "group:webmail3")
	f.secondAccount("webmail")
	f.agent.Stat["/var/www/webmail4/"] = true
	my.with(func(m *accountsMySQL) {
		m.dbs["webmail5_roundcube"] = map[string]string{}
		m.accounts["webmail6_roundcube"] = "somebody's"
	})
	alex, _ := f.db.GetUserByLogin(f.ctx, "alex")
	if err := f.db.CreateDatabase(f.ctx, &store.Database{UserID: alex.ID, Name: "webmail7_roundcube"}); err != nil {
		t.Fatal(err)
	}
	webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com"})
	if site, err := f.db.GetSiteByDomain(f.ctx, "webmail.example.com"); err != nil || site.Login != "webmail8" {
		t.Fatalf("the webmail's site is %s's, %v", site.Login, err)
	}
}

// The account made for the webmail is used again only while it is that: one
// somebody can sign in to, or that runs something else, is an account like
// any other by then.
func TestWebmailAccountIsNotUsedAgainOnceItIsSomebodys(t *testing.T) {
	f, _, home := newWebmailAccounts(t)
	webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com"})
	own, err := f.s.webmailOwnAccount(f.ctx)
	if err != nil || own == nil {
		t.Fatalf("the webmail's account: %v %v", own, err)
	}
	f.deleteSite("webmail.example.com")
	f.settle()
	unused := func() bool {
		t.Helper()
		own, err := f.s.webmailOwnAccount(f.ctx)
		if err != nil || own == nil {
			t.Fatalf("the webmail's account: %v %v", own, err)
		}
		u, err := f.s.unusedWebmailAccount(f.ctx, own)
		if err != nil {
			t.Fatal(err)
		}
		return u != nil
	}
	if !unused() {
		t.Fatal("an account nobody uses is not used again")
	}
	hash, shell := "$argon2id$x", true
	if err := f.db.UpdateUserChanges(f.ctx, own.ID, store.UserChanges{PasswordHash: &hash}); err != nil {
		t.Fatal(err)
	}
	if unused() {
		t.Error("an account with a password is used again")
	}
	hash = ""
	if err := f.db.UpdateUserChanges(f.ctx, own.ID, store.UserChanges{PasswordHash: &hash, Shell: &shell}); err != nil {
		t.Fatal(err)
	}
	if unused() {
		t.Error("an account with a shell is used again")
	}
	shell = false
	if err := f.db.UpdateUserChanges(f.ctx, own.ID, store.UserChanges{Shell: &shell}); err != nil {
		t.Fatal(err)
	}
	site := &store.Site{UserID: own.ID, Domain: "shop.example.com", PHPVersion: "8.4"}
	if err := f.db.CreateSite(f.ctx, site); err != nil {
		t.Fatal(err)
	}
	if unused() {
		t.Error("an account with a site is used again")
	}
	answer, _ := webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com"})
	if made, err := f.db.GetSiteByDomain(f.ctx, "webmail.example.com"); err != nil || made.Login != "webmail2" || answer.User != "" {
		t.Errorf("the new webmail is %s's, %v", made.Login, err)
	}
	// Removed, it leaves its id and its login to whoever comes next: that
	// one is not the webmail's.
	was := made(t, f, "webmail2")
	f.deleteUser("webmail2")
	if u := f.secondAccount("webmail2"); u.ID != was.ID {
		t.Fatalf("the next account has the id %d, not %d: the test shows nothing", u.ID, was.ID)
	}
	if own, err := f.s.webmailOwnAccount(f.ctx); err != nil || own != nil {
		t.Errorf("another account passes for the webmail's: %+v %v", own, err)
	}
}

func (f *siteFixture) deleteUser(login string) {
	f.t.Helper()
	var out apitypes.JobRef
	f.call(http.MethodDelete, "/users/"+login+"?purge=true", nil, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobDone {
		f.t.Fatalf("delete %s: %s %s", login, job.Status, job.Error)
	}
	f.settle()
}

func made(t *testing.T, f *siteFixture, login string) *store.User {
	t.Helper()
	u, err := f.db.GetUserByLogin(f.ctx, login)
	if err != nil {
		t.Fatalf("%s: %v", login, err)
	}
	return u
}

// An administrator can name an account that has other things as well: the
// answer, the job's log, the status and the doctor say what shares it, and
// the doctor how to change that. An ordinary account is told nothing of it.
func TestWebmailSaysWhatSharesItsAccount(t *testing.T) {
	f, _, home := newWebmailAccounts(t)
	alex, shell := made(t, f, "alex"), false
	if err := f.db.UpdateUserChanges(f.ctx, alex.ID, store.UserChanges{Shell: &shell}); err != nil {
		t.Fatal(err)
	}
	answer, job := webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "user": "alex"})
	if answer.User != "alex" || answer.Own || answer.Shared != nil || strings.Contains(job.Log, "note:") {
		t.Errorf("an account with nothing else: %+v\n%s", answer, job.Log)
	}
	if line := f.doctorCheck("webmail account"); line != "" {
		t.Errorf("the doctor on an account with nothing else: %s", line)
	}

	for _, d := range []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"} {
		f.createSite(map[string]any{"domain": d, "user": "alex", "php_version": "8.4", "ssl": "none"})
	}
	if err := f.db.CreateApp(f.ctx, &store.App{UserID: alex.ID, Name: "bot", Command: "/usr/bin/node bot.js", WorkDir: "/var/www/alex/data", Env: []string{}, Restart: "always", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	shell = true
	if err := f.db.UpdateUserChanges(f.ctx, alex.ID, store.UserChanges{Shell: &shell}); err != nil {
		t.Fatal(err)
	}
	f.settle()
	const what = "the webmail webmail.example.com runs in the account alex, which also has the sites a.example.com, b.example.com, c.example.com, 1 more and the app bot and a shell"
	const fix = "mp mail webmail webmail.example.com --own-account"
	answer, job = webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com"})
	want := apitypes.WebmailNeighbours{Sites: []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}, Apps: []string{"bot"}, Shell: true}
	if answer.User != "alex" || answer.Shared == nil || !slices.Equal(answer.Shared.Sites, want.Sites) || !slices.Equal(answer.Shared.Apps, want.Apps) || !answer.Shared.Shell {
		t.Errorf("the answer: %+v %+v", answer, answer.Shared)
	}
	if !strings.Contains(job.Log, "note: "+what) || !strings.Contains(job.Log, fix) {
		t.Errorf("the log:\n%s", job.Log)
	}
	if line := f.doctorCheck("webmail account"); !strings.HasPrefix(line, "warn: "+what) || !strings.Contains(line, fix) {
		t.Errorf("the doctor: %s", line)
	}
	var st apitypes.MailStatus
	f.call(http.MethodGet, "/mail", nil, http.StatusOK, &st)
	if st.WebmailUser != "alex" || st.WebmailOwn || st.WebmailShared == nil || len(st.WebmailShared.Sites) != 4 {
		t.Errorf("the status: %q %v %+v", st.WebmailUser, st.WebmailOwn, st.WebmailShared)
	}
	bob := f.userWithPassword("bob", "Bob-password-1", 1600)
	seen := f.s.mailStatusFor(context.WithValue(f.ctx, principalKey{}, &principal{UserID: bob.ID, Login: "bob", Role: store.RoleUser}))
	if seen.WebmailUser != "" || seen.WebmailShared != nil || seen.Webmail != "webmail.example.com" {
		t.Errorf("bob is told whose the webmail is: %q %+v", seen.WebmailUser, seen.WebmailShared)
	}
}

// What is in the webmail's own account beside it goes: the doctor does not
// send the webmail into yet another one.
func TestWebmailsOwnAccountKeepsNothingElse(t *testing.T) {
	f, _, home := newWebmailAccounts(t)
	webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com"})
	webmailDone(t, f, home, map[string]any{"domain": "mail2.example.com"})
	line := f.doctorCheck("webmail account")
	if !strings.Contains(line, "runs in the account webmail, which also has the site webmail.example.com") || !strings.Contains(line, "mp site rm webmail.example.com") || strings.Contains(line, "--own-account") {
		t.Errorf("the doctor: %s", line)
	}
	if answer, job := webmailDone(t, f, home, map[string]any{"domain": "mail2.example.com", "own_account": true}); !answer.Own || answer.Shared == nil || !strings.Contains(job.Log, "reinstalling it") {
		t.Errorf("the webmail left its own account: %+v\n%s", answer, job.Log)
	}
	f.deleteSite("webmail.example.com")
	shell := true
	if err := f.db.UpdateUserChanges(f.ctx, made(t, f, "webmail").ID, store.UserChanges{Shell: &shell}); err != nil {
		t.Fatal(err)
	}
	if line := f.doctorCheck("webmail account"); !strings.Contains(line, "a shell") || !strings.Contains(line, "mp user set webmail --sftp-only") {
		t.Errorf("the doctor on a shell: %s", line)
	}
	var st apitypes.MailStatus
	f.call(http.MethodGet, "/mail", nil, http.StatusOK, &st)
	if !st.WebmailOwn || st.WebmailShared == nil || !st.WebmailShared.Shell {
		t.Errorf("the status: %v %+v", st.WebmailOwn, st.WebmailShared)
	}
	bob := f.userWithPassword("bob", "Bob-password-1", 1600)
	if seen := f.s.mailStatusFor(context.WithValue(f.ctx, principalKey{}, &principal{UserID: bob.ID, Login: "bob", Role: store.RoleUser})); seen.WebmailOwn {
		t.Error("bob is told that the webmail has an account of its own")
	}
}

// Whose the webmail is to be is decided when it is asked for, and what does
// not fit is refused there with the way on.
func TestWebmailPlanRefuses(t *testing.T) {
	f, my, home := newWebmailAccounts(t)
	refused := func(name string, body map[string]any, want string) {
		t.Helper()
		status, answer, err := f.send(http.MethodPost, "/mail/webmail", body)
		if err != nil || status != http.StatusUnprocessableEntity || !strings.Contains(answer, want) {
			t.Errorf("%s: %d %s %v, want %q", name, status, answer, err, want)
		}
	}
	f.secondAccount("bob")
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "aliases": []string{"www.shop.example.com"}})
	refused("an account and one of its own", map[string]any{"domain": "webmail.example.com", "user": "alex", "own_account": true}, "not both")
	refused("a site that is there", map[string]any{"domain": "shop.example.com"}, "mp mail webmail shop.example.com --user alex")
	// nginx would go on answering for the name with alex's site.
	refused("the alias of another's site", map[string]any{"domain": "www.shop.example.com", "user": "bob"}, "www.shop.example.com is already used by site shop.example.com")
	refused("the alias of a site, in an account of its own", map[string]any{"domain": "www.shop.example.com"}, "www.shop.example.com is already used by site shop.example.com")
	refused("a name no site can have", map[string]any{"domain": "*.example.com"}, "wildcard")
	refused("an account that is not there", map[string]any{"domain": "webmail.example.com", "user": "nobody"}, "account not found")
	if n := webmailRuns(f); n != 0 {
		t.Fatalf("%d jobs were queued", n)
	}
	// The same names in a job queued before the site had them.
	for _, p := range []webmailPayload{{Domain: "www.shop.example.com", User: "alex"}, {Domain: "www.shop.example.com"}} {
		j, err := f.s.jobs.Enqueue(f.ctx, "mail.webmail", p, jobs.WithLockKey("mail"))
		if err != nil {
			t.Fatal(err)
		}
		if job := f.waitJob(j.ID); job.Status != store.JobFailed || !strings.Contains(job.Error, "is already used by site shop.example.com") {
			t.Errorf("%+v: %s %s", p, job.Status, job.Error)
		}
	}
	if _, err := f.db.GetUserByLogin(f.ctx, "webmail"); err == nil {
		t.Error("an account was made for a webmail that was refused")
	}

	// A webmail in an account of its own choice moves there first: at a new
	// address it would start without anybody's contacts.
	webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "user": "alex"})
	refused("a new address while the webmail is alex's", map[string]any{"domain": "mail2.example.com"}, "mp mail webmail webmail.example.com --own-account")
	refused("an address without a webmail to move", map[string]any{"domain": "mail2.example.com", "own_account": true}, "mp mail webmail webmail.example.com --own-account")
	// Its own account already has a database with contacts of an earlier
	// webmail: which of the two is wanted is not the panel's to guess.
	webmail := f.secondAccount("webmail")
	if err := f.s.saveWebmailRecord(f.ctx, settingWebmailAccount, webmailAccountRecord{ID: webmail.ID, Login: "webmail"}); err != nil {
		t.Fatal(err)
	}
	my.with(func(m *accountsMySQL) {
		m.dbs["webmail_roundcube"] = map[string]string{"system": "2025010100", "users": "an earlier webmail's"}
	})
	_, job := webmailRan(t, f, home, map[string]any{"domain": "webmail.example.com", "own_account": true})
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "mp db rm webmail_roundcube") {
		t.Errorf("two databases: %s %s", job.Status, job.Error)
	}
	if site, _ := f.db.GetSiteByDomain(f.ctx, "webmail.example.com"); site.Login != "alex" {
		t.Errorf("the site went to %s", site.Login)
	}
}

// movable is a webmail in alex's account as an earlier panel set it up, on a
// port of the mail server's name too, beside a site of alex's; with a
// certificate ordered for it, a plugin of the release and two added or
// configured by hand switched on, and everybody's contacts in alex's
// database. It returns the values of the configuration it has.
func movable(t *testing.T, f *siteFixture, my *accountsMySQL, home *ownerSide) roundcubeKept {
	t.Helper()
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "user": "alex", "port": 2096})
	f.certOf(made(t, f, "alex"), store.CertKindACME, "webmail.example.com")
	my.with(func(m *accountsMySQL) {
		for table, content := range map[string]string{"contacts": "everybody's", "session": "signed in", "cache_messages": "alex's or not", "users": "mail.example.com", "searches": "saved"} {
			m.dbs["alex_roundcube"][table] = content
		}
		m.rows["users"] = map[int]string{1: webmailUsersSettings, 5: ""}
		m.rows["searches"] = map[int]string{1: "a:0:{}"}
	})
	home.with(func(o *ownerSide) {
		const key = "alex:data/www/webmail.example.com/config/config.inc.php"
		o.files[key] = strings.Replace(o.files[key], "'newmail_notifier'", "'newmail_notifier',\n    'markasjunk', 'password', 'ours'", 1)
		if o.files[key] == "" || !strings.Contains(o.files[key], "'ours'") {
			t.Fatalf("the plugins: %q", o.files[key])
		}
	})
	f.agent.Stat["/var/www/alex/data/www/webmail.example.com/"] = true
	f.agent.Stat["/var/www/alex/data/www/webmail.example.com/plugins/password/config.inc.php"] = false
	return configured(t, f, webmailConfig("alex", "webmail.example.com"))
}

// movedWebmail is what holds once the webmail is in its own account, however
// many runs that took.
func movedWebmail(t *testing.T, f *siteFixture, my *accountsMySQL, was roundcubeKept, old *store.Site) {
	t.Helper()
	own := made(t, f, "webmail")
	site, err := f.db.GetSiteByDomain(f.ctx, "webmail.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if site.ID != old.ID || site.UserID != own.ID || site.Status != store.SiteActive || site.PHPVersion != old.PHPVersion || site.Docroot != "public_html" {
		t.Errorf("the site: %+v", site)
	}
	c := f.s.loadMailConfig(f.ctx)
	if c.Webmail != "webmail.example.com" || c.WebmailPort != 2096 || c.WebmailVersion != roundcubeVersion {
		t.Errorf("the mail settings: %+v", c)
	}
	// Everybody's data, nobody's session, and no cache another account could
	// write.
	tables := my.tables("webmail_roundcube")
	if tables["contacts"] != "everybody's" || tables["users"] != "mail.example.com" || tables["searches"] != "saved" || tables["session"] != "" || tables["cache_messages"] != "" || tables["system"] == "" {
		t.Errorf("the webmail's tables: %v", tables)
	}
	my.with(func(m *accountsMySQL) {
		for id, settings := range m.rows["users"] {
			if (id == 1) != (settings == webmailUsersSettings) || strings.Contains(settings, "smtp_host") {
				t.Errorf("the settings of user %d: %.200s", id, settings)
			}
		}
		if m.dbs["alex_roundcube"] != nil {
			t.Errorf("alex's database is still there: %v", m.dbs["alex_roundcube"])
		}
		if _, ok := m.accounts["alex_roundcube"]; ok {
			t.Error("the MySQL account of alex's database is still there")
		}
	})
	if _, err := f.db.GetDatabaseByName(f.ctx, "alex_roundcube"); err == nil {
		t.Error("alex still has the database in the panel")
	}
	if db, err := f.db.GetDatabaseByName(f.ctx, "webmail_roundcube"); err != nil || db.UserID != own.ID || len(db.Users) != 1 {
		t.Errorf("the webmail's database: %+v %v", db, err)
	}
	// Neither secret of the configuration alex's sites could read.
	conf := configured(t, f, webmailConfig("webmail", "webmail.example.com"))
	if conf.dbName != "webmail_roundcube" || conf.dbPassword != my.accounts["webmail_roundcube"] || conf.dbPassword == was.dbPassword || conf.desKey == "" || conf.desKey == was.desKey {
		t.Errorf("the configuration: %+v, was %+v", conf, was)
	}
	if !slices.Contains(conf.plugins, "markasjunk") || slices.Contains(conf.plugins, "password") || slices.Contains(conf.plugins, "ours") {
		t.Errorf("the plugins: %v", conf.plugins)
	}
	// Both addresses serve the new files, by a pool of the webmail's account.
	const root = "/var/www/webmail/data/www/webmail.example.com/public_html"
	if block, _ := f.agent.File(siteBlockPath("webmail.example.com")); !strings.Contains(block, root) || strings.Contains(block, "/var/www/alex/") {
		t.Errorf("the site's server block:\n%s", block)
	}
	if block, _ := f.agent.File(f.s.webmailConfPath()); !strings.Contains(block, root) || strings.Contains(block, "/www/alex/") || strings.Contains(block, "sites/alex/") {
		t.Errorf("the block on the port:\n%s", block)
	}
	if pool, _ := f.agent.File("/etc/php/8.4/fpm/pool.d/webmail.example.com.conf"); !strings.Contains(pool, "\nuser  = \"webmail\"\n") {
		t.Errorf("the pool:\n%s", pool)
	}
	if cert, err := f.db.GetCertificateByName(f.ctx, "webmail.example.com"); err != nil || cert.UserID == nil || *cert.UserID != own.ID {
		t.Errorf("the certificate: %+v %v", cert, err)
	}
	if _, err := f.db.GetSetting(f.ctx, settingWebmailMove); err == nil {
		t.Error("the move is still recorded")
	}
	if line := f.doctorCheck("webmail account"); line != "" {
		t.Errorf("the doctor: %s", line)
	}
	if slices.ContainsFunc(f.agent.Removed(), func(p string) bool {
		return strings.TrimSuffix(p, "/") == "/var/www/alex/data/www/webmail.example.com"
	}) {
		t.Error("the old files were removed")
	}
	if !slices.ContainsFunc(f.agent.Calls(), func(c agenttest.Call) bool {
		var req agent.ChownRequest
		return c.Path == "/v1/chown" && json.Unmarshal(c.Body, &req) == nil && req.Path == "/var/www/alex/data/www/webmail.example.com" && req.Owner == "alex" && req.Group == "alex" && req.Recursive
	}) {
		t.Error("the old files are not alex's, whose rights are to remove them")
	}
}

// One command moves a webmail out of an account it shares: the address, the
// settings and everybody's contacts stay, the secrets are new, and what is
// left with the account it had is named or gone.
func TestWebmailMovesIntoAnAccountOfItsOwn(t *testing.T) {
	f, my, home := newWebmailAccounts(t)
	was := movable(t, f, my, home)
	old, _ := f.db.GetSiteByDomain(f.ctx, "webmail.example.com")
	if line := f.doctorCheck("webmail account"); !strings.Contains(line, "the site shop.example.com") {
		t.Fatalf("the doctor before: %s", line)
	}
	for name, scope := range map[string]string{"t-db": "db:alex_roundcube", "t-user": "user:alex", "t-site": "site:webmail.example.com"} {
		if err := f.db.CreateBackupTarget(f.ctx, &store.BackupTarget{Name: name, Type: "local", Repository: "/backup/" + name, Schedule: "daily 03:00", ScheduleScope: scope, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range []string{"php /var/www/alex/data/www/webmail.example.com/bin/cleandb.sh", "php data/www/shop.example.com/cron.php"} {
		f.call(http.MethodPost, "/users/alex/cron", map[string]any{"schedule": "0 4 * * *", "command": command}, http.StatusCreated, nil)
	}
	answer, job := webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "own_account": true})
	if answer.User != "" || answer.Shared != nil {
		t.Errorf("the answer: %+v", answer)
	}
	movedWebmail(t, f, my, was, old)
	for _, want := range []string{
		"the webmail webmail.example.com moves out of the account alex into webmail, an account of its own",
		"6 tables moved from alex_roundcube into webmail_roundcube",
		"database alex_roundcube, empty now, removed with its accounts (alex_roundcube@localhost)",
		"plugins added or configured by hand do not come along: password, ours;",
		"mp files rm --user alex data/www/webmail.example.com removes them",
		"backup target t-db: its schedule",
		"backup target t-user saves the account alex on its schedule, and the webmail is not in it any more",
		"cron job #1 of alex goes on working in those files, not in the webmail: mp cron rm 1 removes it",
	} {
		if !strings.Contains(job.Log, want) {
			t.Errorf("the log does not say %q:\n%s", want, job.Log)
		}
	}
	if strings.Contains(job.Log, "t-site") || strings.Contains(job.Log, "cron job #2") {
		t.Errorf("a backup of the site follows it, and the other cron job is not the webmail's:\n%s", job.Log)
	}
	if strings.Contains(job.Log, "rm -rf") || strings.Contains(job.Log, "stay root's") {
		t.Errorf("root is to remove something in alex's directories:\n%s", job.Log)
	}
	if strings.Contains(job.Log, "change the passwords") {
		t.Errorf("the log warns of settings nobody has:\n%s", job.Log)
	}
	// The tables wait for whoever reads them, but not longer than the panel
	// waits for MySQL.
	if !slices.ContainsFunc(my.batches, func(b string) bool {
		return strings.HasPrefix(b, "SET SESSION lock_wait_timeout = 60;\nRENAME TABLE ")
	}) {
		t.Errorf("the rename: %q", my.batches)
	}
	if site, _ := f.db.GetSiteByDomain(f.ctx, "shop.example.com"); site.Login != "alex" {
		t.Errorf("alex's other site is %s's", site.Login)
	}
	// Asked again, it is where it belongs.
	webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "own_account": true})
	movedWebmail(t, f, my, was, old)
}

// What others have in the webmail's site: a guest's view of one of its
// folders would go on showing the files left behind, and goes. A site of the
// old account that is served by the webmail's certificate goes on with a copy
// of its own; with no name for a copy the certificate stays that account's,
// and the log says so.
func TestWebmailMoveAndWhatOthersHaveInItsSite(t *testing.T) {
	for name, taken := range map[string]bool{"a copy of the certificate": false, "no name for a copy": true} {
		t.Run(name, func(t *testing.T) {
			f, my, home := newWebmailAccounts(t)
			movable(t, f, my, home)
			f.secondAccount("bob")
			f.call(http.MethodPost, "/users/bob/shares", map[string]any{"site": "webmail.example.com", "path": "images"}, http.StatusCreated, nil)
			if _, ok := f.agent.Share("/var/www/bob/images"); !ok {
				t.Fatal("bob does not see the folder")
			}
			alex := made(t, f, "alex")
			cert := f.certOf(alex, store.CertKindACME, "webmail.example.com", "shop.example.com")
			if taken {
				f.certOf(alex, store.CertKindCustom, "shop.example.com")
			}
			shop, err := f.db.GetSiteByDomain(f.ctx, "shop.example.com")
			if err != nil {
				t.Fatal(err)
			}
			shop.SSL, shop.CertificateID = "auto", &cert.ID
			if err := f.db.UpdateSite(f.ctx, shop); err != nil {
				t.Fatal(err)
			}
			_, job := webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "own_account": true})
			if _, ok := f.agent.Share("/var/www/bob/images"); ok {
				t.Error("bob goes on seeing the old files")
			}
			own := made(t, f, "webmail")
			if site, err := f.db.GetSiteByDomain(f.ctx, "webmail.example.com"); err != nil || site.UserID != own.ID {
				t.Errorf("the webmail: %+v %v", site, err)
			}
			if shop, err = f.db.GetSite(f.ctx, shop.ID); err != nil || shop.CertificateID == nil {
				t.Fatalf("the other site: %+v %v", shop, err)
			}
			serves, err := f.db.GetCertificate(f.ctx, *shop.CertificateID)
			if err != nil || serves.UserID == nil || *serves.UserID != alex.ID || !slices.Contains(serves.Names, "shop.example.com") {
				t.Errorf("the other site is served by %+v %v", serves, err)
			}
			cert, err = f.db.GetCertificate(f.ctx, cert.ID)
			if err != nil || cert.UserID == nil {
				t.Fatalf("the webmail's certificate: %+v %v", cert, err)
			}
			const warning = "warning: the certificate webmail.example.com stays alex's: "
			if moved := *cert.UserID == own.ID; moved == taken || strings.Contains(job.Log, warning) != taken || (serves.ID == cert.ID) != taken {
				t.Errorf("the webmail's certificate is moved: %v, the other site's is %d, the webmail's %d:\n%s", moved, serves.ID, cert.ID, job.Log)
			}
		})
	}
}

// A run that stops leaves the webmail as it was until its tables have moved;
// from then on any later run of the webmail's job goes on from there — the
// panel queues one of its own when the mail server's certificate or name
// changes, for the account the site names.
func TestWebmailMoveGoesOnAfterAFailure(t *testing.T) {
	const domain = "webmail.example.com"
	own := map[string]any{"domain": domain, "own_account": true}
	for _, c := range []struct {
		name string
		// breaks makes the first run fail; its error says so, and its log
		// what else there is to know.
		breaks     func(f *siteFixture, my *accountsMySQL, home *ownerSide)
		says, logs string
		// moved: the tables went over before the run stopped; given: the
		// site too.
		moved, given bool
	}{
		{name: "the archive does not unpack", says: "tar", breaks: func(f *siteFixture, my *accountsMySQL, _ *ownerSide) {
			f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
				if req.Name == "tar" {
					return &agent.ToolResponse{ExitCode: 2, Output: "tar: No space left on device"}
				}
				return my.hook(req)
			}
		}},
		{name: "a trigger on a table", says: "have triggers (audit)", breaks: func(_ *siteFixture, my *accountsMySQL, _ *ownerSide) {
			my.with(func(m *accountsMySQL) { m.triggers["alex_roundcube"] = []string{"audit"} })
		}},
		{name: "the tables are held", says: "Lock wait timeout exceeded", breaks: func(_ *siteFixture, my *accountsMySQL, _ *ownerSide) {
			my.refuse("RENAME TABLE", "ERROR 1205 (HY000): Lock wait timeout exceeded; try restarting transaction")
		}},
		{name: "the answer is lost", says: "Lost connection", moved: true, breaks: func(_ *siteFixture, my *accountsMySQL, _ *ownerSide) {
			my.refuse("RENAME TABLE", "ERROR 2013 (HY000): Lost connection to MySQL server during query")
			my.with(func(m *accountsMySQL) { m.lost = true })
		}},
		{name: "MySQL goes away after the tables moved", says: "run mp mail webmail webmail.example.com --own-account again", moved: true, breaks: func(_ *siteFixture, my *accountsMySQL, _ *ownerSide) {
			my.refuse("TRUNCATE TABLE", "ERROR 2002 (HY000): Can't connect to local MySQL server")
		}},
		{name: "a setting is not taken out", says: "run mp mail webmail webmail.example.com --own-account again", logs: "those stay behind: smtp_host;", moved: true, breaks: func(_ *siteFixture, my *accountsMySQL, _ *ownerSide) {
			my.with(func(m *accountsMySQL) { m.rows["users"][2] = string(phpArray("smtp_host", "a")) })
			my.refuse("UPDATE `webmail_roundcube`.`users`", "ERROR 2013 (HY000): Lost connection to MySQL server during query")
		}},
		{name: "the schema is not updated", says: "bin/updatedb.sh", moved: true, given: true, breaks: func(_ *siteFixture, my *accountsMySQL, home *ownerSide) {
			my.with(func(m *accountsMySQL) { m.dbs["alex_roundcube"]["system"] = "2024010100" })
			home.with(func(o *ownerSide) { o.runFails = "PHP Fatal error" })
		}},
	} {
		for _, again := range []string{"asked again", "by itself"} {
			t.Run(c.name+", "+again, func(t *testing.T) {
				f, my, home := newWebmailAccounts(t)
				was := movable(t, f, my, home)
				old, _ := f.db.GetSiteByDomain(f.ctx, domain)
				c.breaks(f, my, home)
				_, job := webmailRan(t, f, home, own)
				if job.Status != store.JobFailed || !strings.Contains(job.Error, c.says) || !strings.Contains(job.Log, c.logs) {
					t.Fatalf("the first run: %s %s\n%s", job.Status, job.Error, job.Log)
				}
				site, _ := f.db.GetSiteByDomain(f.ctx, domain)
				if (site.Login == "webmail") != c.given {
					t.Errorf("after the first run the site is %s's", site.Login)
				}
				if tables := my.tables("alex_roundcube"); (tables["contacts"] == "") != c.moved {
					t.Errorf("after the first run alex's database: %v", tables)
				}
				if _, err := f.db.GetSetting(f.ctx, settingWebmailMove); (err == nil) != (c.moved && !c.given) {
					t.Errorf("the move is recorded: %v", err)
				}
				if !c.moved {
					if got := configured(t, f, webmailConfig("alex", domain)); got.dbPassword != was.dbPassword || got.dbPassword != my.accounts["alex_roundcube"] {
						t.Error("the webmail alex has does not reach its database any more")
					}
				}

				// The trouble is over.
				f.agent.ToolHook = my.hook
				my.refuse("", "")
				my.with(func(m *accountsMySQL) { m.triggers, m.lost = map[string][]string{}, false })
				home.with(func(o *ownerSide) { o.runFails = "" })
				if again == "by itself" {
					if err := f.s.rerunWebmail(f.ctx, f.s.loadMailConfig(f.ctx), "system", "the test asks"); err != nil {
						t.Fatal(err)
					}
					f.settle()
					list, _ := f.db.ListJobsFiltered(f.ctx, store.JobFilter{Type: "mail.webmail", Limit: 1})
					if list[0].Status != store.JobDone {
						t.Fatalf("the panel's own run: %s %s", list[0].Status, list[0].Error)
					}
					if !c.moved {
						// Nothing was under way: it stays alex's, with its data.
						if site, _ := f.db.GetSiteByDomain(f.ctx, domain); site.Login != "alex" || my.tables("alex_roundcube")["contacts"] != "everybody's" {
							t.Errorf("the site is %s's, alex's database %v", site.Login, my.tables("alex_roundcube"))
						}
						return
					}
				} else {
					webmailDone(t, f, home, own)
				}
				movedWebmail(t, f, my, was, old)
				if n := strings.Count(strings.Join(my.batches, "\n"), "CREATE TABLE `users`"); n != 1 {
					t.Errorf("the schema was loaded %d times: a database started empty", n)
				}
			})
		}
	}
}

// While a move is half way, no other webmail starts beside it with an empty
// database, whatever the account.
func TestWebmailMoveHalfWayKeepsOthersOut(t *testing.T) {
	f, my, home := newWebmailAccounts(t)
	movable(t, f, my, home)
	my.refuse("TRUNCATE TABLE", "ERROR 2002 (HY000): Can't connect to local MySQL server")
	if _, job := webmailRan(t, f, home, map[string]any{"domain": "webmail.example.com", "own_account": true}); job.Status != store.JobFailed {
		t.Fatalf("the first run: %s", job.Status)
	}
	my.refuse("", "")
	for _, body := range []map[string]any{{"domain": "mail2.example.com"}, {"domain": "mail2.example.com", "user": "alex"}} {
		status, answer, err := f.send(http.MethodPost, "/mail/webmail", body)
		if err != nil || status != http.StatusUnprocessableEntity || !strings.Contains(answer, "mp mail webmail webmail.example.com --own-account") {
			t.Errorf("%v: %d %s %v", body, status, answer, err)
		}
	}
	if line := f.doctorCheck("webmail account"); !strings.HasPrefix(line, "fail: the webmail webmail.example.com is half way out of the account alex into webmail") || !strings.Contains(line, "mp mail webmail webmail.example.com --own-account") {
		t.Errorf("the doctor: %s", line)
	}
	// Everybody's contacts are in the new account's database, the webmail is
	// not there yet: removed as something left over, it took them along.
	status, answer, err := f.send(http.MethodDelete, "/users/webmail?purge=true", nil)
	if err != nil || status != http.StatusConflict || !strings.Contains(answer, "mp mail webmail webmail.example.com --own-account") {
		t.Errorf("the removal of the new account: %d %s %v", status, answer, err)
	}
	if u := made(t, f, "webmail"); u.Status != store.UserActive || my.tables("webmail_roundcube")["contacts"] != "everybody's" {
		t.Errorf("the new account is %s, its database %v", u.Status, my.tables("webmail_roundcube"))
	}
	// With the site gone nobody asks for them.
	f.deleteSite("webmail.example.com")
	f.settle()
	if line := f.doctorCheck("webmail account"); line != "" {
		t.Errorf("the doctor without a webmail: %s", line)
	}
	f.deleteUser("webmail")
	if _, err := f.db.GetSetting(f.ctx, settingWebmailMove); err == nil {
		t.Error("the move into an account that is gone is still recorded")
	}
}

// A move of the webmail and the removal of one of its two accounts, asked
// for while it runs, do not cost anybody their contacts: the old account
// goes without the webmail, the new one stays, or the move stops before the
// tables leave.
func TestWebmailMoveBesideTheRemovalOfAnAccount(t *testing.T) {
	const domain = "webmail.example.com"
	own := map[string]any{"domain": domain, "own_account": true}

	t.Run("the old account", func(t *testing.T) {
		f, my, home := newWebmailAccounts(t)
		was := movable(t, f, my, home)
		old, _ := f.db.GetSiteByDomain(f.ctx, domain)
		var del apitypes.JobRef
		var asked, begun sync.Once
		listed := make(chan struct{})
		f.agent.SetBefore(func(p string, body []byte) {
			switch {
			case p == "/v1/tool" && strings.Contains(string(body), "RENAME TABLE"):
				asked.Do(func() {
					status, answer, err := f.send(http.MethodDelete, "/users/alex?purge=true", nil)
					if err != nil || status != http.StatusAccepted || json.Unmarshal([]byte(answer), &del) != nil {
						t.Errorf("the removal: %d %s %v", status, answer, err)
					}
					// The tables wait until the removal has the list of alex's
					// sites, with the webmail on it: it takes the first away.
					select {
					case <-listed:
					case <-time.After(20 * time.Second):
						t.Error("the removal of alex does not get to his sites")
					}
				})
			case p == "/v1/paths/remove" && strings.Contains(string(body), "/sites/shop.example.com.conf"):
				begun.Do(func() { close(listed) })
			}
		})
		webmailDone(t, f, home, own)
		job := f.waitJob(del.JobID)
		if job.Status != store.JobDone || !strings.Contains(job.Log, "site "+domain+" stays: it belongs to another account now") || !strings.Contains(job.Log, "shop.example.com: removed") {
			t.Fatalf("the removal of alex: %s %s\n%s", job.Status, job.Error, job.Log)
		}
		f.settle()
		if _, err := f.db.GetUserByLogin(f.ctx, "alex"); err == nil {
			t.Error("alex is still there")
		}
		if _, err := f.db.GetSiteByDomain(f.ctx, "shop.example.com"); err == nil {
			t.Error("alex's other site is still there")
		}
		movedWebmail(t, f, my, was, old)
	})

	t.Run("the new account", func(t *testing.T) {
		f, my, home := newWebmailAccounts(t)
		was := movable(t, f, my, home)
		old, _ := f.db.GetSiteByDomain(f.ctx, domain)
		var asked sync.Once
		f.agent.SetBefore(func(p string, body []byte) {
			if p != "/v1/tool" || !strings.Contains(string(body), "RENAME TABLE") {
				return
			}
			asked.Do(func() {
				if status, answer, err := f.send(http.MethodDelete, "/users/webmail?purge=true", nil); err != nil || status != http.StatusConflict || !strings.Contains(answer, "half way into this account") {
					t.Errorf("the removal: %d %s %v", status, answer, err)
				}
				// One that was let through a moment before the move was on record.
				u := made(t, f, "webmail")
				if err := f.db.SetUserStatus(f.ctx, u.ID, store.UserDeleting); err != nil {
					t.Error(err)
				}
				del, err := f.s.jobs.Enqueue(f.ctx, "user.delete", userDeletePayload{UserID: u.ID, Login: u.Login, Purge: true}, jobs.WithLockKey("user:webmail"))
				if err != nil {
					t.Error(err)
					return
				}
				if job := f.waitJob(del.ID); job.Status != store.JobFailed || !strings.Contains(job.Error, "half way into this account") {
					t.Errorf("the removal's job: %s %s", job.Status, job.Error)
				}
			})
		})
		webmailDone(t, f, home, own)
		movedWebmail(t, f, my, was, old)
	})

	t.Run("the new account, before the tables leave", func(t *testing.T) {
		f, my, home := newWebmailAccounts(t)
		was := movable(t, f, my, home)
		f.agent.SetBefore(func(p string, body []byte) {
			if p == "/v1/file/ensure" && strings.Contains(string(body), "/var/www/webmail/data/www/"+domain+"/config/config.inc.php") {
				if err := f.db.SetUserStatus(f.ctx, made(t, f, "webmail").ID, store.UserDeleting); err != nil {
					t.Error(err)
				}
			}
		})
		_, job := webmailRan(t, f, home, own)
		if job.Status != store.JobFailed || !strings.Contains(job.Error, "the account webmail is being removed") {
			t.Fatalf("the move: %s %s\n%s", job.Status, job.Error, job.Log)
		}
		if my.tables("alex_roundcube")["contacts"] != "everybody's" || my.tables("alex_roundcube")["session"] != "signed in" {
			t.Errorf("alex's database: %v", my.tables("alex_roundcube"))
		}
		if _, err := f.db.GetSetting(f.ctx, settingWebmailMove); err == nil {
			t.Error("a move that did not begin is on record")
		}
		if site, _ := f.db.GetSiteByDomain(f.ctx, domain); site.Login != "alex" || configured(t, f, webmailConfig("alex", domain)).dbPassword != was.dbPassword {
			t.Errorf("the webmail is %s's", site.Login)
		}
	})
}

// A record of a move that names an account by an id or a login somebody
// else has by now is no move to go on with.
func TestWebmailMoveOfAccountsThatAreGone(t *testing.T) {
	f, my, home := newWebmailAccounts(t)
	movable(t, f, my, home)
	my.refuse("TRUNCATE TABLE", "ERROR 2002 (HY000): Can't connect to local MySQL server")
	webmailRan(t, f, home, map[string]any{"domain": "webmail.example.com", "own_account": true})
	var rec webmailMoveRecord
	if ok, err := f.s.webmailRecord(f.ctx, settingWebmailMove, &rec); err != nil || !ok {
		t.Fatalf("no move is recorded: %v", err)
	}
	c := f.s.loadMailConfig(f.ctx)
	if plan, err := f.s.unfinishedWebmailMove(f.ctx, c); err != nil || plan == nil || !plan.moves() || plan.owner.Login != "webmail" || plan.from.Login != "alex" {
		t.Fatalf("the move: %+v %v", plan, err)
	}
	for name, change := range map[string]func(r *webmailMoveRecord, c *mailConfig){
		"the new account's login": func(r *webmailMoveRecord, _ *mailConfig) { r.To.Login = "somebody" },
		"the old account's login": func(r *webmailMoveRecord, _ *mailConfig) { r.From.Login = "somebody" },
		"the new account's id":    func(r *webmailMoveRecord, _ *mailConfig) { r.To.ID += 100 },
		"the site's domain":       func(r *webmailMoveRecord, _ *mailConfig) { r.Domain = "shop.example.com" },
		"the site":                func(r *webmailMoveRecord, _ *mailConfig) { r.SiteID += 100 },
		"the webmail":             func(_ *webmailMoveRecord, c *mailConfig) { c.Webmail = "shop.example.com" },
	} {
		r, conf := rec, c
		change(&r, &conf)
		if err := f.s.saveWebmailRecord(f.ctx, settingWebmailMove, r); err != nil {
			t.Fatal(err)
		}
		if plan, err := f.s.unfinishedWebmailMove(f.ctx, conf); err != nil || plan != nil {
			t.Errorf("%s is another one, and the move goes on: %+v %v", name, plan, err)
		}
	}
}

// A move that stopped half way has everybody's contacts in the new database.
// Should the first one be filled anew after that — an earlier version of the
// panel sets the webmail up again for the account its site names — the panel
// mixes nothing, and says which of the two people have used: the advice is not
// to be what loses the contacts. Without the other one the move goes on.
func TestWebmailMoveWithTwoDatabases(t *testing.T) {
	const domain = "webmail.example.com"
	own := map[string]any{"domain": domain, "own_account": true}
	f, my, home := newWebmailAccounts(t)
	was := movable(t, f, my, home)
	old, _ := f.db.GetSiteByDomain(f.ctx, domain)
	my.refuse("TRUNCATE TABLE", "ERROR 2002 (HY000): Can't connect to local MySQL server")
	if _, job := webmailRan(t, f, home, own); job.Status != store.JobFailed || my.tables("webmail_roundcube")["contacts"] != "everybody's" {
		t.Fatalf("the first run: %s %s", job.Status, job.Error)
	}
	my.refuse("", "")
	my.with(func(m *accountsMySQL) {
		m.dbs["alex_roundcube"] = map[string]string{"system": m.dbs["webmail_roundcube"]["system"], "users": "mail.example.com", "contacts": "nobody's"}
		m.users = map[string]int{"alex_roundcube": 1, "webmail_roundcube": 214}
	})
	_, job := webmailRan(t, f, home, own)
	const want = "both alex_roundcube, the webmail's database (1 user), and webmail_roundcube, the one of its own account (214 users), hold Roundcube's tables, and the panel does not mix them: " +
		"remove the one whose contacts nobody needs (mp db rm alex_roundcube or mp db rm webmail_roundcube), then run this again"
	if job.Status != store.JobFailed || job.Error != want {
		t.Fatalf("%s: %s", job.Status, job.Error)
	}
	f.call(http.MethodDelete, "/databases/alex_roundcube", nil, http.StatusNoContent, nil)
	webmailDone(t, f, home, own)
	movedWebmail(t, f, my, was, old)
}

// The account the webmail has left can go while the server still runs the
// webmail as that account, the apply after the move having failed: the
// removal does not see the site, and php-fpm would not start again with the
// pool of a user who is gone, nor nginx with a log in a directory that is.
func TestWebmailRunsAsItsAccountBeforeTheOldOneGoes(t *testing.T) {
	const domain, pool = "webmail.example.com", "/etc/php/8.4/fpm/pool.d/webmail.example.com.conf"
	f, my, home := newWebmailAccounts(t)
	was := movable(t, f, my, home)
	old, _ := f.db.GetSiteByDomain(f.ctx, domain)
	f.agent.SetBefore(func(p string, body []byte) {
		if p == "/v1/tool" && strings.Contains(string(body), "RENAME TABLE") {
			f.agent.SetFail("/v1/config/apply", "nginx: a site of somebody else's is broken")
		}
	})
	webmailDone(t, f, home, map[string]any{"domain": domain, "own_account": true})
	f.agent.SetBefore(nil)
	runsAs := func() string {
		conf, _ := f.agent.File(pool)
		_, conf, _ = strings.Cut(conf, "\nuser  = ")
		login, _, _ := strings.Cut(conf, "\n")
		login = strings.Trim(login, `"`)
		block, _ := f.agent.File(siteBlockPath(domain))
		port, _ := f.agent.File(f.s.webmailConfPath())
		return fmt.Sprintf("%s %t %t", login, strings.Contains(block, "/var/www/alex/"), strings.Contains(port, "/var/www/alex/"))
	}
	if got := runsAs(); got != "alex true true" {
		t.Fatalf("after the move that is not applied the webmail runs as %s", got)
	}
	port, _ := f.agent.File(f.s.webmailConfPath())
	f.hostFiles(map[string][]byte{f.s.webmailConfPath(): []byte(port)})

	// Nor does the account go while that cannot be changed.
	remove := func() *store.Job {
		t.Helper()
		var out apitypes.JobRef
		f.call(http.MethodDelete, "/users/alex?purge=true", nil, http.StatusAccepted, &out)
		job := f.waitJob(out.JobID)
		f.settle()
		return job
	}
	if job := remove(); job.Status != store.JobFailed || !strings.Contains(job.Error, "the server still runs the webmail "+domain+" as alex: ") || f.agent.Called("/v1/user/remove") {
		t.Fatalf("the removal of alex: %s %s, the unix user removed: %t", job.Status, job.Error, f.agent.Called("/v1/user/remove"))
	}

	f.agent.SetFail("/v1/config/apply", "")
	var atRemoval string
	f.agent.SetBefore(func(p string, _ []byte) {
		if p == "/v1/user/remove" {
			atRemoval = runsAs()
		}
	})
	if job := remove(); job.Status != store.JobDone || !strings.Contains(job.Log, "the server still runs the webmail "+domain+" as alex, whose it is no more: applying it") {
		t.Fatalf("the removal of alex: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if atRemoval != "webmail false false" {
		t.Errorf("when alex went the webmail ran as %s", atRemoval)
	}
	f.agent.SetBefore(nil)
	movedWebmail(t, f, my, was, old)
}

// The removal of an account leaves a webmail alone that runs as its own.
func TestRemovalOfAnAccountLeavesTheWebmailAlone(t *testing.T) {
	f, _, home := newWebmailAccounts(t)
	webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "port": 2096})
	port, ok := f.agent.File(f.s.webmailConfPath())
	if !ok {
		t.Fatal("the webmail has no block on its port")
	}
	f.hostFiles(map[string][]byte{f.s.webmailConfPath(): []byte(port)})
	f.secondAccount("bob")
	from := len(f.agent.Calls())
	f.deleteUser("bob")
	if at := f.callAt(from, func(c agenttest.Call) bool {
		return strings.HasPrefix(c.Path, "/v1/config/") && (strings.Contains(string(c.Body), f.s.webmailConfPath()) || strings.Contains(string(c.Body), siteBlockPath("webmail.example.com")))
	}); at >= 0 {
		t.Errorf("the removal of bob applies the webmail: %.300s", f.agent.Calls()[at].Body)
	}
}

// The database the webmail moved out of goes only when it is empty, and
// neither it nor anything else left with the old account fails a webmail
// that runs in its own by then.
func TestWebmailMoveLeavesWhatIsNotRoundcubes(t *testing.T) {
	f, my, home := newWebmailAccounts(t)
	was := movable(t, f, my, home)
	my.with(func(m *accountsMySQL) { m.views["alex_roundcube"] = []string{"report"} })
	// Nor do files that do not go to alex hold it up.
	f.agent.SetFail("/v1/chown", "a file system that takes no owner")
	_, job := webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "own_account": true})
	for _, want := range []string{
		"the database alex_roundcube, which the webmail does not use any more, stays: it holds report; mp db rm alex_roundcube removes it",
		"warning: some of the old files in /var/www/alex/data/www/webmail.example.com stay root's, and alex cannot remove those: ",
	} {
		if !strings.Contains(job.Log, want) {
			t.Errorf("the log does not say %q:\n%s", want, job.Log)
		}
	}
	if my.tables("alex_roundcube") == nil {
		t.Error("the database with the view is gone")
	}
	if db, err := f.db.GetDatabaseByName(f.ctx, "alex_roundcube"); err != nil || db.Login != "alex" {
		t.Errorf("alex's database: %+v %v", db, err)
	}
	if my.tables("webmail_roundcube")["contacts"] != "everybody's" || was.dbPassword == "" {
		t.Error("the contacts did not move")
	}
}

// A database without a table can still hold what somebody wrote for it.
func TestWebmailMoveLeavesTheAccountsRoutines(t *testing.T) {
	for name, there := range map[string]func(m *accountsMySQL){
		"a routine": func(m *accountsMySQL) { m.routines = map[string][]string{"alex_roundcube": {"cleanup"}} },
		"an event":  func(m *accountsMySQL) { m.events = map[string][]string{"alex_roundcube": {"cleanup"}} },
	} {
		t.Run(name, func(t *testing.T) {
			f, my, home := newWebmailAccounts(t)
			movable(t, f, my, home)
			my.with(there)
			_, job := webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "own_account": true})
			if !strings.Contains(job.Log, "the database alex_roundcube, which the webmail does not use any more, stays: it holds cleanup; mp db rm alex_roundcube removes it") || my.tables("alex_roundcube") == nil {
				t.Errorf("the log:\n%s", job.Log)
			}
		})
	}
}

// A webmail behind its account's Apache takes its site off that Apache, and
// its pool out of the account's php-fpm, before the new account has them:
// both listen on the same socket.
func TestWebmailMoveLeavesTheAccountsApache(t *testing.T) {
	f, my, home := newWebmailAccounts(t)
	for k, v := range map[string]string{settingApache: "installed", settingApacheInstances: "yes", settingApacheBackends: "yes"} {
		if err := f.db.SetSetting(f.ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	movable(t, f, my, home)
	f.updateSite("webmail.example.com", map[string]any{"mode": "apache"})
	f.settle()
	vhost := alexApacheDir + "/sites/webmail.example.com.conf"
	if _, ok := f.agent.File(vhost); !ok {
		t.Fatalf("no virtual host; files: %v", f.agent.Files())
	}
	from := len(f.agent.Calls())
	webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "own_account": true})
	if _, ok := f.agent.File(vhost); ok {
		t.Error("alex's Apache still has the site")
	}
	if _, ok := f.agent.File("/etc/apache2/monopanel/accounts/webmail/sites/webmail.example.com.conf"); !ok {
		t.Errorf("the webmail's own Apache does not have it; files: %v", f.agent.Files())
	}
	gone := f.callAt(from, func(c agenttest.Call) bool {
		return c.Path == "/v1/paths/remove" && strings.Contains(string(c.Body), vhost)
	})
	came := f.callAt(from, func(c agenttest.Call) bool {
		req, ok := applyOf(c)
		return ok && slices.ContainsFunc(req.Files, func(s agent.FileSpec) bool {
			return strings.HasSuffix(s.Path, "/webmail.example.com.conf") && strings.Contains(s.Content, "\nuser  = \"webmail\"\n")
		})
	})
	if gone < 0 || came < 0 || came < gone {
		t.Errorf("the new pool came (%d) before the site left alex's Apache (%d)", came, gone)
	}
}

// The webmail's port is its own: not the panel's, not phpMyAdmin's — nginx
// would take it a second time and answer phpMyAdmin's visitors with the
// webmail — and not one of the mail server's. Settings that name a port two
// services share can still be saved, and the doctor names it.
func TestWebmailPortIsItsOwn(t *testing.T) {
	f, _, home := newWebmailAccounts(t)
	webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "port": 2096})
	for k, v := range map[string]string{settingPMAVersion: "5.2.2", settingPMAPort: "2083"} {
		if err := f.db.SetSetting(f.ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		port int
		want string
	}{{2083, "phpMyAdmin's"}, {f.s.panelPort(), "the panel's own"}, {4190, "the mail server's"}, {443, "above 1024"}, {80, "above 1024"}, {1023, "above 1024"}} {
		for path, body := range map[string]map[string]any{
			"/mail/settings": {"webmail_port": c.port},
			"/mail/webmail":  {"domain": "webmail.example.com", "port": c.port},
		} {
			method := http.MethodPut
			if path == "/mail/webmail" {
				method = http.MethodPost
			}
			status, answer, err := f.send(method, path, body)
			if err != nil || status != http.StatusUnprocessableEntity || !strings.Contains(answer, c.want) || !strings.Contains(answer, "e.g. 2096") {
				t.Errorf("%s %d: %d %s %v", path, c.port, status, answer, err)
			}
		}
	}
	if got := f.s.loadMailConfig(f.ctx).WebmailPort; got != 2096 {
		t.Fatalf("the webmail's port: %d", got)
	}
	if line := f.doctorCheck("webmail"); !strings.HasPrefix(line, "ok") {
		t.Errorf("the doctor: %s", line)
	}

	// An earlier panel took phpMyAdmin's port.
	if err := f.db.SetSetting(f.ctx, settingPMAPort, "2096"); err != nil {
		t.Fatal(err)
	}
	if line := f.doctorCheck("webmail"); !strings.HasPrefix(line, "warn") || !strings.Contains(line, "port 2096 is phpMyAdmin's") || !strings.Contains(line, "--webmail-port") {
		t.Errorf("the doctor on a shared port: %s", line)
	}
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 2096, "max_size_mb": 40}, http.StatusOK, nil)
	// phpMyAdmin that is not there has no port.
	if err := f.db.DeleteSetting(f.ctx, settingPMAVersion); err != nil {
		t.Fatal(err)
	}
	if line := f.doctorCheck("webmail"); !strings.HasPrefix(line, "ok") {
		t.Errorf("the doctor without phpMyAdmin: %s", line)
	}
}
