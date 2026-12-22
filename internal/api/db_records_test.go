package api

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
)

// fakeMySQL answers the mysql tool of the fixture's agent: answer gets the
// SQL and returns a response, or nil for the default (success, no output).
// It keeps every script it was given.
type fakeMySQL struct {
	mu     sync.Mutex
	sql    []string
	answer func(sql string) *agent.ToolResponse
}

func newFakeMySQL(f *siteFixture, answer func(sql string) *agent.ToolResponse) *fakeMySQL {
	m := &fakeMySQL{answer: answer}
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name != "mysql" {
			return nil
		}
		m.mu.Lock()
		m.sql = append(m.sql, batchSQL(req))
		answer := m.answer
		m.mu.Unlock()
		if answer == nil {
			return nil
		}
		return answer(batchSQL(req))
	}
	return m
}

func (m *fakeMySQL) set(answer func(sql string) *agent.ToolResponse) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sql, m.answer = nil, answer
}

func (m *fakeMySQL) ran() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.sql, "\n")
}

const policyRefusal = "ERROR 1819 (HY000) at line 1: Your password does not satisfy the current policy requirements\n"

// validatePasswordVars is SHOW VARIABLES LIKE 'validate\_password%' of a
// server with the policy MEDIUM (vyazma.kz).
const validatePasswordVars = "validate_password.changed_characters_percentage\t0\nvalidate_password.check_user_name\tON\nvalidate_password.dictionary_file\t\nvalidate_password.length\t8\nvalidate_password.mixed_case_count\t1\nvalidate_password.number_count\t1\nvalidate_password.policy\tMEDIUM\nvalidate_password.special_char_count\t1\n"

// mp db create makes the account first and drops what it made itself when a
// step fails: a password the policy refuses used to leave the database
// behind (CREATE DATABASE ran first), untracked, never dropped by the
// owner's purge, and taken over — data and all — by the next create of the
// name. A name MySQL has without a record is refused, not taken over; the
// owner's own database is re-keyed and never dropped (finding 8.1).
func TestDatabaseCreateLeavesNothingBehind(t *testing.T) {
	f := newSiteFixture(t)
	f.installDB()
	presence := func(have string, fail string, refusal string) func(string) *agent.ToolResponse {
		return func(sql string) *agent.ToolResponse {
			switch {
			case strings.Contains(sql, "FROM information_schema.SCHEMATA WHERE SCHEMA_NAME"):
				return &agent.ToolResponse{Output: have}
			case strings.HasPrefix(sql, "SHOW VARIABLES LIKE 'validate"):
				return &agent.ToolResponse{Output: validatePasswordVars}
			case fail != "" && strings.Contains(sql, fail):
				return &agent.ToolResponse{ExitCode: 1, Output: refusal}
			}
			return nil
		}
	}
	m := newFakeMySQL(f, nil)
	unrecorded := func(name string) {
		t.Helper()
		if db, err := f.db.GetDatabaseByName(f.ctx, name); err == nil {
			t.Fatalf("a failed create left a record: %+v", db)
		}
	}

	m.set(presence("", "CREATE USER IF NOT EXISTS 'alex_tdb2'", policyRefusal))
	status, out := f.do(http.MethodPost, "/databases", map[string]any{"name": "tdb2", "user": "alex", "password": "abcdefghijklmnopqrstuvw"})
	if status != http.StatusUnprocessableEntity || !strings.Contains(string(out), "password policy (validate_password) refuses it: it asks for at least 8 characters with an upper- and a lower-case letter, a digit and a special character") {
		t.Fatalf("a password the policy refuses: %d %s", status, out)
	}
	if all := m.ran(); strings.Contains(all, "CREATE DATABASE") || strings.Contains(all, "DROP DATABASE") || !strings.Contains(all, "DROP USER IF EXISTS 'alex_tdb2'@'localhost';") {
		t.Fatalf("the database came before the account, or the account stayed:\n%s", all)
	}
	unrecorded("alex_tdb2")

	m.set(presence("", "CREATE DATABASE IF NOT EXISTS `alex_tdb3`", "ERROR 1007 (HY000): something\n"))
	if status, out := f.do(http.MethodPost, "/databases", map[string]any{"name": "tdb3", "user": "alex"}); status != http.StatusBadGateway {
		t.Fatalf("the database step failing: %d %s", status, out)
	}
	if all := m.ran(); !strings.Contains(all, "DROP DATABASE IF EXISTS `alex_tdb3`;\nDROP USER IF EXISTS 'alex_tdb3'@'localhost';") {
		t.Fatalf("what the run made stayed:\n%s", all)
	}
	unrecorded("alex_tdb3")

	// What MySQL has without a record in the panel is not taken over.
	for have, want := range map[string]string{
		"schema\n":          "MySQL already has a database alex_tdb4 that the panel has no record of",
		"account\n":         "MySQL already has an account alex_tdb4@localhost that the panel has no record of",
		"schema\naccount\n": "MySQL already has a database and an account alex_tdb4",
	} {
		m.set(presence(have, "", ""))
		status, out := f.do(http.MethodPost, "/databases", map[string]any{"name": "tdb4", "user": "alex"})
		if status != http.StatusConflict || !strings.Contains(string(out), want) {
			t.Errorf("%q: %d %s", have, status, out)
		}
		if all := m.ran(); strings.Contains(all, "CREATE ") || strings.Contains(all, "ALTER ") || strings.Contains(all, "DROP ") {
			t.Errorf("%q: MySQL was changed:\n%s", have, all)
		}
		unrecorded("alex_tdb4")
	}

	// The owner's own database: a re-key the policy refuses changes nothing
	// and drops nothing.
	m.set(presence("", "", ""))
	f.call(http.MethodPost, "/databases", map[string]any{"name": "own", "user": "alex"}, http.StatusCreated, nil)
	m.set(presence("schema\naccount\n", "ALTER USER 'alex_own'", policyRefusal))
	if status, out := f.do(http.MethodPost, "/databases", map[string]any{"name": "own", "user": "alex", "password": "abcdefghijk"}); status != http.StatusUnprocessableEntity {
		t.Fatalf("a re-key the policy refuses: %d %s", status, out)
	}
	if all := m.ran(); strings.Contains(all, "DROP ") {
		t.Fatalf("a failed re-key dropped what was there:\n%s", all)
	}
	// So does mp db passwd: a 422 with the policy, not a 502 with mysql's text.
	if status, out := f.do(http.MethodPost, "/databases/alex_own/password", map[string]any{"password": "abcdefghijk"}); status != http.StatusUnprocessableEntity || !strings.Contains(string(out), "password policy") {
		t.Fatalf("passwd with a password the policy refuses: %d %s", status, out)
	}
}

// A repeat create of the owner's database is a re-key, said as such: 200,
// rekeyed, and the audit entry says so too (finding 2.2).
func TestDatabaseRekeyIsReported(t *testing.T) {
	f := newSiteFixture(t)
	f.installDB()
	var first, again apitypes.DatabaseResponse
	f.call(http.MethodPost, "/databases", map[string]any{"name": "app", "user": "alex"}, http.StatusCreated, &first)
	m := newFakeMySQL(f, func(sql string) *agent.ToolResponse {
		if strings.Contains(sql, "FROM information_schema.SCHEMATA WHERE SCHEMA_NAME") {
			return &agent.ToolResponse{Output: "schema\naccount\n"}
		}
		return nil
	})
	f.call(http.MethodPost, "/databases", map[string]any{"name": "app", "user": "alex"}, http.StatusOK, &again)
	if first.Rekeyed || !again.Rekeyed || again.Database.ID != first.Database.ID || again.Password == "" || again.Password == first.Password {
		t.Fatalf("first %+v, again %+v", first, again)
	}
	if !strings.Contains(m.ran(), "ALTER USER 'alex_app'@'localhost' IDENTIFIED WITH caching_sha2_password BY '") {
		t.Fatalf("no re-key:\n%s", m.ran())
	}
	entries, err := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "db.create"})
	if err != nil || len(entries) != 2 {
		t.Fatalf("audit: %+v %v", entries, err)
	}
	rekeyed := 0
	for _, e := range entries {
		if e.Details["rekeyed"] == true {
			rekeyed++
		}
	}
	if rekeyed != 1 {
		t.Fatalf("audit entries marked rekeyed: %d of %+v", rekeyed, entries)
	}
}

// --remote is refused with the reason that holds — no remote access in the
// panel yet — not a firewall stage long done, and for any owner named
// (finding 2.4).
func TestDatabaseRemoteRefusalNamesTheReason(t *testing.T) {
	f := newSiteFixture(t)
	f.installDB()
	for _, user := range []string{"alex", "nobody"} {
		status, out := f.do(http.MethodPost, "/databases", map[string]any{"name": "rem", "user": user, "remote": true})
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(out), "remote access is not supported yet: MySQL listens on localhost only") || strings.Contains(string(out), "firewall stage") {
			t.Fatalf("%s: %d %s", user, status, out)
		}
	}
}

// inventoryAnswer is what MySQL answers to dbInventorySQL: the databases
// with their sizes, then the database-level grants (Db as mysql.db keeps
// it, escaped by --batch).
func inventoryAnswer(schemas map[string]int64, grants ...[3]string) string {
	var b strings.Builder
	b.WriteString("schema\tinformation_schema\t0\nschema\tmysql\t2523136\nschema\tsys\t16384\n")
	for name, size := range schemas {
		b.WriteString("schema\t" + name + "\t" + itoa(size) + "\n")
	}
	b.WriteString("grant\tsys\tmysql.sys\tlocalhost\n")
	for _, g := range grants {
		b.WriteString("grant\t" + g[0] + "\t" + g[1] + "\t" + g[2] + "\n")
	}
	return b.String()
}

// panelDB records a database (and its own account) for the doctor and list
// tests.
func panelDB(t *testing.T, f *siteFixture, owner *store.User, name string, size int64, accounts ...string) *store.Database {
	t.Helper()
	db := &store.Database{UserID: owner.ID, Name: name}
	if err := f.db.CreateDatabase(f.ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetDatabaseSize(f.ctx, db.ID, size); err != nil {
		t.Fatal(err)
	}
	for _, a := range accounts {
		if err := f.db.CreateDBUser(f.ctx, &store.DBUser{UserID: owner.ID, DatabaseID: &db.ID, Name: a, Host: "localhost"}); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// The list measures every database: one emptied of its tables weighs 0 B
// (information_schema.TABLES has no row for it, so it kept its last size),
// one dropped outside the panel is marked missing; administrators also see
// the accounts with privileges on a database that the panel does not record
// (finding 2.1, and the way out of 9.1).
func TestDatabaseListMeasuresEveryDatabase(t *testing.T) {
	f := newSiteFixture(t)
	f.installDB()
	alex := f.alexWithPassword()
	app := panelDB(t, f, alex, "alex_app", 16384, "alex_app")
	gone := panelDB(t, f, alex, "alex_gone", 709<<20)
	answer := inventoryAnswer(map[string]int64{"alex_app": 0},
		[3]string{`alex\\_app`, "alex_app", "localhost"}, [3]string{`alex\\_app`, "bitrix0", "localhost"},
		[3]string{"alex_app", "mp.pma.0a1b2c3d", "localhost"}, [3]string{`alex\\_app`, "root", "localhost"})
	m := newFakeMySQL(f, func(sql string) *agent.ToolResponse {
		if sql == dbInventorySQL {
			return &agent.ToolResponse{Output: answer}
		}
		return nil
	})
	byName := func(list []*store.Database) map[string]*store.Database {
		out := map[string]*store.Database{}
		for _, d := range list {
			out[d.Name] = d
		}
		return out
	}
	var list []*store.Database
	f.call(http.MethodGet, "/databases", nil, http.StatusOK, &list)
	got := byName(list)
	if a := got["alex_app"]; a.SizeBytes != 0 || a.Missing || strings.Join(a.Unrecorded, ",") != "bitrix0@localhost" {
		t.Fatalf("the emptied database: %+v", a)
	}
	if g := got["alex_gone"]; g.SizeBytes != 0 || !g.Missing {
		t.Fatalf("the dropped database: %+v", g)
	}
	for _, d := range []*store.Database{app, gone} {
		if back, _ := f.db.GetDatabaseByName(f.ctx, d.Name); back.SizeBytes != 0 {
			t.Fatalf("%s keeps its size in the store: %d", d.Name, back.SizeBytes)
		}
	}

	// The owner sees the sizes and the mark, not the accounts to record.
	f.loginAs("alex", "alex-password")
	list = nil
	f.call(http.MethodGet, "/databases", nil, http.StatusOK, &list)
	if got := byName(list); len(got["alex_app"].Unrecorded) != 0 || !got["alex_gone"].Missing {
		t.Fatalf("the owner's list: %+v %+v", got["alex_app"], got["alex_gone"])
	}

	// An answer that is no list of the server's databases changes nothing.
	f.login()
	if err := f.db.SetDatabaseSize(f.ctx, app.ID, 4096); err != nil {
		t.Fatal(err)
	}
	m.set(func(string) *agent.ToolResponse { return &agent.ToolResponse{Output: "garbage\n"} })
	list = nil
	f.call(http.MethodGet, "/databases", nil, http.StatusOK, &list)
	if a := byName(list)["alex_app"]; a.SizeBytes != 4096 || a.Missing {
		t.Fatalf("a garbled answer changed the list: %+v", a)
	}
}

// mp doctor holds the panel's records against MySQL: a database the panel
// records and MySQL lost, an account with privileges on a database of the
// panel without a record (bitrix0@localhost on sitemanager, new.qaj.kz), and a
// database named like an account's that the panel does not record (the
// leftover of a create the password policy stopped half-way, vyazma.kz).
// It only reports (findings 2.1, 8.1, 9.1).
func TestDoctorHoldsDatabaseRecordsAgainstMySQL(t *testing.T) {
	f := newSiteFixture(t)
	f.installDB()
	alex := f.alexWithPassword()
	panelDB(t, f, alex, "alex_sitemanager", 0, "alex_sitemanager")
	panelDB(t, f, alex, "alex_gone", 0)
	panelDB(t, f, alex, "oldsite", 0) // migrated: the source's name, no alex_
	answer := inventoryAnswer(map[string]int64{"alex_sitemanager": 153 << 20, "alex_tdb2": 0, "roundcubemail": 0},
		[3]string{`alex\\_sitemanager`, "alex_sitemanager", "localhost"}, [3]string{"alex_sitemanager", "bitrix0", "localhost"})
	m := newFakeMySQL(f, func(sql string) *agent.ToolResponse {
		if sql == dbInventorySQL {
			return &agent.ToolResponse{Output: answer}
		}
		return nil
	})
	line := func() apitypes.Check {
		t.Helper()
		for _, c := range f.s.dbDoctorChecks(f.ctx) {
			if c.Name == "databases" {
				return c
			}
		}
		t.Fatal("no databases check")
		return apitypes.Check{}
	}
	c := line()
	for _, want := range []string{
		"MySQL account bitrix0@localhost holds privileges on database alex_sitemanager, but the panel has no record of it",
		"mp db adopt alex_sitemanager bitrix0@localhost",
		"database alex_gone of alex is in the panel, but MySQL has no such database",
		"mp db create gone --user alex",
		"database oldsite of alex is in the panel, but MySQL has no such database (dropped outside the panel?): mp db rm oldsite removes the record and its accounts;",
		"MySQL database alex_tdb2 is named like the databases of alex, but the panel has no record of it",
	} {
		if c.Status != "warn" || !strings.Contains(c.Detail, want) {
			t.Errorf("lacks %q: %+v", want, c)
		}
	}
	// mp db create would make alex_oldsite, another database.
	if strings.Contains(c.Detail, "mp db create oldsite") {
		t.Errorf("offers to make a migrated database again under another name: %s", c.Detail)
	}
	if strings.Contains(c.Detail, "roundcubemail") || strings.Contains(c.Detail, "mysql.sys") {
		t.Errorf("names what is not the panel's: %s", c.Detail)
	}
	if all := m.ran(); strings.Contains(all, "DROP ") || strings.Contains(all, "CREATE ") || strings.Contains(all, "ALTER ") {
		t.Fatalf("the doctor changed MySQL:\n%s", all)
	}

	answer = inventoryAnswer(map[string]int64{"alex_sitemanager": 0, "alex_gone": 0, "oldsite": 0}, [3]string{`alex\\_sitemanager`, "alex_sitemanager", "localhost"})
	if c := line(); c.Status != "ok" {
		t.Fatalf("all in step: %+v", c)
	}
}

// mp db adopt records an account MySQL has as one of a database's — what a
// migration of an older version left without a record — and changes nothing
// in MySQL. It refuses one that could do more than this owner's databases:
// the owner sets its password from then on (finding 9.1).
func TestDatabaseAdoptRecordsAnAccountMySQLHas(t *testing.T) {
	f := newSiteFixture(t)
	f.installDB()
	alex := f.alexWithPassword()
	site := panelDB(t, f, alex, "alex_sitemanager", 0)
	panelDB(t, f, alex, "alex_blog", 0, "alex_blog")
	panelDB(t, f, alex, "alex_bare", 0)
	bob := f.userWithPassword("bob", "bob-password-1", 1601)
	panelDB(t, f, bob, "bob_shop", 0, "bob_shop")
	accounts := map[string]string{
		"bitrix0":   "plugin\tcaching_sha2_password\ndb\talex\\\\_sitemanager\n",
		"two":       "plugin\tmysql_native_password\ndb\talex_sitemanager\ndb\talex\\\\_blog\n",
		"socket":    "plugin\tauth_socket\ndb\talex\\\\_sitemanager\n",
		"socket2":   "plugin\tauth_socket\ndb\talex\\\\_sitemanager\n",
		"proxy":     "plugin\tcaching_sha2_password\ndb\talex_sitemanager\nproxy\troot@localhost\n",
		"wide":      "plugin\tcaching_sha2_password\nglobal\tSELECT\nglobal\tSELECT\ndb\talex_sitemanager\n",
		"shared":    "plugin\tcaching_sha2_password\ndb\talex_sitemanager\ndb\tbob\\\\_shop\n",
		"role":      "plugin\tcaching_sha2_password\ndb\talex_sitemanager\nrole\tapp_rw@%\n",
		"elsewhere": "plugin\tcaching_sha2_password\ndb\tother\\\\_db\n",
		"nothere":   "plugin\tcaching_sha2_password\n",
	}
	m := newFakeMySQL(f, func(sql string) *agent.ToolResponse {
		if _, rest, ok := strings.Cut(sql, "SELECT 'plugin', plugin FROM mysql.user WHERE User = '"); ok {
			user, _, _ := strings.Cut(rest, "'")
			return &agent.ToolResponse{Output: accounts[user]}
		}
		return nil
	})
	adopt := func(account string) (int, string) {
		t.Helper()
		status, out := f.do(http.MethodPost, "/databases/alex_sitemanager/accounts", map[string]any{"account": account})
		return status, string(out)
	}
	// passwd of a database without a recorded account says where to go.
	if status, out := f.do(http.MethodPost, "/databases/alex_sitemanager/password", map[string]any{}); status != http.StatusUnprocessableEntity || !strings.Contains(string(out), "mp db adopt alex_sitemanager <name@host> records one") {
		t.Fatalf("passwd without an account, as an administrator: %d %s", status, out)
	}
	var res apitypes.DatabaseResponse
	f.call(http.MethodPost, "/databases/alex_sitemanager/accounts", map[string]any{"account": "bitrix0@localhost"}, http.StatusOK, &res)
	if len(res.Database.Users) != 1 || res.Database.Users[0].Name != "bitrix0" || res.Database.Users[0].Host != "localhost" || res.Database.Users[0].AuthPlugin != "caching_sha2_password" || res.Database.Users[0].UserID != alex.ID {
		t.Fatalf("adopted: %+v", res.Database.Users)
	}
	for _, word := range []string{"CREATE ", "ALTER ", "DROP ", "GRANT ", "REVOKE ", "SET PASSWORD"} {
		if strings.Contains(m.ran(), word) {
			t.Fatalf("adopting changed MySQL (%s):\n%s", word, m.ran())
		}
	}
	if status, out := adopt("bitrix0@localhost"); status != http.StatusConflict || !strings.Contains(out, "recorded already, as an account of database alex_sitemanager") {
		t.Fatalf("again: %d %s", status, out)
	}
	if status, out := adopt("bob_shop@localhost"); status != http.StatusConflict {
		t.Fatalf("an account recorded for another database: %d %s", status, out)
	}
	f.call(http.MethodPost, "/databases/alex_sitemanager/accounts", map[string]any{"account": "two@localhost"}, http.StatusOK, &res)
	f.call(http.MethodPost, "/databases/alex_sitemanager/accounts", map[string]any{"account": "socket@localhost"}, http.StatusOK, &res)
	plugins := map[string]string{}
	for _, u := range res.Database.Users {
		plugins[u.Name] = u.AuthPlugin
	}
	if plugins["two"] != "mysql_native_password" || plugins["socket"] != "caching_sha2_password" {
		t.Fatalf("recorded plugins: %v", plugins)
	}
	// An owner with a site on PHP below 7.4, on a server with
	// mysql_native_password on: the auth_socket account gets the plugin
	// createDatabase would give it.
	if err := f.db.CreateSite(f.ctx, &store.Site{UserID: alex.ID, Domain: "old.example.com", PHPVersion: "7.2", SSL: "none"}); err != nil {
		t.Fatal(err)
	}
	inst, err := f.db.GetDBInstance(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	inst.NativePassword = true
	if err := f.db.UpsertDBInstance(f.ctx, inst); err != nil {
		t.Fatal(err)
	}
	f.call(http.MethodPost, "/databases/alex_sitemanager/accounts", map[string]any{"account": "socket2@localhost"}, http.StatusOK, &res)
	for _, u := range res.Database.Users {
		if u.Name == "socket2" && u.AuthPlugin != "mysql_native_password" {
			t.Fatalf("an auth_socket account of a legacy owner: %+v", u)
		}
	}
	for account, want := range map[string]string{
		"wide@localhost":        "holds privileges on the whole server (SELECT)",
		"shared@localhost":      "also holds privileges on bob_shop, which is not a database of alex in the panel",
		"role@localhost":        "has roles granted (app_rw@%)",
		"proxy@localhost":       "may act as other accounts (PROXY on root@localhost)",
		"elsewhere@localhost":   "also holds privileges on other_db",
		"nothere@localhost":     "holds no privileges on database alex_sitemanager",
		"root@localhost":        "MySQL's own or a temporary one of phpMyAdmin",
		"mp.pma.0a1b@localhost": "MySQL's own or a temporary one of phpMyAdmin",
		"nobody@localhost":      "MySQL has no account nobody@localhost",
		"x'y@localhost":         "account",
	} {
		status, out := adopt(account)
		if status < 400 || !strings.Contains(out, want) {
			t.Errorf("%s: %d %s", account, status, out)
		}
	}
	if db, _ := f.db.GetDatabaseByName(f.ctx, site.Name); len(db.Users) != 4 {
		t.Fatalf("refused accounts were recorded: %+v", db.Users)
	}

	// Recorded, the account is in passwd and rm as the database's own are.
	m.set(nil)
	f.call(http.MethodPost, "/databases/alex_sitemanager/password", map[string]any{}, http.StatusOK, nil)
	if !strings.Contains(m.ran(), "ALTER USER 'bitrix0'@'localhost' IDENTIFIED WITH caching_sha2_password BY '") {
		t.Fatalf("passwd left the adopted account alone:\n%s", m.ran())
	}
	f.call(http.MethodDelete, "/databases/alex_sitemanager", nil, http.StatusNoContent, nil)
	if !strings.Contains(m.ran(), "DROP USER IF EXISTS 'bitrix0'@'localhost';") {
		t.Fatalf("rm left the adopted account behind:\n%s", m.ran())
	}

	// For administrators only: the owner would set a password of an account
	// it never had.
	f.loginAs("alex", "alex-password")
	if status, out := f.do(http.MethodPost, "/databases/alex_blog/accounts", map[string]any{"account": "two@localhost"}); status != http.StatusForbidden {
		t.Fatalf("an ordinary account adopting: %d %s", status, out)
	}
	// So the owner's passwd sends it to the administrator, not to commands
	// it cannot run.
	if status, out := f.do(http.MethodPost, "/databases/alex_bare/password", map[string]any{}); status != http.StatusUnprocessableEntity || !strings.Contains(string(out), "ask the administrator to record its MySQL account with it") || strings.Contains(string(out), "mp db adopt alex_bare") {
		t.Fatalf("passwd without an account, as the owner: %d %s", status, out)
	}
}

// The panel keeps MySQL on the loopback, the X Protocol (*:33060 by default
// in 8.4) included. An update writes the setting into zz-monopanel.cnf at the
// API's start without restarting MySQL — not on a host with legacy PHP
// either, where the start-up refresh used to restart it when the file
// changed — and mp doctor says what still listens and that a restart is due
// (finding 9.4).
func TestMySQLKeptOnTheLoopback(t *testing.T) {
	f := newSiteFixture(t)
	f.installDB()
	for _, native := range []bool{false, true} {
		inst, err := f.db.GetDBInstance(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		inst.NativePassword = native
		if err := f.db.UpsertDBInstance(f.ctx, inst); err != nil {
			t.Fatal(err)
		}
		f.agent.Reset()
		f.s.refreshDBConfig(f.ctx)
		conf, req := lastDBConfig(t, f)
		if !strings.Contains(conf, "\nbind-address = 127.0.0.1\nloose-mysqlx-bind-address = 127.0.0.1\n") {
			t.Fatalf("native %v: zz-monopanel.cnf:\n%s", native, conf)
		}
		if len(req.Restart) != 0 || len(req.Reload) != 0 {
			t.Fatalf("native %v: the start-up refresh restarts MySQL: %+v", native, req)
		}
		for _, a := range f.agent.ServiceActions() {
			if strings.Contains(a, "mysql") {
				t.Fatalf("native %v: %s", native, a)
			}
		}
	}

	bind, xbind := "127.0.0.1", "*"
	var mu sync.Mutex
	newFakeMySQL(f, func(sql string) *agent.ToolResponse {
		mu.Lock()
		defer mu.Unlock()
		switch sql {
		case "SELECT @@bind_address;":
			return &agent.ToolResponse{Output: bind + "\n"}
		case "SELECT @@mysqlx_bind_address;":
			if xbind == "" {
				return &agent.ToolResponse{ExitCode: 1, Output: "ERROR 1193 (HY000) at line 1: Unknown system variable 'mysqlx_bind_address'\n"}
			}
			return &agent.ToolResponse{Output: xbind + "\n"}
		}
		return nil
	})
	listening := func() apitypes.Check {
		t.Helper()
		for _, c := range f.s.dbDoctorChecks(f.ctx) {
			if c.Name == "mysql network" {
				return c
			}
		}
		t.Fatal("no mysql network check")
		return apitypes.Check{}
	}
	if c := listening(); c.Status != "warn" || !strings.Contains(c.Detail, "the X Protocol on * (port 33060)") || !strings.Contains(c.Detail, "mp db engine tune") {
		t.Fatalf("X Protocol on every address: %+v", c)
	}
	for _, x := range []string{"127.0.0.1", ""} {
		mu.Lock()
		xbind = x
		mu.Unlock()
		if c := listening(); c.Status != "ok" {
			t.Fatalf("X Protocol %q: %+v", x, c)
		}
	}
	mu.Lock()
	bind = "0.0.0.0"
	mu.Unlock()
	if c := listening(); c.Status != "warn" || !strings.Contains(c.Detail, "the classic protocol on 0.0.0.0 (port 3306)") {
		t.Fatalf("classic protocol on every address: %+v", c)
	}

	// The file changed after MySQL started: a restart is due.
	conf := osprofile.DB(f.s.profile, store.EnginePercona).ConfFile
	pending := func() *apitypes.Check {
		for _, c := range f.s.dbDoctorChecks(f.ctx) {
			if c.Name == "mysql config" {
				return &c
			}
		}
		return nil
	}
	now := time.Now()
	f.agent.ModTime = map[string]time.Time{conf: now}
	f.agent.ActiveSince = map[string]time.Time{"mysql.service": now.Add(-time.Hour)}
	if c := pending(); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "take effect at its next restart") {
		t.Fatalf("a restart due: %+v", c)
	}
	// mp db engine tune, which the line suggests, restarts MySQL although the
	// file it renders is the one already there: the agent restarts only for
	// a changed file unless forced.
	f.call(http.MethodPost, "/db/engine/tune", nil, http.StatusOK, nil)
	if _, req := lastDBConfig(t, f); !req.Force || len(req.Restart) != 1 {
		t.Fatalf("tune with a restart due: %+v", req)
	}
	f.agent.ActiveSince = map[string]time.Time{"mysql.service": now.Add(time.Minute)}
	if c := pending(); c != nil {
		t.Fatalf("MySQL started after the file: %+v", c)
	}
	f.call(http.MethodPost, "/db/engine/tune", nil, http.StatusOK, nil)
	if _, req := lastDBConfig(t, f); req.Force {
		t.Fatalf("tune with nothing due forces a restart: %+v", req)
	}
}

// A migration records each account the moment MySQL has it: a later step
// that fails — another account, the load, the password back after the load
// — used to return before the records were written, leaving accounts with
// ALL on the database that mp db passwd, rm and the owner's purge never
// touched (bitrix0 on new.qaj.kz, finding 9.1).
func TestMigrationRecordsEachAccountAsItIsMade(t *testing.T) {
	const (
		never  = iota // MySQL has no evil_ro
		made          // the failing statement made it (its GRANT failed)
		before        // someone made it between the plan and the run
	)
	for _, c := range []struct {
		name, fail string
		ro         int
		want       []string
	}{
		{"a later account fails", "CREATE USER 'evil_ro'@'localhost'", never, []string{"evil_u"}},
		{"its grant fails after the CREATE", "CREATE USER 'evil_ro'@'localhost'", made, []string{"evil_ro", "evil_u"}},
		{"its CREATE fails, the account made meanwhile", "CREATE USER 'evil_ro'@'localhost'", before, []string{"evil_u"}},
		{"the password back after the load fails", "ALTER USER 'evil_u'@'localhost' IDENTIFIED WITH", never, []string{"evil_ro", "evil_u"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newMigrationTarget(t)
			src := newFakeMonoPanel(t)
			src.plan, src.state = evilBundle(t, false, false), evilBundle(t, false, true)
			src.dump = "CREATE TABLE t (id int);\n"
			var mu sync.Mutex
			has := c.ro == before
			f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
				if req.Name != "mysql" {
					return nil
				}
				mu.Lock()
				defer mu.Unlock()
				switch {
				case strings.Contains(req.Stdin, c.fail) && !strings.Contains(req.Stdin, "auth_socket"):
					has = has || c.ro == made
					return &agent.ToolResponse{ExitCode: 1, Output: "ERROR 1396 (HY000) at line 1: Operation failed\n"}
				case has && strings.HasPrefix(batchSQL(req), "SELECT 'account' FROM mysql.user WHERE User = 'evil_ro'"):
					return &agent.ToolResponse{Output: "account\n"}
				}
				return nil
			}
			var ref struct {
				JobID int64 `json:"job_id"`
			}
			f.call(http.MethodPost, "/migrate/run", src.request(), http.StatusAccepted, &ref)
			job := f.waitJob(ref.JobID)
			if !strings.Contains(job.Log, "database evil_db: ") {
				t.Fatalf("the database did not fail: %s %s\n%s", job.Status, job.Error, job.Log)
			}
			db, err := f.db.GetDatabaseByName(f.ctx, "evil_db")
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, u := range db.Users {
				got = append(got, u.Name)
			}
			if strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Fatalf("recorded accounts %v, want %v\n%s", got, c.want, job.Log)
			}
		})
	}

	// The account of the panel's making a database without one of its own is
	// loaded as: made, then its GRANT fails — recorded, so mp db rm and the
	// purge drop it (without privileges, mp doctor would never name it).
	t.Run("the import account's grant fails after the CREATE", func(t *testing.T) {
		f := newMigrationTarget(t)
		src := newFakeMonoPanel(t)
		bundle := func(secrets bool) *apitypes.MigrationBundle {
			b := evilBundle(t, false, secrets)
			b.Databases = []*store.Database{{Name: "evil_noacc", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci", Users: []*store.DBUser{{Name: "evil_x", Host: "%"}}}}
			return b
		}
		src.plan, src.state = bundle(false), bundle(true)
		src.dump = "CREATE TABLE t (id int);\n"
		var mu sync.Mutex
		made := ""
		f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
			if req.Name != "mysql" {
				return nil
			}
			mu.Lock()
			defer mu.Unlock()
			if rest, ok := strings.CutPrefix(batchSQL(req), "CREATE USER '"+importAccountPrefix); ok {
				made, _, _ = strings.Cut(rest, "'")
				made = importAccountPrefix + made
				return &agent.ToolResponse{ExitCode: 1, Output: "ERROR 1044 (42000) at line 2: Access denied\n"}
			}
			if made != "" && strings.HasPrefix(batchSQL(req), "SELECT 'account' FROM mysql.user WHERE User = '"+made+"'") {
				return &agent.ToolResponse{Output: "account\n"}
			}
			return nil
		}
		var ref struct {
			JobID int64 `json:"job_id"`
		}
		f.call(http.MethodPost, "/migrate/run", src.request(), http.StatusAccepted, &ref)
		job := f.waitJob(ref.JobID)
		if !strings.Contains(job.Log, "an account to load the dump as") {
			t.Fatalf("the import account did not fail: %s %s\n%s", job.Status, job.Error, job.Log)
		}
		db, err := f.db.GetDatabaseByName(f.ctx, "evil_noacc")
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if made == "" || len(db.Users) != 1 || db.Users[0].Name != made || db.Users[0].AuthPlugin != "caching_sha2_password" {
			t.Fatalf("recorded %+v, made %q", db.Users, made)
		}
	})
}

// What validate_password asks for, read from the server's variables.
func TestPasswordPolicyRule(t *testing.T) {
	f := newSiteFixture(t)
	f.installDB()
	for vars, want := range map[string]string{
		validatePasswordVars: "at least 8 characters with an upper- and a lower-case letter, a digit and a special character",
		"validate_password.length\t12\nvalidate_password.mixed_case_count\t2\nvalidate_password.number_count\t0\nvalidate_password.policy\tSTRONG\nvalidate_password.special_char_count\t3\n": "at least 12 characters with 2 upper- and 2 lower-case letters and 3 special characters",
		"validate_password.length\t8\nvalidate_password.mixed_case_count\t1\nvalidate_password.policy\tLOW\n":                                                                                 "at least 8 characters",
		"": "",
	} {
		newFakeMySQL(f, func(string) *agent.ToolResponse { return &agent.ToolResponse{Output: vars} })
		if got := f.s.passwordPolicy(f.ctx); got != want {
			t.Errorf("%q: %q, want %q", vars, got, want)
		}
	}
}
