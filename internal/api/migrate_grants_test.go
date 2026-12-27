package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// What SHOW GRANTS prints on the servers a move reads — Percona and MySQL 5.7
// to 8.4, MariaDB — as the rights on one database and what is left of the
// rest.
func TestReadGrants(t *testing.T) {
	const usage = "GRANT USAGE ON *.* TO `ro`@`localhost`"
	every := strings.Join(dbPrivileges[:], ", ")
	for _, c := range []struct {
		name  string
		lines []string
		privs string // "" for none
		left  string
	}{
		{"reads only", []string{usage, "GRANT SELECT ON `shop\\_db`.* TO `ro`@`localhost`"}, "SELECT", ""},
		{"MySQL 5.7", []string{"GRANT USAGE ON *.* TO 'ro'@'localhost'", "GRANT SELECT, SHOW VIEW ON `shop_db`.* TO 'ro'@'localhost'"}, "SELECT, SHOW VIEW", ""},
		{"MariaDB, with the password hash", []string{"GRANT USAGE ON *.* TO `ro`@`localhost` IDENTIFIED BY PASSWORD '*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19' REQUIRE SSL WITH MAX_QUERIES_PER_HOUR 10", "GRANT SELECT, LOCK TABLES ON `shop\\_db`.* TO `ro`@`localhost`"}, "SELECT, LOCK TABLES", ""},
		{"quoted for ANSI", []string{`GRANT SELECT ON "shop\_db".* TO "ro"@"localhost"`}, "SELECT", ""},
		{"not quoted", []string{"GRANT SELECT ON shop_db.* TO ro@localhost"}, "SELECT", ""},
		{"everything", []string{usage, "GRANT ALL PRIVILEGES ON `shop\\_db`.* TO `ro`@`localhost`"}, "ALL PRIVILEGES", ""},
		{"everything by name", []string{usage, "GRANT " + every + " ON `shop\\_db`.* TO `ro`@`localhost`"}, "ALL PRIVILEGES", ""},
		{"all but one", []string{"GRANT " + strings.Replace(every, ", DROP", "", 1) + " ON `shop\\_db`.* TO `ro`@`localhost`"}, strings.Replace(every, ", DROP", "", 1), ""},
		{"may pass its rights on", []string{"GRANT ALL PRIVILEGES ON `shop\\_db`.* TO `ro`@`localhost` WITH GRANT OPTION"}, "ALL PRIVILEGES", "grant_option"},
		{"another database", []string{usage, "GRANT ALL PRIVILEGES ON `blog\\_db`.* TO `ro`@`localhost`"}, "", ""},
		{"nothing at all", []string{usage}, "", ""},

		// One grant counts, the one that names the database most exactly.
		{"a name over a pattern", []string{"GRANT ALL PRIVILEGES ON `shop\\_%`.* TO `ro`@`localhost`", "GRANT SELECT ON `shop\\_db`.* TO `ro`@`localhost`"}, "SELECT", ""},
		{"the longer pattern", []string{"GRANT SELECT ON `shop_d%`.* TO `ro`@`localhost`", "GRANT SELECT, INSERT ON `shop\\_d%`.* TO `ro`@`localhost`", "GRANT ALL PRIVILEGES ON `%`.* TO `ro`@`localhost`"}, "SELECT, INSERT", ""},
		{"a pattern for others", []string{"GRANT ALL PRIVILEGES ON `shop\\_x%`.* TO `ro`@`localhost`", "GRANT ALL PRIVILEGES ON `shop__db`.* TO `ro`@`localhost`"}, "", ""},

		// Rights on the server hold on every database, but for a partial revoke.
		{"on the server", []string{"GRANT SELECT, RELOAD, PROCESS ON *.* TO `ro`@`localhost`", "GRANT INSERT ON `shop\\_db`.* TO `ro`@`localhost`"}, "SELECT, INSERT", "server"},
		{"on the server, not here", []string{"GRANT SELECT, INSERT, DROP ON *.* TO `ro`@`localhost`", "REVOKE INSERT, DROP ON `shop_db`.* FROM `ro`@`localhost`", "REVOKE SELECT ON `blog_db`.* FROM `ro`@`localhost`"}, "SELECT", "server"},
		{"of the server only", []string{"GRANT USAGE ON *.* TO `ro`@`localhost`", "GRANT BACKUP_ADMIN,SESSION_VARIABLES_ADMIN ON *.* TO `ro`@`localhost`"}, "", "server"},

		{"single columns", []string{usage, "GRANT SELECT (`id`, `na``me`, `on`), UPDATE ON `shop_db`.`orders` TO `ro`@`localhost`"}, "", "tables"},
		{"a table elsewhere", []string{usage, "GRANT SELECT ON `blog_db`.`posts` TO `ro`@`localhost`"}, "", ""},
		{"a routine", []string{"GRANT SELECT ON `shop\\_db`.* TO `ro`@`localhost`", "GRANT EXECUTE ON PROCEDURE `shop_db`.`total` TO `ro`@`localhost`"}, "SELECT", "routines"},
		{"a role", []string{usage, "GRANT `reader`@`%`,`writer`@`%` TO `ro`@`localhost`"}, "", "roles"},
		{"a role of MariaDB", []string{"GRANT `reader` TO `ro`@`localhost`", usage, "SET DEFAULT ROLE `reader` FOR `ro`@`localhost`"}, "", "roles"},
		{"as another account", []string{usage, "GRANT PROXY ON ``@`` TO `ro`@`localhost` WITH GRANT OPTION"}, "", "proxy"},
		{"a right of MariaDB", []string{"GRANT SELECT, DELETE HISTORY ON `shop\\_db`.* TO `ro`@`localhost`"}, "SELECT", "other"},
	} {
		grants, err := parseGrants(c.lines)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		privs, left := rightsOn(grants, "shop_db")
		if got := strings.Join(privs.names(), ", "); got != c.privs || strings.Join(left, ",") != c.left {
			t.Errorf("%s: %q, left %q; want %q, left %q", c.name, got, left, c.privs, c.left)
		}
	}

	// What cannot be read is no answer, and is not quoted: MariaDB prints
	// password hashes in these lines.
	for _, lines := range [][]string{
		nil,
		{"GRANT SELECT ON `shop_db.* TO `ro`@`localhost` IDENTIFIED BY PASSWORD '*2470C0C0"},
		{"GRANT SELECT ON `shop_db`"},
		{"GRANT SELECT ON shop_db TO ro"},
		slices.Repeat([]string{usage}, maxGrantLines+1),
	} {
		if grants, err := parseGrants(lines); err == nil || strings.Contains(err.Error(), "2470C0C0") {
			t.Errorf("%.80q: %v, %v", lines, grants, err)
		}
	}
	start := time.Now()
	for _, pattern := range []string{strings.Repeat("%a", 120), strings.Repeat("%", 1<<20) + "b", strings.Repeat("_%", 60)} {
		if wildMatch(pattern, strings.Repeat("a", 60)) && len(pattern) > maxGrantPattern {
			t.Errorf("a pattern of %d characters fits", len(pattern))
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("comparing patterns took %s", d)
	}
}

// The source says what each account may do in its database, in the plan and in
// the state, as MySQL prints it to mysql --batch.
func TestMigrationSourceTellsDatabaseRights(t *testing.T) {
	f := newSiteFixture(t)
	f.installDB()
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	row := &store.Database{UserID: alex.ID, Name: "alex_shop", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci"}
	if err := f.db.CreateDatabase(f.ctx, row); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alex_shop", "alex_ro", "alex_odd"} {
		if err := f.db.CreateDBUser(f.ctx, &store.DBUser{UserID: alex.ID, DatabaseID: &row.ID, Name: name, Host: "localhost", AuthPlugin: "caching_sha2_password"}); err != nil {
			t.Fatal(err)
		}
	}
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name != "mysql" {
			return nil
		}
		switch batchSQL(req) {
		case "SHOW GRANTS FOR 'alex_shop'@'localhost';":
			return &agent.ToolResponse{Output: "GRANT USAGE ON *.* TO `alex_shop`@`localhost`\nGRANT ALL PRIVILEGES ON `alex\\\\_shop`.* TO `alex_shop`@`localhost`\n"}
		case "SHOW GRANTS FOR 'alex_ro'@'localhost';":
			return &agent.ToolResponse{Output: "GRANT USAGE ON *.* TO `alex_ro`@`localhost`\nGRANT SELECT ON `alex\\\\_shop`.* TO `alex_ro`@`localhost`\nGRANT `reader`@`%` TO `alex_ro`@`localhost`\n"}
		case "SHOW GRANTS FOR 'alex_odd'@'localhost';":
			return &agent.ToolResponse{ExitCode: 1, Output: "ERROR 1141 (42000) at line 1: There is no such grant defined\n"}
		}
		return nil
	}
	for _, path := range []string{"/migrate/plan", "/migrate/state"} {
		var b apitypes.MigrationBundle
		f.call(http.MethodGet, path+"?scope=user:alex", nil, http.StatusOK, &b)
		got := map[string]string{}
		for _, g := range b.DatabaseGrants {
			got[g.Database+" "+g.Account] = strings.Join(g.Privileges, ",") + "|" + strings.Join(g.Left, ",")
		}
		if len(got) != 2 || got["alex_shop alex_shop@localhost"] != "ALL PRIVILEGES|" || got["alex_shop alex_ro@localhost"] != "SELECT|roles" {
			t.Errorf("%s: %+v", path, b.DatabaseGrants)
		}
	}
}

// mysqlLog collects the SQL the panel runs as root.
func mysqlLog(f *siteFixture) func() string {
	var mu sync.Mutex
	var all []string
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name == "mysql" {
			mu.Lock()
			all = append(all, batchSQL(req))
			mu.Unlock()
		}
		return nil
	}
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(all, "\n")
	}
}

// An account that only reads its database on the source only reads it here,
// and the dump is loaded as one that may do everything.
func TestMigrationKeepsDatabaseRights(t *testing.T) {
	everything := []string{"ALL PRIVILEGES"}
	for _, c := range []struct {
		name   string
		newer  bool            // a source that says what it can
		users  []*store.DBUser // besides the two of the bundle
		grants []apitypes.MigrationDBGrant
		sql    []string // what root's mysql runs
		not    []string
		note   string // in the plan and in the log
		warn   string // among the plan's warnings and in the log
		log    string
	}{
		{
			name: "one reads",
			grants: []apitypes.MigrationDBGrant{
				{Database: "evil_db", Account: "evil_ro@localhost", Privileges: []string{"SELECT", "SHOW VIEW"}, Left: []string{"tables", "roles"}},
				{Database: "evil_db", Account: "evil_u@localhost", Privileges: everything},
				{Database: "other_db", Account: "evil_ro@localhost", Privileges: everything},
			},
			sql: []string{
				"GRANT ALL PRIVILEGES ON `evil\\_db`.* TO 'evil_u'@'localhost';",
				"GRANT SELECT, SHOW VIEW ON `evil\\_db`.* TO 'evil_ro'@'localhost';",
				"CREATE USER 'evil_u'@'localhost' IDENTIFIED WITH auth_socket",
			},
			not:  []string{"GRANT ALL PRIVILEGES ON `evil\\_db`.* TO 'evil_ro'", importAccountPrefix},
			note: "database evil_db: the account evil_ro@localhost arrives with the rights it has on the source: SELECT, SHOW VIEW",
			warn: "account evil_ro@localhost arrives without its rights on single tables or columns; its roles",
		},
		{
			// The first account no longer loads the dump when it only reads.
			name: "the first reads",
			grants: []apitypes.MigrationDBGrant{
				{Database: "evil_db", Account: "evil_u@localhost", Privileges: []string{"SELECT"}},
				{Database: "evil_db", Account: "evil_ro@localhost", Privileges: dbPrivileges[:]},
			},
			sql: []string{
				"GRANT SELECT ON `evil\\_db`.* TO 'evil_u'@'localhost';",
				"CREATE USER 'evil_ro'@'localhost' IDENTIFIED WITH auth_socket",
				"GRANT ALL PRIVILEGES ON `evil\\_db`.* TO 'evil_ro'@'localhost';",
			},
			not:  []string{"TO 'evil_u'@'localhost' IDENTIFIED WITH auth_socket", importAccountPrefix},
			note: "the account evil_u@localhost arrives with the rights it has on the source: SELECT",
		},
		{
			name: "none may do everything",
			grants: []apitypes.MigrationDBGrant{
				{Database: "evil_db", Account: "evil_u@localhost", Privileges: []string{"SELECT", "INSERT", "UPDATE", "DELETE"}},
				{Database: "evil_db", Account: "evil_ro@localhost", Privileges: []string{}, Left: []string{"server"}},
			},
			sql: []string{
				"GRANT SELECT, INSERT, UPDATE, DELETE ON `evil\\_db`.* TO 'evil_u'@'localhost';",
				"CREATE USER '" + importAccountPrefix,
				"GRANT ALL PRIVILEGES ON `evil\\_db`.* TO '" + importAccountPrefix,
			},
			not:  []string{"GRANT ALL PRIVILEGES ON `evil\\_db`.* TO 'evil_", "TO 'evil_ro'@'localhost';"},
			note: "database evil_db: no account with all rights on it comes for localhost, so its dump is loaded as an account the panel makes (mpimp_…), which stays",
			warn: "account evil_ro@localhost arrives without its rights on the whole database server (here they cover this database only)",
			log:  "database evil_db came without an account that has all rights on it here: the account mpimp_",
		},
		{
			// Names that are no rights of a database never reach the GRANT.
			name: "a source of its own mind",
			grants: []apitypes.MigrationDBGrant{
				{Database: "evil_db", Account: "evil_u@localhost", Privileges: everything},
				{Database: "evil_db", Account: "evil_ro@localhost", Privileges: []string{"select", "SUPER", "ALL ON *.* TO 'evil_ro'@'localhost'; --"}, Left: []string{"\x1b[31mwords of its own"}},
			},
			sql:  []string{"GRANT SELECT ON `evil\\_db`.* TO 'evil_ro'@'localhost';"},
			not:  []string{"SUPER", "*.*"},
			warn: "account evil_ro@localhost arrives without rights the database server here does not have",
		},
		{
			name:   "one is not known",
			grants: []apitypes.MigrationDBGrant{{Database: "evil_db", Account: "evil_u@localhost", Privileges: everything}},
			sql:    []string{"GRANT ALL PRIVILEGES ON `evil\\_db`.* TO 'evil_ro'@'localhost';"},
			warn:   "account evil_ro@localhost: the source could not say which rights it has: it arrives with all rights on the database",
		},
		{
			// An older panel, in both directions: it sends no rights, and its
			// accounts come as they did.
			name: "an older source",
			sql:  []string{"GRANT ALL PRIVILEGES ON `evil\\_db`.* TO 'evil_u'@'localhost';", "GRANT ALL PRIVILEGES ON `evil\\_db`.* TO 'evil_ro'@'localhost';"},
			not:  []string{importAccountPrefix},
			note: "the source does not say which rights its database accounts have, as an older MonoPanel does not",
		},
		{
			// A panel that tells the rights and could not read any: that is
			// said of the account, and not laid to the panel's age.
			name:  "none is known",
			newer: true,
			sql:   []string{"GRANT ALL PRIVILEGES ON `evil\\_db`.* TO 'evil_u'@'localhost';", "GRANT ALL PRIVILEGES ON `evil\\_db`.* TO 'evil_ro'@'localhost';"},
			warn:  "account evil_ro@localhost: the source could not say which rights it has: it arrives with all rights on the database",
		},
		{
			// The account an earlier move made is the database's own by now:
			// it comes along and loads the dump, and no other is made.
			name:  "one of an earlier move",
			users: []*store.DBUser{{Name: importAccountPrefix + "0a1b2c3d", Host: "localhost"}},
			grants: []apitypes.MigrationDBGrant{
				{Database: "evil_db", Account: "evil_u@localhost", Privileges: []string{"SELECT", "INSERT"}},
				{Database: "evil_db", Account: "evil_ro@localhost", Privileges: []string{"SELECT"}},
				{Database: "evil_db", Account: importAccountPrefix + "0a1b2c3d@localhost", Privileges: everything},
			},
			sql: []string{
				"CREATE USER '" + importAccountPrefix + "0a1b2c3d'@'localhost' IDENTIFIED WITH auth_socket",
				"GRANT ALL PRIVILEGES ON `evil\\_db`.* TO '" + importAccountPrefix + "0a1b2c3d'@'localhost';",
				"ALTER USER '" + importAccountPrefix + "0a1b2c3d'@'localhost' IDENTIFIED WITH mysql_native_password AS '*",
			},
			note: "the account evil_u@localhost arrives with the rights it has on the source: SELECT, INSERT",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newMigrationTarget(t)
			src := newFakeMonoPanel(t)
			src.plan, src.state = evilBundle(t, false, false), evilBundle(t, false, true)
			for _, b := range []*apitypes.MigrationBundle{src.plan, src.state} {
				b.DatabaseGrants = c.grants
				b.Databases[0].Users = append(b.Databases[0].Users, c.users...)
				if c.newer {
					b.TOTPEnabled = new(bool)
				}
				if b.Secrets == nil {
					continue
				}
				for _, u := range c.users {
					b.Secrets.DBUsers[u.Name+"@"+u.Host] = "CREATE USER `" + u.Name + "`@`" + u.Host + "` IDENTIFIED WITH 'mysql_native_password' AS '*0123456789ABCDEF0123456789ABCDEF01234567'"
				}
			}
			src.dump = "CREATE TABLE t (id int);\n"
			ran := mysqlLog(f)

			var plan apitypes.MigrationPlan
			f.call(http.MethodPost, "/migrate/plan", src.request(), http.StatusOK, &plan)
			if !plan.OK {
				t.Fatalf("plan: %+v", plan.Conflicts)
			}
			if c.note != "" && !hasNote(plan.Bundle.Notes, c.note) {
				t.Errorf("the plan's notes lack %q: %q", c.note, plan.Bundle.Notes)
			}
			if c.warn != "" && !issueWith(plan.Warnings, "database", "evil_db", c.warn) {
				t.Errorf("the plan's warnings lack %q: %+v", c.warn, plan.Warnings)
			}
			if c.warn == "" {
				for _, w := range plan.Warnings {
					if strings.Contains(w.Text, "rights") {
						t.Errorf("a warning: %+v", w)
					}
				}
			}

			var ref struct {
				JobID int64 `json:"job_id"`
			}
			f.call(http.MethodPost, "/migrate/run", src.request(), http.StatusAccepted, &ref)
			job := f.waitJob(ref.JobID)
			if job.Status != store.JobDone {
				t.Fatalf("the job: %s %s\n%s", job.Status, job.Error, job.Log)
			}
			for _, want := range []string{c.note, c.warn, c.log} {
				if !strings.Contains(job.Log, want) {
					t.Errorf("the log lacks %q:\n%s", want, job.Log)
				}
			}
			if strings.ContainsRune(job.Log, '\x1b') || strings.Contains(job.Log, "words of its own") {
				t.Errorf("the source's own words are in the log:\n%s", job.Log)
			}
			sql := ran()
			for _, want := range c.sql {
				if !strings.Contains(sql, want) {
					t.Errorf("mysql lacks %q:\n%s", want, sql)
				}
			}
			for _, not := range c.not {
				if strings.Contains(sql, not) {
					t.Errorf("mysql has %q:\n%s", not, sql)
				}
			}
			// Both accounts are here and recorded whatever they may do.
			db, err := f.db.GetDatabaseByName(f.ctx, "evil_db")
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"evil_u", "evil_ro"} {
				if !strings.Contains(sql, "CREATE USER '"+name+"'@'localhost'") || !slices.ContainsFunc(db.Users, func(u *store.DBUser) bool { return u.Name == name }) {
					t.Errorf("the account %s did not come: %+v", name, db.Users)
				}
			}
		})
	}
}

// No site signs in as the account the panel makes beside a database's own: old
// PHP among the sites that come is no reason to give it the plugin MySQL keeps
// off, which takes a restart every site of this server feels.
func TestMigrationImportAccountRestartsNothing(t *testing.T) {
	stubSury(t, true)
	f := newMigrationTarget(t)
	installPHP(t, f, "7.2")
	src := newFakeMonoPanel(t)
	src.plan, src.state = evilBundle(t, false, false), evilBundle(t, false, true)
	for _, b := range []*apitypes.MigrationBundle{src.plan, src.state} {
		b.Sites[0].PHPVersion = "7.2"
		b.DatabaseGrants = nil
		for _, u := range b.Databases[0].Users {
			b.DatabaseGrants = append(b.DatabaseGrants, apitypes.MigrationDBGrant{Database: "evil_db", Account: u.Name + "@localhost", Privileges: []string{"SELECT"}})
		}
	}
	hash, err := mysqlCachingSHA2Hash("made-up-password")
	if err != nil {
		t.Fatal(err)
	}
	for account := range src.state.Secrets.DBUsers {
		src.state.Secrets.DBUsers[account] = fmt.Sprintf("CREATE USER `x`@`localhost` IDENTIFIED WITH 'caching_sha2_password' AS 0x%X", hash)
	}
	src.dump = "CREATE TABLE t (id int);\n"
	ran := mysqlLog(f)
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/migrate/run", src.request(), http.StatusAccepted, &ref)
	job := f.waitJob(ref.JobID)
	if job.Status != store.JobDone || !strings.Contains(job.Log, "it was loaded as stays beside its own") {
		t.Fatalf("the job: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if inst, err := f.db.GetDBInstance(f.ctx); err != nil || inst.NativePassword || strings.Contains(job.Log, "MySQL restarts") {
		t.Errorf("mysql_native_password was switched on for an account nobody uses: %+v %v\n%s", inst, err, job.Log)
	}
	if sql := ran(); strings.Contains(sql, "IDENTIFIED WITH mysql_native_password") {
		t.Errorf("mysql:\n%s", sql)
	}
	db, err := f.db.GetDatabaseByName(f.ctx, "evil_db")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range db.Users {
		if u.AuthPlugin != "caching_sha2_password" {
			t.Errorf("%s is recorded with %s", u.Name, u.AuthPlugin)
		}
	}
	if len(db.Users) != 3 {
		t.Errorf("the accounts of the database: %+v", db.Users)
	}
}

// The same from a foreign panel, whose database server is asked over ssh.
func TestMigrationKeepsDatabaseRightsOfAForeignPanel(t *testing.T) {
	remote := fastpanelRemote(t)
	remote.answers["python3 -c"] = buildFastpanelDB(t,
		`INSERT INTO panel_account VALUES (7, 'shop', '/var/www/shop/data', 0, 0)`,
		`INSERT INTO db VALUES (5, 'good_db', 7)`,
		`INSERT INTO database_user VALUES (9, 'shop_u', 7), (10, 'shop_ro', 7), (11, 'shop_x', 7)`,
		`INSERT INTO datbases_users VALUES (1, 9, 5), (2, 10, 5), (3, 11, 5)`,
	)
	inner := remote.handler
	remote.handler = func(cmd string) (string, int) {
		switch {
		case strings.Contains(cmd, "SHOW GRANTS FOR") && strings.Contains(cmd, "shop_ro"):
			return "GRANT USAGE ON *.* TO `shop_ro`@`localhost` IDENTIFIED BY PASSWORD '*94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29'\nGRANT SELECT ON `good\\_db`.* TO `shop_ro`@`localhost`\n", 0
		case strings.Contains(cmd, "SHOW GRANTS FOR") && strings.Contains(cmd, "shop_x"):
			return "", 1
		case strings.Contains(cmd, "SHOW CREATE USER"):
			name := "shop_u"
			for _, n := range []string{"shop_ro", "shop_x"} {
				if strings.Contains(cmd, n) {
					name = n
				}
			}
			return "CREATE USER '" + name + "'@'localhost' IDENTIFIED WITH 'mysql_native_password' AS '*94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29' REQUIRE NONE PASSWORD EXPIRE DEFAULT ACCOUNT UNLOCK\n", 0
		}
		return inner(cmd)
	}
	fakeUnixAccounts(t)
	f := newSiteFixture(t)
	f.installDB()
	ran := mysqlLog(f)
	body := map[string]any{"panel": "fastpanel", "source": "root@" + remote.addr, "password": remote.password, "host_key": remote.fingerprint, "scope": "user:shop"}
	var plan apitypes.MigrationPlan
	f.call(http.MethodPost, "/migrate/plan", body, http.StatusOK, &plan)
	if !plan.OK || !hasNote(plan.Bundle.Notes, "database good_db: the account shop_ro@localhost arrives with the rights it has on the source: SELECT") {
		t.Fatalf("plan: %+v\nnotes %q", plan.Conflicts, plan.Bundle.Notes)
	}
	if !issueWith(plan.Warnings, "database", "good_db", "account shop_x@localhost: the source could not say which rights it has") {
		t.Errorf("warnings: %+v", plan.Warnings)
	}
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/migrate/run", body, http.StatusAccepted, &ref)
	job := f.waitJob(ref.JobID)
	sql := ran()
	if job.Status != store.JobDone || !strings.Contains(sql, "GRANT SELECT ON `good\\_db`.* TO 'shop_ro'@'localhost';") || strings.Contains(sql, "GRANT ALL PRIVILEGES ON `good\\_db`.* TO 'shop_ro'") ||
		!strings.Contains(sql, "GRANT ALL PRIVILEGES ON `good\\_db`.* TO 'shop_u'@'localhost';") {
		t.Errorf("the job: %s %s\n%s\nmysql:\n%s", job.Status, job.Error, job.Log, sql)
	}
	if strings.Contains(job.Log, "94BDCEBE") {
		t.Errorf("a password hash in the log:\n%s", job.Log)
	}
}

// A backup's dump goes back into its database as an account that may write
// it: one a move brought may only read, and be the first of them.
func TestRestoreLoadsAsAnAccountThatMayWrite(t *testing.T) {
	f := newSiteFixture(t)
	f.installDB()
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	row := &store.Database{UserID: alex.ID, Name: "alex_shop", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci"}
	if err := f.db.CreateDatabase(f.ctx, row); err != nil {
		t.Fatal(err)
	}
	if got := f.s.restoreAccount(f.ctx, row); got != "" {
		t.Errorf("a database without accounts is loaded as %q", got)
	}
	for _, name := range []string{"alex_a_ro", "alex_b_rw"} {
		if err := f.db.CreateDBUser(f.ctx, &store.DBUser{UserID: alex.ID, DatabaseID: &row.ID, Name: name, Host: "localhost", AuthPlugin: "caching_sha2_password"}); err != nil {
			t.Fatal(err)
		}
	}
	answers := map[string]string{}
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if name, ok := strings.CutPrefix(batchSQL(req), "SHOW GRANTS FOR '"); ok && req.Name == "mysql" {
			name, _, _ = strings.Cut(name, "'")
			if out := answers[name]; out != "" {
				return &agent.ToolResponse{Output: out}
			}
			return &agent.ToolResponse{ExitCode: 1, Output: "ERROR 2002 (HY000): Can't connect\n"}
		}
		return nil
	}
	if got := f.s.restoreAccount(f.ctx, row); got != "alex_a_ro" {
		t.Errorf("MySQL does not say: %q, want the first as before", got)
	}
	answers["alex_a_ro"] = "GRANT SELECT ON `alex\\\\_shop`.* TO `alex_a_ro`@`localhost`\n"
	answers["alex_b_rw"] = "GRANT ALL PRIVILEGES ON `alex\\\\_shop`.* TO `alex_b_rw`@`localhost`\n"
	if got := f.s.restoreAccount(f.ctx, row); got != "alex_b_rw" {
		t.Errorf("loaded as %q", got)
	}
}
