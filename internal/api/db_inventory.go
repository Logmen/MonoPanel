package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/apitypes"
	"monopanel/internal/osprofile"
	"monopanel/internal/phpmyadmin"
	"monopanel/internal/store"
)

// The panel's records of databases and their accounts held against what
// MySQL has: the list's sizes, what the doctor finds out of step, and a way
// to bring an account MySQL has into the records (mp db adopt).

// dbInventory is what MySQL has: every database with its size, and the
// accounts (name@host) with database-level privileges, by database.
type dbInventory struct {
	sizes  map[string]int64
	grants map[string][]string
}

// dbInventorySQL lists every database — one without tables too, which
// information_schema.TABLES alone leaves out, so an emptied database kept
// its last size — and every database-level grant.
const dbInventorySQL = "SELECT 'schema', s.SCHEMA_NAME, COALESCE(SUM(t.DATA_LENGTH + t.INDEX_LENGTH), 0) FROM information_schema.SCHEMATA s LEFT JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = s.SCHEMA_NAME GROUP BY s.SCHEMA_NAME;\n" +
	"SELECT 'grant', Db, User, Host FROM mysql.db;\n"

func (s *Server) dbInventory(ctx context.Context) (*dbInventory, error) {
	out, err := s.mysqlExec(ctx, dbInventorySQL)
	if err != nil {
		return nil, err
	}
	inv := &dbInventory{sizes: map[string]int64{}, grants: map[string][]string{}}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		for i := range f {
			f[i] = mysqlBatchValue(f[i])
		}
		switch {
		case len(f) == 3 && f[0] == "schema":
			n, _ := strconv.ParseInt(f[2], 10, 64)
			inv.sizes[f[1]] = n
		case len(f) == 4 && f[0] == "grant":
			db := grantPatternName(f[1])
			inv.grants[db] = append(inv.grants[db], f[2]+"@"+f[3])
		}
	}
	// Every server lists information_schema among its databases: an answer
	// without it is no list of them, and would make every database of the
	// panel look dropped.
	if _, ok := inv.sizes["information_schema"]; !ok {
		return nil, errors.New("MySQL did not list its databases")
	}
	return inv, nil
}

// mysqlBatchValue undoes the escaping of mysql --batch: \\, \t, \n and \0.
func mysqlBatchValue(v string) string {
	if !strings.Contains(v, `\`) {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] != '\\' || i == len(v)-1 {
			b.WriteByte(v[i])
			continue
		}
		i++
		switch v[i] {
		case 't':
			b.WriteByte('\t')
		case 'n':
			b.WriteByte('\n')
		case '0':
			b.WriteByte(0)
		default:
			b.WriteByte(v[i])
		}
	}
	return b.String()
}

// grantPatternName is the database a database-level grant names: mysql.db
// keeps it as the GRANT wrote it, with \_ and \% for a literal _ and %
// (grantDB). A pattern with a wildcard left in it names no database of the
// panel, whose names have no %.
func grantPatternName(db string) string {
	if !strings.Contains(db, `\`) {
		return db
	}
	var b strings.Builder
	for i := 0; i < len(db); i++ {
		if db[i] == '\\' && i < len(db)-1 {
			i++
		}
		b.WriteByte(db[i])
	}
	return b.String()
}

// systemDBAccount is an account that is not the panel's to record: MySQL's
// own and phpMyAdmin's temporary ones (sessions of the open button).
func systemDBAccount(user string) bool {
	return mysqlSystemUsers[user] || strings.HasPrefix(user, "mysql.") || strings.HasPrefix(user, phpmyadmin.TempUserPrefix)
}

// recordedAccounts are the accounts the panel records, of any database: one
// a migration shares between two databases is recorded under the first.
func recordedAccounts(dbs []*store.Database) map[string]bool {
	out := map[string]bool{}
	for _, db := range dbs {
		for _, u := range db.Users {
			out[u.Name+"@"+u.Host] = true
		}
	}
	return out
}

// unrecorded are the accounts that hold privileges on a database without a
// record in the panel.
func (inv *dbInventory) unrecorded(name string, recorded map[string]bool) []string {
	var out []string
	for _, acc := range inv.grants[name] {
		user := acc[:strings.LastIndex(acc, "@")]
		if !recorded[acc] && !systemDBAccount(user) {
			out = append(out, acc)
		}
	}
	return sortedUnique(out)
}

func sortedUnique(list []string) []string {
	sort.Strings(list)
	return slices.Compact(list)
}

// refreshDBSizes measures the listed databases. An empty database weighs
// nothing, and one MySQL no longer has — dropped outside the panel — is
// marked missing and weighs nothing either, instead of keeping the last size
// the panel saw. For administrators the list also names the accounts that
// hold privileges on a database without a record (the admin's list is every
// database, so every record is in it).
func (s *Server) refreshDBSizes(ctx context.Context, list []*store.Database, admin bool) {
	if len(list) == 0 {
		return
	}
	actx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	inv, err := s.dbInventory(actx)
	if err != nil {
		return
	}
	recorded := recordedAccounts(list)
	for _, db := range list {
		n, ok := inv.sizes[db.Name]
		db.Missing = !ok
		if n != db.SizeBytes {
			db.SizeBytes = n
			s.db.SetDatabaseSize(ctx, db.ID, n) //nolint:errcheck // size refresh is informational
		}
		if admin {
			db.Unrecorded = inv.unrecorded(db.Name, recorded)
		}
	}
}

// prefixOwner is the account whose databases a name is named like
// (<login>_…), the longest login when several fit.
func prefixOwner(name string, logins []string) string {
	owner := ""
	for _, l := range logins {
		if strings.HasPrefix(name, l+"_") && len(l) > len(owner) {
			owner = l
		}
	}
	return owner
}

// dbDoctorChecks hold the panel's records against MySQL and say what MySQL
// runs with that the panel's configuration does not want. None of them
// changes anything: an account or a database is never dropped or taken over
// on the doctor's word.
func (s *Server) dbDoctorChecks(ctx context.Context) []apitypes.Check {
	inst, err := s.db.GetDBInstance(ctx)
	if err != nil || inst.Status != store.DBReady {
		return nil
	}
	var out []apitypes.Check
	for _, c := range []*apitypes.Check{s.dbRecordsCheck(ctx), s.dbListenCheck(ctx), s.dbConnectionsCheck(ctx), s.dbConfigPendingCheck(ctx, inst)} {
		if c != nil {
			out = append(out, *c)
		}
	}
	return out
}

// dbRecordsCheck: databases the panel records that MySQL lost, accounts with
// privileges on a database of the panel that it has no record of (a
// migration of an older version wrote them only at its very end), and
// databases named like an account's that the panel does not record (a
// create of an older version that the password policy stopped half-way).
func (s *Server) dbRecordsCheck(ctx context.Context) *apitypes.Check {
	dbs, err := s.db.ListDatabases(ctx, 0)
	if err != nil {
		return nil
	}
	inv, err := s.dbInventory(ctx)
	if err != nil {
		// MySQL that does not answer is the service check's to report.
		return nil
	}
	recorded := recordedAccounts(dbs)
	owners := map[string]string{} // of the accounts on record
	for _, db := range dbs {
		for _, u := range db.Users {
			owners[u.Name+"@"+u.Host] = db.Login
		}
	}
	known := map[string]bool{}
	var problems []string
	for _, db := range dbs {
		known[db.Name] = true
		if _, ok := inv.sizes[db.Name]; !ok {
			p := fmt.Sprintf("database %s of %s is in the panel, but MySQL has no such database (dropped outside the panel?): mp db rm %s removes the record and its accounts", db.Name, db.Login, db.Name)
			// mp db create makes <login>_<name>: a database named otherwise
			// (a migrated one keeps its source's name) it cannot make again.
			if short, ok := strings.CutPrefix(db.Name, db.Login+"_"); ok && short != "" {
				p += fmt.Sprintf(", mp db create %s --user %s makes it again, empty and with a new password", short, db.Login)
			}
			problems = append(problems, p)
		}
		for _, acc := range inv.unrecorded(db.Name, recorded) {
			problems = append(problems, fmt.Sprintf("MySQL account %s holds privileges on database %s, but the panel has no record of it, so mp db passwd, mp db rm and the purge of %s leave it alone: mp db adopt %s %s records it", acc, db.Name, db.Login, db.Name, acc))
		}
		// Left from an earlier database of the name, as versions before
		// takeLeftGrants had it, or given by hand.
		for _, acc := range sortedUnique(slices.Clone(inv.grants[db.Name])) {
			if owner := owners[acc]; owner != "" && owner != db.Login {
				user, host, _ := strings.Cut(acc, "@")
				problems = append(problems, fmt.Sprintf("MySQL account %s of %s has a way into database %s of %s; unless somebody gave it that on purpose, take it away: REVOKE ALL PRIVILEGES ON %s.* FROM %s", acc, owner, db.Name, db.Login, grantDB(db.Name), sqlAccount(user, host)))
			}
		}
	}
	var logins []string
	if users, err := s.db.ListUsers(ctx); err == nil {
		for _, u := range users {
			if u.Role == store.RoleUser {
				logins = append(logins, u.Login)
			}
		}
	}
	names := make([]string, 0, len(inv.sizes))
	for name := range inv.sizes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if known[name] || mysqlSystemDBs[name] {
			continue
		}
		if owner := prefixOwner(name, logins); owner != "" {
			problems = append(problems, fmt.Sprintf("MySQL database %s is named like the databases of %s, but the panel has no record of it (made by hand, or left over by a failed create of an older version): mp db create refuses the name, and the purge of %s leaves the database; if nobody needs it, drop it: DROP DATABASE `%s`", name, owner, owner, name))
		}
	}
	if len(problems) == 0 {
		return checkPtr("databases", "ok", fmt.Sprintf("%d in the panel, each one in MySQL, every account with privileges on them recorded", len(dbs)))
	}
	return checkPtr("databases", "warn", strings.Join(problems, "; "))
}

// loopbackAddr is an address only this host reaches.
func loopbackAddr(a string) bool {
	a = strings.TrimSpace(a)
	return a == "127.0.0.1" || a == "::1" || a == "localhost"
}

// dbListenCheck: the panel keeps MySQL on the loopback (bind-address and the
// X Protocol's mysqlx-bind-address in zz-monopanel.cnf). MySQL 8.4 listens
// with its X Plugin on *:33060 by default, and a server whose file was
// rewritten by an update reads the new address only at its next restart,
// which the panel never does by itself.
func (s *Server) dbListenCheck(ctx context.Context) *apitypes.Check {
	var open []string
	out, err := s.mysqlExec(ctx, "SELECT @@bind_address;")
	if err != nil {
		return nil
	}
	if bind := strings.TrimSpace(out); bind != "" && !allLoopback(bind) {
		open = append(open, "the classic protocol on "+bind+" (port 3306)")
	}
	// A server without the X Plugin does not know the variable: nothing
	// listens for the X Protocol then.
	xbind := ""
	if out, err := s.mysqlExec(ctx, "SELECT @@mysqlx_bind_address;"); err == nil {
		xbind = strings.TrimSpace(out)
	}
	if xbind != "" && !allLoopback(xbind) {
		open = append(open, "the X Protocol on "+xbind+" (port 33060)")
	}
	if len(open) == 0 {
		return checkPtr("mysql network", "ok", "MySQL listens on the loopback only")
	}
	return checkPtr("mysql network", "warn", "MySQL listens with "+strings.Join(open, " and ")+", while the panel keeps it on 127.0.0.1: zz-monopanel.cnf binds it there once MySQL restarts — mp db engine tune rewrites the file and restarts MySQL now (the sites lose their databases for a few seconds); a firewall that does not open the port keeps it from the network meanwhile")
}

// allLoopback: bind_address may be a list (MySQL 8.0.13 on).
func allLoopback(list string) bool {
	for _, a := range strings.Split(list, ",") {
		if !loopbackAddr(a) {
			return false
		}
	}
	return true
}

// dbConfigPending tells whether zz-monopanel.cnf changed after MySQL started:
// the start-up refresh of an update rewrites it without a restart, and MySQL
// runs with the old settings until its next one. It returns the file, when
// it changed and since when MySQL runs; changed is zero when nothing is due
// or the panel cannot tell. The file's time is a fair witness because the
// agent writes only a file whose content differs, and a write that mysqld
// --validate-config refuses is put back with its old times as well.
func (s *Server) dbConfigPending(ctx context.Context, inst *store.DBInstance) (conf string, changed, since time.Time) {
	conf = osprofile.DB(s.profile, inst.Engine).ConfFile
	st, err := s.agent.Stat(ctx, conf)
	if err != nil || len(st.Entries) == 0 || !st.Entries[0].Exists {
		return conf, time.Time{}, time.Time{}
	}
	mod, err := time.Parse(time.RFC3339, st.Entries[0].ModTime)
	if err != nil {
		return conf, time.Time{}, time.Time{}
	}
	svc, err := s.agent.Service(ctx, inst.Service, "status")
	if err != nil || svc.Status.ActiveState != "active" || svc.Status.ActiveSince.IsZero() || !mod.After(svc.Status.ActiveSince) {
		return conf, time.Time{}, time.Time{}
	}
	// The running server was given all of that file's changes.
	if live, _ := s.db.GetSetting(ctx, settingDBConfigLive); live == mod.UTC().Format(time.RFC3339) {
		return conf, time.Time{}, time.Time{}
	}
	return conf, mod, svc.Status.ActiveSince
}

// dbConfigPendingCheck says that a restart of MySQL is due.
func (s *Server) dbConfigPendingCheck(ctx context.Context, inst *store.DBInstance) *apitypes.Check {
	conf, changed, since := s.dbConfigPending(ctx, inst)
	if changed.IsZero() {
		return nil
	}
	return checkPtr("mysql config", "warn", fmt.Sprintf("%s changed after MySQL started (%s, it runs since %s): the new settings take effect at its next restart; mp db engine tune restarts it now (the sites lose their databases for a few seconds)",
		conf, changed.UTC().Format("2006-01-02 15:04 MST"), since.UTC().Format("2006-01-02 15:04 MST")))
}

func checkPtr(name, status, detail string) *apitypes.Check {
	c := check(name, status, detail)
	return &c
}

type dbAdoptInput struct {
	Name string `path:"name" pattern:"^[a-z0-9_][a-z0-9_-]{0,63}$"`
	Body apitypes.DBAdoptRequest
}

// registerDBAccounts: mp db adopt records an account MySQL has as one of a
// database's accounts. Nothing in MySQL changes; from then on the owner can
// set its password, and deleting the database or purging the owner drops it.
// For accounts the panel made itself and lost track of (a migration of an
// older version wrote them only at its end, after a step that could fail).
func (s *Server) registerDBAccounts() {
	huma.Register(s.api, huma.Operation{
		OperationID: "databases-adopt", Method: http.MethodPost, Path: "/databases/{name}/accounts", Summary: "Record a MySQL account that holds privileges on the database (MySQL stays as it is; mp db passwd, mp db rm and the owner's purge then include it)", Tags: []string{"db"},
		Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *dbAdoptInput) (*databaseOutput, error) {
		p := principalFrom(ctx)
		inst, err := s.dbInstance(ctx)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		db, err := s.loadDatabaseFor(ctx, in.Name)
		if err != nil {
			return nil, err
		}
		at := strings.LastIndex(in.Body.Account, "@")
		user, host := in.Body.Account[:at], in.Body.Account[at+1:]
		if systemDBAccount(user) {
			return nil, huma.Error422UnprocessableEntity("account " + in.Body.Account + " is MySQL's own or a temporary one of phpMyAdmin, not a database's")
		}
		all, err := s.db.ListDatabases(ctx, 0)
		if err != nil {
			return nil, err
		}
		for _, d := range all {
			for _, u := range d.Users {
				if u.Name == user && u.Host == host {
					return nil, huma.Error409Conflict("account " + in.Body.Account + " is recorded already, as an account of database " + d.Name)
				}
			}
		}
		plugin, err := s.adoptableAccount(ctx, inst, db, all, user, host)
		if err != nil {
			return nil, err
		}
		rec := &store.DBUser{UserID: db.UserID, DatabaseID: &db.ID, Name: user, Host: host, AuthPlugin: plugin}
		if err := s.db.CreateDBUser(ctx, rec); errors.Is(err, store.ErrExists) {
			return nil, huma.Error409Conflict("account " + in.Body.Account + " is recorded already")
		} else if err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "db.adopt", Target: db.Name, IP: requestInfo(ctx).IP, Details: map[string]any{"account": in.Body.Account, "auth": plugin}})
		if db.Users, err = s.db.ListDBUsers(ctx, db.ID); err != nil {
			return nil, err
		}
		return &databaseOutput{Status: http.StatusOK, Body: apitypes.DatabaseResponse{Database: db}}, nil
	})
}

// adoptableAccount checks in MySQL that the account exists and that what it
// may do stays within databases of this one's owner: once recorded, the
// owner can set its password, and an account with privileges elsewhere —
// on another account's database, on the whole server, through a role, or
// as another account by PROXY (inert while check_proxy_users is off, which
// an administrator may turn on) — would hand those over. It returns the
// plugin to record: the account's own, or for one that signs in some other
// way (auth_socket after a migration that stopped half-way) the one
// createDatabase would give it — mysql_native_password for an owner with
// sites on PHP below 7.4 once the server has it on, caching_sha2_password
// otherwise — which mp db passwd then gives a password with.
func (s *Server) adoptableAccount(ctx context.Context, inst *store.DBInstance, db *store.Database, all []*store.Database, user, host string) (string, error) {
	u, h := sqlString(user), sqlString(host)
	grantee := sqlString("'" + user + "'@'" + host + "'") // as information_schema spells it
	where := fmt.Sprintf("User = %s AND Host = %s", u, h)
	sql := fmt.Sprintf("SELECT 'plugin', plugin FROM mysql.user WHERE %[1]s;\n"+
		"SELECT 'global', PRIVILEGE_TYPE FROM information_schema.USER_PRIVILEGES WHERE GRANTEE = %[2]s AND PRIVILEGE_TYPE <> 'USAGE';\n"+
		"SELECT 'global', PRIV FROM mysql.global_grants WHERE USER = %[3]s AND HOST = %[4]s;\n"+
		"SELECT 'db', Db FROM mysql.db WHERE %[1]s;\n"+
		"SELECT 'db', Db FROM mysql.tables_priv WHERE %[1]s;\n"+
		"SELECT 'db', Db FROM mysql.columns_priv WHERE %[1]s;\n"+
		"SELECT 'db', Db FROM mysql.procs_priv WHERE %[1]s;\n"+
		"SELECT 'role', CONCAT(FROM_USER, '@', FROM_HOST) FROM mysql.role_edges WHERE TO_USER = %[3]s AND TO_HOST = %[4]s;\n"+
		"SELECT 'proxy', CONCAT(Proxied_user, '@', Proxied_host) FROM mysql.proxies_priv WHERE %[1]s;\n",
		where, grantee, u, h)
	out, err := s.mysqlExec(ctx, sql)
	if err != nil {
		return "", huma.Error502BadGateway(err.Error())
	}
	owned := map[string]bool{}
	for _, d := range all {
		if d.UserID == db.UserID {
			owned[d.Name] = true
		}
	}
	account := user + "@" + host
	plugin, onThis := "", false
	var global, roles, proxies, elsewhere []string
	for _, line := range strings.Split(out, "\n") {
		kind, value, ok := strings.Cut(strings.TrimRight(line, "\r"), "\t")
		if !ok {
			continue
		}
		value = mysqlBatchValue(value)
		switch kind {
		case "plugin":
			plugin = value
		case "global":
			global = append(global, value)
		case "role":
			roles = append(roles, value)
		case "proxy":
			proxies = append(proxies, value)
		case "db":
			name := grantPatternName(value)
			switch {
			case name == db.Name:
				onThis = true
			case !owned[name]:
				elsewhere = append(elsewhere, name)
			}
		}
	}
	switch {
	case plugin == "":
		return "", huma.Error404NotFound("MySQL has no account " + account)
	case len(global) > 0:
		return "", huma.Error422UnprocessableEntity(fmt.Sprintf("account %s holds privileges on the whole server (%s): the panel does not take it on as a database's account", account, strings.Join(sortedUnique(global), ", ")))
	case len(roles) > 0:
		return "", huma.Error422UnprocessableEntity(fmt.Sprintf("account %s has roles granted (%s): the panel does not take it on as a database's account", account, strings.Join(roles, ", ")))
	case len(proxies) > 0:
		return "", huma.Error422UnprocessableEntity(fmt.Sprintf("account %s may act as other accounts (PROXY on %s): the panel does not take it on as a database's account", account, strings.Join(sortedUnique(proxies), ", ")))
	case len(elsewhere) > 0:
		return "", huma.Error422UnprocessableEntity(fmt.Sprintf("account %s also holds privileges on %s, which is not a database of %s in the panel: recorded, it would let %s set the password of an account with access there", account, strings.Join(sortedUnique(elsewhere), ", "), db.Login, db.Login))
	case !onThis:
		return "", huma.Error422UnprocessableEntity("account " + account + " holds no privileges on database " + db.Name)
	}
	switch plugin {
	case "caching_sha2_password", "mysql_native_password", "sha256_password":
		return plugin, nil
	}
	// Not without the plugin on: mp db passwd would fail on it, and turning
	// it on restarts MySQL, which is not adopting's to do.
	if inst.NativePassword && s.ownerNeedsLegacyAuth(ctx, db.UserID) {
		return "mysql_native_password", nil
	}
	return "caching_sha2_password", nil
}
