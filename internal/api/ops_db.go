package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/jobs"
	"monopanel/internal/osprofile"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

const (
	perconaReleaseDeb = agent.PerconaReleaseDebURL
	perconaReleaseRPM = "https://repo.percona.com/yum/percona-release-latest.noarch.rpm"
	settingDB         = "stack.db"
)

var dbSuffixRe = regexp.MustCompile(`^[a-z0-9_]{1,24}$`)

type dbEngineOutput struct {
	Body apitypes.DBEngineStatus
}

type databasesOutput struct {
	Body []*store.Database
}

type databaseInput struct {
	Body apitypes.DatabaseRequest
}

type databaseOutput struct {
	Status int
	Body   apitypes.DatabaseResponse
}

type dbNameInput struct {
	Name string `path:"name" pattern:"^[a-z0-9_][a-z0-9_-]{0,63}$"`
}

type dbPasswordInput struct {
	Name string `path:"name" pattern:"^[a-z0-9_][a-z0-9_-]{0,63}$"`
	Body apitypes.PasswordRequest
}

// mysqlExec runs SQL as root over the unix socket (auth_socket) through the
// agent, in a session whose sql_mode the panel's literals are written for.
func (s *Server) mysqlExec(ctx context.Context, sql string) (string, error) {
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "mysql", Args: []string{"--protocol=socket", "--batch", "--skip-column-names"}, Stdin: sqlSession + sql, TimeoutSeconds: 120})
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return res.Output, fmt.Errorf("mysql: %s", strings.TrimSpace(res.Output))
	}
	return res.Output, nil
}

// mysqlExecWithPassword is mysqlExec for the one moment root still has a
// password: the value travels in the environment, not on the command line.
// The session's sql_mode is not set here: with an expired password the
// server takes nothing before the ALTER USER, and the only value in these
// statements is a password of the panel's making, without a backslash.
func (s *Server) mysqlExecWithPassword(ctx context.Context, password, sql string) (string, error) {
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{
		Name: "mysql", Args: []string{"--protocol=socket", "--batch", "--skip-column-names", "--user=root", "--connect-expired-password"},
		Env: []string{"MYSQL_PWD=" + password}, Stdin: sql, TimeoutSeconds: 120,
	})
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return res.Output, fmt.Errorf("mysql: %s", strings.TrimSpace(res.Output))
	}
	return res.Output, nil
}

// mysqlAdoptTemporaryRoot turns the expired temporary root password of the
// EL packages into auth_socket. An expired password allows nothing but
// ALTER USER on oneself, so a fresh password comes first; the EL builds ship
// the auth_socket plugin without loading it, so the plugin comes second.
// The fresh password lives in memory for these three statements only.
func (s *Server) mysqlAdoptTemporaryRoot(ctx context.Context, temporary string) error {
	fresh, err := auth.NewPassword(24) // every class: validate_password is on
	if err != nil {
		return err
	}
	if _, err := s.mysqlExecWithPassword(ctx, temporary, fmt.Sprintf("ALTER USER 'root'@'localhost' IDENTIFIED BY %s;", sqlString(fresh))); err != nil {
		return err
	}
	if out, err := s.mysqlExecWithPassword(ctx, fresh, "INSTALL PLUGIN auth_socket SONAME 'auth_socket.so';"); err != nil && !strings.Contains(out, "already exists") {
		return err
	}
	_, err = s.mysqlExecWithPassword(ctx, fresh, "ALTER USER 'root'@'localhost' IDENTIFIED WITH auth_socket; FLUSH PRIVILEGES;")
	return err
}

// mysqlTemporaryPassword finds the password the EL package generated at the
// first start ("A temporary password is generated for root@localhost: ...").
func (s *Server) mysqlTemporaryPassword(ctx context.Context, layout osprofile.DBLayout) string {
	if layout.ErrorLog == "" {
		return ""
	}
	res, err := s.agent.ReadFile(ctx, layout.ErrorLog, 256*1024)
	if err != nil {
		return ""
	}
	password := ""
	for _, line := range strings.Split(res.Content, "\n") {
		if _, rest, ok := strings.Cut(line, "temporary password is generated for root@localhost: "); ok {
			password = strings.TrimSpace(rest)
		}
	}
	return password
}

func (s *Server) dbInstance(ctx context.Context) (*store.DBInstance, error) {
	inst, err := s.db.GetDBInstance(ctx)
	if errors.Is(err, store.ErrNotFound) || (err == nil && inst.Status != store.DBReady) {
		return nil, errors.New("database server is not installed (mp stack install percona)")
	}
	return inst, err
}

// legacyAuthFor resolves legacy_auth: the request's value, or — when the
// request leaves it out — whether the owner runs a site on PHP below 7.4.
func (s *Server) legacyAuthFor(ctx context.Context, owner *store.User, legacyAuth *bool) bool {
	if legacyAuth != nil {
		return *legacyAuth
	}
	return s.ownerNeedsLegacyAuth(ctx, owner.ID)
}

// legacyAuthAllowed refuses an ordinary account a database that would switch
// mysql_native_password on: that rewrites the server's configuration and
// restarts MySQL under every site of the host, which is the administrator's
// call. With the plugin already on nothing restarts, and anyone may use it.
// A request that ends in createDatabase for an ordinary account asks this
// first: a job that runs createDatabase later has no caller to ask about.
func (s *Server) legacyAuthAllowed(ctx context.Context, p *principal, inst *store.DBInstance, owner *store.User, legacyAuth *bool) error {
	if p == nil || p.Role == store.RoleAdmin || inst.NativePassword || !s.legacyAuthFor(ctx, owner, legacyAuth) {
		return nil
	}
	msg := "legacy authentication (mysql_native_password, for PHP below 7.4) is not enabled on this server, and enabling it restarts MySQL for every site: ask the administrator to enable legacy authentication"
	if legacyAuth == nil {
		msg += " (the account has sites on PHP below 7.4, and their databases need it)"
	}
	return huma.Error403Forbidden(msg)
}

// dbNameTaken tells whether the panel has recorded name for another account,
// as a database or as a database account. Logins may hold "_", so
// <login>_<name> of one account can spell a database of another (alex +
// x_shop is alex_x + shop), and the CREATE … IF NOT EXISTS and ALTER USER
// that make a database would hand that one over with a new password.
func (s *Server) dbNameTaken(ctx context.Context, owner *store.User, name string) (bool, error) {
	dbs, err := s.db.ListDatabases(ctx, 0)
	if err != nil {
		return false, err
	}
	for _, db := range dbs {
		if db.Name == name && db.UserID != owner.ID {
			return true, nil
		}
		for _, u := range db.Users {
			if u.Name == name && u.Host == "localhost" && u.UserID != owner.ID {
				return true, nil
			}
		}
	}
	return false, nil
}

// madeDatabase is what createDatabase made.
type madeDatabase struct {
	*store.Database
	plugin string // of the accounts that got the password
	// rekeyed: the database was the owner's already, and its accounts have
	// the new password now.
	rekeyed bool
	// account is the one on localhost that has the password and all rights on
	// the database: whoever uses it signs in as that.
	account string
	// kept are those of its accounts that keep the password they had, for
	// they open other databases too.
	kept []string
}

// createDatabase makes (or re-keys) a database and its single account for
// the owner: the MySQL side first, then the panel's records. Shared by the
// databases endpoint and the CMS installer. Re-keying is for the owner's own
// database only. For a CMS installed over itself (anew) the database is emptied
// besides, once its accounts have the password: a refusal costs no data.
//
// A move may bring an account two databases share, and the site of the other
// one would be cut off by a new password it knows nothing of. Such a database
// is not made again; a CMS gets an account of its own in it.
//
// The account comes before the database: MySQL's password policy refuses a
// password at CREATE USER, and a database made first would stay behind,
// unknown to the panel, and be taken over by the next create of that name.
// What the run made of itself is dropped again when a later step fails;
// what was there before never is.
func (s *Server) createDatabase(ctx context.Context, inst *store.DBInstance, owner *store.User, full, password string, legacyAuth *bool, anew bool) (*madeDatabase, error) {
	// Checked first, before a restart for legacy authentication.
	errTaken := huma.Error409Conflict("the name " + full + " belongs to a database of another account: choose another name")
	if other, err := s.dbNameTaken(ctx, owner, full); err != nil {
		return nil, err
	} else if other {
		return nil, errTaken
	}
	existed := false
	var onRecord []*store.DBUser // the accounts of the owner's database, when it is there
	if rec, err := s.db.GetDatabaseByName(ctx, full); err == nil {
		if existed = rec.UserID == owner.ID; existed {
			onRecord = rec.Users
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	have, err := s.mysqlHas(ctx, full)
	if err != nil {
		return nil, huma.Error502BadGateway(err.Error())
	}
	made := &madeDatabase{plugin: "caching_sha2_password", account: full}
	if !existed {
		if err := s.nameInMySQL(ctx, owner, full, have); err != nil {
			return nil, err
		}
		if err := s.takeLeftGrants(ctx, full); err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
	} else {
		shared, err := s.sharedAccounts(ctx, owner.ID, full)
		if err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
		if len(shared) > 0 && !anew {
			a := shared[0]
			why := fmt.Sprintf("its account %s opens %s as well: made again, it would get a new password, and whoever uses %[2]s would be cut off", a.account, strings.Join(a.others, ", "))
			if !have.schema {
				return nil, huma.Error409Conflict(fmt.Sprintf("the panel has a database %s that MySQL has no longer, and %s. Remove it from the panel first (mp db rm %[1]s): that account stays", full, why))
			}
			return nil, huma.Error409Conflict(fmt.Sprintf("the database %s is there already, and %s. Choose another name; to change that password, reset the one of the database %[3]s (mp db passwd %[3]s)", full, why, a.record))
		}
		onRecord = slices.DeleteFunc(slices.Clone(onRecord), func(u *store.DBUser) bool {
			return slices.ContainsFunc(shared, func(a sharedAccount) bool { return a.account == u.Name+"@"+u.Host })
		})
		for _, a := range shared {
			made.kept = append(made.kept, a.account+" ("+strings.Join(a.others, ", ")+")")
		}
	}
	// A database that is there already gets a new password for the accounts
	// it has, as mp db passwd gives them one: a moved database keeps the names
	// of its accounts, and an account <database>@localhost made beside them
	// would open it with nobody having a record of it, while the old password
	// — which the answer says works no longer — went on working.
	named := func(u *store.DBUser) bool { return u.Name == full && u.Host == "localhost" }
	own := slices.ContainsFunc(onRecord, named) || len(onRecord) == 0 && (!anew || !existed)
	if !own && anew {
		// The CMS signs in as one of them that may do everything in the
		// database, or as a new one: under a name nobody has, for the
		// database's own may be that of an account the panel knows nothing of.
		if made.account = s.fullAccount(ctx, full, onRecord); made.account == "" {
			made.account, own = importAccountPrefix+randomHex(4), true
		}
	}
	if s.legacyAuthFor(ctx, owner, legacyAuth) {
		if err := s.ensureNativePassword(ctx, inst); err != nil {
			return nil, err
		}
		made.plugin = "mysql_native_password"
	}
	plugin, account := made.plugin, sqlAccount(made.account, "localhost")
	// undo drops what this run made: the account after the account step,
	// the database as well after the database step.
	undo := func(database bool) {
		sql := ""
		if database && !have.schema {
			sql += fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;\n", full)
		}
		if own && !(have.account && made.account == full) {
			sql += fmt.Sprintf("DROP USER IF EXISTS %s;\n", account)
		}
		if sql == "" {
			return
		}
		if _, err := s.mysqlExec(context.WithoutCancel(ctx), sql); err != nil {
			s.log.Warn("database create: dropping what a failed create made", "database", full, "err", err)
		}
	}
	users, grant, there := "", "", ""
	if own {
		users = fmt.Sprintf("CREATE USER IF NOT EXISTS %[1]s IDENTIFIED WITH %[2]s BY %[3]s;\n"+
			"ALTER USER %[1]s IDENTIFIED WITH %[2]s BY %[3]s;\n", account, plugin, sqlString(password))
		grant = fmt.Sprintf("GRANT ALL PRIVILEGES ON %s.* TO %s;\n", grantDB(full), account)
	}
	if own || anew {
		there = "IF EXISTS " // one dropped by hand does not stop the others
	}
	for _, u := range onRecord {
		if !named(u) {
			users += fmt.Sprintf("ALTER USER %s%s IDENTIFIED WITH %s BY %s;\n", there, sqlAccount(u.Name, u.Host), plugin, sqlString(password))
		}
	}
	if _, err := s.mysqlExec(ctx, users); err != nil {
		undo(false)
		return nil, s.mysqlPasswordErr(ctx, err)
	}
	for _, u := range onRecord {
		// The next mp db passwd sets the password with the plugin on record.
		if u.AuthPlugin != plugin {
			if err := s.db.SetDBUserPlugin(ctx, u.ID, plugin); err != nil {
				return nil, err
			}
		}
	}
	database := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;\n%sFLUSH PRIVILEGES;\n", full, grant)
	if anew {
		database = fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;\n", full) + database
	}
	if _, err := s.mysqlExec(ctx, database); err != nil {
		undo(true)
		return nil, huma.Error502BadGateway(err.Error())
	}
	db := &store.Database{UserID: owner.ID, Name: full}
	if err := s.db.CreateDatabase(ctx, db); err != nil && !errors.Is(err, store.ErrExists) {
		return nil, err
	} else if errors.Is(err, store.ErrExists) {
		if db, err = s.db.GetDatabaseByName(ctx, full); err != nil {
			return nil, err
		}
		if db.UserID != owner.ID { // recorded by another account meanwhile
			return nil, errTaken
		}
		existed = true
	}
	if own && !slices.ContainsFunc(db.Users, func(u *store.DBUser) bool { return u.Name == made.account && u.Host == "localhost" }) {
		s.db.CreateDBUser(ctx, &store.DBUser{UserID: owner.ID, DatabaseID: &db.ID, Name: made.account, Host: "localhost", AuthPlugin: plugin}) //nolint:errcheck // best effort while rolling back a failed create
		db.Users, _ = s.db.ListDBUsers(ctx, db.ID)
	}
	db.Login = owner.Login
	made.Database, made.rekeyed = db, existed
	return made, nil
}

// sharedAccount is an account, by name@host, that opens other databases beside
// the one in question. record is the database the panel has it on record with,
// and next another one of the owner's that it opens.
type sharedAccount struct {
	account, record string
	others          []string
	next            *store.Database
}

// sharedAccounts are the owner's accounts that open a database of theirs and
// others as well. Each account is on record with one database, the first of a
// move that brought it: which it opens, MySQL knows.
func (s *Server) sharedAccounts(ctx context.Context, owner int64, name string) ([]sharedAccount, error) {
	dbs, err := s.db.ListDatabases(ctx, owner)
	if err != nil {
		return nil, err
	}
	// Those with rights on it, and those on record with it. A list of every
	// grant there is may be longer than the answers the agent keeps.
	who := fmt.Sprintf("(g.User, g.Host) IN (SELECT User, Host FROM mysql.db WHERE %s)", grantedOn("Db", name))
	for _, db := range dbs {
		if db.Name != name {
			continue
		}
		for _, u := range db.Users {
			who += fmt.Sprintf(" OR (g.User = %s AND g.Host = %s)", sqlString(u.Name), sqlString(u.Host))
		}
	}
	out, err := s.mysqlExec(ctx, fmt.Sprintf("SELECT g.User, g.Host, s.SCHEMA_NAME FROM mysql.db g JOIN information_schema.SCHEMATA s ON %s WHERE %s;\n", grantedOn("g.Db", ""), who))
	if err != nil {
		return nil, err
	}
	opens := map[string][]string{}
	for _, g := range mysqlRows(out, 3) {
		opens[g[0]+"@"+g[1]] = append(opens[g[0]+"@"+g[1]], g[2])
	}
	var shared []sharedAccount
	for _, db := range dbs {
		for _, u := range db.Users {
			a := sharedAccount{account: u.Name + "@" + u.Host, record: db.Name}
			for _, o := range opens[a.account] {
				if o != name {
					a.others = append(a.others, o)
				}
			}
			// The rows are of those with rights on this one, or on record
			// with it: whoever is not among them has nothing to do with it.
			if len(a.others) == 0 {
				continue
			}
			a.others = sortedUnique(a.others)
			if i := slices.IndexFunc(dbs, func(d *store.Database) bool { return slices.Contains(a.others, d.Name) }); i >= 0 {
				a.next = dbs[i]
			}
			shared = append(shared, a)
		}
	}
	return shared, nil
}

// grantedOn is the condition that a grant, in mysql.db's column, is on a
// database: a GRANT is kept as it was written, a literal _ as \_ or as itself
// (grantDB). Without a name it is on the one of information_schema's s.
func grantedOn(column, name string) string {
	database := "s.SCHEMA_NAME"
	if name != "" {
		database = sqlString(name)
	}
	return fmt.Sprintf("REPLACE(%s, %s, '') = %s", column, sqlString(`\`), database)
}

// mysqlRows are the rows of an answer with so many columns.
func mysqlRows(out string, columns int) (rows [][]string) {
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Split(strings.TrimRight(line, "\r"), "\t"); len(f) == columns {
			for i := range f {
				f[i] = mysqlBatchValue(f[i])
			}
			rows = append(rows, f)
		}
	}
	return rows
}

// takeLeftGrants takes what the accounts on record still hold on a database
// that is not there: DROP DATABASE leaves the grants on it, and an account that
// opens another database too stays. A name a move brought has no owner in it —
// wordpress, sitemanager —, so the next database of that name may be somebody
// else's, and they would have a way into it.
func (s *Server) takeLeftGrants(ctx context.Context, name string) error {
	out, err := s.mysqlExec(ctx, fmt.Sprintf("SELECT g.User, g.Host, g.Db FROM mysql.db g WHERE %s AND NOT EXISTS (SELECT 1 FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s);\n", grantedOn("g.Db", name), sqlString(name)))
	if err != nil {
		return err
	}
	grants := mysqlRows(out, 3)
	if len(grants) == 0 {
		return nil
	}
	dbs, err := s.db.ListDatabases(ctx, 0)
	if err != nil {
		return err
	}
	recorded, sql := recordedAccounts(dbs), ""
	for _, g := range grants {
		if recorded[g[0]+"@"+g[1]] {
			sql += fmt.Sprintf("REVOKE ALL PRIVILEGES ON %s.* FROM %s;\n", sqlName(g[2]), sqlAccount(g[0], g[1]))
		}
	}
	if sql == "" {
		return nil
	}
	_, err = s.mysqlExec(ctx, sql)
	return err
}

// fullAccount is the first of the accounts on localhost that may do everything
// in a database, as MySQL says; "" when none is.
func (s *Server) fullAccount(ctx context.Context, name string, users []*store.DBUser) string {
	for _, u := range users {
		if u.Host != "localhost" || !mysqlAccountRe.MatchString(u.Name) {
			continue
		}
		lines, err := s.showGrants(ctx, u.Name, u.Host)
		if err != nil {
			continue
		}
		if grants, err := parseGrants(lines); err == nil {
			if privs, _ := rightsOn(grants, name); privs == allDBPrivs {
				return u.Name
			}
		}
	}
	return ""
}

// mysqlPresence is what MySQL already has of a name before databases-create
// makes it: the database, and the account of that name on localhost.
type mysqlPresence struct{ schema, account bool }

// mysqlHas asks MySQL for the database and the localhost account of a name.
// Each one found answers with a line of its own, so an empty answer is
// "neither".
func (s *Server) mysqlHas(ctx context.Context, name string) (mysqlPresence, error) {
	q := sqlString(name)
	out, err := s.mysqlExec(ctx, fmt.Sprintf("SELECT 'schema' FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s;\n"+
		"SELECT 'account' FROM mysql.user WHERE User = %s AND Host = 'localhost';\n", q, q))
	if err != nil {
		return mysqlPresence{}, err
	}
	var have mysqlPresence
	for _, l := range strings.Split(out, "\n") {
		switch strings.TrimSpace(l) {
		case "schema":
			have.schema = true
		case "account":
			have.account = true
		}
	}
	return have, nil
}

// nameInMySQL refuses a new database whose name MySQL already has: without a
// record in the panel (unrecordedInMySQL), or for an account of the owner's
// that is on record with another database.
func (s *Server) nameInMySQL(ctx context.Context, owner *store.User, name string, have mysqlPresence) error {
	if have.account && !have.schema {
		dbs, err := s.db.ListDatabases(ctx, owner.ID)
		if err != nil {
			return err
		}
		for _, db := range dbs {
			if slices.ContainsFunc(db.Users, func(u *store.DBUser) bool { return u.Name == name && u.Host == "localhost" }) {
				return huma.Error409Conflict(fmt.Sprintf("the account of that name, %s@localhost, is the one of the database %s: choose another name", name, db.Name))
			}
		}
	}
	return unrecordedInMySQL(name, have)
}

// unrecordedInMySQL refuses a new database whose name MySQL already has
// without a record in the panel — made by hand, or left over by a failed
// create of an older version. CREATE … IF NOT EXISTS would hand it, data
// and all, to whoever asks for the name next, and ALTER USER would take the
// account over with a new password.
func unrecordedInMySQL(name string, have mysqlPresence) error {
	switch {
	case have.schema && have.account:
		return huma.Error409Conflict(fmt.Sprintf("MySQL already has a database and an account %s that the panel has no record of (made outside the panel, or left over): the panel does not take them over; if nobody needs them, an administrator drops them (DROP DATABASE `%s`; DROP USER %s), or choose another name", name, name, sqlAccount(name, "localhost")))
	case have.schema:
		return huma.Error409Conflict(fmt.Sprintf("MySQL already has a database %s that the panel has no record of (made outside the panel, or left over by a failed create): the panel does not take it over; if nobody needs it, an administrator drops it (DROP DATABASE `%s`), or choose another name", name, name))
	case have.account:
		return huma.Error409Conflict(fmt.Sprintf("MySQL already has an account %s@localhost that the panel has no record of: the panel does not take it over with a new password; if nobody needs it, an administrator drops it (DROP USER %s), or choose another name", name, sqlAccount(name, "localhost")))
	}
	return nil
}

// mysqlPasswordErr is the answer to a CREATE or ALTER USER that failed: a
// password MySQL's policy refuses (validate_password, error 1819) is the
// caller's to fix, with what the policy asks for; the rest is the server's.
func (s *Server) mysqlPasswordErr(ctx context.Context, err error) error {
	if !passwordPolicyRefused(err) {
		return huma.Error502BadGateway(err.Error())
	}
	msg := "password: MySQL's password policy (validate_password) refuses it"
	if rule := s.passwordPolicy(ctx); rule != "" {
		msg += ": it asks for " + rule
	}
	return huma.Error422UnprocessableEntity(msg + "; leave the password out and the panel generates one that passes")
}

// passwordPolicy says what validate_password asks of a password, or "" when
// the server does not say.
func (s *Server) passwordPolicy(ctx context.Context) string {
	out, err := s.mysqlExec(context.WithoutCancel(ctx), "SHOW VARIABLES LIKE 'validate\\_password%';")
	if err != nil {
		return ""
	}
	v := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, val, ok := strings.Cut(strings.TrimSpace(l), "\t"); ok {
			// validate_password.length (the component) or
			// validate_password_length (the old plugin).
			v[strings.NewReplacer("validate_password.", "", "validate_password_", "").Replace(k)] = val
		}
	}
	if v["length"] == "" {
		return ""
	}
	rule := "at least " + v["length"] + " characters"
	if p := strings.ToUpper(v["policy"]); p == "MEDIUM" || p == "STRONG" || p == "1" || p == "2" {
		// "a digit" for one, "2 digits" for more.
		count := func(n, one, many string) string {
			if n == "1" {
				return one
			}
			return n + " " + many
		}
		var parts []string
		if n := v["mixed_case_count"]; n != "" && n != "0" {
			parts = append(parts, count(n, "an upper- and a lower-case letter", "upper- and "+n+" lower-case letters"))
		}
		if n := v["number_count"]; n != "" && n != "0" {
			parts = append(parts, count(n, "a digit", "digits"))
		}
		if n := v["special_char_count"]; n != "" && n != "0" {
			parts = append(parts, count(n, "a special character", "special characters"))
		}
		switch len(parts) {
		case 0:
		case 1:
			rule += " with " + parts[0]
		default:
			rule += " with " + strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
		}
	}
	return rule
}

func (s *Server) registerDB() {
	huma.Register(s.api, huma.Operation{
		OperationID: "db-engine", Method: http.MethodGet, Path: "/db/engine", Summary: "Database server status", Tags: []string{"db"}, Security: secured,
	}, func(ctx context.Context, _ *struct{}) (*dbEngineOutput, error) {
		out := &dbEngineOutput{}
		inst, err := s.db.GetDBInstance(ctx)
		if err == nil {
			out.Body.Installed = inst.Status == store.DBReady
			out.Body.Instance = inst
			actx, cancel := context.WithTimeout(ctx, 5*time.Second)
			if st, err := s.agent.Service(actx, inst.Service, "status"); err == nil {
				out.Body.Service = &st.Status
			}
			cancel()
		}
		// An account's own, as GET /databases lists them; 0 is every one.
		owner := int64(0)
		if p := principalFrom(ctx); p.Role != store.RoleAdmin {
			owner = p.UserID
		}
		if list, err := s.db.ListDatabases(ctx, owner); err == nil {
			out.Body.Databases = len(list)
		}
		return out, nil
	})

	// The generated zz-monopanel.cnf changes with the panel's defaults and
	// with the host (RAM, legacy PHP and accounts on mysql_native_password);
	// this re-renders it and restarts the server, so an existing installation
	// picks the current defaults up.
	huma.Register(s.api, huma.Operation{
		OperationID: "db-engine-tune", Method: http.MethodPost, Path: "/db/engine/tune", Summary: "Re-render the panel's MySQL configuration for this host and restart the server", Tags: []string{"db"},
		Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, _ *struct{}) (*dbEngineOutput, error) {
		p := principalFrom(ctx)
		inst, err := s.dbInstance(ctx)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		inst.NativePassword = s.nativePasswordNeeded(ctx, inst.NativePassword)
		if err := s.writeDBConfig(ctx, inst, true); err != nil {
			return nil, err
		}
		// The record follows the file: the startup refresh re-renders from it,
		// and databases-create decides from it whether a restart is due.
		if err := s.db.UpsertDBInstance(ctx, inst); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "db.engine.tune", Target: inst.Engine, IP: requestInfo(ctx).IP, Details: map[string]any{"native_password": inst.NativePassword}})
		out := &dbEngineOutput{}
		out.Body.Installed, out.Body.Instance = true, inst
		if st, err := s.agent.Service(ctx, inst.Service, "status"); err == nil {
			out.Body.Service = &st.Status
		}
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "databases-list", Method: http.MethodGet, Path: "/databases", Summary: "List databases (admins: all, users: own)", Tags: []string{"db"}, Security: secured,
	}, func(ctx context.Context, _ *struct{}) (*databasesOutput, error) {
		p := principalFrom(ctx)
		var uid int64
		if p.Role != store.RoleAdmin {
			uid = p.UserID
		}
		list, err := s.db.ListDatabases(ctx, uid)
		if err != nil {
			return nil, err
		}
		if list == nil {
			list = []*store.Database{}
		}
		s.refreshDBSizes(ctx, list, p.Role == store.RoleAdmin)
		return &databasesOutput{Body: list}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "databases-create", Method: http.MethodPost, Path: "/databases", Summary: "Create a database and its account (an existing database of the owner gets the new password: 200 with rekeyed)", Tags: []string{"db"}, Security: secured, DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *databaseInput) (*databaseOutput, error) {
		p := principalFrom(ctx)
		if namesOtherAccount(p, in.Body.User) {
			return nil, errForOtherAccount()
		}
		inst, err := s.dbInstance(ctx)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		// Refused whoever asks and for whom: the panel has no remote access
		// to give yet (the web UI's hint says the same).
		if in.Body.Remote {
			return nil, huma.Error422UnprocessableEntity("remote access is not supported yet: MySQL listens on localhost only and the panel's database accounts are local (@localhost)")
		}
		var owner *store.User
		switch {
		case p.Role == store.RoleAdmin && in.Body.User != "":
			owner, err = s.db.GetUserByLogin(ctx, in.Body.User)
		case p.UserID != 0:
			owner, err = s.db.GetUserByID(ctx, p.UserID)
		default:
			return nil, huma.Error422UnprocessableEntity("user is required")
		}
		if err != nil || owner.Role != store.RoleUser {
			return nil, huma.Error422UnprocessableEntity("owner must be a panel user")
		}
		if !dbSuffixRe.MatchString(in.Body.Name) {
			return nil, huma.Error422UnprocessableEntity("invalid database name")
		}
		full := owner.Login + "_" + in.Body.Name
		if len(full) > 32 {
			return nil, huma.Error422UnprocessableEntity("login_name must be at most 32 characters (MySQL account limit)")
		}
		// The site first: a database made for a site it cannot go with
		// would be left behind by the refusal.
		var site *store.Site
		if in.Body.Site != "" {
			if site, err = s.siteForDatabase(ctx, owner, in.Body.Site); err != nil {
				return nil, err
			}
		}
		if err := s.legacyAuthAllowed(ctx, p, inst, owner, in.Body.LegacyAuth); err != nil {
			if in.Body.LegacyAuth == nil {
				// Left out, legacy_auth follows the owner's sites; a regular
				// account is still the caller's to ask for.
				return nil, huma.Error403Forbidden(err.Error() + "; legacy_auth=false makes a regular account")
			}
			return nil, err
		}
		password := in.Body.Password
		generated := false
		if password == "" {
			password, _ = auth.NewPassword(20)
			generated = true
		}
		made, err := s.createDatabase(ctx, inst, owner, full, password, in.Body.LegacyAuth, false)
		if err != nil {
			return nil, err
		}
		db, rekeyed := made.Database, made.rekeyed
		details := map[string]any{"auth": made.plugin}
		if site != nil {
			// The database is made, and its password is in this answer
			// alone: a site removed since the check above leaves the
			// database unlinked (the answer shows no site) rather than
			// failing the request.
			if err := s.linkDatabase(ctx, db, site); err != nil {
				s.log.Warn("database create: not linked with its site", "database", full, "site", site.Domain, "err", err)
			} else {
				details["site"] = site.Domain
			}
		}
		status := http.StatusCreated
		if rekeyed {
			// Not a new database: the old password of a live site's
			// configuration no longer works, and every client says so.
			details["rekeyed"] = true
			status = http.StatusOK
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "db.create", Target: full, IP: requestInfo(ctx).IP, Details: details})
		out := &databaseOutput{Status: status, Body: apitypes.DatabaseResponse{Database: db, DSN: fmt.Sprintf("mysql:host=localhost;unix_socket=%s;dbname=%s", inst.Socket, full), Rekeyed: rekeyed}}
		if generated {
			out.Body.Password = password
		}
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "databases-delete", Method: http.MethodDelete, Path: "/databases/{name}", Summary: "Drop a database and its accounts", Tags: []string{"db"}, Security: secured, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, in *dbNameInput) (*struct{}, error) {
		p := principalFrom(ctx)
		db, err := s.loadDatabaseFor(ctx, in.Name)
		if err != nil {
			return nil, err
		}
		if err := s.dropDatabase(ctx, db, func(format string, args ...any) { s.log.Info(fmt.Sprintf(format, args...)) }); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "db.delete", Target: db.Name, IP: requestInfo(ctx).IP})
		return nil, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "databases-password", Method: http.MethodPost, Path: "/databases/{name}/password", Summary: "Reset the account password", Tags: []string{"db"}, Security: secured,
	}, func(ctx context.Context, in *dbPasswordInput) (*databaseOutput, error) {
		p := principalFrom(ctx)
		db, err := s.loadDatabaseFor(ctx, in.Name)
		if err != nil {
			return nil, err
		}
		password := in.Body.Password
		generated := false
		if password == "" {
			password, _ = auth.NewPassword(20)
			generated = true
		}
		sql := ""
		for _, u := range db.Users {
			sql += fmt.Sprintf("ALTER USER %s IDENTIFIED WITH %s BY %s;\n", sqlAccount(u.Name, u.Host), u.AuthPlugin, sqlString(password))
		}
		if sql == "" {
			msg := "database " + db.Name + " has no account the panel has a record of: "
			// mp doctor and mp db adopt are the administrators'.
			if p != nil && p.Role == store.RoleAdmin {
				msg += "mp doctor names MySQL accounts that hold privileges on it, and mp db adopt " + db.Name + " <name@host> records one"
			} else {
				msg += "ask the administrator to record its MySQL account with it (mp doctor names it, mp db adopt records it)"
			}
			return nil, huma.Error422UnprocessableEntity(msg)
		}
		if _, err := s.mysqlExec(ctx, sql+"FLUSH PRIVILEGES;\n"); err != nil {
			return nil, s.mysqlPasswordErr(ctx, err)
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "db.password", Target: db.Name, IP: requestInfo(ctx).IP})
		out := &databaseOutput{Status: http.StatusOK, Body: apitypes.DatabaseResponse{Database: db}}
		if generated {
			out.Body.Password = password
		}
		return out, nil
	})
}

// dropDatabase drops a database with its accounts, in MySQL and in the
// panel's records, and what names it: the temporary accounts of phpMyAdmin
// and the schedules of backups of it alone.
func (s *Server) dropDatabase(ctx context.Context, db *store.Database, logf func(format string, args ...any)) error {
	if _, err := s.dropFromMySQL(ctx, db, logf); err != nil {
		return huma.Error502BadGateway(err.Error())
	}
	if err := s.db.DeleteDatabase(ctx, db.ID); err != nil {
		return err
	}
	s.pmaDropDatabases(ctx, db.Name)
	s.retireBackupScopes(context.WithoutCancel(ctx), "the database was deleted", logf, "db:"+db.Name)
	return nil
}

// dropFromMySQL drops a database and its accounts from MySQL. One that opens
// another database of the owner's as well stays, on record with that: the site
// of the other one signs in as it. dropped are the ones that are gone.
func (s *Server) dropFromMySQL(ctx context.Context, db *store.Database, logf func(format string, args ...any)) (dropped []string, err error) {
	shared, err := s.sharedAccounts(ctx, db.UserID, db.Name)
	if err != nil {
		return nil, err
	}
	sql := fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;\n", db.Name)
	for _, u := range db.Users {
		i := slices.IndexFunc(shared, func(a sharedAccount) bool { return a.account == u.Name+"@"+u.Host && a.next != nil })
		if i < 0 {
			sql += fmt.Sprintf("DROP USER IF EXISTS %s;\n", sqlAccount(u.Name, u.Host))
			dropped = append(dropped, u.Name+"@"+u.Host)
			continue
		}
		if err := s.db.SetDBUserDatabase(ctx, u.ID, shared[i].next.ID); err != nil {
			return nil, err
		}
		logf("account %s stays: database %s is opened with it too", shared[i].account, shared[i].next.Name)
	}
	if _, err := s.mysqlExec(ctx, sql+"FLUSH PRIVILEGES;\n"); err != nil {
		return nil, err
	}
	if err := s.takeLeftGrants(ctx, db.Name); err != nil {
		// The next database of that name takes them first.
		logf("warning: what other accounts held on %s stays in MySQL: %v", db.Name, err)
	}
	return dropped, nil
}

func (s *Server) loadDatabaseFor(ctx context.Context, name string) (*store.Database, error) {
	db, err := s.db.GetDatabaseByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("database not found")
	}
	if err != nil {
		return nil, err
	}
	p := principalFrom(ctx)
	if p.Role != store.RoleAdmin && p.UserID != db.UserID {
		return nil, huma.Error404NotFound("database not found")
	}
	return db, nil
}

func (s *Server) ownerNeedsLegacyAuth(ctx context.Context, userID int64) bool {
	sites, err := s.db.ListSites(ctx, userID)
	if err != nil {
		return false
	}
	for _, site := range sites {
		if versionLess(site.PHPVersion, "7.4") {
			return true
		}
	}
	return false
}

func versionLess(a, b string) bool {
	var am, an, bm, bn int
	fmt.Sscanf(a, "%d.%d", &am, &an)
	fmt.Sscanf(b, "%d.%d", &bm, &bn)
	return am < bm || (am == bm && an < bn)
}

func (s *Server) anyLegacyPHP(ctx context.Context) bool {
	versions, _ := s.db.ListPHPVersions(ctx)
	for _, v := range versions {
		if v.Status == store.PHPInstalled && versionLess(v.Version, "7.4") {
			return true
		}
	}
	return false
}

// nativePasswordUsers counts the accounts that sign in with
// mysql_native_password. The column keeps the plugin's name while the plugin
// is off, so the count is right before a switch either way; the locked system
// accounts (mysql.sys and its kind) never sign in and do not count.
const nativePasswordUsers = "SELECT COUNT(*) FROM mysql.user WHERE plugin = 'mysql_native_password' AND account_locked = 'N';"

// nativePasswordNeeded says whether zz-monopanel.cnf must load
// mysql_native_password: legacy PHP on the host needs it, and so does every
// account that signs in with it — made with legacy_auth, brought by a
// migration or created by hand on a server without legacy PHP. Turning the
// plugin off under such an account locks it out of MySQL 8.4, so when the
// panel cannot tell (no answer from the server), the plugin stays as it was.
func (s *Server) nativePasswordNeeded(ctx context.Context, was bool) bool {
	if s.anyLegacyPHP(ctx) {
		return true
	}
	dbs, err := s.db.ListDatabases(ctx, 0)
	if err != nil {
		return was
	}
	for _, db := range dbs {
		for _, u := range db.Users {
			if u.AuthPlugin == "mysql_native_password" {
				return true
			}
		}
	}
	out, err := s.mysqlExec(ctx, nativePasswordUsers)
	if err != nil {
		return was
	}
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return was
	}
	return n > 0
}

// ensureNativePassword enables mysql_native_password (restarting the server)
// when legacy PHP needs it.
func (s *Server) ensureNativePassword(ctx context.Context, inst *store.DBInstance) error {
	if inst.NativePassword {
		return nil
	}
	inst.NativePassword = true
	if err := s.writeDBConfig(ctx, inst, true); err != nil {
		return err
	}
	return s.db.UpsertDBInstance(ctx, inst)
}

// refreshDBConfig re-renders zz-monopanel.cnf at startup, so that what an
// upgrade changes in the panel's MySQL settings (the legacy-auth lines, the
// address of the X Protocol) reaches the file. It never restarts the server:
// an update must not take the databases from every site, even for seconds.
// MySQL reads the file at its next restart — a reboot, a package update,
// mp db engine tune — and until then mp doctor says that one is due. The
// limit of connections per account is the exception: the running server gets
// it as well (limitUserConnections).
func (s *Server) refreshDBConfig(ctx context.Context) {
	inst, err := s.db.GetDBInstance(ctx)
	if err != nil || inst.Status != store.DBReady {
		return
	}
	before := s.dbConfFile(inst)
	_, due, _ := s.dbConfigPending(ctx, inst)
	s.keepConnections(ctx, before, !due.IsZero())
	after, err := s.applyDBConfig(ctx, inst, false)
	if err != nil {
		s.log.Warn("database config", "err", err)
		return
	}
	s.limitUserConnections(ctx, inst, before, after, !due.IsZero())
}

// dbHost is what the panel's defaults depend on: the host's memory and the
// slow log path of the engine.
func (s *Server) dbHost(ctx context.Context, inst *store.DBInstance) (ramMB int, slowLog string, err error) {
	info, err := s.agent.SystemInfo(ctx)
	if err != nil {
		return 0, "", err
	}
	return int(info.MemTotalBytes / 1024 / 1024), osprofile.DB(s.profile, inst.Engine).SlowLog, nil
}

// writeDBConfig renders zz-monopanel.cnf for the host size with the
// administrator's settings folded in, has mysqld validate it and restarts
// the server.
func (s *Server) writeDBConfig(ctx context.Context, inst *store.DBInstance, restart bool) error {
	_, err := s.applyDBConfig(ctx, inst, restart)
	return err
}

// applyDBConfig is writeDBConfig with the content of the file it wrote.
func (s *Server) applyDBConfig(ctx context.Context, inst *store.DBInstance, restart bool) (conf string, err error) {
	layout := osprofile.DB(s.profile, inst.Engine)
	ramMB, slowLog, err := s.dbHost(ctx, inst)
	if err != nil {
		return "", err
	}
	settings, _ := dbSettings(dbDefaults(ramMB, slowLog), s.dbOverrides(ctx))
	conf, err = s.render.Render("mysql/monopanel.cnf.tmpl", render.MySQLConf{RAMMB: ramMB, Settings: settings, NativePassword: inst.NativePassword})
	if err != nil {
		return "", err
	}
	if s.profile.Family() == osprofile.FamilyRHEL {
		// Debian's package ships /var/log/mysql; on EL the panel makes it, and
		// the agent gives it the SELinux label mysqld expects.
		if _, err := s.agent.EnsureDirs(ctx, &agent.EnsureDirsRequest{Dirs: []agent.DirSpec{{Path: path.Dir(layout.SlowLog), Mode: 0o750, Owner: "mysql", Group: "mysql"}}}); err != nil {
			return "", err
		}
	}
	req := &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: layout.ConfFile, Content: conf, Mode: 0o644}}, Origin: "db:config",
		// An unknown variable or an impossible value is refused here, before
		// the running server is stopped; the agent puts the old file back.
		Validate: [][]string{{mysqldBinary, "--validate-config", "--user=mysql"}}}
	if layout.IncludeFile != "" {
		req.Files = append(req.Files, agent.FileSpec{Path: layout.IncludeFile, Content: "# Generated by MonoPanel: the server reads this file by default and pulls the panel's settings in.\n!includedir " + path.Dir(layout.ConfFile) + "/\n", Mode: 0o644})
	}
	if restart {
		req.Restart = []string{layout.Service}
		// The agent restarts only for a file it changed; one the start-up
		// refresh already wrote while MySQL kept running is no change, and
		// the restart asked for now is the one that refresh left due.
		_, changed, _ := s.dbConfigPending(ctx, inst)
		req.Force = !changed.IsZero()
	}
	_, err = s.agent.ApplyConfigSet(ctx, req)
	return conf, err
}

// installDB installs Percona Server or MySQL Community 8.4 and configures
// root access via auth_socket.
//
// On a server that is already ready the same run is a reinstall (repair or
// update), and the server stays in service meanwhile: its record keeps the
// ready status and version until the job succeeds, so databases, CMS
// installs, webmail, migrations and backups go on using it. The job itself
// is the record of the reinstall.
func (s *Server) installDB(ctx context.Context, jc *jobs.Context, engine string) error {
	rel := s.profile.Release()
	layout := osprofile.DB(s.profile, engine)
	inst := &store.DBInstance{Engine: engine, Status: store.DBInstalling, Service: layout.Service, Socket: layout.Socket}
	var prev *store.DBInstance // the ready server a reinstall repairs
	if existing, err := s.db.GetDBInstance(ctx); err == nil {
		if existing.Status == store.DBReady && existing.Engine != engine {
			return fmt.Errorf("%s is already installed; only one database engine per server", existing.Engine)
		}
		inst.ID = existing.ID
		if existing.Status == store.DBReady {
			prev = existing
			inst.Version, inst.NativePassword = existing.Version, existing.NativePassword
		}
	}
	if prev == nil {
		if err := s.db.UpsertDBInstance(ctx, inst); err != nil {
			return err
		}
	} else {
		jc.Logf("%s %s stays in service while it is reinstalled", engine, prev.Version)
	}
	// fileNative is what zz-monopanel.cnf on disk says about
	// mysql_native_password: the record of a failed reinstall follows the
	// file, because databases-create trusts the record to know whether
	// enabling the plugin still needs a restart.
	fileNative := inst.NativePassword
	fail := func(err error) error {
		if prev != nil {
			return s.reinstallDBFailed(ctx, jc, prev, fileNative, err)
		}
		inst.Status, inst.LastError = store.DBError, err.Error()
		_ = s.db.UpsertDBInstance(context.WithoutCancel(ctx), inst)
		return err
	}
	jc.Progress(5, "repository")
	switch s.profile.Family() {
	case osprofile.FamilyDebian:
		if engine == store.EnginePercona {
			// apt takes no URL: the agent downloads the package itself and
			// installs nothing but that file (a .deb staged by this process
			// would be installed as root on its word alone).
			release, err := s.agent.Pkg(ctx, "install", perconaReleaseDeb)
			if err != nil {
				return fail(err)
			}
			logFrom(jc, release)
			res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "percona-release", Args: []string{"setup", "ps-84-lts"}, TimeoutSeconds: 600})
			if err != nil {
				return fail(err)
			}
			if res.ExitCode != 0 {
				return fail(fmt.Errorf("percona-release setup: %s", strings.TrimSpace(res.Output)))
			}
			jc.Logf("repository: repo.percona.com ps-84-lts (%s)", rel.Codename)
		} else {
			key, k, err := fetchMySQLKey(ctx)
			if err != nil {
				return fail(err)
			}
			distro := strings.ToLower(rel.ID)
			files := []agent.FileSpec{
				{Path: mysqlKeyring, Content: string(key), Mode: 0o644},
				{Path: mysqlAptSource, Content: fmt.Sprintf("deb [signed-by=%s] https://repo.mysql.com/apt/%s/ %s mysql-8.4-lts mysql-tools\n", mysqlKeyring, distro, rel.Codename), Mode: 0o644},
			}
			if _, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: files, Origin: "db:repo"}); err != nil {
				return fail(err)
			}
			jc.Logf("repository: repo.mysql.com mysql-8.4-lts (%s), key %s until %s", rel.Codename, k.KeyID(), keyUntil(k))
		}
		if res, err := s.agent.Pkg(ctx, "update-index"); err != nil {
			return fail(err)
		} else {
			logTail(jc, res.Output, 2)
		}
	case osprofile.FamilyRHEL:
		if engine == store.EnginePercona {
			release, err := s.agent.Pkg(ctx, "install", perconaReleaseRPM)
			if err != nil {
				return fail(err)
			}
			logFrom(jc, release)
			if res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "percona-release", Args: []string{"setup", "ps-84-lts"}}); err != nil || res.ExitCode != 0 {
				return fail(fmt.Errorf("percona-release setup failed"))
			}
		} else {
			// dnf imports the key from gpgkey itself; it is checked here
			// first, so that a file there that is not Oracle's key, or an
			// expired one, fails with that said rather than in dnf's GPG
			// check of every package.
			_, fresh, err := fetchMySQLKey(ctx)
			if err != nil {
				return fail(err)
			}
			repo := fmt.Sprintf("[mysql-8.4-lts-community]\nname=MySQL 8.4 LTS Community Server\nbaseurl=https://repo.mysql.com/yum/mysql-8.4-community/el/%s/$basearch/\nenabled=1\ngpgcheck=1\ngpgkey=%s\n", rel.MajorVersion(), mysqlKeyURL)
			if _, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: mysqlYumRepo, Content: repo, Mode: 0o644}}, Origin: "db:repo"}); err != nil {
				return fail(err)
			}
			// An expired copy of the key that rpm kept — from an install
			// that failed on it under 0.9.15, or a MySQL installed and
			// removed before — would fail dnf as the old key did. The
			// install's dnf imports the renewed one.
			if err := s.renewMySQLRPMKey(ctx, &fresh, true); err != nil {
				return fail(fmt.Errorf("MySQL repository key: %w", err))
			}
			jc.Logf("repository: repo.mysql.com mysql-8.4-community el%s, key %s until %s", rel.MajorVersion(), fresh.KeyID(), keyUntil(fresh))
		}
	default:
		return fail(errors.New("no database packages for this OS"))
	}

	jc.Progress(25, "installing "+engine+" server")
	res, err := s.agent.Pkg(ctx, "install", layout.Packages...)
	if err != nil {
		return fail(err)
	}
	logFrom(jc, res)
	logTail(jc, res.Output, 3)
	for pkg, v := range res.Installed {
		jc.Logf("%s %s", pkg, v)
	}

	jc.Progress(60, "root access via auth_socket")
	if _, err := s.agent.Service(ctx, layout.Service, "start"); err != nil {
		return fail(err)
	}
	if _, err := s.agent.Service(ctx, layout.Service, "enable"); err != nil {
		return fail(err)
	}
	var probe string
	for i := 0; i < 15; i++ {
		probe, err = s.mysqlExec(ctx, "SELECT VERSION();")
		// "Access denied" means the server is up and root has a password:
		// no point in waiting for the socket any longer.
		if err == nil || strings.Contains(probe, "Access denied") {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		// The EL packages initialise the server with a temporary root
		// password (in the error log) instead of auth_socket.
		if pw := s.mysqlTemporaryPassword(ctx, layout); pw != "" {
			jc.Logf("the package set a temporary root password; switching root@localhost to auth_socket")
			if err = s.mysqlAdoptTemporaryRoot(ctx, pw); err == nil {
				probe, err = s.mysqlExec(ctx, "SELECT VERSION();")
			}
		}
	}
	if err != nil {
		return fail(fmt.Errorf("cannot connect as root over the socket (%s); the package set a root password? %v", layout.Socket, err))
	}
	inst.Version = strings.TrimSpace(probe)
	if _, err := s.mysqlExec(ctx, "ALTER USER 'root'@'localhost' IDENTIFIED WITH auth_socket; FLUSH PRIVILEGES;"); err != nil {
		return fail(err)
	}
	jc.Logf("%s %s, root@localhost uses auth_socket", engine, inst.Version)

	jc.Progress(80, "configuration")
	inst.NativePassword = s.nativePasswordNeeded(ctx, inst.NativePassword)
	if inst.NativePassword {
		jc.Logf("mysql_native_password stays on: legacy PHP or accounts that sign in with it")
	}
	if err := s.writeDBConfig(ctx, inst, true); err != nil {
		// A file mysqld refused never replaced the old one (the agent puts it
		// back); any other failure is the restart after the file was written.
		var ae *agent.Error
		if !errors.As(err, &ae) || ae.Status != http.StatusUnprocessableEntity {
			fileNative = inst.NativePassword
		}
		return fail(err)
	}
	fileNative = inst.NativePassword
	for i := 0; i < 15; i++ {
		if _, err = s.mysqlExec(ctx, "SELECT 1;"); err == nil {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		return fail(fmt.Errorf("server did not come back after configuration: %v", err))
	}
	inst.Status, inst.LastError = store.DBReady, ""
	if err := s.db.UpsertDBInstance(context.WithoutCancel(ctx), inst); err != nil {
		return err
	}
	s.db.SetSetting(ctx, settingDB, engine)
	jc.Progress(100, engine+" "+inst.Version+" ready")
	return nil
}

// reinstallDBFailed settles the record of a ready server whose reinstall
// failed. A repository or package error leaves the old server running, a
// failed restart leaves it down: the record says what the socket says, so a
// server that still answers stays in service (with the version it now
// reports) and only one that no longer does is marked as failed. native is
// what the configuration file on disk says about mysql_native_password.
func (s *Server) reinstallDBFailed(ctx context.Context, jc *jobs.Context, prev *store.DBInstance, native bool, cause error) error {
	if ctx.Err() != nil {
		// The panel is stopping: the job runs again after the restart, and
		// the record stays as it was until then.
		return cause
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	inst := *prev
	inst.NativePassword = native
	if out, err := s.mysqlExec(wctx, "SELECT VERSION();"); err == nil {
		if v := strings.TrimSpace(out); v != "" {
			inst.Version = v
		}
		jc.Logf("the reinstall failed, but %s %s still answers: it stays in service", inst.Engine, inst.Version)
	} else {
		inst.Status, inst.LastError = store.DBError, cause.Error()
		jc.Logf("the reinstall failed and the server no longer answers (%v): marked as failed until an install succeeds", err)
	}
	if err := s.db.UpsertDBInstance(wctx, &inst); err != nil {
		s.log.Warn("database server record after a failed reinstall", "err", err)
	}
	return cause
}
