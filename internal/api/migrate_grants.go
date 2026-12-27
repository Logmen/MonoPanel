package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// Rights of database accounts in a move.
//
// An account arrives with the rights it has on the source: one that only
// reads a database (reports, an integration, a developer's look) must not come
// out of the move able to change or drop it. The source is asked with SHOW
// GRANTS. What that prints is taken apart into the rights on one database, and
// the GRANT here is built again from the names below — as with the CREATE USER
// (parseCreateUser), no statement of the source runs here.
//
// Only rights on the whole database come along: that is what the panel's own
// accounts have, and what MySQL keeps with the database. The rest — on the
// server, on single tables, of roles — is named in the plan and in the log.

// dbPrivileges are the rights MySQL gives on a database, together its ALL
// PRIVILEGES there.
var dbPrivileges = [...]string{
	"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "REFERENCES", "INDEX", "ALTER",
	"CREATE TEMPORARY TABLES", "LOCK TABLES", "EXECUTE", "CREATE VIEW", "SHOW VIEW",
	"CREATE ROUTINE", "ALTER ROUTINE", "EVENT", "TRIGGER",
}

// dbPrivs is a set of dbPrivileges, one bit each.
type dbPrivs uint32

const (
	allDBPrivs = dbPrivs(1<<len(dbPrivileges) - 1)
	allDBName  = "ALL PRIVILEGES"
)

// dbPrivOf is the right of a name as GRANT writes it; false for a name that is
// no right on a database.
func dbPrivOf(name string) (dbPrivs, bool) {
	switch name = strings.ToUpper(name); name {
	case "USAGE":
		return 0, true
	case "ALL", allDBName:
		return allDBPrivs, true
	}
	i := slices.Index(dbPrivileges[:], name)
	if i < 0 {
		return 0, false
	}
	return 1 << i, true
}

// names lists the rights the way GRANT takes them.
func (p dbPrivs) names() []string {
	if p == allDBPrivs {
		return []string{allDBName}
	}
	out := []string{}
	for i, name := range dbPrivileges {
		if p&(1<<i) != 0 {
			out = append(out, name)
		}
	}
	return out
}

// Rights that do not come along, as the bundle codes them (MigrationDBGrant.
// Left): the source sends no text of its own for them.
const (
	leftServer   = "server"
	leftTables   = "tables"
	leftRoutines = "routines"
	leftRoles    = "roles"
	leftOption   = "grant_option"
	leftProxy    = "proxy"
	leftOther    = "other"
)

// leftWords says each of them in a warning, in this order.
var leftWords = []struct{ code, words string }{
	{leftServer, "its rights on the whole database server (here they cover this database only)"},
	{leftTables, "its rights on single tables or columns"},
	{leftRoutines, "its rights on single routines"},
	{leftRoles, "its roles"},
	{leftOption, "the right to pass its rights on (GRANT OPTION)"},
	{leftProxy, "the right to sign in as another account (PROXY)"},
	{leftOther, "rights the database server here does not have"},
}

// errGrantLine never quotes the line: MariaDB prints the account's password
// hash in it.
var errGrantLine = errors.New("a line of SHOW GRANTS the panel cannot read")

// An account has a grant or a few per database, and MySQL keeps 64 characters
// of a database's name: a source that prints more is not read.
const (
	maxGrantLines   = 10_000
	maxGrantPattern = 256
)

// dbGrant is one line of SHOW GRANTS.
type dbGrant struct {
	revoke bool    // a partial revoke: taken off the rights on the server
	left   string  // a line whose rights do not come at all: roles, proxy, tables, routines
	db     string  // the database as the grant names it; "*" for every one
	privs  dbPrivs // its rights that a database has
	other  bool    // it also has rights no database here has
	option bool    // WITH GRANT OPTION
}

type grantToken struct {
	text   string
	quoted bool
}

// grantTokens splits a line into words, quoted names and single characters.
func grantTokens(line string) ([]grantToken, error) {
	word := func(c byte) bool {
		return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
	}
	var out []grantToken
	for i := 0; i < len(line); {
		c := line[i]
		switch {
		case c == ' ':
			i++
		case c == '`' || c == '\'' || c == '"':
			var b strings.Builder
			for i++; ; i++ {
				if i >= len(line) {
					return nil, errGrantLine
				}
				if line[i] == c {
					if i+1 >= len(line) || line[i+1] != c {
						break
					}
					i++ // doubled: the quote itself
				}
				b.WriteByte(line[i])
			}
			i++
			out = append(out, grantToken{b.String(), true})
		case word(c):
			j := i
			for j < len(line) && word(line[j]) {
				j++
			}
			out = append(out, grantToken{line[i:j], false})
			i = j
		default:
			out = append(out, grantToken{string(c), false})
			i++
		}
	}
	return out, nil
}

// parseGrant reads one line of SHOW GRANTS; nil is a line that grants nothing
// (MariaDB's SET DEFAULT ROLE).
func parseGrant(line string) (*dbGrant, error) {
	toks, err := grantTokens(line)
	if err != nil {
		return nil, err
	}
	is := func(i int, word string) bool {
		return i < len(toks) && !toks[i].quoted && strings.EqualFold(toks[i].text, word)
	}
	g := &dbGrant{revoke: is(0, "REVOKE")}
	if !g.revoke && !is(0, "GRANT") {
		return nil, nil
	}
	// The rights, up to ON: words between commas, each with a list of columns
	// where it is on those only.
	var words []string
	on := 0
	add := func() {
		p, ok := dbPrivOf(strings.Join(words, " "))
		g.privs |= p
		g.other = g.other || !ok
		words = nil
	}
	proxy, depth := is(1, "PROXY"), 0
	for i := 1; i < len(toks) && on == 0; i++ {
		switch {
		case is(i, "("):
			depth++
		case is(i, ")"):
			depth--
		case depth > 0: // a column
		case is(i, ","):
			add()
		case is(i, "ON"):
			add()
			on = i
		default:
			words = append(words, toks[i].text)
		}
	}
	switch {
	case on == 0: // GRANT `role`@`%` TO …
		return &dbGrant{left: leftRoles}, nil
	case proxy:
		return &dbGrant{left: leftProxy}, nil
	}
	at := on + 1
	switch {
	case is(at, "TABLE"):
		at++
	case is(at, "FUNCTION"), is(at, "PROCEDURE"):
		g.left = leftRoutines
		at++
	case is(at, "PACKAGE"): // MariaDB
		g.left = leftRoutines
		if at++; is(at, "BODY") {
			at++
		}
	}
	if at+2 >= len(toks) || !is(at+1, ".") {
		return nil, errGrantLine
	}
	g.db = toks[at].text
	if g.left == "" && !is(at+2, "*") {
		g.left = leftTables
	}
	for i := at + 3; i < len(toks); i++ {
		g.option = g.option || is(i, "GRANT") && is(i+1, "OPTION")
	}
	return g, nil
}

// grantFit tells how well the database a grant names fits db: 0 for not at
// all. MySQL gives an account the rights of one database-level grant only, the
// one that names the database most exactly: a name without a wildcard first,
// then the pattern whose first wildcard comes last. A plain _ is a wildcard
// there and \_ the character.
func grantFit(pattern, db string) int {
	if !wildMatch(pattern, db) {
		return 0
	}
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++
		case '_', '%':
			return min(i+1, 127)
		}
	}
	return 128
}

// wildMatch is MySQL's LIKE, as it compares the names of databases.
func wildMatch(pattern, name string) bool {
	if len(pattern) > maxGrantPattern {
		return false
	}
	p, n := 0, 0
	many, from := -1, 0 // the last % and where in the name what follows it was tried
	for n < len(name) {
		if p < len(pattern) {
			c, width := pattern[p], 1
			if c == '%' {
				many, from = p, n
				p++
				continue
			}
			one := c == '_'
			if c == '\\' && p+1 < len(pattern) {
				c, width = pattern[p+1], 2
			}
			if one || c == name[n] {
				p += width
				n++
				continue
			}
		}
		if many < 0 {
			return false
		}
		from++
		p, n = many+1, from
	}
	for p < len(pattern) && pattern[p] == '%' {
		p++
	}
	return p == len(pattern)
}

// parseGrants reads an account's SHOW GRANTS.
func parseGrants(lines []string) ([]*dbGrant, error) {
	if len(lines) == 0 || len(lines) > maxGrantLines {
		return nil, errGrantLine
	}
	var out []*dbGrant
	for _, line := range lines {
		g, err := parseGrant(line)
		if err != nil {
			return nil, err
		}
		if g != nil {
			out = append(out, g)
		}
	}
	return out, nil
}

// rightsOn is what an account with these grants may do in one database, and
// what of its rights is not on that database as a whole.
func rightsOn(grants []*dbGrant, db string) (dbPrivs, []string) {
	var server, revoked, own dbPrivs
	left := map[string]bool{}
	fit := 0
	var best *dbGrant
	for _, g := range grants {
		switch {
		case g.revoke:
			if g.db == db {
				revoked |= g.privs
			}
		case g.left == leftRoles, g.left == leftProxy:
			left[g.left] = true
		case g.db == "*":
			server |= g.privs
			left[leftServer] = left[leftServer] || g.privs != 0 || g.other
			left[leftOption] = left[leftOption] || g.option
		case g.left != "": // a table or a routine, of a database named as it is
			if g.db == db {
				left[g.left] = true
			}
		default:
			if n := grantFit(g.db, db); n > fit {
				fit, best = n, g
			}
		}
	}
	if best != nil {
		own = best.privs
		left[leftOther] = best.other
		left[leftOption] = left[leftOption] || best.option
	}
	var codes []string
	for _, l := range leftWords {
		if left[l.code] {
			codes = append(codes, l.code)
		}
	}
	return server&^revoked | own, codes
}

// databaseGrants reads the rights of every account of dbs, each on its
// database; show is SHOW GRANTS for one. An account whose rights cannot be
// read is not in the answer, and the receiving side says so.
func databaseGrants(dbs []*store.Database, show func(name, host string) ([]string, error)) []apitypes.MigrationDBGrant {
	var out []apitypes.MigrationDBGrant
	seen := map[string][]*dbGrant{}
	for _, d := range dbs {
		if !migrateDBNameRe.MatchString(d.Name) {
			continue // refused by the import
		}
		for _, acc := range d.Users {
			key := acc.Name + "@" + acc.Host
			grants, ok := seen[key]
			if !ok {
				if lines, err := show(acc.Name, acc.Host); err == nil {
					grants, _ = parseGrants(lines) //nolint:errcheck // none: not in the answer
				}
				seen[key] = grants
			}
			if grants == nil {
				continue
			}
			privs, left := rightsOn(grants, d.Name)
			out = append(out, apitypes.MigrationDBGrant{Database: d.Name, Account: key, Privileges: privs.names(), Left: left})
		}
	}
	return out
}

// showGrants is SHOW GRANTS for an account of the database server here.
func (s *Server) showGrants(ctx context.Context, name, host string) ([]string, error) {
	out, err := s.mysqlExec(ctx, "SHOW GRANTS FOR "+sqlAccount(name, host)+";")
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if l != "" {
			lines = append(lines, mysqlBatchValue(l))
		}
	}
	return lines, nil
}

// showGrants is SHOW GRANTS for an account of the old server. One whose name
// or host the import refuses is not asked about (createUser).
func (f *foreignSource) showGrants(ctx context.Context, name, host string) ([]string, error) {
	if !migrateDBUserRe.MatchString(name) || !migrateDBHostRe.MatchString(host) {
		return nil, errGrantLine
	}
	rows, err := f.query(ctx, "SHOW GRANTS FOR "+sqlAccount(name, host))
	if err != nil {
		return nil, err
	}
	lines := make([]string, len(rows))
	for i, r := range rows {
		lines[i] = strings.Join(r, "\t")
	}
	return lines, nil
}

// dbAccountKey names an account of one database.
type dbAccountKey struct{ db, account string }

// vetDBRights takes from the bundle (said, its DatabaseGrants) what the
// accounts of a database that come may do in it. Less than everything is a
// note, what stays behind a warning. A source that does not say it — an older
// MonoPanel — gets its accounts all rights on their database, as before.
func (v *migrateVet) vetDBRights(b *apitypes.MigrationBundle, d *store.Database, given map[dbAccountKey]*apitypes.MigrationDBGrant) {
	accounts, full := 0, false
	for _, acc := range d.Users {
		if v.why(acc) != "" {
			continue
		}
		accounts++
		who := acc.Name + "@" + acc.Host
		g := given[dbAccountKey{d.Name, who}]
		if g == nil {
			full = full || acc.Host == "localhost"
			if len(given) == 0 && v.older {
				v.rightsUnsaid = true
			} else {
				v.warn("database", d.Name, "account "+who+": the source could not say which rights it has: it arrives with all rights on the database", "if it should only read: REVOKE here by hand, in mysql as root")
			}
			continue
		}
		var privs dbPrivs
		left := map[string]bool{}
		for _, code := range g.Left {
			left[code] = true
		}
		for _, name := range g.Privileges {
			p, ok := dbPrivOf(name)
			privs |= p
			left[leftOther] = left[leftOther] || !ok
		}
		v.rights[acc] = privs
		full = full || acc.Host == "localhost" && privs == allDBPrivs
		switch privs {
		case allDBPrivs:
		case 0:
			b.Notes = append(b.Notes, fmt.Sprintf("database %s: the account %s has no rights on the database as a whole on the source and gets none here", d.Name, who))
		default:
			b.Notes = append(b.Notes, fmt.Sprintf("database %s: the account %s arrives with the rights it has on the source: %s", d.Name, who, strings.Join(privs.names(), ", ")))
		}
		var stay []string
		for _, l := range leftWords {
			if left[l.code] {
				stay = append(stay, l.words)
			}
		}
		if len(stay) > 0 {
			v.warn("database", d.Name, "account "+who+" arrives without "+strings.Join(stay, "; "), "if something needs them: GRANT here by hand, in mysql as root")
		}
	}
	if accounts > 0 && !full {
		b.Notes = append(b.Notes, fmt.Sprintf("database %s: no account with all rights on it comes for localhost, so its dump is loaded as an account the panel makes (%s…), which stays: the views, routines and triggers belong to it", d.Name, importAccountPrefix))
	}
}

// rightsOf is what an account of the bundle gets on its database here.
func (v *migrateVet) rightsOf(acc *store.DBUser) dbPrivs {
	if p, ok := v.rights[acc]; ok {
		return p
	}
	return allDBPrivs
}

// restoreAccount picks the account a dump of d is loaded back as: one of its
// own on localhost, and of those the first with all rights on it — an account
// a move brought may only read. Without one, or when MySQL does not say, it is
// the first; "" when the database has none.
func (s *Server) restoreAccount(ctx context.Context, d *store.Database) string {
	users, err := s.db.ListDBUsers(ctx, d.ID)
	if err != nil {
		return ""
	}
	var names []string
	for _, u := range users {
		if u.Host == "localhost" && mysqlAccountRe.MatchString(u.Name) {
			names = append(names, u.Name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	if len(names) > 1 {
		for _, name := range names {
			lines, err := s.showGrants(ctx, name, "localhost")
			if err != nil {
				continue
			}
			grants, err := parseGrants(lines)
			if err != nil {
				continue
			}
			if privs, _ := rightsOn(grants, d.Name); privs == allDBPrivs {
				return name
			}
		}
	}
	return names[0]
}
