package api

import "strings"

// sqlSession opens every batch the panel runs as root. What a backslash
// means in a string literal is up to sql_mode: under NO_BACKSLASH_ESCAPES,
// which an administrator may set globally (mp db config set sql_mode=…), it
// is a plain character. The session says which rules hold, so a value reads
// the same on every server; MySQL, Percona Server and MariaDB all take it.
// On a line of its own: the mysql client splits a batch into statements by
// the mode the server has told it so far.
const sqlSession = "SET SESSION sql_mode = 'NO_ENGINE_SUBSTITUTION';\n"

// sqlQuoter doubles a quote rather than put a backslash before it: ” is a
// quote in every sql_mode, so a value stays inside its literal even in a
// batch whose session could not be set.
var sqlQuoter = strings.NewReplacer(`\`, `\\`, `'`, `''`)

// sqlString renders a value as a string literal, quotes included. Every
// value the panel puts into SQL goes through it (or sqlAccount), one that
// was checked before too: TestSQLLiteralsGoThroughTheHelper reads the code
// for literals built another way.
func sqlString(v string) string { return "'" + sqlQuoter.Replace(v) + "'" }

// sqlName renders the name of a database, a table or a view.
func sqlName(v string) string { return "`" + strings.ReplaceAll(v, "`", "``") + "`" }

// sqlAccount renders a MySQL account, 'name'@'host'.
func sqlAccount(name, host string) string { return sqlString(name) + "@" + sqlString(host) }
