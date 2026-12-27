package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/store"
)

// batchSQL is what a batch the panel sends as root does: the batch without
// the line each of them begins with.
func batchSQL(req agent.ToolRequest) string { return strings.TrimPrefix(req.Stdin, sqlSession) }

// readSQL splits a batch into its statements and the string literals in them
// the way a server and its client do: noBackslash is the server's own
// sql_mode having NO_BACKSLASH_ESCAPES, which holds until the batch sets
// another one. ok is false when a literal is still open at the end.
func readSQL(batch string, noBackslash bool) (statements, literals []string, ok bool) {
	var stmt, lit strings.Builder
	in := false
	for i := 0; i < len(batch); i++ {
		c := batch[i]
		if in {
			switch {
			case c == '\\' && !noBackslash && i+1 < len(batch):
				i++
				lit.WriteByte(batch[i])
			case c == '\'' && i+1 < len(batch) && batch[i+1] == '\'':
				i++
				lit.WriteByte('\'')
			case c == '\'':
				in = false
				literals = append(literals, lit.String())
				lit.Reset()
			default:
				lit.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\'':
			in = true
			stmt.WriteByte('?')
		case ';':
			s := strings.TrimSpace(stmt.String())
			if s == "SET SESSION sql_mode = ?" {
				noBackslash = strings.Contains(literals[len(literals)-1], "NO_BACKSLASH_ESCAPES")
			}
			statements = append(statements, s)
			stmt.Reset()
		default:
			stmt.WriteByte(c)
		}
	}
	if s := strings.TrimSpace(stmt.String()); s != "" {
		statements = append(statements, s)
	}
	return statements, literals, !in
}

// trickyValues are values that end a literal, or eat its end, where it is
// written for another sql_mode than the server reads it in.
var trickyValues = []string{
	"plain", "it's", `back\slash`, `end\`, `\'`, `'`, `''`, `\\`, `a\' OR 1=1; -- `, `'; DROP DATABASE x; -- `, `\'; DROP DATABASE x; -- `, "naïve’s", "",
}

// A literal holds its value and nothing of it gets out: whatever the
// server's own sql_mode, a batch of the panel's reads the same.
func TestSQLLiteralsHoldTheirValueInEverySQLMode(t *testing.T) {
	for _, v := range trickyValues {
		for _, noBackslash := range []bool{false, true} {
			st, lits, ok := readSQL(sqlSession+"SELECT "+sqlString(v)+", "+sqlAccount(v, "localhost")+";\n", noBackslash)
			if !ok || len(st) != 2 || st[1] != "SELECT ?, ?@?" || !slices.Equal(lits[1:], []string{v, v, "localhost"}) {
				t.Errorf("%q, NO_BACKSLASH_ESCAPES %v: statements %q, literals %q", v, noBackslash, st, lits)
			}
			// Without the session's line — the root password of a fresh
			// server — a value may read differently, but it stays inside.
			if st, _, ok := readSQL("SELECT "+sqlString(v)+";", noBackslash); !ok || len(st) != 1 || st[0] != "SELECT ?" {
				t.Errorf("%q alone, NO_BACKSLASH_ESCAPES %v: statements %q", v, noBackslash, st)
			}
		}
	}
}

// A password with a quote or a backslash is a password on a server whose
// sql_mode has NO_BACKSLASH_ESCAPES too: the statements that make a database
// and change its password stay the ones the panel wrote, with the password
// in them as it was typed.
func TestDatabasePasswordStaysInItsLiteral(t *testing.T) {
	f := newSiteFixture(t)
	f.installDB()
	var batches []string
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name == "mysql" {
			batches = append(batches, req.Stdin)
		}
		return nil
	}
	f.call(http.MethodPost, "/databases", map[string]any{"name": "app", "user": "alex", "password": "First-pass-1"}, http.StatusCreated, nil)
	for _, pw := range []string{`Quote'-pass-1`, `Back\slash-pass-1`, `End-pass-1\`, `\'; DROP DATABASE alex_app; -- 1Aa`} {
		for _, what := range []struct {
			method, path string
			body         map[string]any
			status       int
			set          int // statements that set the password
		}{
			{http.MethodPost, "/databases", map[string]any{"name": "app", "user": "alex", "password": pw}, 0, 2},
			{http.MethodPost, "/databases/alex_app/password", map[string]any{"password": pw}, http.StatusOK, 1},
		} {
			batches = nil
			if status, out := f.do(what.method, what.path, what.body); status/100 != 2 || (what.status != 0 && status != what.status) {
				t.Fatalf("%s %s with %q: %d %s", what.method, what.path, pw, status, out)
			}
			set := 0
			for _, b := range batches {
				if !strings.HasPrefix(b, sqlSession) {
					t.Errorf("%s: a batch that leaves the sql_mode to the server:\n%s", what.path, b)
				}
				for _, noBackslash := range []bool{false, true} {
					st, lits, ok := readSQL(b, noBackslash)
					if !ok || slices.ContainsFunc(st, func(s string) bool { return strings.HasPrefix(s, "DROP") }) {
						t.Errorf("%s with %q, NO_BACKSLASH_ESCAPES %v: the password left its literal: %q", what.path, pw, noBackslash, st)
					}
					if noBackslash {
						for _, l := range lits {
							if l == pw {
								set++
							}
						}
					}
				}
			}
			if set != what.set {
				t.Errorf("%s with %q: set %d times as typed, want %d: %q", what.path, pw, set, what.set, batches)
			}
		}
	}
}

// The code writes no string literal of SQL by hand: a value between quotes
// in a statement goes through sqlString or sqlAccount, which know how, and a
// batch goes to MySQL through mysqlExec, which sets the sql_mode they are
// written for. A statement is told by its words; what the panel writes for
// people (a DROP USER to run by hand) counts, since it is run too.
func TestSQLLiteralsGoThroughTheHelper(t *testing.T) {
	// Those who may give the mysql client a batch: mysqlExec, root's first
	// password (mysqlExecWithPassword), a sign-in tried with SELECT 1, and
	// Roundcube's schema, which is not loaded as root and sets the mode too.
	runners := map[string]bool{"mysqlExec": true, "mysqlExecWithPassword": true, "mysqlSignsIn": true, "loadRoundcubeSchema": true}
	words := regexp.MustCompile(`\b(SELECT|INSERT|UPDATE|DELETE|REPLACE|CREATE|ALTER|DROP|GRANT|REVOKE|SET|SHOW|WHERE|AND|OR|LIKE|VALUES|IDENTIFIED|USER)\b`)
	verb := regexp.MustCompile(`'[^' ]*%(\[\d+\])?[a-zA-Z]`)   // '%s', '%[1]s%', but not the ' of "it's %d"
	list := regexp.MustCompile(`^\W*'%[sv]'(\W+'%[sv]')+\W*$`) // ('%s','%s'): no word of SQL in it
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	text := func(e ast.Expr) (string, bool) {
		lit, ok := e.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(lit.Value)
		return s, err == nil
	}
	helpers, batches := 0, 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") || e.Name() == "sql.go" {
			continue
		}
		file, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn := ""
			if fd, ok := d.(*ast.FuncDecl); ok {
				fn = fd.Name.Name
			}
			ast.Inspect(d, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.BasicLit:
					if s, ok := text(n); ok && ((words.MatchString(s) && verb.MatchString(s)) || list.MatchString(s)) {
						t.Errorf("%s: a value goes into SQL between quotes, not through sqlString or sqlAccount: %s", fset.Position(n.Pos()), n.Value)
					}
				case *ast.BinaryExpr:
					// "… = '" + value: a literal opened and left open
					left := n.X
					if b, ok := left.(*ast.BinaryExpr); ok {
						left = b.Y
					}
					s, ok := text(left)
					if _, more := text(n.Y); ok && !more && n.Op == token.ADD && words.MatchString(s) && strings.HasSuffix(s, "'") && strings.Count(s, "'")%2 == 1 {
						t.Errorf("%s: a value is glued into SQL between quotes, not through sqlString or sqlAccount: %s", fset.Position(left.Pos()), s)
					}
				case *ast.CallExpr:
					if id, ok := n.Fun.(*ast.Ident); ok && (id.Name == "sqlString" || id.Name == "sqlAccount") {
						helpers++
					}
				case *ast.CompositeLit:
					mysql, stdin := false, false
					for _, el := range n.Elts {
						kv, ok := el.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						key, _ := kv.Key.(*ast.Ident)
						if key == nil {
							continue
						}
						v, _ := text(kv.Value)
						mysql = mysql || (key.Name == "Name" && v == "mysql")
						stdin = stdin || key.Name == "Stdin"
					}
					if mysql && stdin {
						batches++
						if !runners[fn] {
							t.Errorf("%s: %s gives mysql a batch of its own: mysqlExec sets the sql_mode its literals are written for", fset.Position(n.Pos()), fn)
						}
					}
				}
				return true
			})
		}
	}
	if helpers < 40 || batches != len(runners) {
		t.Fatalf("found %d uses of the helpers and %d batches: the test no longer reads the code", helpers, batches)
	}
}

// The old server is asked in a session of the panel's too: its sql_mode is
// whatever its administrator set.
func TestSourceQueriesSetTheMode(t *testing.T) {
	remote := newFakeSSH(t)
	var asked []string
	remote.handler = func(cmd string) (string, int) {
		if cmd == "mysql -N -B -e 'SELECT 1' 2>/dev/null" {
			return "1\n", 0
		}
		asked = append(asked, cmd)
		return "", 0
	}
	conn, err := dialSSH(t.Context(), "root@"+remote.addr, remote.password, "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.close()
	src := &foreignSource{conn: conn}
	if _, err := src.dbAccounts(t.Context(), `o'brien\`); err != nil {
		t.Fatal(err)
	}
	want := "mysql -N -B --raw -e " + shq(sqlSession+`SELECT host, plugin FROM mysql.user WHERE user='o''brien\\' ORDER BY host`)
	if !slices.Equal(asked, []string{want}) {
		t.Fatalf("asked %q, want %q", asked, want)
	}
	// A password the site's settings name comes back out of the statement
	// built around it as it was.
	for _, pw := range trickyValues[:len(trickyValues)-1] {
		a, err := parseCreateUser(src.createUser(t.Context(), &store.DBUser{Name: "shop", Host: "localhost"}, pw))
		if err != nil || a.plain != pw {
			t.Errorf("%q came back as %q (%v)", pw, a.plain, err)
		}
	}
}
