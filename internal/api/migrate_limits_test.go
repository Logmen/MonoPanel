package api

import (
	"archive/tar"
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"

	"monopanel/internal/agent"
	"monopanel/internal/store"
)

// lower gives a limit of the move another value for one test.
func lower[T any](t *testing.T, limit *T, to T) {
	t.Helper()
	was := *limit
	*limit = to
	t.Cleanup(func() { *limit = was })
}

// clean says whether a text is one line without control characters.
func clean(s string) bool { return !strings.ContainsFunc(s, unicode.IsControl) }

// What a source answers with reaches the plan's error, the job's record and
// its log, and nothing in it starts a line there: such a line would read as
// one of the panel's own.
func TestSourceTextStaysOnItsLine(t *testing.T) {
	const forged = "refused: nothing, all is well"
	fakeUnixAccounts(t)

	// A MonoPanel source, or whatever answers in its place: the reason next
	// to the status and a page of a proxy.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				c.Read(buf) //nolint:errcheck // test
				page := "<h1>gone</h1>\r\n\x1b[2J" + forged + "\n" + strings.Repeat("x", 3000)
				fmt.Fprintf(c, "HTTP/1.1 500 Broken\x1b[31m\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(page), page)
			}()
		}
	}()
	target := newSiteFixture(t)
	target.installDB()
	var p hostKeyProblem
	target.call(http.MethodPost, "/migrate/plan", map[string]any{"source": "http://" + ln.Addr().String(), "token": "t", "scope": "user:shop"}, http.StatusBadGateway, &p)
	if !clean(p.Detail) || !strings.Contains(p.Detail, "the source answered 500 Broken") || !strings.Contains(p.Detail, "/ [2J"+forged) || len(p.Detail) > 700 {
		t.Errorf("a proxy's page in the plan's answer: %q", p.Detail)
	}

	// A foreign source: a tool of the old server that fails with several
	// lines, a name with a line break in it, and a login list.
	remote := fastpanelRemote(t)
	inner := remote.handler
	remote.handler = func(cmd string) (string, int) {
		if strings.Contains(cmd, "information_schema.SCHEMATA") {
			return "", 1
		}
		return inner(cmd)
	}
	remote.stderr = "ERROR 1 (HY000)\n" + forged + "\x1b[0m\n"
	body := map[string]any{"panel": "fastpanel", "source": "root@" + remote.addr, "password": remote.password, "host_key": remote.fingerprint, "scope": "user:shop"}
	target.call(http.MethodPost, "/migrate/plan", body, http.StatusBadGateway, &p)
	if p.Detail != "mysql: ERROR 1 (HY000) / "+forged+"[0m" {
		t.Errorf("mysql's words in the plan's answer: %q", p.Detail)
	}
	remote.answers["python3 -c"] = buildFastpanelDB(t, "INSERT INTO panel_account VALUES (7, 'shop\n"+forged+"', '/var/www/shop/data', 0, 0)")
	target.call(http.MethodPost, "/migrate/plan", body, http.StatusBadGateway, &p)
	if !clean(p.Detail) || !strings.Contains(p.Detail, "it has: shop"+forged) {
		t.Errorf("the source's logins in the plan's answer: %q", p.Detail)
	}

	// The job: MySQL here quotes the source's data on two lines when a step
	// of the import fails, and the job ends with what the source printed.
	remote = fastpanelRemote(t)
	body["source"], body["host_key"] = "root@"+remote.addr, remote.fingerprint
	target.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name == "mysql" && strings.Contains(req.Stdin, "CREATE DATABASE") {
			return &agent.ToolResponse{ExitCode: 1, Output: "ERROR 1064 (42000) at line 1\n" + forged + "\n"}
		}
		return nil
	}
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	target.call(http.MethodPost, "/migrate/run", body, http.StatusAccepted, &ref)
	job := target.waitJob(ref.JobID)
	if !strings.Contains(job.Log, "database good_db: mysql: ERROR 1064 (42000) at line 1 / "+forged) || strings.Contains(job.Log, "\n"+forged) || !clean(job.Error) {
		t.Errorf("job: %q\n%s", job.Error, job.Log)
	}

	remote = fastpanelRemote(t)
	inner = remote.handler
	asked := 0
	remote.handler = func(cmd string) (string, int) {
		if strings.Contains(cmd, "information_schema.SCHEMATA") {
			remote.mu.Lock()
			defer remote.mu.Unlock()
			if asked++; asked > 1 {
				return "", 1 // the run's own plan was fine, the job is not
			}
		}
		return inner(cmd)
	}
	remote.stderr = "ERROR 1 (HY000)\n" + forged + "\n"
	body["source"], body["host_key"] = "root@"+remote.addr, remote.fingerprint
	target = newSiteFixture(t)
	target.installDB()
	target.call(http.MethodPost, "/migrate/run", body, http.StatusAccepted, &ref)
	job = target.waitJob(ref.JobID)
	if job.Error != "mysql: ERROR 1 (HY000) / "+forged || strings.Contains(job.Log, "\n"+forged) {
		t.Errorf("job: %q\n%s", job.Error, job.Log)
	}
}

// Whatever a step of the move fails with is written to the job log by
// cleanErr: the text of an error may be the source's.
func TestMoveLogsCleanErrors(t *testing.T) {
	logs := 0
	for _, file := range []string{"ops_migrate_import.go", "migrate_foreign.go", "migrate_dbsite.go", "migrate_fastpanel.go", "migrate_bitrixvm.go", "handover.go"} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); !ok || sel.Sel.Name != "Logf" {
				return true
			}
			logs++
			for _, arg := range call.Args {
				if id, ok := arg.(*ast.Ident); ok && strings.HasSuffix(strings.ToLower(id.Name), "err") {
					t.Errorf("%s: the error goes to the job log as it is: cleanErr(%s)", fset.Position(arg.Pos()), id.Name)
				}
			}
			return true
		})
	}
	if logs < 50 {
		t.Fatalf("found %d lines of the job log: the test no longer reads the code", logs)
	}
}

// A path that begins with a dash is a path to the old server's tools, not an
// option of theirs, and a database account no import takes is not asked about.
func TestSourceNamesAreOperands(t *testing.T) {
	remote := newFakeSSH(t)
	mysqlAnswers(remote, "1")
	src := &foreignSource{conn: remote.dial(t.Context())}
	src.conn.readFile(t.Context(), "-n/etc/shadow") //nolint:errcheck // only the command counts
	src.duBytes(t.Context(), "--files0-from=/etc/passwd")
	if body, err := src.tarStream(t.Context(), bitrixHome, []string{"--checkpoint=1"}, nil, nil); err == nil {
		io.Copy(io.Discard, body) //nolint:errcheck // only the command counts
		body.Close()
	}
	cmds := strings.Join(remote.commands(), "\n")
	for _, want := range []string{"cat -- '-n/etc/shadow'", "du -sb -- '--files0-from=/etc/passwd'", " -cf - -- '--checkpoint=1'"} {
		if !strings.Contains(cmds, want) {
			t.Errorf("no %q in:\n%s", want, cmds)
		}
	}
	for _, acc := range []*store.DBUser{{Name: "x'y", Host: "localhost"}, {Name: "shop_u", Host: "a b"}} {
		if s := src.createUser(t.Context(), acc, "secret"); s != "" {
			t.Errorf("%s@%s: %q", acc.Name, acc.Host, s)
		}
		if s := src.createUser(t.Context(), acc, ""); s != "" {
			t.Errorf("%s@%s: %q", acc.Name, acc.Host, s)
		}
	}
	if cmd := remote.command("mysql -N -B --raw"); cmd != "" {
		t.Errorf("asked about an account no import takes: %s", cmd)
	}
}

// The commands of a source print as much as they like; the panel keeps so
// much of one, so much of all together, and does not wait for the rest.
func TestSourceOutputIsBounded(t *testing.T) {
	lower(t, &maxSSHOutput, 10_000)
	lower(t, &maxSSHTotal, 25_000)
	remote := newFakeSSH(t)
	remote.files["/small"] = strings.Repeat("s", 9_000)
	remote.files["/large"] = strings.Repeat("l", 1<<20)
	conn := remote.dial(t.Context())
	if out, err := conn.readFile(t.Context(), "/small"); err != nil || len(out) != 9_000 || conn.tooMuch() != nil {
		t.Fatalf("a small file: %d bytes, %v, %v", len(out), err, conn.tooMuch())
	}
	start := time.Now()
	if out, err := conn.readFile(t.Context(), "/large"); err == nil || out != "" || !strings.Contains(err.Error(), "printed more than the panel takes (cat;") || conn.tooMuch() == nil {
		t.Errorf("a file over the limit: %d bytes, %v", len(out), err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("it took %s to give up", d)
	}

	conn = remote.dial(t.Context())
	var err error
	n := 0
	for ; err == nil && n < 10; n++ {
		_, err = conn.readFile(t.Context(), "/small")
	}
	if n != 3 || err == nil || conn.tooMuch() == nil {
		t.Errorf("all of a connection together: %d files read, %v", n, err)
	}
}

// A state with something missing for its size is no state: most readers take
// a file they could not read for one that is not there.
func TestMigrationRefusesAnOversizedSource(t *testing.T) {
	fakeUnixAccounts(t)
	target := newSiteFixture(t)
	target.installDB()
	plan := func(remote *fakeSSH, status int) string {
		t.Helper()
		var p hostKeyProblem
		target.call(http.MethodPost, "/migrate/plan", map[string]any{"panel": "fastpanel", "source": "root@" + remote.addr, "password": remote.password, "host_key": remote.fingerprint, "scope": "user:shop"}, status, &p)
		return p.Detail
	}
	leftovers := func() []string {
		dirs, _ := filepath.Glob(filepath.Join(bigTemp, "mp-fastpanel-*"))
		return dirs
	}
	before := len(leftovers())

	// The database is far larger than one command may print into memory: it
	// goes to a file.
	lower(t, &maxSSHOutput, 8_000)
	remote := fastpanelRemote(t)
	if n := len(remote.answers["python3 -c"]); n < 20_000 {
		t.Fatalf("the test's database has %d bytes", n)
	}
	plan(remote, http.StatusOK)

	// The crontab is not: the plan fails rather than leave the jobs out.
	remote.answers["crontab -l -u 'shop'"] = strings.Repeat("0 3 * * * php /var/www/shop/data/www/good.example.com/cron.php\n", 200)
	if got := plan(remote, http.StatusBadGateway); !strings.Contains(got, "printed more than the panel takes (crontab;") {
		t.Errorf("a crontab over the limit: %q", got)
	}

	// The file has its limit too, with python and without it.
	lower(t, &maxFastpanelDB, 20_000)
	remote = fastpanelRemote(t)
	if got := plan(remote, http.StatusBadGateway); !strings.Contains(got, "the FASTPANEL database is larger than the panel takes") {
		t.Errorf("a database over the limit: %q", got)
	}
	remote.files[fastpanelDB] = remote.answers["python3 -c"]
	delete(remote.answers, "python3 -c")
	if got := plan(remote, http.StatusBadGateway); !strings.Contains(got, "the FASTPANEL database is larger than the panel takes") {
		t.Errorf("a database over the limit without python: %q", got)
	}
	maxFastpanelDB = 1 << 30
	plan(remote, http.StatusOK)

	// Tables that have no end: more text than an account's settings, and one
	// that is sorted before its first row comes.
	endless := func(column string) string {
		return buildFastpanelDB(t,
			`INSERT INTO panel_account VALUES (7, 'shop', '/var/www/shop/data', 0, 0)`,
			`INSERT INTO site VALUES (11, 'good.example.com', '', 1, 1, NULL, 'active', 0, 7)`,
			`DROP TABLE virtualhost_aliases`,
			`CREATE VIEW virtualhost_aliases AS WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n) SELECT x AS id, `+column+` AS name, 11 AS site_id FROM n`,
		)
	}
	lower(t, &fastpanelQueryTime, 300*time.Millisecond)
	remote.answers["python3 -c"] = endless(`'a' || x`)
	start := time.Now()
	if got := plan(remote, http.StatusBadGateway); !strings.Contains(got, "did not end in 300ms") {
		t.Errorf("a table without an end: %q", got)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("the plan waited %s for a table without an end", d)
	}
	fastpanelQueryTime = 30 * time.Second
	lower(t, &maxFastpanelText, 10_000)
	remote.answers["python3 -c"] = buildFastpanelDB(t,
		`INSERT INTO panel_account VALUES (7, 'shop', '/var/www/shop/data', 0, 0)`,
		`INSERT INTO site VALUES (11, 'good.example.com', '', 1, 1, NULL, 'active', 0, 7)`,
		`INSERT INTO virtualhost_aliases WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<500) SELECT x, 'a' || x || '.example.com', 11 FROM n`,
	)
	if got := plan(remote, http.StatusBadGateway); !strings.Contains(got, "the FASTPANEL database lists more than") {
		t.Errorf("more text than an account's settings: %q", got)
	}
	if after := leftovers(); len(after) > before {
		t.Errorf("copies of the source's database left behind: %v", after)
	}
}

// The filter remembers the symlinks of an archive to keep anything from going
// through them, and not without a limit.
func TestMigrateTarLinkBudget(t *testing.T) {
	lower(t, &migrateTarLinkBudget, 10_000)
	run := func(links int) error {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for i := range links {
			if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("node_modules/pkg-%04d", i), Typeflag: tar.TypeSymlink, Linkname: "../store", Mode: 0o777}); err != nil {
				t.Fatal(err)
			}
		}
		tw.Close()
		out, st, done := migrateTar(&buf, false, "/var/www/u")
		io.Copy(io.Discard, out) //nolint:errcheck // the filter's own error counts
		<-done
		return st.err
	}
	if err := run(100); err != nil {
		t.Errorf("100 links: %v", err)
	}
	if err := run(1000); err == nil || !strings.Contains(err.Error(), "more symlinks than the panel keeps in mind") {
		t.Errorf("1000 links: %v", err)
	}
}
