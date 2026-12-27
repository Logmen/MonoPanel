package api

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/agent/agenttest"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// backupBed is a panel with a target, three databases of two accounts and a
// restic that remembers the dumps it was given.
type backupBed struct {
	*siteFixture
	dumps map[string]string // by file name, of the last run; behind "incomplete/" where the snapshot says so
}

func newBackupBed(t *testing.T) *backupBed {
	f := &backupBed{siteFixture: newSiteFixture(t)}
	// A reinstall that failed leaves the server's record so, and its databases
	// are served all the same: the record does not decide about the dumps.
	if err := f.db.UpsertDBInstance(f.ctx, &store.DBInstance{Engine: "percona", Version: "8.4.11", Socket: "/var/run/mysqld/mysqld.sock", Service: "mysql.service", Status: store.DBError}); err != nil {
		t.Fatal(err)
	}
	f.call(http.MethodPost, "/users", map[string]any{"login": "bob", "password": "Correct-Horse-9", "role": "user"}, http.StatusAccepted, nil)
	for _, d := range []struct{ login, name string }{{"alex", "alex_a"}, {"alex", "alex_b"}, {"bob", "bob_shop"}} {
		u, err := f.db.GetUserByLogin(f.ctx, d.login)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.db.CreateDatabase(f.ctx, &store.Database{UserID: u.ID, Name: d.name}); err != nil {
			t.Fatal(err)
		}
	}
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name != "restic" || len(req.Args) == 0 || req.Args[0] != "backup" {
			return nil
		}
		f.dumps = map[string]string{}
		for _, a := range req.Args {
			if strings.HasSuffix(a, ".sql") {
				b, _ := os.ReadFile(a)
				name := filepath.Base(a)
				if strings.HasSuffix(filepath.Dir(a), agent.IncompleteDumps) {
					name = "incomplete/" + name
				}
				f.dumps[name] = string(b)
			}
		}
		return &agent.ToolResponse{Output: `{"message_type":"summary","snapshot_id":"0123456789abcdef","total_files_processed":1,"total_bytes_processed":19,"data_added":19}` + "\n"}
	}
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "local", "type": "local", "repository": "/srv/backup"}, http.StatusCreated, nil)
	return f
}

// run backs scope up and returns the job and the run on record.
func (f *backupBed) run(t *testing.T, scope string) (*store.Job, store.Backup) {
	t.Helper()
	var job apitypes.JobRef
	f.call(http.MethodPost, "/backups/run", map[string]any{"target": "local", "scope": scope}, http.StatusAccepted, &job)
	j := f.waitJob(job.JobID)
	var runs []store.Backup
	f.call(http.MethodGet, "/backups", nil, http.StatusOK, &runs)
	if len(runs) == 0 {
		t.Fatal("no run on record")
	}
	return j, runs[0]
}

const wholeDump = "-- MySQL dump\n\nCREATE TABLE t (x INT);\n" + agenttest.DumpEnd

// streamFails is a mysqldump that cannot reach the server for some databases,
// and dumps the others.
func streamFails(for_ func(agent.StreamRequest) bool) func(context.Context, agent.StreamRequest, io.Writer) *agent.StreamResponse {
	return func(_ context.Context, req agent.StreamRequest, w io.Writer) *agent.StreamResponse {
		if for_ != nil && for_(req) {
			return &agent.StreamResponse{ExitCode: 2, Output: "mysqldump: Got error: 2002: Can't connect to local MySQL server through socket"}
		}
		io.WriteString(w, wholeDump) //nolint:errcheck // test double
		return &agent.StreamResponse{}
	}
}

// A database that cannot be dumped costs nobody else the backup: the run of
// the server makes its snapshot with everything else in it, names the
// database, and the job says so by failing.
func TestBackupGoesOnPastADatabase(t *testing.T) {
	f := newBackupBed(t)
	f.agent.StreamHook = func(_ context.Context, req agent.StreamRequest, w io.Writer) *agent.StreamResponse {
		if req.Args[len(req.Args)-1] == "alex_a" {
			io.WriteString(w, "-- MySQL dump\nhalf of a ta") //nolint:errcheck // test double
			return &agent.StreamResponse{ExitCode: 3, Output: "mysqldump: Error 2013: Lost connection to MySQL server during query when dumping table `t` at row: 7"}
		}
		io.WriteString(w, wholeDump) //nolint:errcheck // test double
		return &agent.StreamResponse{}
	}
	j, run := f.run(t, "server")
	if run.Status != "partial" || run.SnapshotID != "0123456789abcdef" {
		t.Fatalf("the run: %+v", run)
	}
	for _, want := range []string{"the snapshot is without 1 database: alex_a: ", "Lost connection"} {
		if !strings.Contains(run.Error, want) {
			t.Errorf("the run does not say %q: %s", want, run.Error)
		}
	}
	if j.Status != store.JobFailed || !strings.Contains(j.Error, "backup 01234567 is made, but the snapshot is without 1 database: alex_a: ") {
		t.Errorf("the job: %s %s", j.Status, j.Error)
	}
	if f.dumps["alex_b.sql"] != wholeDump || f.dumps["bob_shop.sql"] != wholeDump {
		t.Errorf("the other databases' dumps: %v", f.dumps)
	}
	if d, ok := f.dumps["alex_a.sql"]; ok {
		t.Errorf("half a dump went into the snapshot: %q", d)
	}
	// Alone it has nothing to make a snapshot of.
	if j, run := f.run(t, "db:alex_a"); j.Status != store.JobFailed || run.Status != "failed" || !strings.Contains(run.Error, "nothing to back up: alex_a: ") {
		t.Errorf("the database alone: %s %s, %+v", j.Status, j.Error, run)
	}
}

// brokenDump is mysqldump at a database with something broken in it: views and
// tables whose definition it cannot read, and tables that break off in their
// rows. It stops at the first of them; with --force it goes on and says what it
// found, at most two of them, as the end of a long list arrives.
type brokenDump struct {
	defs, rows map[string]string // by name, what mysqldump says
	args       [][]string        // of every run
	other      string            // what it says besides
}

func (b *brokenDump) run(db string, req agent.StreamRequest, w io.Writer) *agent.StreamResponse {
	b.args = append(b.args, req.Args)
	without := []string{}
	for _, a := range req.Args {
		if t, ok := strings.CutPrefix(a, "--ignore-table="+db+"."); ok {
			without = append(without, t)
		}
	}
	var said []string
	for _, of := range []map[string]string{b.defs, b.rows} {
		for _, name := range slices.Sorted(maps.Keys(of)) {
			if !slices.Contains(without, name) && (len(b.rows) == 0 || of[name] != b.rows[name] || !slices.Contains(req.Args, "--no-data")) {
				said = append(said, "/usr/bin/mysqldump: "+of[name])
			}
		}
	}
	if len(said) == 0 {
		slices.Sort(without)
		io.WriteString(w, "-- without "+strings.Join(without, " ")+"\n"+wholeDump) //nolint:errcheck // test double
		return &agent.StreamResponse{}
	}
	io.WriteString(w, "-- MySQL dump\n") //nolint:errcheck // test double
	if !slices.Contains(req.Args, "--force") {
		return &agent.StreamResponse{ExitCode: 2, Output: said[0]}
	}
	return &agent.StreamResponse{ExitCode: 2, Output: "end of a message (1356) " + strings.Join(said[max(len(said)-2, 0):], " ") + b.other}
}

// schemaAnswers has MySQL say which of a database's names are tables, views and
// MERGE tables, as far as it is asked for them, and which views read which of
// the others.
func (f *backupBed) schemaAnswers(tables, views, merges []string, over map[string][]string) {
	restic := f.agent.ToolHook
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name != "mysql" || !strings.Contains(req.Stdin, "'alex_a'") {
			return restic(req)
		}
		if strings.Contains(req.Stdin, "information_schema.VIEWS") {
			out := ""
			for _, v := range slices.Sorted(maps.Keys(over)) {
				if slices.ContainsFunc(over[v], func(of string) bool {
					return strings.Contains(req.Stdin, "LOCATE("+sqlString("`alex_a`."+of)+", VIEW_DEFINITION) > 0")
				}) {
					out += v + "\n"
				}
			}
			return &agent.ToolResponse{Output: out}
		}
		asked := slices.Clone(tables)
		if !strings.Contains(req.Stdin, " AND TABLE_TYPE <> 'VIEW'") {
			asked = append(asked, views...)
		}
		if !strings.Contains(req.Stdin, " AND COALESCE(ENGINE, '') <> 'MRG_MYISAM'") {
			asked = append(asked, merges...)
		}
		n := len(slices.DeleteFunc(asked, func(name string) bool { return !strings.Contains(req.Stdin, sqlString(name)) }))
		return &agent.ToolResponse{Output: fmt.Sprintf("%d\n", n)}
	}
}

// A view over a table that was dropped ends mysqldump, and any account can
// have one: its database is dumped without what is broken in it, by name, for
// a dump that mysqldump forces its way through does not load, and the others
// are dumped whole. A table that is damaged goes with the good views over it,
// at which the dump would stop as it is loaded; that is heard of as a lost
// database is, and the snapshot says it of the dump.
func TestBackupLeavesWhatIsBrokenOut(t *testing.T) {
	f := newBackupBed(t)
	f.schemaAnswers([]string{"c", "k", "n", "o", "t", "u", "good"}, []string{"v1", "v2", "v3", "w"}, []string{"m"}, map[string][]string{
		"over_t": {"`t`"}, "over_that": {"`over_t`", "`good`"}, "over\\\\it": {"`over_that`"}, "over_good": {"`good`"}, "v2": {"`t`"},
	})
	view := func(v, name string) string {
		return "Couldn't execute 'SHOW FIELDS FROM `" + v + "`': View 'alex_a." + name + "' references invalid table(s) or column(s) or function(s) or definer/invoker of view lack rights to use them (1356)"
	}
	b := &brokenDump{
		defs: map[string]string{
			"a``b": view("a````b", "a``b"), "v1": view("v1", "v1"), "v2": view("v2", "v2"), "v3": view("v3", "v3"),
			"w": "Got error: 1449: The user specified as a definer ('x'@'localhost') does not exist when using LOCK TABLES of view `w`",
			"c": "Got error: 145: Table './alex_a/c' is marked as crashed and should be repaired when retrieving data from server",
			// As Percona Server 8.4 has it.
			"k": "Couldn't execute 'show create table `k`': Incorrect file format 'k' (130)",
			"m": "Couldn't execute 'show create table `m`': Unable to open underlying table which is differently defined or of non-MyISAM type or doesn't exist (1168)",
			"n": "Couldn't execute 'show create table `n`': Can't find file: 'n' (errno: 2 - No such file or directory) (1017)",
			"o": "Couldn't execute 'show create table `o`': File './alex_a/o.MYD' not found (OS errno 2 - No such file or directory) (29)",
		},
		rows: map[string]string{
			"t": "Error 1194: Table 't' is marked as crashed and should be repaired when dumping table `t` at row: 7",
			"u": "Error 1814: Tablespace has been discarded for table 'u' when dumping table `u` at row: 0",
		},
	}
	f.agent.StreamHook = func(_ context.Context, req agent.StreamRequest, w io.Writer) *agent.StreamResponse {
		if name := req.Args[len(req.Args)-1]; name == "alex_a" {
			return b.run(name, req, w)
		}
		io.WriteString(w, wholeDump) //nolint:errcheck // test double
		return &agent.StreamResponse{}
	}
	j, run := f.run(t, "server")
	const damaged = "1 database dumped without a table that is damaged: alex_a: "
	if j.Status != store.JobFailed || !strings.Contains(j.Error, "backup 01234567 is made, but "+damaged) || run.Status != "partial" || !strings.Contains(run.Error, damaged) || !strings.Contains(run.Error, "View 'alex_a.a``b' references invalid table(s)") {
		t.Fatalf("%s %s, %+v", j.Status, j.Error, run)
	}
	if want := "-- without a``b c k m n o over\\it over_t over_that t u v1 v2 v3 w\n" + wholeDump; f.dumps["incomplete/alex_a.sql"] != want || f.dumps["bob_shop.sql"] != wholeDump || len(f.dumps) != 3 {
		t.Errorf("the dumps: %v", f.dumps)
	}
	if left, err := os.ReadDir(filepath.Join(f.s.cfg.DataDir, "backups", "tmp")); err != nil || len(left) != 0 {
		t.Errorf("the run left its dumps there: %v, %v", left, err)
	}
	rows := 0
	for _, args := range b.args {
		if !slices.Contains(args, "--no-data") {
			rows++
		}
		if slices.Contains(args, "--no-data") != slices.Contains(args, "--force") {
			t.Errorf("a forced dump of the rows: %v", args)
		}
	}
	if rows != 4 {
		t.Errorf("%d dumps of the rows, want the first, the two that broke off in them and the last: %v", rows, b.args)
	}
	log := f.lastJobLog("backup.run")
	for _, name := range []string{"`v1`", "`v3`", "`w`", "`k`", "dumping table `t` at row: 7", "dumping table `u` at row: 0", "the view `over_t` is over it", "the view `over_that` is over it"} {
		if !strings.Contains(log, name) {
			t.Errorf("the job's log does not name %s: %s", name, log)
		}
	}
	if strings.Contains(log, "/usr/bin/;") {
		t.Errorf("the job's log: %s", log)
	}

	// A view has no rows of anybody's, a MERGE table those of others, and a
	// table that is gone by now has none: that is no loss, and the job is done.
	was := b.defs
	b.defs, b.rows, b.args = map[string]string{"v1": view("v1", "v1"), "gone": "Couldn't execute 'show create table `gone`': Table 'alex_a.gone' doesn't exist (1146)", "m": was["m"]}, nil, nil
	j, run = f.run(t, "server")
	if j.Status != store.JobDone || run.Status != "partial" || !strings.HasPrefix(run.Error, "1 database dumped without what is broken in it: alex_a: ") || f.dumps["alex_a.sql"] != "-- without gone m v1\n"+wholeDump {
		t.Errorf("without a view: %s %s, %+v, %v", j.Status, j.Error, run, f.dumps)
	}
	// Where MySQL does not say what it was, it may have been a table.
	hook := f.agent.ToolHook
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name == "mysql" {
			return &agent.ToolResponse{ExitCode: 1, Output: "ERROR 1040 (HY000): Too many connections"}
		}
		return hook(req)
	}
	j, run = f.run(t, "server")
	if log := f.lastJobLog("backup.run"); j.Status != store.JobFailed || !strings.Contains(run.Error, damaged) || f.dumps["incomplete/alex_a.sql"] == "" || !strings.Contains(log, "whether there are views over it cannot be told: ") {
		t.Errorf("no answer: %s %s, %+v, %v, %s", j.Status, j.Error, run, f.dumps, log)
	}
	f.agent.ToolHook, b.defs = hook, was

	// The connection lost meanwhile is no matter of the database's.
	b.other = " mysqldump: Couldn't execute 'show fields from `t`': MySQL server has gone away (2006)"
	j, run = f.run(t, "server")
	if _, ok := f.dumps["alex_a.sql"]; ok || j.Status != store.JobFailed || !strings.Contains(run.Error, "without 1 database: alex_a: ") || !strings.Contains(run.Error, "2006") {
		t.Errorf("a dump past a lost connection was kept: %s, %+v, %v", j.Status, run, f.dumps)
	}
	// Nor is anything of another database's, or without a name, or something
	// that is named again although it was left out.
	b.other = ""
	for _, said := range []string{"Got error: 1356: View 'bob_shop.v' references invalid table(s)", "Got error: 1146: a table is gone", view("again", "again")} {
		tries := 0
		f.agent.StreamHook = func(_ context.Context, req agent.StreamRequest, w io.Writer) *agent.StreamResponse {
			if req.Args[len(req.Args)-1] != "alex_a" {
				io.WriteString(w, wholeDump) //nolint:errcheck // test double
				return &agent.StreamResponse{}
			}
			tries++
			return &agent.StreamResponse{ExitCode: 2, Output: "mysqldump: " + said}
		}
		if j, run := f.run(t, "server"); j.Status != store.JobFailed || !strings.Contains(run.Error, "without 1 database: alex_a: ") || tries > 3 {
			t.Errorf("%q: %s, %+v after %d tries", said, j.Status, run, tries)
		}
	}
}

// A table kept locked has mysqldump wait, for a year by default. The others
// are dumped first, those of the same account too, and then the run waits so
// long for all of an account's databases together, not for each.
func TestBackupWaitsForAnAccountOnce(t *testing.T) {
	f := newBackupBed(t)
	f.s.dumpTimes.patience = 300 * time.Millisecond
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateDatabase(f.ctx, &store.Database{UserID: alex.ID, Name: "alex_z"}); err != nil {
		t.Fatal(err)
	}
	var asked []string
	f.agent.StreamHook = func(ctx context.Context, req agent.StreamRequest, w io.Writer) *agent.StreamResponse {
		name := req.Args[len(req.Args)-1]
		asked = append(asked, name)
		if name != "alex_a" && name != "alex_z" {
			io.WriteString(w, wholeDump) //nolint:errcheck // test double
			return &agent.StreamResponse{}
		}
		io.WriteString(w, "-- MySQL dump\n") //nolint:errcheck // test double
		w.(http.Flusher).Flush()
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Second):
		}
		return &agent.StreamResponse{}
	}
	began := time.Now()
	j, run := f.run(t, "server")
	if took := time.Since(began); took > 10*time.Second {
		t.Fatalf("the run waited %s for a locked table", took)
	}
	if j.Status != store.JobFailed || run.Status != "partial" || run.SnapshotID == "" {
		t.Fatalf("%s %s, %+v", j.Status, j.Error, run)
	}
	for _, want := range []string{"without 2 databases: ", "alex_z: mysqldump alex_z: the dump did not come on", "alex_a: not tried, "} {
		if !strings.Contains(run.Error, want) {
			t.Errorf("the run does not say %q: %s", want, run.Error)
		}
	}
	// alex_a is put off, and what is left of the account with it; then those
	// of them that have not been tried come first.
	if want := []string{"alex_a", "bob_shop", "alex_b", "alex_z"}; !slices.Equal(asked, want) || f.dumps["bob_shop.sql"] != wholeDump || f.dumps["alex_b.sql"] != wholeDump {
		t.Errorf("the dumps asked for: %v, want %v; saved: %v", asked, want, f.dumps)
	}
}

// Somebody who lets the dump of a database come just fast enough, a table at
// a time, does not get an hour for each of them: an account has so long for its
// dumps, and all of them have so long together. Who has the least goes first.
func TestBackupGivesTheTimeOut(t *testing.T) {
	f := newBackupBed(t)
	restic := f.agent.ToolHook
	sizes := map[string]int64{"alex_a": 3 << 10, "alex_b": 1 << 10, "bob_shop": 2 << 10}
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name != "mysql" || !strings.Contains(req.Stdin, "information_schema.SCHEMATA") {
			return restic(req)
		}
		out := "schema\tinformation_schema\t0\n"
		for name, n := range sizes {
			out += fmt.Sprintf("schema\t%s\t%d\n", name, n)
		}
		return &agent.ToolResponse{Output: out}
	}
	var asked []string
	paced := map[string]bool{"alex_a": true, "alex_b": true}
	f.agent.StreamHook = func(ctx context.Context, req agent.StreamRequest, w io.Writer) *agent.StreamResponse {
		name := req.Args[len(req.Args)-1]
		asked = append(asked, name)
		piece := make([]byte, 128<<10) // each 50 ms: more than twice dumpPace
		for i := 0; paced[name] && i < 400 && ctx.Err() == nil; i++ {
			w.Write(piece) //nolint:errcheck // test double
			w.(http.Flusher).Flush()
			time.Sleep(50 * time.Millisecond)
		}
		io.WriteString(w, wholeDump) //nolint:errcheck // test double
		return &agent.StreamResponse{}
	}
	f.s.dumpTimes = dumpTimes{patience: 5 * time.Second, account: 6 * time.Second, total: time.Minute}
	began := time.Now()
	j, run := f.run(t, "server")
	if took := time.Since(began); took > 12*time.Second {
		t.Errorf("the dumps took %s", took)
	}
	if j.Status != store.JobFailed || run.Status != "partial" || !strings.Contains(run.Error, "without 2 databases: ") || !strings.Contains(run.Error, errDumpLong.Error()) || f.dumps["bob_shop.sql"] != wholeDump {
		t.Fatalf("%s %s, %+v, dumps %d", j.Status, j.Error, run, len(f.dumps))
	}
	// Bob has less than Alex; each of Alex's has its second and a half, and
	// what is left of the six go to the first of them.
	if want := []string{"bob_shop", "alex_a", "alex_b", "alex_a"}; !slices.Equal(asked, want) {
		t.Errorf("the dumps asked for: %v, want %v", asked, want)
	}

	// All of them together.
	asked, paced = nil, map[string]bool{"bob_shop": true}
	sizes["bob_shop"] = 10 << 20
	f.s.dumpTimes = dumpTimes{patience: 5 * time.Second, account: time.Minute, total: 2 * time.Second}
	j, run = f.run(t, "server")
	if j.Status != store.JobFailed || run.Status != "partial" || !strings.Contains(run.Error, "without 1 database: bob_shop: not tried, ") || len(f.dumps) != 2 {
		t.Fatalf("%s %s, %+v, dumps %d", j.Status, j.Error, run, len(f.dumps))
	}
	if want := []string{"alex_a", "alex_b", "bob_shop"}; !slices.Equal(asked, want) {
		t.Errorf("the dumps asked for: %v, want %v", asked, want)
	}
}

// Two accounts whose dumps come on, but only just, and are large by their
// size on the disk, do not take the time of one that has still more: each has
// no more than its part of what is left for all.
func TestBackupLeavesTimeForTheLargest(t *testing.T) {
	f := newBackupBed(t)
	f.call(http.MethodPost, "/users", map[string]any{"login": "carol", "password": "Correct-Horse-9", "role": "user"}, http.StatusAccepted, nil)
	carol, err := f.db.GetUserByLogin(f.ctx, "carol")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateDatabase(f.ctx, &store.Database{UserID: carol.ID, Name: "carol_crm"}); err != nil {
		t.Fatal(err)
	}
	restic := f.agent.ToolHook
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name != "mysql" || !strings.Contains(req.Stdin, "information_schema.SCHEMATA") {
			return restic(req)
		}
		return &agent.ToolResponse{Output: "schema\tinformation_schema\t0\nschema\talex_a\t1073741824\nschema\talex_b\t0\nschema\tbob_shop\t2147483648\nschema\tcarol_crm\t4294967296\n"}
	}
	var asked []string
	f.agent.StreamHook = func(ctx context.Context, req agent.StreamRequest, w io.Writer) *agent.StreamResponse {
		name := req.Args[len(req.Args)-1]
		asked = append(asked, name)
		piece := make([]byte, 128<<10) // each 50 ms: more than twice dumpPace
		for i := 0; (name == "alex_a" || name == "bob_shop" || name == "carol_crm" && i < 20) && ctx.Err() == nil; i++ {
			w.Write(piece) //nolint:errcheck // test double
			w.(http.Flusher).Flush()
			time.Sleep(50 * time.Millisecond)
		}
		io.WriteString(w, wholeDump) //nolint:errcheck // test double
		return &agent.StreamResponse{}
	}
	f.s.dumpTimes = dumpTimes{patience: time.Minute, account: 5 * time.Second, total: 6 * time.Second}
	began := time.Now()
	j, run := f.run(t, "server")
	if took := time.Since(began); took > 12*time.Second {
		t.Errorf("the dumps took %s", took)
	}
	if j.Status != store.JobFailed || !strings.Contains(run.Error, "without 2 databases: ") || strings.Contains(run.Error, "carol_crm") || !strings.HasSuffix(f.dumps["carol_crm.sql"], wholeDump) || f.dumps["alex_b.sql"] != wholeDump {
		t.Errorf("%s %s, %+v, dumps %d", j.Status, j.Error, run, len(f.dumps))
	}
	if want := []string{"alex_a", "bob_shop", "carol_crm"}; !slices.Equal(asked[:3], want) {
		t.Errorf("the dumps asked for: %v, want %v first", asked, want)
	}
}

// The state of the database server the panel has on record says nothing about
// whether it can be dumped: it stays "error" after an install that failed on a
// server started again since, and such a run was done without one database.
func TestBackupDumpsWhateverTheRecordSays(t *testing.T) {
	f := newBackupBed(t)
	inst, err := f.db.GetDBInstance(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	inst.Status = "error"
	if err := f.db.UpsertDBInstance(f.ctx, inst); err != nil {
		t.Fatal(err)
	}
	f.agent.StreamOutput["mysqldump"] = wholeDump
	if j, run := f.run(t, "server"); j.Status != store.JobDone || run.Status != "done" || len(f.dumps) != 3 {
		t.Fatalf("%s %s, %+v, dumps %v", j.Status, j.Error, run, f.dumps)
	}
	// And where the server is not there, the run says so for each.
	f.agent.StreamHook = func(context.Context, agent.StreamRequest, io.Writer) *agent.StreamResponse {
		return &agent.StreamResponse{ExitCode: 2, Output: "mysqldump: Got error: 2002: Can't connect to local MySQL server through socket"}
	}
	if j, run := f.run(t, "server"); j.Status != store.JobFailed || run.Status != "partial" || !strings.Contains(run.Error, "without 3 databases") || len(f.dumps) != 0 {
		t.Fatalf("%s %s, %+v, dumps %v", j.Status, j.Error, run, f.dumps)
	}
}
