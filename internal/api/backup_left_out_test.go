package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// repoBed is a panel whose repository holds snapshots, as restic lists them,
// and may have a lock in it.
type repoBed struct {
	*backupBed
	mu     sync.Mutex
	snaps  []map[string]any
	list   string // what restic prints instead of them
	calls  []string
	forget []string // the arguments of the last retention
	backup func() *agent.ToolResponse
	// lock says whether a command is kept out, and how; unlock takes it off
	// unless it is alive.
	lock  func(cmd string) *agent.ToolResponse
	alive bool
}

func newRepoBed(t *testing.T) *repoBed {
	r := &repoBed{backupBed: newBackupBed(t)}
	r.s.machineName = func() (string, error) { return testHost, nil }
	r.agent.StreamOutput["mysqldump"] = wholeDump
	r.backup = func() *agent.ToolResponse { return r.made("0123456789abcdef", nil) }
	r.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name != "restic" {
			return nil
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		r.calls = append(r.calls, strings.Join(req.Args[:min(len(req.Args), 2)], " "))
		if req.Args[0] == "forget" {
			r.forget = req.Args
		}
		if req.Args[0] == "unlock" {
			if !r.alive {
				r.lock = nil
			}
			return &agent.ToolResponse{}
		}
		if r.lock != nil {
			if res := r.lock(req.Args[0]); res != nil {
				return res
			}
		}
		switch req.Args[0] {
		case "backup":
			return r.backup()
		case "snapshots":
			if r.list != "" {
				return &agent.ToolResponse{Output: r.list}
			}
			b, _ := json.Marshal(r.snaps)
			return &agent.ToolResponse{Output: "found 1 old cache directories in /var/cache\n" + string(b) + "\n"}
		}
		return &agent.ToolResponse{}
	}
	return r
}

// snap is a snapshot of the web root and of dumps, made days ago without what
// the patterns name.
func (r *repoBed) snap(id string, days int, dumps, without []string) map[string]any {
	paths := []string{"/var/www", "/etc/monopanel"}
	for _, d := range dumps {
		paths = append(paths, filepath.Join(r.s.cfg.DataDir, "backups", "tmp", "run-"+id[:2], d+".sql"))
	}
	return map[string]any{
		"id": id + "ffffffff", "short_id": id, "hostname": testHost, "paths": paths, "tags": []string{"monopanel", "scope=server"},
		"time":     time.Now().Add(-time.Duration(days)*24*time.Hour + time.Hour).Format(time.RFC3339Nano),
		"excludes": append([]string{"/var/www/.restore"}, without...),
	}
}

// made is what a backup prints that made the snapshot id: with nothing in it
// but what earlier ones had, unless the test puts it into the list.
func (r *repoBed) made(id string, before []string, after ...string) *agent.ToolResponse {
	lines := append(slices.Clone(before), `{"message_type":"summary","snapshot_id":"`+id+`","total_files_processed":1}`)
	return &agent.ToolResponse{Output: strings.Join(append(lines, after...), "\n") + "\n"}
}

func (r *repoBed) ran() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.calls
	r.calls = nil
	return out
}

// A restic that was killed leaves its lock in the repository. Where it keeps
// restic out, the dead ones are taken off and it is run once more; one that is
// alive stays, and what a file is called is no lock.
func TestResticTakesDeadLocksOff(t *testing.T) {
	r := newRepoBed(t)
	old := &agent.ToolResponse{ExitCode: 1, Output: "unable to create lock in backend: repository is already locked exclusively by PID 1738 on web-01 by root (UID 0, GID 0)\nlock was created at 2026-12-27 03:11:09 (4h2m1s ago)\nstorage ID d395ab13\nthe `unlock` command can be used to remove stale locks\n"}
	now := &agent.ToolResponse{ExitCode: 11, Output: `{"message_type":"exit_error","code":11,"message":"Fatal: unable to create lock in backend"}` + "\n"}
	whole := []string{"cat config", "backup --json", "snapshots --json", "forget --prune"}
	for _, c := range []struct {
		name  string
		lock  func(cmd string) *agent.ToolResponse
		alive bool
		want  []string
		fails string
	}{
		{"none", nil, false, whole, ""},
		{"of a prune", func(string) *agent.ToolResponse { return old }, false, slices.Insert(slices.Clone(whole), 0, "cat config", "unlock"), ""},
		{"of a prune, restic 0.17", func(string) *agent.ToolResponse { return now }, false, slices.Insert(slices.Clone(whole), 0, "cat config", "unlock"), ""},
		{"of a backup", func(cmd string) *agent.ToolResponse {
			if cmd != "forget" {
				return nil
			}
			return old
		}, false, []string{"cat config", "backup --json", "snapshots --json", "forget --prune", "unlock", "forget --prune"}, ""},
		{"of a prune that runs", func(string) *agent.ToolResponse { return old }, true, []string{"cat config", "unlock", "cat config"}, "already locked"},
	} {
		r.lock, r.alive = c.lock, c.alive
		j, run := r.run(t, "server")
		if got := r.ran(); !slices.Equal(got, c.want) {
			t.Errorf("a lock %s: restic ran %q, want %q", c.name, got, c.want)
		}
		if c.fails == "" && (j.Status != store.JobDone || run.Status != "done") || c.fails != "" && (j.Status != store.JobFailed || !strings.Contains(run.Error, c.fails)) {
			t.Errorf("a lock %s: %s %s, %+v", c.name, j.Status, j.Error, run)
		}
	}
	r.lock = nil
	r.backup = func() *agent.ToolResponse {
		res := r.made("0123456789abcdef", []string{`{"message_type":"error","error":{"message":"open: permission denied"},"item":"/var/www/alex/repository is already locked by me"}`})
		res.ExitCode = 3
		return res
	}
	if j, _ := r.run(t, "server"); j.Status != store.JobDone || slices.Contains(r.ran(), "unlock") {
		t.Errorf("a file's name was taken for a lock: %s %s", j.Status, j.Error)
	}
}

// What the agent leaves out of a snapshot for the others' sake is named on
// the run, the first of many, and that the backup had to begin again is in the
// job's log. What restic said before that is of a run that does not count. A
// home that is not in it as a whole fails the job, as a database does.
func TestBackupSaysWhatTheAgentLeftOut(t *testing.T) {
	r := newRepoBed(t)
	r.backup = func() *agent.ToolResponse {
		res := r.made("0123456789abcdef", []string{
			`{"message_type":"error","error":{"message":"context canceled"},"item":"/var/www/alex/old"}`, "",
			`monopanel-agent: "/var/www/bob" kept the backup busy (busy); it begins again without that`, "",
			`{"message_type":"error","error":{"message":"permission denied"},"item":"/var/www/alex/new"}`,
			`{"message_type":"left_out","count":7,"whole":7,"left_out":[{"path":"a file's name","bytes":1}]}`,
		}, "", `{"message_type":"left_out","count":7,"whole":4,"left_out":[{"path":"/var/www/bob","bytes":1,"why":"busy","whole":true},{"path":"/var/www/carol","bytes":1,"why":"grew","whole":true},{"path":"/var/www/dave","bytes":0,"why":"waits","whole":true},{"path":"/var/www/alex/x\ny","bytes":16492674416640}]}`)
		res.ExitCode = 3
		return res
	}
	r.list = "null\n"
	j, run := r.run(t, "server")
	whole := "the snapshot is without all of 4 folders: /var/www/bob (the backup came to no end with it); /var/www/carol (it grew while it was read); /var/www/dave (it kept the backup waiting at its files) and 1 more"
	want := whole + "; the snapshot is without 3 paths that would have kept the backup far longer than what is there explains (files of holes, hard links, clones): /var/www/alex/xy (15.0 TB too much) and 2 more; " +
		"restic exit 3: the snapshot lacks 1 path restic could not read: /var/www/alex/new: permission denied"
	if j.Status != store.JobFailed || !strings.HasSuffix(j.Error, "backup 01234567 is made, but "+whole) || run.Status != "partial" || run.Error != want {
		t.Fatalf("%s %s, %+v", j.Status, j.Error, run)
	}
	if log := r.lastJobLog("backup.run"); !strings.Contains(log, `warning: "/var/www/bob" kept the backup busy (busy); it begins again without that`) {
		t.Errorf("the job's log: %s", log)
	}
	// Paths in a home are not all of it.
	for line, want := range map[string]string{
		`"count":1,"left_out":[{"path":"/var/www/alex/x","bytes":2048}]`: "(files of holes, hard links, clones): /var/www/alex/x (2.0 KB too much)",
		`"count":2,"left_out":[]`: "without 2 paths that would have kept the backup far longer than what is there explains (files of holes, hard links, clones)",
	} {
		r.backup = func() *agent.ToolResponse {
			return r.made("0123456789abcdef", nil, `{"message_type":"left_out",`+line+`}`)
		}
		if j, run := r.run(t, "server"); j.Status != store.JobDone || run.Status != "partial" || !strings.HasSuffix(run.Error, want) {
			t.Errorf("%s: %s %s, %+v", line, j.Status, j.Error, run)
		}
	}
	// What stands before restic's summary is not the agent's to say so.
	r.backup = func() *agent.ToolResponse {
		return r.made("0123456789abcdef", []string{`{"message_type":"left_out","count":7,"left_out":[{"path":"a file's name","bytes":1}]}`})
	}
	if j, run := r.run(t, "server"); j.Status != store.JobDone || run.Status != "done" {
		t.Errorf("a file's name was taken for the agent's word: %s %s, %+v", j.Status, j.Error, run)
	}
}

// Retention counts snapshots. While the newest of a scope lack a database, or a
// home as a whole, the last one that has it stays, and what was made since: for
// a month, and only when there is one. Everything older goes as ever. It is about
// every scope of this server's, whichever ran, and about no other server's.
func TestRetentionKeepsTheLastSnapshotWithIt(t *testing.T) {
	r := newRepoBed(t)
	all := []string{"alex_a", "alex_b", "bob_shop"}
	const made = "0123456789abcdef"
	this := func(dumps, without []string) map[string]any {
		s := r.snap("01234567", 0, dumps, without)
		s["id"] = made + "0123"
		return s
	}
	of := func(host, scope string, s map[string]any) map[string]any {
		s["hostname"], s["tags"] = host, []string{"scope=" + scope, "monopanel"}
		return s
	}
	elsewhere := of("web-77", "server", r.snap("aaaaaaaa", 1, all, nil))
	// The run of an account, all there, after one of the server that was not.
	bobs := func(newest map[string]any, earlier ...map[string]any) []map[string]any {
		return append(earlier, newest, of(testHost, "user:bob", this(all[2:], nil)))
	}
	lost := func(name string) func(agent.StreamRequest) bool {
		return func(req agent.StreamRequest) bool { return req.Args[len(req.Args)-1] == name }
	}
	const alex = `{"message_type":"left_out","count":1,"whole":1,"left_out":[{"path":"/var/www/alex","bytes":1,"whole":true}]}`
	for _, c := range []struct {
		name   string
		lost   func(agent.StreamRequest) bool
		left   string
		snaps  []map[string]any
		list   string
		within string
		what   string // the run's own snapshot lacks; behind a scope, that one's newest does
	}{
		{"nothing is missing", nil, "", []map[string]any{this(all, nil), r.snap("bbbbbbbb", 1, all, nil)}, "", "", ""},
		{"a database an earlier one has", lost("alex_a"), "", []map[string]any{r.snap("cccccccc", 9, all, nil), r.snap("bbbbbbbb", 1, all[1:], nil), this(all[1:], nil)}, "", "10d", "alex_a"},
		{"a database none has", lost("alex_a"), "", []map[string]any{r.snap("bbbbbbbb", 1, all[1:], nil), this(all[1:], nil)}, "", "", ""},
		{"a database another server has", lost("alex_a"), "", []map[string]any{elsewhere, this(all[1:], nil)}, "", "", ""},
		{"a database that has been missing for a month", lost("alex_a"), "", []map[string]any{r.snap("cccccccc", 31, all, nil), r.snap("bbbbbbbb", 1, all[1:], nil), this(all[1:], nil)}, "", "", ""},
		{"a home an earlier one has", nil, alex, []map[string]any{r.snap("cccccccc", 2, all, []string{"/var/www/alex/holes"}), r.snap("bbbbbbbb", 1, all, []string{"/var/www/alex/*"}), this(all, []string{"/var/www/alex/*"})}, "", "3d", "/var/www/alex"},
		{"a home none has", nil, alex, []map[string]any{r.snap("bbbbbbbb", 1, all, []string{"/var/www/alex/*"}), this(all, []string{"/var/www/alex/*"})}, "", "", ""},
		{"a file", nil, alex, []map[string]any{r.snap("bbbbbbbb", 1, all, nil), this(all, []string{"/var/www/alex/holes"})}, "", "", ""},
		{"a home and a database", lost("bob_shop"), alex, []map[string]any{r.snap("cccccccc", 20, all, nil), r.snap("bbbbbbbb", 5, all[:2], nil), this(all[:2], []string{"/var/www/alex/*"})}, "", "21d", "bob_shop; /var/www/alex"},
		{"a dump without a table", nil, "", []map[string]any{r.snap("cccccccc", 9, all, nil), without(r.snap("bbbbbbbb", 1, all, nil), "alex_a"), without(this(all, nil), "alex_a")}, "", "", ""},
		{"a home of another scope", nil, "", bobs(r.snap("bbbbbbbb", 1, all, []string{"/var/www/alex/*"}), r.snap("cccccccc", 12, all, nil)), "", "13d", "server: /var/www/alex"},
		{"a database of another scope", nil, "", bobs(r.snap("bbbbbbbb", 1, all[1:], nil), r.snap("cccccccc", 5, all, nil)), "", "6d", "server: alex_a"},
		{"a table of another scope", nil, "", bobs(without(r.snap("bbbbbbbb", 1, all, nil), "alex_a"), r.snap("cccccccc", 5, all, nil)), "", "6d", "server: alex_a"},
		{"a database of another scope, removed since", nil, "", bobs(r.snap("bbbbbbbb", 1, all, nil), r.snap("cccccccc", 5, append([]string{"alex_old"}, all...), nil)), "", "", ""},
		{"a home of another server's scope", nil, "", bobs(of("web-77", "server", r.snap("bbbbbbbb", 1, all, []string{"/var/www/alex/*"})), of("web-77", "server", r.snap("cccccccc", 12, all, nil))), "", "", ""},
		{"homes of two scopes", nil, alex, []map[string]any{
			of(testHost, "site:shop.example.com", r.snap("eeeeeeee", 20, all[:2], nil)), of(testHost, "site:shop.example.com", r.snap("dddddddd", 3, all[:1], nil)),
			r.snap("cccccccc", 9, all, nil), this(all, []string{"/var/www/alex/*"}),
		}, "", "21d", "/var/www/alex"},
		{"no list to be had", lost("alex_a"), "", nil, "nothing of the kind\n", "32d", "?"},
	} {
		r.snaps, r.list, r.forget = c.snaps, c.list, nil
		r.agent.StreamHook = streamFails(c.lost)
		r.backup = func() *agent.ToolResponse { return r.made(made, nil, c.left) }
		_, run := r.run(t, "server")
		rest := []string{"--host", testHost}
		if c.within != "" {
			rest = append(rest, "--keep-within", c.within)
		}
		if len(r.forget) < 12 || !slices.Equal(r.forget[12:], rest) {
			t.Errorf("%s: the retention was asked for with %q", c.name, r.forget)
		}
		log, said := r.lastJobLog("backup.run"), strings.Contains(run.Error, "no snapshot since ")
		switch scope, what, other := strings.Cut(c.what, ": "); {
		case c.what == "?":
			if said || !strings.Contains(log, "warning: whether an earlier snapshot has what the newest ones lack cannot be told, and those since ") {
				t.Errorf("%s: %q, log %s", c.name, run.Error, log)
			}
		case other:
			// It is not this run that lacks something.
			if run.Status != "done" || run.Error != "" || !strings.Contains(log, ", for the newest of "+scope+" lacks what one of them has: "+what+"\n") {
				t.Errorf("%s: %+v, log %s", c.name, run, log)
			}
		case said != (c.what != "") || said && !strings.Contains(run.Error, ", for one has what this one lacks: "+c.what):
			t.Errorf("%s: %q", c.name, run.Error)
		}
	}
	// A table the run itself could not read.
	torn := &brokenDump{rows: map[string]string{"t": "Error 1194: Table 't' is marked as crashed and should be repaired when dumping table `t` at row: 7"}}
	r.agent.StreamHook = func(_ context.Context, req agent.StreamRequest, w io.Writer) *agent.StreamResponse {
		if name := req.Args[len(req.Args)-1]; name == "alex_a" {
			return torn.run(name, req, w)
		}
		io.WriteString(w, wholeDump) //nolint:errcheck // test double
		return &agent.StreamResponse{}
	}
	r.snaps, r.list = []map[string]any{r.snap("cccccccc", 5, all, nil), without(this(all, nil), "alex_a")}, ""
	r.backup = func() *agent.ToolResponse { return r.made(made, nil) }
	if _, run := r.run(t, "server"); !slices.Equal(r.forget[12:], []string{"--host", testHost, "--keep-within", "6d"}) || !strings.Contains(run.Error, ", for one has what this one lacks: alex_a") {
		t.Errorf("a table of the run's own: %+v, the retention was asked for with %q", run, r.forget)
	}
	// Who made the snapshot restic says: an older one knows no RESTIC_HOST.
	r.snaps, r.list = []map[string]any{of("web-01.example.com", "server", this(all, nil))}, ""
	r.agent.StreamHook, r.backup = streamFails(nil), func() *agent.ToolResponse { return r.made(made, nil) }
	if _, run := r.run(t, "server"); run.Status != "done" || !slices.Equal(r.forget[12:], []string{"--host", "web-01.example.com"}) {
		t.Errorf("%+v, the retention was asked for with %q", run, r.forget)
	}
}

// without is a snapshot whose dump of a database goes without a table.
func without(snap map[string]any, name string) map[string]any {
	paths := slices.Clone(snap["paths"].([]string))
	for i, p := range paths {
		if filepath.Base(p) == name+".sql" {
			paths[i] = filepath.Join(filepath.Dir(p)+agent.IncompleteDumps, name+".sql")
		}
	}
	snap["paths"] = paths
	return snap
}

// A restore says what its snapshot has not. latest goes back to the newest one
// that holds the scope, not one that went without it.
func TestRestoreFromASnapshotThatWentWithout(t *testing.T) {
	r := newRepoBed(t)
	r.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	home := "/var/www/alex"
	site := home + "/data/www/shop.example.com"
	all := []string{"alex_a", "alex_b", "bob_shop"}
	r.snaps = []map[string]any{
		r.snap("aaaaaaaa", 4, all, nil),
		r.snap("bbbbbbbb", 3, all[1:], []string{site + `/up\[1\]/*`, "/var/www/bob/*"}),
		without(r.snap("cccccccc", 2, all, []string{home + "/*"}), "bob_shop"),
	}
	const bobs = "the damaged tables of the database bob_shop"
	var list []apitypes.Snapshot
	r.call(http.MethodGet, "/backups/targets/local/snapshots", nil, http.StatusOK, &list)
	if len(list) != 3 || len(list[0].LeftOut) != 0 || !slices.Equal(list[1].LeftOut, []string{site + "/up[1]/", "/var/www/bob/"}) || !slices.Equal(list[2].LeftOut, []string{home + "/", bobs}) {
		t.Fatalf("the snapshots: %+v", list)
	}
	for _, c := range []struct {
		body  map[string]any
		snap  string // the one restored; "" for a refusal
		says  string // of the refusal, or in the job's log
		quiet bool   // the job's log says nothing of the kind
	}{
		{map[string]any{"snapshot": "latest", "scope": "user:alex", "in_place": true}, "bbbbbbbb", site + "/up[1]/, a dump of the database alex_a", false},
		{map[string]any{"snapshot": "latest", "scope": "user:bob"}, "cccccccc", bobs, false},
		{map[string]any{"snapshot": "latest", "scope": "db:bob_shop", "in_place": true}, "cccccccc", bobs, false},
		{map[string]any{"snapshot": "aaaaaaaa", "scope": "db:bob_shop"}, "aaaaaaaa", "", true},
		{map[string]any{"snapshot": "latest", "scope": "site:shop.example.com"}, "bbbbbbbb", site + "/up[1]/", false},
		{map[string]any{"snapshot": "latest", "scope": "db:alex_a"}, "cccccccc", "", true},
		{map[string]any{"snapshot": "cccccccc", "scope": "user:alex"}, "", "snapshot cccccccc is without " + home, false},
		{map[string]any{"snapshot": "cccccccc", "scope": "site:shop.example.com"}, "", "snapshot cccccccc is without " + site, false},
		{map[string]any{"snapshot": "aaaaaaaa", "scope": "user:alex"}, "aaaaaaaa", "", true},
		{map[string]any{"snapshot": "bbbbbbbb", "include": []string{site + "/up[1]/a.jpg"}}, "", "is without " + site + "/up[1]/a.jpg", false},
		{map[string]any{"snapshot": "bbbbbbbb", "include": []string{site + "/up[1]"}}, "", "is without", false},
		{map[string]any{"snapshot": "bbbbbbbb", "include": []string{site + "/up[1]2"}}, "bbbbbbbb", "", true},
		{map[string]any{"snapshot": "bbbbbbbb", "include": []string{home + "/data"}, "in_place": true}, "bbbbbbbb", site + "/up[1]/", false},
		{map[string]any{"snapshot": "latest"}, "cccccccc", home + "/, " + bobs, false},
	} {
		c.body["target"] = "local"
		status, raw := r.do(http.MethodPost, "/backups/restore", c.body)
		if c.snap == "" {
			if status != http.StatusUnprocessableEntity || !strings.Contains(string(raw), c.says) {
				t.Errorf("%v: %d %s", c.body, status, raw)
			}
			continue
		}
		var ref apitypes.JobRef
		if status != http.StatusAccepted || json.Unmarshal(raw, &ref) != nil {
			t.Errorf("%v: %d %s", c.body, status, raw)
			continue
		}
		r.waitJob(ref.JobID)
		if got := r.ran(); !slices.Contains(got, "restore "+c.snap) && !slices.Contains(got, "restore "+c.snap+"ffffffff") {
			t.Errorf("%v: restic ran %q", c.body, got)
		}
		const line = "the snapshot is without a part of this"
		if log := r.lastJobLog("backup.restore"); strings.Contains(log, line) == c.quiet || !strings.Contains(log, c.says) {
			t.Errorf("%v: the job's log: %s", c.body, log)
		}
	}
	os.RemoveAll(filepath.Join(r.s.cfg.DataDir, "backups", "tmp")) //nolint:errcheck // the test's own directory
}

// An answer that holds no list is no empty repository: nobody is told that
// there is nothing to restore. null is one.
func TestSnapshotsThatCannotBeListed(t *testing.T) {
	r := newRepoBed(t)
	for _, c := range []struct {
		out    string
		status int
	}{
		{"null\n", http.StatusOK},
		{"[]\n", http.StatusOK},
		{"unable to open cache: no space\n[]\n", http.StatusOK},
		{"\n", http.StatusBadGateway},
		{`"/var/www/alex/` + strings.Repeat("x", 100) + "\"]}]\n", http.StatusBadGateway},
		{"[]trailing\n", http.StatusBadGateway},
	} {
		r.list = c.out
		if status, raw := r.do(http.MethodGet, "/backups/targets/local/snapshots", nil); status != c.status || status == http.StatusOK && strings.TrimSpace(string(raw)) != "[]" {
			t.Errorf("%.40q: %d %s", c.out, status, raw)
		}
	}
}
