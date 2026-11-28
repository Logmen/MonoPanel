package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// A restore by scope finds its paths and dumps in the snapshot: an account
// is its home and its databases, a site its files, a database its dump. In
// place, a database's dump is loaded back as the database's own account —
// auth_socket while it loads, its own password hash after — through the
// DEFINER filter, and the restored dump goes; aside it is a file. What the
// snapshot does not hold, or a scope with paths besides, is refused.
func TestRestoreByScope(t *testing.T) {
	f := newSiteFixture(t)
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	d := &store.Database{UserID: alex.ID, Name: "alex_shop"}
	if err := f.db.CreateDatabase(f.ctx, d); err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateDBUser(f.ctx, &store.DBUser{UserID: alex.ID, DatabaseID: &d.ID, Name: "alex_shop", Host: "localhost", AuthPlugin: "caching_sha2_password"}); err != nil {
		t.Fatal(err)
	}
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "local", "type": "local", "repository": "/srv/backup"}, http.StatusCreated, nil)

	dump := filepath.Join(f.s.cfg.DataDir, "backups", "tmp", "run-5", "alex_shop.sql")
	snap, _ := json.Marshal([]map[string]any{{"id": "abcdef0123456789", "short_id": "abcdef01", "time": "2026-11-27T03:00:00Z", "paths": []string{"/var/www", "/etc/monopanel", dump}, "tags": []string{"monopanel", "scope=server"}}})
	var mu sync.Mutex
	var sqls, restores []string
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case req.Name == "restic" && len(req.Args) > 0 && req.Args[0] == "snapshots":
			return &agent.ToolResponse{Output: string(snap) + "\n"}
		case req.Name == "restic" && len(req.Args) > 0 && req.Args[0] == "restore":
			restores = append(restores, strings.Join(req.Args, " "))
			// In place, the dump comes back to where the run wrote it.
			if slices.Contains(req.Args, "/") && slices.Contains(req.Args, dump) {
				os.MkdirAll(filepath.Dir(dump), 0o750)                                                                    //nolint:errcheck // the test's own directory
				os.WriteFile(dump, []byte("CREATE VIEW v AS SELECT 1;\n/*!50013 DEFINER=`root`@`localhost` */\n"), 0o640) //nolint:errcheck // the test's own directory
			}
			return &agent.ToolResponse{}
		case req.Name == "mysql":
			sqls = append(sqls, req.Stdin)
			if strings.Contains(req.Stdin, "HEX(authentication_string)") {
				return &agent.ToolResponse{Output: "caching_sha2_password\t2441243030350A\n"}
			}
		}
		return nil
	}
	restore := func(body map[string]any, want int) string {
		t.Helper()
		body["target"], body["snapshot"] = "local", "abcdef01"
		status, raw := f.do(http.MethodPost, "/backups/restore", body)
		if status != want {
			t.Fatalf("%v: %d %s", body, status, raw)
		}
		var ref struct {
			JobID int64 `json:"job_id"`
		}
		json.Unmarshal(raw, &ref) //nolint:errcheck // checked by the caller
		if want == http.StatusAccepted {
			if j := f.waitJob(ref.JobID); j.Status != store.JobDone {
				t.Fatalf("%v: %s %s", body, j.Status, j.Error)
			}
		}
		return string(raw)
	}

	// A database in place: its dump back, loaded as its account, gone after.
	restore(map[string]any{"scope": "db:alex_shop", "in_place": true}, http.StatusAccepted)
	mu.Lock()
	if len(restores) != 1 || !strings.Contains(restores[0], "--target / --include "+dump) {
		t.Errorf("restic restore %q", restores)
	}
	var socket, back bool
	for _, q := range sqls {
		socket = socket || strings.Contains(q, "ALTER USER 'alex_shop'@'localhost' IDENTIFIED WITH auth_socket AS 'root'")
		back = back || strings.Contains(q, "ALTER USER 'alex_shop'@'localhost' IDENTIFIED WITH caching_sha2_password AS 0x2441243030350A")
	}
	mu.Unlock()
	if !socket || !back {
		t.Errorf("the account was not lent and given back: %q", sqls)
	}
	var loaded *agenttestStream
	for _, st := range f.agent.Streams() {
		if st.Direction == "in" && st.Name == "mysql" {
			s := agenttestStream{args: strings.Join(st.Args, " "), head: string(st.Head)}
			loaded = &s
		}
	}
	if loaded == nil || loaded.args != "--protocol=socket --binary-mode --local-infile=0 --user=alex_shop alex_shop" || !strings.Contains(loaded.head, "DEFINER=CURRENT_USER") {
		t.Errorf("the dump was not loaded as its account through the filter: %+v", loaded)
	}
	if _, err := os.Stat(filepath.Dir(dump)); !os.IsNotExist(err) {
		t.Errorf("the restored dump or its run's directory stays: %v", err)
	}

	// An account aside: its home and its database's dump, nothing loaded.
	mu.Lock()
	restores = nil
	mu.Unlock()
	streams := len(f.agent.Streams())
	restore(map[string]any{"scope": "user:alex"}, http.StatusAccepted)
	mu.Lock()
	if len(restores) != 1 || !strings.Contains(restores[0], "--include /var/www/alex") || !strings.Contains(restores[0], "--include "+dump) || !strings.Contains(restores[0], "--target "+filepath.Join(agent.RestoreDir, "abcdef01")+" ") {
		t.Errorf("account aside: %q", restores)
	}
	mu.Unlock()
	if len(f.agent.Streams()) != streams {
		t.Error("a restore aside loaded a database")
	}

	// A site in place: its files alone.
	mu.Lock()
	restores = nil
	mu.Unlock()
	restore(map[string]any{"scope": "site:shop.example.com", "in_place": true}, http.StatusAccepted)
	mu.Lock()
	if len(restores) != 1 || !strings.HasSuffix(restores[0], "--target / --include /var/www/alex/data/www/shop.example.com") {
		t.Errorf("site in place: %q", restores)
	}
	mu.Unlock()

	// Refused: a database the panel has not, one the snapshot holds no dump
	// of, a scope with paths, the whole snapshot in place.
	restore(map[string]any{"scope": "db:nothing", "in_place": true}, http.StatusUnprocessableEntity)
	if err := f.db.CreateDatabase(f.ctx, &store.Database{UserID: alex.ID, Name: "alex_blog"}); err != nil {
		t.Fatal(err)
	}
	if out := restore(map[string]any{"scope": "db:alex_blog"}, http.StatusUnprocessableEntity); !strings.Contains(out, "holds no dump of the database alex_blog") {
		t.Errorf("no dump: %s", out)
	}
	restore(map[string]any{"scope": "user:alex", "include": []string{"/var/www/alex"}}, http.StatusUnprocessableEntity)
	restore(map[string]any{"scope": "server", "in_place": true}, http.StatusUnprocessableEntity)
}

type agenttestStream struct{ args, head string }

// A directory of a snapshot as restic ls --json prints it (struct_type of
// restic 0.16, message_type of 0.17): the directory itself left out, its own
// entries only, directories first; a file asked for is its one entry; output
// the agent cut at its start says so. A path the snapshot does not hold —
// restic prints its line alone — is not found; an empty directory is.
func TestParseSnapshotLs(t *testing.T) {
	out := `{"time":"2026-11-27T03:00:00Z","paths":["/var/www"],"struct_type":"snapshot"}
{"name":"alex","type":"dir","path":"/var/www/alex","mtime":"2026-11-01T00:00:00Z","struct_type":"node"}
{"name":"z.txt","type":"file","path":"/var/www/alex/z.txt","size":12,"mtime":"2026-11-02T00:00:00Z","message_type":"node"}
{"name":"data","type":"dir","path":"/var/www/alex/data","message_type":"node"}
{"name":"a.php","type":"file","path":"/var/www/alex/a.php","size":5,"message_type":"node"}
{"name":"deep","type":"file","path":"/var/www/alex/data/deep","size":1,"message_type":"node"}
`
	l, found := parseSnapshotLs("/var/www/alex", out)
	var got []string
	for _, e := range l.Entries {
		got = append(got, e.Type+":"+e.Name)
	}
	if strings.Join(got, " ") != "dir:data file:a.php file:z.txt" || l.Truncated || !found {
		t.Errorf("entries %v, truncated %v, found %v", got, l.Truncated, found)
	}
	if l.Entries[2].Size != 12 || l.Entries[2].MTime == "" {
		t.Errorf("z.txt: %+v", l.Entries[2])
	}
	f, found := parseSnapshotLs("/var/www/alex/z.txt", `{"name":"z.txt","type":"file","path":"/var/www/alex/z.txt","size":12,"struct_type":"node"}`)
	if len(f.Entries) != 1 || f.Entries[0].Path != "/var/www/alex/z.txt" || !found {
		t.Errorf("a file: %+v %v", f.Entries, found)
	}
	cut, found := parseSnapshotLs("/var/www", "[...truncated...]\n"+`ame":"x","type":"dir","path":"/var/www/x"}`+"\n"+`{"name":"y","type":"dir","path":"/var/www/y","struct_type":"node"}`)
	if !cut.Truncated || len(cut.Entries) != 1 || cut.Entries[0].Name != "y" || !found {
		t.Errorf("cut: %+v %v", cut, found)
	}
	snapLine := `{"time":"2026-11-27T03:00:00Z","paths":["/var/www/alex"],"id":"ab","struct_type":"snapshot"}` + "\n"
	if l, found := parseSnapshotLs("/var/www/alex/missing.txt", snapLine); found || len(l.Entries) != 0 {
		t.Errorf("a path the snapshot does not hold: %+v %v", l, found)
	}
	if l, found := parseSnapshotLs("/var/www/alex/.ssh", snapLine+`{"name":".ssh","type":"dir","path":"/var/www/alex/.ssh","struct_type":"node"}`); !found || len(l.Entries) != 0 {
		t.Errorf("an empty directory: %+v %v", l, found)
	}
	if _, found := parseSnapshotLs("/", snapLine+`{"name":"var","type":"dir","path":"/var","struct_type":"node"}`); !found {
		t.Error("/ holds the rest")
	}
}

// The listing asks restic for one directory, and at the top shows the
// snapshot's own paths — a dump with its size and time, from the listing of
// its run's directory, not as "0 B"; a path that is not clean is refused; a
// path the snapshot does not hold, and a snapshot the repository does not,
// are a 404 with a directory or without; latest is the newest snapshot of
// the panel's, at the top and below it.
func TestSnapshotLsEndpoint(t *testing.T) {
	f := newSiteFixture(t)
	f.call(http.MethodPost, "/backups/targets", map[string]any{"name": "local", "type": "local", "repository": "/srv/backup"}, http.StatusCreated, nil)
	dump := "/var/lib/monopanel/backups/tmp/run-5/alex_shop.sql"
	full := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	snap, _ := json.Marshal([]map[string]any{
		{"id": full, "short_id": "abcdef01", "time": "2026-11-27T03:00:00+05:00", "hostname": testHost, "paths": []string{"/var/www", dump}, "tags": []string{"monopanel"}},
		{"id": "0123456789abcdef", "short_id": "01234567", "time": "2026-11-26T23:00:00Z", "hostname": testHost, "paths": []string{"/var/www/alex"}, "tags": []string{"monopanel"}},
	})
	f.ownHost()
	var asked []string
	var mu sync.Mutex
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name != "restic" || len(req.Args) == 0 {
			return nil
		}
		mu.Lock()
		asked = append(asked, strings.Join(req.Args, " "))
		mu.Unlock()
		switch req.Args[0] {
		case "snapshots":
			return &agent.ToolResponse{Output: string(snap) + "\n"}
		case "ls":
			head := `{"time":"2026-11-27T03:00:00Z","paths":["/var/www"],"struct_type":"snapshot"}` + "\n"
			switch {
			case !slices.Contains([]string{full, "abcdef01", "0123456789abcdef"}, req.Args[2]):
				return &agent.ToolResponse{ExitCode: 1, Output: `Fatal: no matching ID found for prefix "` + req.Args[2] + `"`}
			case req.Args[3] == filepath.Dir(dump):
				return &agent.ToolResponse{Output: head + `{"name":"run-5","type":"dir","path":"/var/lib/monopanel/backups/tmp/run-5","struct_type":"node"}` + "\n" + `{"name":"alex_shop.sql","type":"file","path":"` + dump + `","size":3210,"mtime":"2026-11-27T03:00:05Z","struct_type":"node"}` + "\n"}
			case req.Args[3] == "/var/www/alex":
				return &agent.ToolResponse{Output: head + `{"name":"alex","type":"dir","path":"/var/www/alex","struct_type":"node"}` + "\n" + `{"name":"index.php","type":"file","path":"/var/www/alex/index.php","size":7,"struct_type":"node"}` + "\n"}
			}
			return &agent.ToolResponse{Output: head}
		}
		return nil
	}
	var top apitypes.SnapshotListing
	f.call(http.MethodGet, "/backups/targets/local/snapshots/abcdef01/ls", nil, http.StatusOK, &top)
	if len(top.Entries) != 2 || top.Entries[0].Type != "dir" || top.Entries[1].Type != "file" || top.Entries[1].Size != 3210 || top.Entries[1].MTime == "" {
		t.Errorf("top: %+v", top.Entries)
	}
	var dir apitypes.SnapshotListing
	f.call(http.MethodGet, "/backups/targets/local/snapshots/abcdef01/ls?path=/var/www/alex", nil, http.StatusOK, &dir)
	if len(dir.Entries) != 1 || dir.Entries[0].Name != "index.php" {
		t.Errorf("dir: %+v", dir.Entries)
	}
	mu.Lock()
	if !slices.Contains(asked, "ls --json abcdef01 /var/www/alex") || !slices.Contains(asked, "ls --json "+full+" "+filepath.Dir(dump)) {
		t.Errorf("asked %q", asked)
	}
	asked = nil
	mu.Unlock()
	// latest is the newest by the time itself, not by its text: 03:00+05:00
	// on the 27th is 22:00 UTC on the 26th, an hour before the other one.
	f.call(http.MethodGet, "/backups/targets/local/snapshots/latest/ls", nil, http.StatusOK, &top)
	if len(top.Entries) != 1 || top.Entries[0].Path != "/var/www/alex" {
		t.Errorf("latest at the top: %+v", top.Entries)
	}
	f.call(http.MethodGet, "/backups/targets/local/snapshots/latest/ls?path=/var/www/alex", nil, http.StatusOK, &dir)
	mu.Lock()
	if !slices.Contains(asked, "ls --json 0123456789abcdef /var/www/alex") {
		t.Errorf("latest below the top: asked %q", asked)
	}
	mu.Unlock()
	for _, path := range []string{
		"/backups/targets/local/snapshots/abcdef01/ls?path=/var/www/alex/missing.txt",
		"/backups/targets/local/snapshots/abcdef01/ls?path=/etc",
		"/backups/targets/local/snapshots/deadbeef/ls",
		"/backups/targets/local/snapshots/deadbeef/ls?path=/var/www",
	} {
		if status, raw := f.do(http.MethodGet, path, nil); status != http.StatusNotFound {
			t.Errorf("%s: %d %s, want 404", path, status, raw)
		}
	}
	f.call(http.MethodGet, "/backups/targets/local/snapshots/abcdef01/ls?path=/var/www/../etc", nil, http.StatusUnprocessableEntity, nil)
	f.call(http.MethodGet, "/backups/targets/local/snapshots/abcdef01/ls?path=var/www", nil, http.StatusUnprocessableEntity, nil)
	f.call(http.MethodGet, "/backups/targets/local/snapshots/abc:def/ls?path=/var/www", nil, http.StatusUnprocessableEntity, nil)
}
