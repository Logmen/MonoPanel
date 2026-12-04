package cli

import (
	"strings"
	"testing"
	"time"
)

// mp db set links a database with a site (--site <domain>) and unlinks it
// (--no-site or --site ""); without either it changes nothing and says so,
// and both at once are a question, not a guess.
func TestDBSetSite(t *testing.T) {
	routes := map[string]fakeResp{
		"PATCH /databases/alex_wp": {body: map[string]any{"database": map[string]any{"id": 3, "name": "alex_wp", "login": "alex", "site": "example.com", "site_id": 7}}},
	}
	f := newFakeAPI(t, routes)
	out, err := mp(t, "", "db", "set", "alex_wp", "--site", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "PATCH", "/databases/alex_wp"), map[string]any{"site": "example.com"})
	if strings.TrimSpace(out) != "database alex_wp belongs to site example.com" {
		t.Errorf("set says %q", out)
	}
	for _, args := range [][]string{{"--no-site"}, {"--site", ""}} {
		f = newFakeAPI(t, routes)
		if _, err := mp(t, "", append([]string{"db", "set", "alex_wp"}, args...)...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		wantBody(t, f.call(t, "PATCH", "/databases/alex_wp"), map[string]any{"site": ""})
	}
	for _, args := range [][]string{nil, {"--site", "example.com", "--no-site"}} {
		f = newFakeAPI(t, routes)
		if _, err := mp(t, "", append([]string{"db", "set", "alex_wp"}, args...)...); exitCode(err) != 2 {
			t.Errorf("%v: exit %d (%v), want 2", args, exitCode(err), err)
		}
		f.none(t, "PATCH", "/databases/alex_wp")
	}
}

// mp site list has a SIZE: the files and the linked databases once the
// files are measured; "measuring…" while the first measuring goes on; "-"
// for a site never measured — never 0.
func TestSiteListSize(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{
		"GET /sites": {body: []any{
			map[string]any{"domain": "a.example.com", "login": "alex", "mode": "php", "status": "active", "files_bytes": 2048, "databases_bytes": 1024, "total_bytes": 3072},
			map[string]any{"domain": "b.example.com", "login": "alex", "mode": "php", "status": "active", "files_measuring": true},
			map[string]any{"domain": "c.example.com", "login": "alex", "mode": "static", "status": "active"},
		}},
	})
	out, err := mp(t, "", "site", "list")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out, "\n")
	header := lines[0]
	col := strings.Index(header, "SIZE")
	if col < 0 {
		t.Fatalf("no SIZE column:\n%s", out)
	}
	size := map[string]string{}
	for _, line := range lines[1:] {
		if f := strings.Fields(line); len(f) > 0 && len(line) > col {
			// The cell under SIZE: up to the next column, STATUS.
			cell := line[col:]
			if i := strings.Index(cell, "active"); i >= 0 {
				cell = cell[:i]
			}
			size[f[0]] = strings.TrimSpace(cell)
		}
	}
	if size["a.example.com"] != "3.0 KB" || size["b.example.com"] != "measuring…" || size["c.example.com"] != "-" {
		t.Errorf("sizes %q in\n%s", size, out)
	}
}

// mp site size asks for a measuring now and waits for it unless --no-wait.
func TestSiteSizeWaits(t *testing.T) {
	old := siteSizePoll
	siteSizePoll = 10 * time.Millisecond
	t.Cleanup(func() { siteSizePoll = old })
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC).Format(time.RFC3339)
	routes := map[string]fakeResp{
		"POST /sites/example.com/size": {body: map[string]any{"domain": "example.com", "login": "alex", "files_measuring": true, "files_bytes": 100, "files_measured_at": at, "total_bytes": 100}},
		"GET /sites/example.com": {body: map[string]any{"domain": "example.com", "login": "alex", "home": "/var/www/alex", "files_bytes": 2048, "files_measured_at": at,
			"databases": []any{map[string]any{"name": "alex_wp", "size_bytes": 1024}}, "databases_bytes": 1024, "total_bytes": 3072, "logs_bytes": 512}},
	}
	f := newFakeAPI(t, routes)
	out, err := mp(t, "", "site", "size", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, "POST", "/sites/example.com/size")
	f.call(t, "GET", "/sites/example.com")
	for _, want := range []string{"2.0 KB", "/var/www/alex/data/www/example.com", "alex_wp", "1.0 KB", "512.0 B", "3.0 KB"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	f = newFakeAPI(t, routes)
	out, err = mp(t, "", "--no-wait", "site", "size", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	f.none(t, "GET", "/sites/example.com")
	if !strings.Contains(out, "a new measuring is under way") || !strings.Contains(out, "100.0 B") {
		t.Errorf("--no-wait says\n%s", out)
	}
	// A failed measuring is an error once it is over.
	routes["GET /sites/example.com"] = fakeResp{body: map[string]any{"domain": "example.com", "login": "alex", "files_error": "the site's directory /x is not there"}}
	newFakeAPI(t, routes)
	if _, err := mp(t, "", "site", "size", "example.com"); err == nil || !strings.Contains(err.Error(), "is not there") {
		t.Errorf("a failed measuring: %v", err)
	}
	// With --json too: the site as JSON, and the failure in the exit status.
	newFakeAPI(t, routes)
	out, err = mp(t, "", "--json", "site", "size", "example.com")
	if err == nil || !strings.Contains(err.Error(), "is not there") || !strings.Contains(out, `"files_error"`) {
		t.Errorf("a failed measuring with --json: %v\n%s", err, out)
	}
}
