package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// duSizes answers the fake agent's du of the sites' trees with the sizes
// given by directory, as du does when a file goes away under it: a
// complaint, the total, exit status 1. It counts the calls and keeps the
// requests.
type duSizes struct {
	mu    sync.Mutex
	sizes map[string]int64
	calls []agent.ToolRequest
}

func (d *duSizes) set(dir string, n int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sizes[dir] = n
}

func (d *duSizes) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.calls)
}

func (d *duSizes) hook(req agent.ToolRequest) *agent.ToolResponse {
	if req.Name != "du" {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, req)
	n, ok := d.sizes[req.Args[len(req.Args)-1]]
	if !ok {
		return nil
	}
	return &agent.ToolResponse{ExitCode: 1, Output: fmt.Sprintf("du: cannot access './wp-content/cache/x': No such file or directory\n%d\t/proc/self/fd/3\n", n)}
}

func newSizesFixture(t *testing.T) (*siteFixture, *duSizes) {
	f := newSiteFixture(t)
	du := &duSizes{sizes: map[string]int64{}}
	f.agent.ToolHook = du.hook
	return f, du
}

// idleSizes waits until no measuring of a site's tree runs.
func (f *siteFixture) idleSizes() {
	f.t.Helper()
	for range 500 {
		f.s.siteSizes.mu.Lock()
		n := len(f.s.siteSizes.running)
		f.s.siteSizes.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.t.Fatal("the measurings of the sites do not end")
}

func (f *siteFixture) listSites() map[string]*store.Site {
	f.t.Helper()
	var list []*store.Site
	f.call(http.MethodGet, "/sites", nil, http.StatusOK, &list)
	out := map[string]*store.Site{}
	for _, s := range list {
		out[s.Domain] = s
	}
	return out
}

func bytesOf(n *int64) string {
	if n == nil {
		return "none"
	}
	return fmt.Sprint(*n)
}

// The list of sites shows what each site's tree takes: measured with du -sb
// of <home>/data/www/<domain> at the idle priority, saved, and measured
// again only once it is an hour old.
func TestSiteSizesAreMeasured(t *testing.T) {
	f, du := newSizesFixture(t)
	site := f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	root := "/var/www/alex/data/www/example.com"
	du.set(root, 123456)
	before := du.count()
	got := f.listSites()["example.com"]
	if got.FilesBytes == nil || *got.FilesBytes != 123456 || got.FilesMeasuredAt == nil || got.FilesMeasuring || got.TotalBytes == nil || *got.TotalBytes != 123456 {
		t.Fatalf("listed: files %s at %v, total %s, measuring %v", bytesOf(got.FilesBytes), got.FilesMeasuredAt, bytesOf(got.TotalBytes), got.FilesMeasuring)
	}
	if du.count() != before+1 {
		t.Fatalf("%d du calls for one site", du.count()-before)
	}
	req := du.calls[len(du.calls)-1]
	if strings.Join(req.Args, " ") != "-sb "+root || !req.Idle || req.TimeoutSeconds != int(siteSizeTimeout/time.Second) {
		t.Fatalf("du asked as %+v", req)
	}
	saved, err := f.db.GetSite(f.ctx, site.ID)
	if err != nil || saved.FilesBytes == nil || *saved.FilesBytes != 123456 || saved.UpdatedAt != site.UpdatedAt {
		t.Fatalf("saved: %+v %v", saved, err)
	}
	// Within the hour: as saved, no du.
	du.set(root, 1)
	n := du.count()
	if got := f.listSites()["example.com"]; *got.FilesBytes != 123456 || du.count() != n {
		t.Fatalf("a fresh size measured again: %s, %d du calls", bytesOf(got.FilesBytes), du.count()-n)
	}
	// The site's page shows the same.
	var one store.Site
	f.call(http.MethodGet, "/sites/example.com", nil, http.StatusOK, &one)
	if one.FilesBytes == nil || *one.FilesBytes != 123456 || du.count() != n {
		t.Fatalf("the site's page: %s, %d du calls", bytesOf(one.FilesBytes), du.count()-n)
	}
	// An hour later it is measured again.
	f.s.siteSizes.mu.Lock()
	f.s.siteSizes.fresh = 0
	f.s.siteSizes.mu.Unlock()
	if got := f.listSites()["example.com"]; *got.FilesBytes != 1 {
		t.Fatalf("not measured again: %s", bytesOf(got.FilesBytes))
	}
}

// A site never measured says so — no size at all, never 0 — and a site
// that is still being made is not measured: its tree is not there yet.
func TestSiteNeverMeasuredHasNoSize(t *testing.T) {
	f, du := newSizesFixture(t)
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateSite(f.ctx, &store.Site{UserID: alex.ID, Domain: "new.example.com", PHPVersion: "8.4", Status: store.SitePending}); err != nil {
		t.Fatal(err)
	}
	_, raw := f.do(http.MethodGet, "/sites", nil)
	var list []map[string]any
	if err := json.Unmarshal(raw, &list); err != nil || len(list) != 1 {
		t.Fatalf("list: %s %v", raw, err)
	}
	for _, k := range []string{"files_bytes", "files_measured_at", "total_bytes", "files_measuring"} {
		if _, ok := list[0][k]; ok {
			t.Errorf("a site never measured has %s: %v", k, list[0][k])
		}
	}
	if du.count() != 0 {
		t.Fatalf("a site being made was measured: %+v", du.calls)
	}
	if status, out := f.do(http.MethodPost, "/sites/new.example.com/size", nil); status != http.StatusConflict {
		t.Fatalf("measure a site being made: %d %s", status, out)
	}
}

// A measuring that fails keeps the size measured last and says why; it is
// tried again an hour later, not at every listing — unless asked for now.
func TestSiteSizeFailureIsNotRetriedAtOnce(t *testing.T) {
	f, du := newSizesFixture(t)
	f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	root := "/var/www/alex/data/www/example.com"
	du.set(root, 5000)
	f.listSites()
	f.s.siteSizes.mu.Lock()
	f.s.siteSizes.fresh = time.Hour
	f.s.siteSizes.mu.Unlock()
	// Measured an hour ago: due again, and the agent refuses.
	if err := f.db.SetSiteFilesSize(f.ctx, f.siteID("example.com"), 5000, time.Now().Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.agent.Fail["/v1/tool"] = "du of " + root + " is not allowed: a symlink or a non-directory on the way"
	f.agent.FailStatus = map[string]int{"/v1/tool": http.StatusForbidden}
	got := f.listSites()["example.com"]
	if got.FilesBytes == nil || *got.FilesBytes != 5000 || !strings.Contains(got.FilesError, "symlink") || got.FilesMeasuring {
		t.Fatalf("a failed measuring: files %s, error %q, measuring %v", bytesOf(got.FilesBytes), got.FilesError, got.FilesMeasuring)
	}
	// The agent's refusals are not among its tools: the calls count them.
	toolCalls := func() int {
		n := 0
		for _, c := range f.agent.Calls() {
			if c.Path == "/v1/tool" {
				n++
			}
		}
		return n
	}
	tries := toolCalls()
	if got := f.listSites()["example.com"]; toolCalls() != tries || got.FilesError == "" {
		t.Fatalf("a failed measuring tried again at once: %d more", toolCalls()-tries)
	}
	// Asked for now, it is measured, and the error goes.
	delete(f.agent.Fail, "/v1/tool")
	delete(f.agent.FailStatus, "/v1/tool")
	du.set(root, 7000)
	var now store.Site
	f.call(http.MethodPost, "/sites/example.com/size", nil, http.StatusOK, &now)
	if now.FilesBytes == nil || *now.FilesBytes != 7000 || now.FilesError != "" || now.FilesMeasuring {
		t.Fatalf("measured now: files %s, error %q", bytesOf(now.FilesBytes), now.FilesError)
	}
	// Measured now again, though it is fresh: the button means it.
	du.set(root, 8000)
	f.call(http.MethodPost, "/sites/example.com/size", nil, http.StatusOK, &now)
	if *now.FilesBytes != 8000 {
		t.Fatalf("measured now once more: %s", bytesOf(now.FilesBytes))
	}
	// A tree that is not there: an error, no size of 0.
	if err := f.db.SetSiteFilesSize(f.ctx, f.siteID("example.com"), 8000, time.Now().Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.agent.FailStatus = map[string]int{"/v1/tool": http.StatusNotFound}
	f.agent.Fail["/v1/tool"] = "du: no such file or directory"
	f.call(http.MethodPost, "/sites/example.com/size", nil, http.StatusOK, &now)
	if *now.FilesBytes != 8000 || !strings.Contains(now.FilesError, "is not there") {
		t.Fatalf("a missing tree: files %s, error %q", bytesOf(now.FilesBytes), now.FilesError)
	}
}

func (f *siteFixture) siteID(domain string) int64 {
	f.t.Helper()
	s, err := f.db.GetSiteByDomain(f.ctx, domain)
	if err != nil {
		f.t.Fatal(err)
	}
	return s.ID
}

// A listing waits a moment for the measurings it started: a big tree is
// measured on in the background, the listing shows what was measured last
// and that a measuring goes on, and the next listing shows the result. Two
// trees at most are measured at a time, across all the requests.
func TestSiteSizeSlowTreeAndTwoAtATime(t *testing.T) {
	f, du := newSizesFixture(t)
	domains := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	for i, d := range domains {
		f.createSite(map[string]any{"domain": d, "user": "alex", "php_version": "8.4", "ssl": "none"})
		du.set("/var/www/alex/data/www/"+d, int64(1000*(i+1)))
	}
	f.s.siteSizes.mu.Lock()
	f.s.siteSizes.wait = 50 * time.Millisecond
	f.s.siteSizes.mu.Unlock()
	release := make(chan struct{})
	var released sync.Once
	t.Cleanup(func() { released.Do(func() { close(release) }) })
	var mu sync.Mutex
	inside, most := 0, 0
	f.agent.SetBefore(func(p string, body []byte) {
		if p != "/v1/tool" || !strings.Contains(string(body), `"du"`) {
			return
		}
		mu.Lock()
		inside++
		most = max(most, inside)
		mu.Unlock()
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
		mu.Lock()
		inside--
		mu.Unlock()
	})
	defer f.agent.SetBefore(nil)
	start := time.Now()
	got := f.listSites()
	if time.Since(start) > 3*time.Second {
		t.Fatalf("the listing waited %v for the trees", time.Since(start))
	}
	for _, d := range domains {
		if s := got[d]; s.FilesBytes != nil || !s.FilesMeasuring {
			t.Fatalf("%s while measured: files %s, measuring %v", d, bytesOf(s.FilesBytes), s.FilesMeasuring)
		}
	}
	// A second listing meanwhile starts nothing more.
	f.listSites()
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	now := inside
	mu.Unlock()
	if now != 2 {
		t.Fatalf("%d trees measured at once, want 2", now)
	}
	released.Do(func() { close(release) })
	f.idleSizes()
	mu.Lock()
	if most > 2 {
		t.Errorf("%d trees measured at once", most)
	}
	mu.Unlock()
	got = f.listSites()
	for i, d := range domains {
		if s := got[d]; s.FilesBytes == nil || *s.FilesBytes != int64(1000*(i+1)) || s.FilesMeasuring {
			t.Fatalf("%s after the measuring: files %s, measuring %v", d, bytesOf(s.FilesBytes), s.FilesMeasuring)
		}
	}
	if du.count() != len(domains) {
		t.Fatalf("%d du calls for %d sites", du.count(), len(domains))
	}
}

// inventoryHook answers the panel's question for the databases' sizes with
// the sizes given.
func inventoryHook(sizes map[string]int64, next func(agent.ToolRequest) *agent.ToolResponse) func(agent.ToolRequest) *agent.ToolResponse {
	return func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name == "mysql" && strings.Contains(req.Stdin, "information_schema.SCHEMATA") {
			out := "schema\tinformation_schema\t0\n"
			for name, n := range sizes {
				out += fmt.Sprintf("schema\t%s\t%d\n", name, n)
			}
			return &agent.ToolResponse{Output: out}
		}
		return next(req)
	}
}

// A database goes with a site of its own account: the site then shows it
// with its size, and its total counts it. The owner links and unlinks its
// own; another account's site is not one it can name.
func TestDatabaseSiteLinkAndSiteSizes(t *testing.T) {
	f, du := newSizesFixture(t)
	f.installDB()
	f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.userWithPassword("bob", "bob-password-1", 1502)
	f.createSite(map[string]any{"domain": "bob.example.com", "user": "bob", "php_version": "8.4", "ssl": "none"})
	du.set("/var/www/alex/data/www/example.com", 10000)
	f.agent.ToolHook = inventoryHook(map[string]int64{"alex_wp": 3000, "alex_extra": 500, "bob_data": 700}, du.hook)

	// Created with its site.
	var made apitypes.DatabaseResponse
	f.call(http.MethodPost, "/databases", map[string]any{"name": "wp", "user": "alex", "site": "example.com"}, http.StatusCreated, &made)
	if made.Database.Site != "example.com" || made.Database.SiteID == nil {
		t.Fatalf("created with its site: %+v", made.Database)
	}
	// Not with another account's site: refused before anything is made.
	f.agent.Reset()
	f.agent.ToolHook = inventoryHook(map[string]int64{"alex_wp": 3000, "alex_extra": 500, "bob_data": 700}, du.hook)
	if status, out := f.do(http.MethodPost, "/databases", map[string]any{"name": "other", "user": "alex", "site": "bob.example.com"}); status != http.StatusUnprocessableEntity || !strings.Contains(string(out), "own account") {
		t.Fatalf("a database for another account's site: %d %s", status, out)
	}
	for _, tool := range f.agent.Tools() {
		if tool.Name == "mysql" && strings.Contains(tool.Stdin, "CREATE") {
			t.Fatalf("MySQL made it anyway: %q", tool.Stdin)
		}
	}
	if status, _ := f.do(http.MethodPost, "/databases", map[string]any{"name": "other", "user": "alex", "site": "nowhere.example.com"}); status != http.StatusNotFound {
		t.Fatalf("a database for a site that is not there: %d", status)
	}
	f.call(http.MethodPost, "/databases", map[string]any{"name": "extra", "user": "alex"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/databases", map[string]any{"name": "data", "user": "bob"}, http.StatusCreated, nil)

	site := f.listSites()["example.com"]
	if len(site.Databases) != 1 || site.Databases[0].Name != "alex_wp" || site.Databases[0].SizeBytes != 3000 || site.DatabasesBytes != 3000 ||
		site.TotalBytes == nil || *site.TotalBytes != 13000 {
		t.Fatalf("the site with its database: %+v, total %s", site.Databases, bytesOf(site.TotalBytes))
	}

	// The administrator links and unlinks.
	var res apitypes.DatabaseResponse
	f.call(http.MethodPatch, "/databases/alex_extra", map[string]any{"site": "example.com"}, http.StatusOK, &res)
	if res.Database.Site != "example.com" {
		t.Fatalf("linked: %+v", res.Database)
	}
	if status, _ := f.do(http.MethodPatch, "/databases/bob_data", map[string]any{"site": "example.com"}); status != http.StatusUnprocessableEntity {
		t.Fatalf("bob's database with alex's site: %d", status)
	}
	// Absent leaves it as it is.
	var same apitypes.DatabaseResponse
	f.call(http.MethodPatch, "/databases/alex_extra", map[string]any{}, http.StatusOK, &same)
	if same.Database.Site != "example.com" {
		t.Fatalf("a PATCH without site changed it: %+v", same.Database)
	}
	// The sizes come from MySQL once a minute for the lists.
	f.s.siteSizes.mu.Lock()
	clear(f.s.siteSizes.dbAt)
	f.s.siteSizes.mu.Unlock()
	site = f.listSites()["example.com"]
	if len(site.Databases) != 2 || site.DatabasesBytes != 3500 || *site.TotalBytes != 13500 {
		t.Fatalf("two databases: %+v, total %s", site.Databases, bytesOf(site.TotalBytes))
	}
	var unlinked apitypes.DatabaseResponse
	f.call(http.MethodPatch, "/databases/alex_extra", map[string]any{"site": ""}, http.StatusOK, &unlinked)
	if unlinked.Database.Site != "" || unlinked.Database.SiteID != nil {
		t.Fatalf("unlinked: %+v", unlinked.Database)
	}
	audit, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "db.site"})
	if len(audit) != 2 {
		t.Fatalf("audit of the links: %+v", audit)
	}

	// An ordinary account: its own database with its own site; another
	// account's site is not found, another account's database neither.
	f.alexWithPassword()
	f.loginAs("alex", "alex-password")
	var own apitypes.DatabaseResponse
	f.call(http.MethodPatch, "/databases/alex_extra", map[string]any{"site": "example.com"}, http.StatusOK, &own)
	if own.Database.Site != "example.com" {
		t.Fatalf("alex linking its own: %+v", own.Database)
	}
	if status, _ := f.do(http.MethodPatch, "/databases/alex_extra", map[string]any{"site": "bob.example.com"}); status != http.StatusNotFound {
		t.Fatalf("alex naming bob's site: %d", status)
	}
	if status, _ := f.do(http.MethodPatch, "/databases/bob_data", map[string]any{"site": ""}); status != http.StatusNotFound {
		t.Fatalf("alex unlinking bob's database: %d", status)
	}
	mine := f.listSites()
	if len(mine) != 1 || len(mine["example.com"].Databases) != 2 {
		t.Fatalf("alex's sites: %+v", mine)
	}
	var page store.Site
	if status, _ := f.do(http.MethodGet, "/sites/bob.example.com", nil); status != http.StatusNotFound {
		t.Fatalf("alex reading bob's site: %d", status)
	}
	if status, _ := f.do(http.MethodPost, "/sites/bob.example.com/size", nil); status != http.StatusNotFound {
		t.Fatalf("alex measuring bob's site: %d", status)
	}
	f.call(http.MethodGet, "/sites/example.com", nil, http.StatusOK, &page)
	if len(page.Databases) != 2 {
		t.Fatalf("alex's site page: %+v", page.Databases)
	}

	// The site goes, the databases stay, unlinked.
	f.login()
	var del apitypes.JobRef
	f.call(http.MethodDelete, "/sites/example.com", nil, http.StatusAccepted, &del)
	f.waitJob(del.JobID)
	var dbs []*store.Database
	f.call(http.MethodGet, "/databases", nil, http.StatusOK, &dbs)
	for _, d := range dbs {
		if d.Site != "" || d.SiteID != nil {
			t.Fatalf("%s still linked after the site's removal: %+v", d.Name, d)
		}
	}
	if len(dbs) != 3 {
		t.Fatalf("databases after the site's removal: %d", len(dbs))
	}
}

// The site's page counts its logs, the rotated ones too, from a look at
// each file: no log is read.
func TestSiteLogsSize(t *testing.T) {
	f, _ := newSizesFixture(t)
	f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	dir := f.s.siteLogDir("alex")
	at := time.Now()
	f.agent.ModTime = map[string]time.Time{}
	for name, size := range map[string]int{"example.com.access.log": 1000, "example.com.access.log.1": 200, "example.com.access.log.2.gz": 30, "example.com.error.log": 4, "other.example.com.access.log": 50000} {
		p := path.Join(dir, name)
		f.agent.ModTime[p] = at
		f.agent.ReadFile[p] = strings.Repeat("x", size)
	}
	var page store.Site
	calls := len(f.agent.Calls())
	f.call(http.MethodGet, "/sites/example.com", nil, http.StatusOK, &page)
	if page.LogsBytes == nil || *page.LogsBytes != 1234 {
		t.Fatalf("logs: %s", bytesOf(page.LogsBytes))
	}
	for _, c := range f.agent.Calls()[calls:] {
		if c.Path == "/v1/file/read" {
			t.Fatalf("a log was read for its size: %s", c.Body)
		}
	}
	// The list does not look at the logs.
	if s := f.listSites()["example.com"]; s.LogsBytes != nil {
		t.Fatalf("the list has the logs' size: %s", bytesOf(s.LogsBytes))
	}
}

// The lists of sites ask MySQL for the sizes of the linked databases once a
// minute — per account whose sites they list: an account listing its own
// sites does not keep the administrator's list on old sizes.
func TestSiteDatabaseSizesDuePerAccount(t *testing.T) {
	var m siteSizes
	at := time.Now()
	if !m.dbDue(5, at) {
		t.Fatal("the first list of account 5 does not ask")
	}
	if m.dbDue(5, at.Add(30*time.Second)) {
		t.Fatal("account 5 asks again within the minute")
	}
	if !m.dbDue(0, at.Add(30*time.Second)) {
		t.Fatal("the administrator's list waits for account 5's minute")
	}
	if !m.dbDue(5, at.Add(siteDBSizeFresh+time.Second)) {
		t.Fatal("account 5 does not ask after the minute")
	}
}
