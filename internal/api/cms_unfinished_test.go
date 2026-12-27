package api

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/agent/agenttest"
	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

// fakeDocroot is the docroot of one of alex's sites for the fake agent: an
// unpack puts files there, the placeholder page goes only into an empty one,
// and rm takes away what it names, unless the docroot is stuck.
type fakeDocroot struct {
	mu    sync.Mutex
	rel   string            // from the home
	files map[string]string // its entries, with what they hold
	stuck string            // why rm fails, "" when it does not
	// installer answers a run of a CMS's installer, nil for one that works.
	installer func(args string) *agent.RunAsUserResponse
}

// unpacked are the entries of a distribution, for the fake.
var unpacked = []string{"index.php", "installation", "install", "wp-admin"}

func newFakeDocroot(t *testing.T, a *agenttest.Agent, rel string) *fakeDocroot {
	t.Helper()
	d := &fakeDocroot{rel: rel, files: map[string]string{}}
	prev := a.RunAsHook
	a.RunAsHook = func(req agent.RunAsUserRequest) *agent.RunAsUserResponse {
		if res := d.run(req.Args); res != nil {
			return res
		}
		if prev != nil {
			return prev(req)
		}
		return nil
	}
	a.SetBefore(d.before)
	t.Cleanup(func() { a.SetBefore(nil) })
	return d
}

func (d *fakeDocroot) run(args []string) *agent.RunAsUserResponse {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case args[0] == "list" && args[1] == d.rel:
		entries := []apitypes.FileEntry{}
		for _, name := range slices.Sorted(maps.Keys(d.files)) {
			typ := "dir"
			if path.Ext(name) != "" {
				typ = "file"
			}
			entries = append(entries, apitypes.FileEntry{Name: name, Type: typ, Size: int64(len(d.files[name]))})
		}
		b, _ := json.Marshal(entries)
		return &agent.RunAsUserResponse{StdoutBase64: b64(string(b))}
	case args[0] == "read" && path.Dir(args[1]) == d.rel && path.Base(args[1]) == placeholderName:
		return &agent.RunAsUserResponse{StdoutBase64: b64(d.files[placeholderName])}
	case args[0] == "rm" && strings.HasPrefix(args[1], d.rel+"/"):
		if d.stuck != "" {
			return &agent.RunAsUserResponse{ExitCode: 1, Stderr: "error: " + d.stuck}
		}
		for _, a := range args[1:] {
			delete(d.files, strings.TrimPrefix(a, d.rel+"/"))
		}
		return &agent.RunAsUserResponse{}
	case args[0] == "run" && d.installer != nil:
		return d.installer(strings.Join(args, " "))
	}
	return nil
}

func (d *fakeDocroot) before(p string, body []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch p {
	case "/v1/chown":
		// What follows an unpack hands the files over.
		var req agent.ChownRequest
		if json.Unmarshal(body, &req) == nil && req.Path == "/var/www/alex/"+d.rel && len(d.files) == 0 {
			for _, name := range unpacked {
				d.files[name] = "<?php"
			}
		}
	case "/v1/file/ensure":
		var req agent.EnsureFileRequest
		if json.Unmarshal(body, &req) == nil && path.Dir(req.Path) == "/var/www/alex/"+d.rel && len(d.files) == 0 {
			d.files[path.Base(req.Path)] = req.Content
		}
	}
}

func (d *fakeDocroot) holds() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Sorted(maps.Keys(d.files))
}

// set changes the docroot under its lock.
func (d *fakeDocroot) set(fn func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	fn()
}

// refused is the answer of an installer that does not take what it got.
func refused(args string) *agent.RunAsUserResponse {
	return &agent.RunAsUserResponse{ExitCode: 1, Stderr: "Error: the installer refuses it"}
}

// cmsSources are the distributions of the CMSs, as their vendors serve them.
func cmsSources(t *testing.T) map[string][]byte {
	t.Helper()
	return map[string][]byte{
		"https://wordpress.org/latest.tar.gz": tarGz(t, map[string]string{"wordpress/index.php": "<?php"}),
		"https://github.com/joomla/joomla-cms/releases/download/6.1.3/Joomla_6.1.3-Stable-Full_Package.tar.gz": tarGz(t, map[string]string{"index.php": "<?php"}),
		"https://github.com/opencart/opencart/releases/download/4.1.0.4/opencart-4.1.0.4.zip":                  zipBytes(t, map[string]string{"upload/index.php": "<?php"}),
		"https://www.1c-bitrix.ru/download/files/start_encode.tar.gz":                                          tarGz(t, map[string]string{"index.php": "<?php"}),
	}
}

const closedToVisitors = "server {\n    # Closed to visitors until the CMS here is installed\n    deny all;\n"

// blockIn is the server block a call to the agent writes for a site, "" for
// another call.
func blockIn(c agenttest.Call, domain string) string {
	if c.Path != "/v1/config/apply" {
		return ""
	}
	var set agent.ApplyConfigSetRequest
	if json.Unmarshal(c.Body, &set) != nil {
		return ""
	}
	for _, file := range set.Files {
		if file.Path == siteBlockPath(domain) {
			return file.Content
		}
	}
	return ""
}

// The site answers nobody from before the files of a CMS come into its
// docroot until the installer has finished, and serves as ever afterwards.
// Whoever looks at the site in between is told why.
func TestCMSInstallClosesTheSite(t *testing.T) {
	f := cmsFixture(t, cmsSources(t))
	site := f.createSite(map[string]any{"domain": "wp.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	d := newFakeDocroot(t, f.agent, "data/www/wp.example.com")
	d.files[placeholderName] = ""
	f.siteAction(site.Domain, "apply")
	from := len(f.agent.Calls())
	var once sync.Once
	var during store.Site
	f.agent.SetBefore(func(p string, body []byte) {
		d.before(p, body)
		if p == "/v1/runas" && strings.Contains(string(body), `"core","install"`) {
			once.Do(func() { f.call(http.MethodGet, "/sites/wp.example.com", nil, http.StatusOK, &during) })
		}
	})
	d.set(func() { delete(d.files, placeholderName) })
	events, stop := f.s.jobs.Broker().Subscribe(0, 1000)
	defer stop()
	res, job := f.installCMS(t, site.Domain, map[string]any{"cms": "wordpress"})
	if job.Status != store.JobDone {
		t.Fatalf("install: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	// Both applies are steps of the install: their progress never goes back
	// from 100 %, and neither calls the site live before the CMS is there.
	last := 0
	for done := false; !done; {
		select {
		case e := <-events:
			if e.JobID != res.JobID || e.Type != "progress" {
				continue
			}
			if e.Progress < last || e.Progress < 95 && strings.Contains(e.Message, "is live") {
				t.Fatalf("progress of the install: %d %q after %d", e.Progress, e.Message, last)
			}
			last = e.Progress
		default:
			done = true
		}
	}
	if last != 100 {
		t.Errorf("the install's progress ends at %d", last)
	}
	if in := during.CMSInstall; in == nil || *in != (store.CMSInstall{JobID: res.JobID, CMS: "wordpress", Docroot: "data/www/wp.example.com", Database: "alex_wordpress"}) {
		t.Errorf("the site during the install: %+v", in)
	}
	closed, unpack, installer, open := -1, -1, -1, -1
	for i, c := range f.agent.Calls()[from:] {
		block := blockIn(c, site.Domain)
		switch {
		case strings.Contains(block, closedToVisitors) && closed < 0:
			closed = i
			if strings.Contains(block, "    allow ") {
				t.Errorf("an installer on the command line needs no address let in:\n%s", block)
			}
		case block != "" && !strings.Contains(block, "deny all;\n    listen"):
			open = i
		case c.Path == "/v1/stream/in":
			unpack = i
		case c.Path == "/v1/runas" && strings.Contains(string(c.Body), `"core","version"`):
			installer = i
		case c.Path == "/v1/file/ensure" && strings.Contains(string(c.Body), placeholderName) && installer < 0:
			t.Error("the placeholder page goes beside the CMS's files")
		}
	}
	if closed < 0 || unpack < closed || installer < unpack || open < installer {
		t.Fatalf("closed at %d, unpacked at %d, installed at %d, open at %d", closed, unpack, installer, open)
	}
	if got := mustSite(t, f, site.Domain); got.CMSInstall != nil || got.CMS != "wordpress" || got.Status != store.SiteActive {
		t.Fatalf("after the install: %+v", got)
	}
	if c := f.checks("cms installs"); len(c) != 0 {
		t.Errorf("doctor: %+v", c)
	}
}

// The wizard of 1C-Bitrix is walked over HTTP from the server itself: its
// addresses are let in, while the install runs.
func TestCMSInstallLetsTheWizardIn(t *testing.T) {
	f := cmsFixture(t, nil)
	f.s.SetHostIPs(func() []string { return []string{"10.0.0.1"} })
	f.createSite(map[string]any{"domain": "b.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	release := f.holdKey("site:b.example.com")
	defer release()
	job, err := f.s.jobs.Enqueue(f.ctx, "site.cms", cmsPayload{}, jobs.WithLockKey("site:b.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	render := func(in *store.CMSInstall) string {
		site := mustSite(t, f, "b.example.com")
		site.CMSInstall = in
		_, conf, ok, err := f.s.renderSite(f.ctx, site, mustUser(t, f, "alex"))
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		return conf.nginx
	}
	const letIn = "server {\n    # Closed to visitors until the CMS here is installed\n    allow 10.0.0.1;\n    deny all;\n"
	if got := render(&store.CMSInstall{JobID: job.ID, CMS: "bitrix"}); !strings.Contains(got, letIn) {
		t.Errorf("under way:\n%s", got)
	}
	for _, in := range []*store.CMSInstall{{JobID: job.ID, CMS: "joomla"}, {JobID: job.ID + 100, CMS: "bitrix"}, {CMS: "bitrix"}} {
		if got := render(in); !strings.Contains(got, closedToVisitors) {
			t.Errorf("%+v:\n%s", in, got)
		}
	}
	if got := render(nil); strings.Contains(got, "Closed to visitors") {
		t.Errorf("no install:\n%s", got)
	}
}

// An installer that fails leaves nothing of the CMS: the docroot has the
// placeholder page again, the database and its account are gone, the site
// has the preset it had and is open. The next install needs no force.
func TestCMSInstallThatFailsLeavesNothing(t *testing.T) {
	for _, cms := range []string{"wordpress", "joomla", "opencart", "bitrix"} {
		t.Run(cms, func(t *testing.T) {
			f := cmsFixture(t, cmsSources(t))
			// Nothing answers the wizard there.
			f.s.SetHostIPs(func() []string { return []string{"127.0.0.1"} })
			site := f.createSite(map[string]any{"domain": "x.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
			d := newFakeDocroot(t, f.agent, "data/www/x.example.com")
			f.siteAction(site.Domain, "apply")
			before, _ := f.agent.File(siteBlockPath(site.Domain))
			if got := d.holds(); !slices.Equal(got, []string{placeholderName}) {
				t.Fatalf("a fresh site: %v", got)
			}
			d.set(func() { d.installer = refused })
			res, job := f.installCMS(t, site.Domain, map[string]any{"cms": cms})
			if job.Status != store.JobFailed || cms != "bitrix" && !strings.Contains(job.Error, "the installer refuses it") {
				t.Fatalf("install: %s %q", job.Status, job.Error)
			}
			if !slices.ContainsFunc(f.agent.Streams(), func(s agenttest.Stream) bool { return s.Name == "tar" }) {
				t.Fatalf("nothing was unpacked: %s\n%s", job.Error, job.Log)
			}
			f.settle()
			if got := d.holds(); !slices.Equal(got, []string{placeholderName}) {
				t.Errorf("the docroot after the failure: %v", got)
			}
			if _, err := f.db.GetDatabaseByName(f.ctx, res.Database); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("the database %s stays: %v", res.Database, err)
			}
			if !slices.ContainsFunc(f.agent.Tools(), func(c agent.ToolRequest) bool {
				return strings.Contains(c.Stdin, "DROP DATABASE IF EXISTS `"+res.Database+"`") && strings.Contains(c.Stdin, "DROP USER IF EXISTS '"+res.Database+"'@'localhost'")
			}) {
				t.Errorf("MySQL keeps the database %s or its account", res.Database)
			}
			got := mustSite(t, f, site.Domain)
			if got.CMSInstall != nil || got.CMS != "" || got.Preset != site.Preset || got.Status != store.SiteActive {
				t.Errorf("the site: install %+v, cms %q, preset %q, %s", got.CMSInstall, got.CMS, got.Preset, got.Status)
			}
			if after, _ := f.agent.File(siteBlockPath(site.Domain)); after != before {
				t.Errorf("the server block is not the one before:\n%s", after)
			}
			if cms == "bitrix" {
				return // no wizard here to go through
			}
			d.set(func() { d.installer = nil })
			if _, job := f.installCMS(t, site.Domain, map[string]any{"cms": cms}); job.Status != store.JobDone {
				t.Fatalf("the install started again: %s %s", job.Status, job.Error)
			}
		})
	}
}

// Joomla and OpenCart set themselves up anew for whoever opens the directory
// of their installer: the CMS is not installed while it is there.
func TestCMSInstallerDirectoryHasToGo(t *testing.T) {
	f := cmsFixture(t, cmsSources(t))
	f.s.cmsRetry = time.Millisecond
	site := f.createSite(map[string]any{"domain": "x.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	d := newFakeDocroot(t, f.agent, "data/www/x.example.com")
	d.installer = func(string) *agent.RunAsUserResponse {
		d.stuck = "unlinkat installation: device or resource busy" // the docroot's lock is held
		return nil
	}
	_, job := f.installCMS(t, site.Domain, map[string]any{"cms": "joomla"})
	f.settle()
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "remove installation/ after the install") {
		t.Fatalf("install: %s %q", job.Status, job.Error)
	}
	if block, _ := f.agent.File(siteBlockPath(site.Domain)); !strings.Contains(block, closedToVisitors) {
		t.Fatalf("the installer is open to visitors:\n%s", block)
	}
}

// Files of a failed install that cannot be removed keep the site closed,
// whatever applies it; the doctor names it. It opens once they are gone, or
// with an install that goes through.
func TestCMSInstallWhoseFilesStay(t *testing.T) {
	f := cmsFixture(t, cmsSources(t))
	f.s.cmsRetry = time.Millisecond
	site := f.createSite(map[string]any{"domain": "x.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	d := newFakeDocroot(t, f.agent, "data/www/x.example.com")
	block := func() string {
		b, _ := f.agent.File(siteBlockPath(site.Domain))
		return b
	}
	fails := func() {
		t.Helper()
		d.set(func() {
			d.installer = func(args string) *agent.RunAsUserResponse {
				d.stuck = "unlinkat wp-admin: operation not permitted"
				return refused(args)
			}
		})
		_, job := f.installCMS(t, site.Domain, map[string]any{"cms": "wordpress", "force": true})
		if job.Status != store.JobFailed || !strings.Contains(job.Log, "the site stays closed to visitors") {
			t.Fatalf("install: %s %q\n%s", job.Status, job.Error, job.Log)
		}
		f.settle()
		if got := mustSite(t, f, site.Domain); got.CMSInstall == nil || got.Preset != "" || !strings.Contains(block(), closedToVisitors) {
			t.Fatalf("the site is open over the files of a failed install: %+v, preset %q\n%s", got.CMSInstall, got.Preset, block())
		}
		// Nothing names its database later.
		if dbs, err := f.db.ListDatabases(f.ctx, 0); err != nil || len(dbs) != 0 {
			t.Errorf("the failed install left %d databases: %v", len(dbs), err)
		}
	}
	fails()
	f.siteAction(site.Domain, "apply")
	list, _ := f.db.ListJobs(f.ctx, 1, "")
	if l := f.lastJobLog("site.apply"); !strings.Contains(l, "holds files of an install of WordPress that did not finish") || list[0].Message != "x.example.com: configuration applied; closed to visitors, as an install of WordPress has not finished" || !strings.Contains(block(), closedToVisitors) {
		t.Fatalf("an apply opened the site: %q\n%s\n%s", list[0].Message, l, block())
	}
	if c := f.checks("cms installs"); len(c) != 1 || c[0].Status != "warn" || !strings.Contains(c[0].Detail, "x.example.com (WordPress)") || !strings.Contains(c[0].Detail, "mp site apply <domain>") {
		t.Errorf("doctor: %+v", c)
	}
	// Without force the files are not an install's to remove.
	if got := f.detail(http.MethodPost, "/sites/x.example.com/cms", map[string]any{"cms": "wordpress"}, http.StatusConflict); !strings.Contains(got, "not empty") {
		t.Errorf("an install without force: %s", got)
	}

	// Its owner removes them.
	d.set(func() { d.stuck, d.files = "", map[string]string{} })
	f.siteAction(site.Domain, "apply")
	if got := mustSite(t, f, site.Domain); got.CMSInstall != nil || strings.Contains(block(), "Closed to visitors") || !slices.Equal(d.holds(), []string{placeholderName}) {
		t.Fatalf("the files are gone: %+v, %v\n%s", got.CMSInstall, d.holds(), block())
	}
	if c := f.checks("cms installs"); len(c) != 0 {
		t.Errorf("doctor: %+v", c)
	}

	// Or installs again.
	fails()
	d.set(func() { d.stuck, d.installer = "", nil })
	if _, job := f.installCMS(t, site.Domain, map[string]any{"cms": "wordpress", "force": true}); job.Status != store.JobDone {
		t.Fatalf("install: %s %s", job.Status, job.Error)
	}
	if got := mustSite(t, f, site.Domain); got.CMSInstall != nil || got.CMS != "wordpress" || strings.Contains(block(), "Closed to visitors") {
		t.Fatalf("installed: %+v\n%s", got, block())
	}
}

// Another docroot leaves the files of a failed install where nobody is
// served from; one above it does not.
func TestCMSInstallAndAnotherDocroot(t *testing.T) {
	f := cmsFixture(t, nil)
	site := f.createSite(map[string]any{"domain": "x.example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "docroot": "public"})
	d := newFakeDocroot(t, f.agent, "data/www/x.example.com/public")
	d.files["wp-admin"] = ""
	was := site.Clone()
	site.CMSInstall = &store.CMSInstall{JobID: 9999, CMS: "wordpress", Docroot: "data/www/x.example.com/public"}
	if err := f.db.UpdateSiteChanges(f.ctx, was, site); err != nil {
		t.Fatal(err)
	}
	f.updateSite(site.Domain, map[string]any{"docroot": ""})
	if got := mustSite(t, f, site.Domain); got.CMSInstall == nil {
		t.Fatal("the site serves the files below its docroot now")
	}
	f.updateSite(site.Domain, map[string]any{"docroot": "web"})
	if got := mustSite(t, f, site.Domain); got.CMSInstall != nil {
		t.Fatalf("nothing of the files is served: %+v", got.CMSInstall)
	}
}

// A restart of the panel in the middle of an install leaves the site closed,
// and the run after it starts over: with the files and the database of the
// run before gone, without force, under the same names.
func TestCMSInstallGoesOnAfterARestart(t *testing.T) {
	t.Run("a restart", func(t *testing.T) { cmsInstallGoesOn(t, false) })
	// The version before kept no mark of an install under way.
	t.Run("an update", func(t *testing.T) { cmsInstallGoesOn(t, true) })
}

func cmsInstallGoesOn(t *testing.T, unmarked bool) {
	h := newPanelHost(t)
	h.withWordPress(t)
	f, stop := h.start(t)
	d := newFakeDocroot(t, h.agent, "data/www/a.example.com")
	site := f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	cut := func(at string) func(string, []byte) {
		var once sync.Once
		return func(p string, body []byte) {
			d.before(p, body)
			if strings.Contains(string(body), at) {
				once.Do(func() {
					go stop()
					time.Sleep(200 * time.Millisecond) // the call answers into a cancelled job
				})
			}
		}
	}
	h.agent.SetBefore(cut(`"core","install"`))
	var res apitypes.CMSInstallResult
	f.call(http.MethodPost, "/sites/a.example.com/cms", map[string]any{"cms": "wordpress"}, http.StatusAccepted, &res)
	// The agent notes the call that was cut off only once it is over.
	interrupted := func(times int) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			j, _ := h.db.GetJob(f.ctx, res.JobID)
			if j != nil && strings.Count(j.Log, "interrupted by shutdown") == times && slices.ContainsFunc(f.installerRuns(t), func(r installerRun) bool { return slices.Contains(r.effective, "install") }) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("run %d of the install was not cut off: %+v", times, j)
			}
		}
		stop()
	}
	interrupted(1)
	if got, _ := h.db.GetSite(f.ctx, site.ID); got.CMSInstall == nil || got.CMSInstall.Database != "alex_wordpress" || got.Preset != "wordpress" {
		t.Fatalf("after the shutdown: %+v", got)
	}
	if block, _ := h.agent.File(siteBlockPath("a.example.com")); !strings.Contains(block, closedToVisitors) {
		t.Fatalf("the installer is open to visitors after the shutdown:\n%s", block)
	}
	if got := d.holds(); !slices.Contains(got, "wp-admin") {
		t.Fatalf("the docroot: %v", got)
	}
	drops := func() (n int) {
		for _, c := range h.agent.Tools() {
			n += strings.Count(c.Stdin, "DROP DATABASE IF EXISTS `alex_wordpress`")
		}
		return n
	}
	had := drops()
	unmark := func() {
		if !unmarked {
			return
		}
		if _, err := h.db.SQL().ExecContext(f.ctx, `UPDATE sites SET cms_install = '' WHERE id = ?`, site.ID); err != nil {
			t.Fatal(err)
		}
	}
	unmark()

	// The next start is cut off as well, while it opens the site.
	h.agent.SetBefore(d.before)
	var opening sync.Once
	var f2 *siteFixture
	started := make(chan struct{})
	h.agent.SetBefore(func(p string, body []byte) {
		d.before(p, body)
		if got, _ := h.db.GetSite(f.ctx, site.ID); p == "/v1/config/apply" && got != nil && got.CMS == "wordpress" {
			opening.Do(func() {
				<-started
				go stop()
				time.Sleep(200 * time.Millisecond)
			})
		}
	})
	f2, stop = h.start(t)
	close(started)
	interrupted(2)
	if drops() != had+1 {
		t.Errorf("the database of the run before: dropped %d times", drops()-had)
	}
	runs := len(f2.installerRuns(t))
	unmark()

	h.agent.SetBefore(d.before)
	f3, _ := h.start(t)
	job := f3.waitJob(res.JobID)
	if job.Status != store.JobDone || !strings.Contains(job.Log, "it starts over") {
		t.Fatalf("install: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if again := f3.installerRuns(t)[runs:]; len(again) != 0 {
		t.Errorf("a CMS that was installed is installed once more: %+v\n%s", again, job.Log)
	}
	got, _ := h.db.GetSite(f.ctx, site.ID)
	if got.CMSInstall != nil || got.CMS != "wordpress" || got.CMSDatabase != "alex_wordpress" || got.Preset != "wordpress" || got.Status != store.SiteActive {
		t.Fatalf("installed after the restarts: %+v", got)
	}
	if block, _ := h.agent.File(siteBlockPath("a.example.com")); strings.Contains(block, "Closed to visitors") {
		t.Fatalf("the site stays closed:\n%s", block)
	}
	if got := d.holds(); !slices.Contains(got, "wp-admin") {
		t.Fatalf("the CMS's files are gone: %v", got)
	}
}

// An install a version before this one began is known by how far its job
// came, and what the run after it takes back is what that install made: not
// the database of a CMS that was there before, nor another site's.
func TestCMSInstallOfBeforeTakesBackItsOwn(t *testing.T) {
	f := cmsFixture(t, nil)
	site := f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	other := f.createSite(map[string]any{"domain": "b.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	for name, linked := range map[string]*int64{"alex_wp": &site.ID, "alex_b": &other.ID, "alex_free": nil} {
		d := &store.Database{UserID: site.UserID, Name: name}
		if err := f.db.CreateDatabase(f.ctx, d); err != nil {
			t.Fatal(err)
		}
		if err := f.db.SetDatabaseSite(f.ctx, d.ID, linked); err != nil {
			t.Fatal(err)
		}
	}
	defer f.holdKey("held")()
	const rel = "data/www/a.example.com"
	for _, c := range []struct {
		name     string
		progress int
		database string
		reuse    bool
		want     *store.CMSInstall
	}{
		{"before the download", cmsDownloads - 1, "alex_wp", false, nil},
		{"its own database", cmsDownloads, "alex_wp", false, &store.CMSInstall{CMS: "wordpress", Docroot: rel, Database: "alex_wp"}},
		{"the database of the CMS before", 60, "alex_wp", true, &store.CMSInstall{CMS: "wordpress", Docroot: rel}},
		{"another site's database", 60, "alex_b", false, &store.CMSInstall{CMS: "wordpress", Docroot: rel}},
		{"a database of no site", 60, "alex_free", false, &store.CMSInstall{CMS: "wordpress", Docroot: rel}},
		{"a database that is not there", 60, "alex_gone", false, &store.CMSInstall{CMS: "wordpress", Docroot: rel}},
	} {
		p := cmsPayload{SiteID: site.ID, Domain: site.Domain, CMS: "wordpress", Database: c.database, ReuseDatabase: c.reuse}
		payload, _ := json.Marshal(p)
		job := &store.Job{Type: "site.cms", Payload: payload, LockKey: "held"}
		if err := f.db.EnqueueJob(f.ctx, job); err != nil {
			t.Fatal(err)
		}
		if err := f.db.UpdateJobProgress(f.ctx, job.ID, c.progress, ""); err != nil {
			t.Fatal(err)
		}
		if c.want != nil {
			c.want.JobID = job.ID
		}
		got := mustSite(t, f, site.Domain)
		got.CMSInstall = nil
		if err := f.s.cmsNoteRunBefore(f.ctx, job.ID, p, got, rel); err != nil {
			t.Fatal(err)
		}
		if in := got.CMSInstall; (in == nil) != (c.want == nil) || in != nil && *in != *c.want {
			t.Errorf("%s: %+v, want %+v", c.name, in, c.want)
		}
	}
}

// Installs of two sites of an account at once: each has a database of its
// own, though both requests saw the same name free.
func TestCMSInstallsAtOnceShareNoDatabase(t *testing.T) {
	f := cmsFixture(t, cmsSources(t))
	for _, d := range []string{"a.example.com", "b.example.com"} {
		f.createSite(map[string]any{"domain": d, "user": "alex", "php_version": "8.4", "ssl": "none"})
	}
	holdA, holdB := f.holdKey("site:a.example.com"), f.holdKey("site:b.example.com")
	var a, b apitypes.CMSInstallResult
	f.call(http.MethodPost, "/sites/a.example.com/cms", map[string]any{"cms": "wordpress"}, http.StatusAccepted, &a)
	f.call(http.MethodPost, "/sites/b.example.com/cms", map[string]any{"cms": "wordpress"}, http.StatusAccepted, &b)
	// One at a time for one site.
	if got := f.detail(http.MethodPost, "/sites/a.example.com/cms", map[string]any{"cms": "joomla", "force": true}, http.StatusConflict); !strings.Contains(got, "a CMS is being installed into the site already") {
		t.Errorf("a second install: %s", got)
	}
	if got := mustSite(t, f, "a.example.com"); got.Preset != "wordpress" {
		t.Errorf("a refused install changed the preset: %s", got.Preset)
	}
	holdA()
	holdB()
	for _, id := range []int64{a.JobID, b.JobID} {
		if job := f.waitJob(id); job.Status != store.JobDone {
			t.Fatalf("install: %s %s", job.Status, job.Error)
		}
	}
	names := []string{mustSite(t, f, "a.example.com").CMSDatabase, mustSite(t, f, "b.example.com").CMSDatabase}
	slices.Sort(names)
	if !slices.Equal(names, []string{"alex_wordpress", "alex_wordpress2"}) {
		t.Fatalf("the databases: %v", names)
	}
}

// A site suspended while its install waited gets nothing, and keeps its
// preset.
func TestCMSInstallOfASiteSuspendedMeanwhile(t *testing.T) {
	f := cmsFixture(t, cmsSources(t))
	site := f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	release := f.holdKey("site:a.example.com")
	var res apitypes.CMSInstallResult
	f.call(http.MethodPost, "/sites/a.example.com/cms", map[string]any{"cms": "wordpress"}, http.StatusAccepted, &res)
	f.call(http.MethodPost, "/sites/a.example.com/suspend", nil, http.StatusAccepted, nil)
	release()
	if job := f.waitJob(res.JobID); job.Status != store.JobFailed || !strings.Contains(job.Error, "was suspended meanwhile") {
		t.Fatalf("install: %s %s", job.Status, job.Error)
	}
	f.settle()
	if n := len(f.agent.Streams()); n != 0 {
		t.Errorf("%d unpacks", n)
	}
	if got := mustSite(t, f, "a.example.com"); got.Status != store.SiteSuspended || got.CMSInstall != nil || got.Preset != site.Preset {
		t.Fatalf("the site: %+v", got)
	}
}

// The administrator's address is looked at before anything changes: the
// CMSs' own installers would refuse it only once their files are there.
func TestCMSInstallAdminEmail(t *testing.T) {
	f := cmsFixture(t, cmsSources(t))
	f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	before, _ := f.db.ListJobs(f.ctx, 1000, "")
	long := strings.Repeat("a", 60) + "@" + strings.Repeat("b", 60) + ".example.com"
	for _, addr := range []string{"admin@localhost", "admin", "a b@example.com", "admin@example", "admin@-a.com", ".admin@example.com", "ad..min@example.com", `"admin"@example.com`, "admin@example.c", "admin@example." + strings.Repeat("x", 21), "admin@10.0.0.1", long, strings.Repeat("a", 65) + "@example.com", "админ@example.com"} {
		if got := f.detail(http.MethodPost, "/sites/a.example.com/cms", map[string]any{"cms": "wordpress", "admin_email": addr}, http.StatusUnprocessableEntity); !strings.Contains(got, "admin_email") {
			t.Errorf("%s: %s", addr, got)
		}
	}
	// The default, the owner's address, no less.
	if _, err := f.db.SQL().ExecContext(f.ctx, `UPDATE users SET email='alex@localhost' WHERE login='alex'`); err != nil {
		t.Fatal(err)
	}
	if got := f.detail(http.MethodPost, "/sites/a.example.com/cms", map[string]any{"cms": "wordpress"}, http.StatusUnprocessableEntity); !strings.Contains(got, "alex@localhost") || !strings.Contains(got, "give the administrator another one") {
		t.Errorf("the owner's address: %s", got)
	}
	if now, _ := f.db.ListJobs(f.ctx, 1000, ""); len(now) != len(before) || mustSite(t, f, "a.example.com").Preset != "" {
		t.Fatalf("a refused install changed something: %d jobs, %d before", len(now), len(before))
	}
	for _, addr := range []string{"admin@example.com", "o'neil+shop.1@sub-domain.example.museum", "a@b.co", "info@xn--e1afmkfd.xn--p1ai", strings.Repeat("a", 64) + "@example.com"} {
		if err := cmsEmailError(addr); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

// Up to 0.9.17 a failed install left the CMS's files with the site open: the
// doctor names such a site while the installer is there, for a month.
func TestCMSInstallOfBeforeInTheDoctor(t *testing.T) {
	f := cmsFixture(t, nil)
	site := f.createSite(map[string]any{"domain": "old.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	d := newFakeDocroot(t, f.agent, "data/www/old.example.com/wp-admin")
	d.files["install.php"] = "<?php"
	failed := func(ago time.Duration, progress int) int64 {
		t.Helper()
		payload, _ := json.Marshal(cmsPayload{SiteID: site.ID, Domain: site.Domain, CMS: "wordpress"})
		job := &store.Job{Type: "site.cms", Payload: payload, LockKey: "held"}
		release := f.holdKey("held")
		defer release()
		if err := f.db.EnqueueJob(f.ctx, job); err != nil {
			t.Fatal(err)
		}
		if err := f.db.UpdateJobProgress(f.ctx, job.ID, progress, ""); err != nil {
			t.Fatal(err)
		}
		if err := f.db.FinishJob(f.ctx, job.ID, store.JobFailed, "wp core install: exit 1"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.SQL().ExecContext(f.ctx, `UPDATE jobs SET finished_at=? WHERE id=?`, time.Now().Add(-ago).UTC().Format(time.RFC3339Nano), job.ID); err != nil {
			t.Fatal(err)
		}
		return job.ID
	}
	failed(31*24*time.Hour, 60)
	if c := f.checks("cms installs"); len(c) != 0 {
		t.Errorf("a month later: %+v", c)
	}
	failed(2*time.Hour, 10)
	if c := f.checks("cms installs"); len(c) != 0 {
		t.Errorf("one refused before the download, over a CMS set up by hand: %+v", c)
	}
	failed(time.Hour, 60)
	if c := f.checks("cms installs"); len(c) != 1 || !strings.Contains(c[0].Detail, "old.example.com (WordPress, job #") || !strings.Contains(c[0].Detail, "mp cms install <domain> <cms> --force") {
		t.Fatalf("doctor: %+v", c)
	}
	d.set(func() { d.files = map[string]string{} })
	if c := f.checks("cms installs"); len(c) != 0 {
		t.Errorf("without the installer: %+v", c)
	}
	d.set(func() { d.files["install.php"] = "<?php" })
	was := site.Clone()
	site.CMS, site.CMSVersion, site.CMSAt = "wordpress", "6.9", time.Now().UTC().Format(time.RFC3339)
	if err := f.db.UpdateSiteChanges(f.ctx, was, site); err != nil {
		t.Fatal(err)
	}
	if c := f.checks("cms installs"); len(c) != 0 {
		t.Errorf("installed since: %+v", c)
	}
}

// An install of this version that failed took its files back: a CMS that
// somebody puts there by hand afterwards has its installer too, and the
// doctor says nothing of it.
func TestCMSSetUpByHandAfterAFailedInstall(t *testing.T) {
	f := cmsFixture(t, cmsSources(t))
	f.createSite(map[string]any{"domain": "x.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	d := newFakeDocroot(t, f.agent, "data/www/x.example.com")
	d.installer = refused
	if _, job := f.installCMS(t, "x.example.com", map[string]any{"cms": "wordpress"}); job.Status != store.JobFailed || job.Progress < cmsDownloads {
		t.Fatalf("install: %s at %d", job.Status, job.Progress)
	}
	f.settle()
	byHand := newFakeDocroot(t, f.agent, "data/www/x.example.com/wp-admin")
	byHand.files["install.php"] = "<?php"
	if c := f.checks("cms installs"); len(c) != 0 {
		t.Errorf("a CMS set up by hand after an install that left nothing: %+v", c)
	}
}

// A site that comes with an unfinished install is closed here as well; what
// the source says of the job, the docroot and the database is its own.
func TestMigratedSiteWithAnUnfinishedInstall(t *testing.T) {
	f := newSiteFixture(t)
	site := &store.Site{Domain: "m.example.com", Mode: store.ModeFPM, PHPVersion: "8.4", Docroot: "public", SSL: "none", FPMMaxChildren: 8, ClientMaxBody: "64m",
		CMSInstall: &store.CMSInstall{JobID: 12, CMS: "no such\nCMS", Docroot: "../../etc", Database: "other_db"}}
	if _, err := f.s.vetSite(site); err != nil {
		t.Fatal(err)
	}
	if want := (store.CMSInstall{Docroot: "data/www/m.example.com/public"}); site.CMSInstall == nil || *site.CMSInstall != want {
		t.Fatalf("%+v", site.CMSInstall)
	}
	site.UserID = mustUser(t, f, "alex").ID
	if err := f.db.CreateSite(f.ctx, site); err != nil {
		t.Fatal(err)
	}
	if got := mustSite(t, f, "m.example.com"); got.CMSInstall == nil || *got.CMSInstall != *site.CMSInstall {
		t.Fatalf("as stored: %+v", got.CMSInstall)
	}
}

// The webmail's server block on its port serves the docroot of its site: it
// is closed while the site is.
func TestCMSInstallClosesTheWebmailsPort(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "mail.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	block, _ := f.agent.File(siteBlockPath("mail.example.com"))
	guarded := func(block string) string {
		t.Helper()
		out, err := f.s.guardedFor(f.ctx, block, f.s.layoutFor(site, mustUser(t, f, "alex")))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	open := guarded(block)
	if strings.Contains(open, closedToVisitors) {
		t.Fatalf("closed without an install:\n%s", open)
	}
	site.CMSInstall = &store.CMSInstall{CMS: "wordpress"}
	closed := guarded(open)
	if !strings.Contains(closed, closedToVisitors) {
		t.Fatalf("open during an install:\n%s", closed)
	}
	// Every start looks at the block: it is written once.
	if again := guarded(closed); again != closed {
		t.Fatalf("a second look changes the block:\n%s", again)
	}
	site.CMSInstall = nil
	if got := guarded(closed); got != open {
		t.Fatalf("open again:\n%s", got)
	}
}
