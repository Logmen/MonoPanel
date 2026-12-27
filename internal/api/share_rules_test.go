package api

import (
	"net/http"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/agent/agenttest"
	"monopanel/internal/apitypes"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

const (
	shopRoot   = "/var/www/alex/data/www/shop.example.com"
	kaspyMount = "/var/www/guest/kaspy"
)

// newGuest makes an account that signs in over SFTP alone.
func (f *siteFixture) newGuest(login string) *store.User {
	f.t.Helper()
	var created struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/users", map[string]any{"login": login, "password": login + "-password-1", "role": "user"}, http.StatusAccepted, &created)
	f.waitJob(created.JobID)
	return mustUser(f.t, f, login)
}

// sharesOf lists an account's shared folders by name.
func (f *siteFixture) sharesOf(login string) map[string]*apitypes.ShareStatus {
	f.t.Helper()
	var list []*apitypes.ShareStatus
	f.call(http.MethodGet, "/users/"+login+"/shares", nil, http.StatusOK, &list)
	out := map[string]*apitypes.ShareStatus{}
	for _, st := range list {
		out[st.Share.Name] = st
	}
	return out
}

// kaspy gives guest the folder kaspy of the site shop.example.com, which it
// makes with the docroot given, without PHP.
func (f *siteFixture) kaspy(docroot string) *apitypes.ShareStatus {
	f.t.Helper()
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "docroot": docroot})
	f.newGuest("guest")
	var st apitypes.ShareStatus
	f.call(http.MethodPost, "/users/guest/shares", map[string]any{"site": "shop.example.com", "path": "kaspy", "no_php": true}, http.StatusCreated, &st)
	return &st
}

// withoutRules is a server block with nothing said of the shared folders.
func withoutRules(block, home string) string {
	var out []string
	for _, line := range strings.Split(render.SharedFolders(block, home, nil), "\n") {
		if !strings.Contains(line, `.*\.(?:php|phtml|phar)(?:/|$) { return 403; }`) {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// ruleBeforeBind fails the test unless, among the calls, nginx got the rule
// against PHP in folder before the agent bound the folder at where.
func ruleBeforeBind(t *testing.T, calls []agenttest.Call, folder, where string) {
	t.Helper()
	rule := firstCall(calls, func(c agenttest.Call) bool { return applying("location ~ (?s)^/"+folder+"/")(c.Path, c.Body) })
	bind := firstCall(calls, func(c agenttest.Call) bool { return shareCall(c, "/v1/shares/bind", where) })
	if rule < 0 || bind < rule {
		t.Errorf("%s: nginx got the rule against PHP in call %d, the guest the folder in call %d", folder, rule, bind)
	}
}

// A folder given without PHP is the guest's once nginx has the rule against
// it, not before, and the request answers with the folder mounted.
func TestSharedFolderComesAfterTheRuleAgainstPHP(t *testing.T) {
	f := newSiteFixture(t)
	st := f.kaspy("")
	if !st.Mounted || !st.PHPDenied || st.JobID == 0 || st.Share.Status != store.ShareActive {
		t.Fatalf("answered with %+v, %+v", st, st.Share)
	}
	if what, ok := f.agent.Share(kaspyMount); !ok || what != shopRoot+"/kaspy" {
		t.Fatalf("the agent's bind: %q %v", what, ok)
	}
	ruleBeforeBind(t, f.agent.Calls(), "kaspy", kaspyMount)
	if job := f.waitJob(st.JobID); job.Status != store.JobDone || !strings.Contains(job.Log, "shared folder kaspy for guest mounted at "+kaspyMount) {
		t.Fatalf("site.apply: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if c := f.checks("shared folders"); len(c) != 1 || c[0].Status != "ok" || c[0].Detail != "1 mounted" {
		t.Errorf("doctor: %+v", c)
	}
	// One given with PHP needs no rule, and none is promised.
	var code apitypes.ShareStatus
	f.call(http.MethodPost, "/users/guest/shares", map[string]any{"site": "shop.example.com", "path": "code"}, http.StatusCreated, &code)
	if !code.Mounted || code.PHPDenied || code.JobID != 0 {
		t.Errorf("a folder with PHP: %+v", code)
	}
	// The docroot itself is no folder of it.
	f.call(http.MethodPost, "/users/guest/shares", map[string]any{"site": "shop.example.com", "path": ".", "name": "all", "no_php": true}, http.StatusUnprocessableEntity, nil)
}

// A site that cannot be applied leaves nginx without the rule: the guest
// does not get the folder, its status and the doctor say why, and the next
// apply that goes through mounts it.
func TestSharedFolderOfASiteThatIsNotApplied(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.newGuest("guest")
	from := len(f.agent.Calls())
	const why = "nginx: [emerg] unknown directive in another site"
	f.agent.SetFail("/v1/config/apply", why)
	body := map[string]any{"site": "shop.example.com", "path": "kaspy", "no_php": true}
	if got := f.detail(http.MethodPost, "/users/guest/shares", body, http.StatusBadGateway); !strings.Contains(got, why) || !strings.Contains(got, "mp site apply shop.example.com") {
		t.Errorf("the answer: %s", got)
	}
	if i := firstCall(f.agent.Calls()[from:], func(c agenttest.Call) bool { return shareCall(c, "/v1/shares/bind", kaspyMount) }); i >= 0 || f.agent.Mounted(store.MountUnit(kaspyMount)) {
		t.Fatal("the guest got a folder whose PHP the site runs")
	}
	st := f.sharesOf("guest")["kaspy"]
	if st == nil || st.Mounted || st.PHPDenied || st.Share.Status != store.ShareFailed || !strings.Contains(st.Share.LastError, why) {
		t.Fatalf("the share: %+v", st)
	}
	if c := f.checks("shared folders"); len(c) != 1 || c[0].Status != "warn" || !strings.Contains(c[0].Detail, "1 of 1 not mounted — kaspy of guest (shop.example.com/kaspy): nginx does not keep PHP in the folder from running yet") {
		t.Errorf("doctor: %+v", c)
	}
	if entries, err := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "share.create"}); err != nil || len(entries) != 1 {
		t.Errorf("the audit log names %d shares, %v", len(entries), err)
	}
	f.call(http.MethodPost, "/users/guest/shares", body, http.StatusConflict, nil)

	// mp site fix writes no server block: it cannot help, and neither it nor
	// the doctor says that it does.
	f.agent.SetFail("/v1/config/apply", "")
	const hint = "mp site apply shop.example.com writes the rule and mounts it"
	var fix apitypes.JobRef
	f.call(http.MethodPost, "/sites/shop.example.com/fix", nil, http.StatusAccepted, &fix)
	if job := f.waitJob(fix.JobID); !strings.Contains(job.Log, hint) || f.sharesOf("guest")["kaspy"].Mounted {
		t.Errorf("mp site fix: mounted %t\n%s", f.sharesOf("guest")["kaspy"].Mounted, job.Log)
	}
	if c := f.checks("shared folders"); len(c) != 1 || strings.Contains(c[0].Detail, "mp site fix") || !strings.Contains(c[0].Detail, "; mp site apply <the site's domain> writes nginx's rule against PHP and mounts it") {
		t.Errorf("doctor: %+v", c)
	}
	f.siteAction("shop.example.com", "apply")
	if st := f.sharesOf("guest")["kaspy"]; !st.Mounted || !st.PHPDenied || st.Share.Status != store.ShareActive || st.Share.LastError != "" {
		t.Fatalf("after the site was applied: %+v %+v", st, st.Share)
	}
	ruleBeforeBind(t, f.agent.Calls()[from:], "kaspy", kaspyMount)
}

// The site's jobs may take longer than a request waits: the answer says
// that the folder is not there yet, and the job mounts it.
func TestSharedFolderAnsweredBeforeItIsMounted(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.newGuest("guest")
	f.s.shareWait = 50 * time.Millisecond
	release := f.holdKey("site:shop.example.com")
	var st apitypes.ShareStatus
	f.call(http.MethodPost, "/users/guest/shares", map[string]any{"site": "shop.example.com", "path": "kaspy", "no_php": true}, http.StatusAccepted, &st)
	if st.Mounted || st.JobID == 0 || st.Share.Status != store.ShareWaiting || f.agent.Mounted(store.MountUnit(kaspyMount)) {
		t.Fatalf("answered with %+v, %+v", st, st.Share)
	}
	release()
	f.waitJob(st.JobID)
	if st := f.sharesOf("guest")["kaspy"]; !st.Mounted || st.Share.Status != store.ShareActive {
		t.Fatalf("after the job: %+v %+v", st, st.Share)
	}
}

// A folder that waits for its site fails with it, also when nobody waits for
// the answer any more: its status says why the guest does not have it.
func TestWaitingFolderFailsWithItsSite(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.newGuest("guest")
	f.s.shareWait = 50 * time.Millisecond
	release := f.holdKey("site:shop.example.com")
	var st apitypes.ShareStatus
	f.call(http.MethodPost, "/users/guest/shares", map[string]any{"site": "shop.example.com", "path": "kaspy", "no_php": true}, http.StatusAccepted, &st)
	const why = "nginx: [emerg] unknown directive in another site"
	f.agent.SetFail("/v1/config/apply", why)
	release()
	if job := f.waitJob(st.JobID); job.Status != store.JobFailed {
		t.Fatalf("site.apply: %s", job.Status)
	}
	if st := f.sharesOf("guest")["kaspy"]; st.Mounted || st.Share.Status != store.ShareFailed || !strings.Contains(st.Share.LastError, why) {
		t.Fatalf("the share: %+v %+v", st, st.Share)
	}
	f.agent.SetFail("/v1/config/apply", "")
	f.siteAction("shop.example.com", "apply")
	if st := f.sharesOf("guest")["kaspy"]; !st.Mounted || st.Share.Status != store.ShareActive || st.Share.LastError != "" {
		t.Fatalf("after the site was applied: %+v %+v", st, st.Share)
	}
}

// So does one whose site's apply was cancelled in the queue: nothing else
// would mount it, or say why it is not there.
func TestWaitingFolderFailsWithACancelledApply(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.newGuest("guest")
	f.s.shareWait = 50 * time.Millisecond
	release := f.keepQueued("site:shop.example.com")
	var st apitypes.ShareStatus
	f.call(http.MethodPost, "/users/guest/shares", map[string]any{"site": "shop.example.com", "path": "kaspy", "no_php": true}, http.StatusAccepted, &st)
	f.cancel(st.JobID, http.StatusOK)
	if st := f.sharesOf("guest")["kaspy"]; st.Mounted || st.Share.Status != store.ShareFailed || !strings.Contains(st.Share.LastError, "cancelled by admin") {
		t.Fatalf("the share: %+v %+v", st, st.Share)
	}
	release()
	f.siteAction("shop.example.com", "apply")
	if st := f.sharesOf("guest")["kaspy"]; !st.Mounted || st.Share.Status != store.ShareActive || st.Share.LastError != "" {
		t.Fatalf("after the site was applied: %+v %+v", st, st.Share)
	}
}

// What the agent refuses about the folder itself takes the new share away,
// with the agent's own status, and the rule goes from the site again. sshd
// refusing the entry point takes nothing away: the folder is mounted, its
// PHP denied, and the audit log has it.
func TestSharedFolderWithoutPHPThatIsRefused(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.newGuest("guest")
	body := map[string]any{"site": "shop.example.com", "path": "kaspy", "no_php": true, "entry": true}
	f.agent.FailStatus = map[string]int{"/v1/shares/bind": http.StatusServiceUnavailable}
	f.agent.SetFail("/v1/shares/bind", "a shared folder cannot be bound or unbound now: a restore below the web root is under way; try again when it is done")
	f.call(http.MethodPost, "/users/guest/shares", body, http.StatusServiceUnavailable, nil)
	f.settle()
	block, _ := f.agent.File(siteBlockPath("shop.example.com"))
	if got := f.sharesOf("guest"); len(got) != 0 || strings.Contains(block, "kaspy") {
		t.Fatalf("a refused folder leaves %+v and\n%s", got, block)
	}
	f.agent.SetFail("/v1/shares/bind", "")

	f.agent.SetBefore(func(p string, body []byte) {
		if p == "/v1/config/apply" && strings.Contains(string(body), "sshd_config.d") {
			f.agent.SetFail(p, "sshd -t: no hostkeys available")
		}
	})
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	f.call(http.MethodPost, "/users/guest/shares", body, http.StatusBadGateway, nil)
	if st := f.sharesOf("guest")["kaspy"]; st == nil || !st.Mounted || !st.PHPDenied {
		t.Fatalf("sshd refused the entry point: %+v", st)
	}
	if entries, err := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "share.create"}); err != nil || len(entries) != 1 {
		t.Errorf("the audit log names %d shares, %v", len(entries), err)
	}
}

// At its start the panel binds no folder given without PHP that nginx has
// no rule for — the block is an older version's, say, or its site's applies
// fail — but has a job write the rule first, and nothing else of a site it
// does not apply. A folder mounted already stays so meanwhile.
func TestStartMountsAFolderAfterTheRuleAgainstPHP(t *testing.T) {
	for _, mounted := range []bool{false, true} {
		f := newSiteFixture(t)
		f.kaspy("")
		file := siteBlockPath("shop.example.com")
		block, _ := f.agent.File(file)
		old := withoutRules(block, "/var/www/alex") + "# as it was\n"
		if strings.Contains(old, "kaspy") {
			t.Fatalf("not an older block:\n%s", old)
		}
		f.writeAsAgent(file, old)
		if err := f.db.SetSiteStatus(f.ctx, mustSite(t, f, "shop.example.com").ID, store.SiteError, "left to its owner"); err != nil {
			t.Fatal(err)
		}
		if !mounted {
			f.agent.Unmount(store.MountUnit(kaspyMount)) // a reboot
		}
		if c := f.checks("shared folders"); mounted && (len(c) != 1 || c[0].Status != "warn" || !strings.Contains(c[0].Detail, "1 of 1 mounted without the rule against PHP they were given with — kaspy of guest (shop.example.com/kaspy): ")) {
			t.Errorf("doctor before the start: %+v", c)
		}
		from := len(f.agent.Calls())
		f.s.refreshShareMounts(f.ctx)
		job := f.waitJobOfType("sites.refresh")
		if job.Status != store.JobDone {
			t.Fatalf("sites.refresh: %s %s", job.Status, job.Error)
		}
		calls := f.agent.Calls()[from:]
		ruleBeforeBind(t, calls, "kaspy", kaspyMount)
		if i := firstCall(calls, func(c agenttest.Call) bool { return shareCall(c, "/v1/shares/unbind", kaspyMount) }); i >= 0 {
			t.Error("the guest's folder went")
		}
		st := f.sharesOf("guest")["kaspy"]
		if !st.Mounted || !st.PHPDenied || st.Share.Status != store.ShareActive {
			t.Errorf("mounted before: %v, now %+v %+v", mounted, st, st.Share)
		}
		if got, _ := f.agent.File(file); got != strings.TrimSuffix(got, "# as it was\n")+"# as it was\n" || strings.Count(got, "location ~ (?s)^/kaspy/") != 1 {
			t.Errorf("the block of a site that is not applied:\n%s", got)
		}
		if site := mustSite(t, f, "shop.example.com"); site.Status != store.SiteError || site.LastError != "left to its owner" {
			t.Errorf("the site: %s %q", site.Status, site.LastError)
		}
	}
}

// Where nginx does not take the rule at the start, the folder waits, and its
// status says what for.
func TestStartLeavesAFolderWithoutTheRule(t *testing.T) {
	for _, step := range []string{"nginx -t", "reload"} {
		f := newSiteFixture(t)
		f.kaspy("")
		file := siteBlockPath("shop.example.com")
		block, _ := f.agent.File(file)
		f.writeAsAgent(file, withoutRules(block, "/var/www/alex"))
		f.agent.Unmount(store.MountUnit(kaspyMount))
		f.agent.SetBefore(func(p string, body []byte) {
			if p == "/v1/config/apply" && strings.Contains(string(body), `"reload":["`) == (step == "reload") {
				f.agent.SetFail(p, step+" fails")
			}
		})
		f.s.refreshShareMounts(f.ctx)
		job := f.waitJobOfType("sites.refresh")
		f.agent.SetBefore(nil)
		st := f.sharesOf("guest")["kaspy"]
		if job.Status != store.JobFailed || st.Mounted || st.Share.Status != store.ShareFailed || !strings.Contains(st.Share.LastError, step+" fails") {
			t.Errorf("%s: the job is %s, the folder %+v %+v", step, job.Status, st, st.Share)
		}
		// The next apply of the site mounts it.
		f.agent.SetFail("/v1/config/apply", "")
		f.siteAction("shop.example.com", "apply")
		if st := f.sharesOf("guest")["kaspy"]; !st.Mounted || !st.PHPDenied {
			t.Errorf("%s: after the site was applied: %+v", step, st)
		}
	}
}

// The docroot moves, and the shared folder with it: nginx has the rule for
// the new one before the guest gets it, and keeps it for the one before,
// where the guest's files are, wherever the new docroot serves it. No
// docroot lies in a folder another account writes to.
func TestDocrootChangeKeepsTheGuestsPHPFromRunning(t *testing.T) {
	f := newSiteFixture(t)
	if st := f.kaspy("public"); st.Target != shopRoot+"/public/kaspy" {
		t.Fatalf("the folder is %s", st.Target)
	}
	rules := func() []string {
		t.Helper()
		block, _ := f.agent.File(siteBlockPath("shop.example.com"))
		var out []string
		for _, folder := range []string{"kaspy", "public/kaspy", "web/kaspy", "web/public/kaspy"} {
			if strings.Contains(block, "location ~ (?s)^/"+folder+"/") {
				out = append(out, folder)
			}
		}
		return out
	}
	for _, c := range []struct {
		docroot string
		rules   []string
	}{
		{"", []string{"kaspy", "public/kaspy"}},
		{"web", []string{"kaspy"}},
		{"", []string{"kaspy", "public/kaspy", "web/kaspy"}},
		{"public", []string{"kaspy"}},
	} {
		from := len(f.agent.Calls())
		f.updateSite("shop.example.com", map[string]any{"docroot": c.docroot})
		if got := rules(); !slices.Equal(got, c.rules) {
			t.Errorf("docroot %q: PHP is denied in %q, want %q", c.docroot, got, c.rules)
		}
		if what, _ := f.agent.Share(kaspyMount); what != path.Join(shopRoot, c.docroot, "kaspy") {
			t.Errorf("docroot %q: the guest has %s", c.docroot, what)
		}
		ruleBeforeBind(t, f.agent.Calls()[from:], "kaspy", kaspyMount)
	}
	for _, docroot := range []string{"public/kaspy", "public/kaspy/site", "web/kaspy/x", "kaspy"} {
		if got := f.detail(http.MethodPatch, "/sites/shop.example.com", map[string]any{"docroot": docroot}, http.StatusUnprocessableEntity); !strings.Contains(got, "shared with guest as kaspy") {
			t.Errorf("docroot %q: %s", docroot, got)
		}
	}
	f.updateSite("shop.example.com", map[string]any{"docroot": "public/kaspy2"})
	// Without the shared folder the rules go.
	f.call(http.MethodDelete, "/users/guest/shares/kaspy", nil, http.StatusOK, nil)
	f.settle()
	f.updateSite("shop.example.com", map[string]any{"docroot": ""})
	if got := rules(); len(got) != 0 {
		t.Errorf("no folder is shared, PHP is denied in %q", got)
	}
}

// A docroot changed under a version that did not remember the folder before:
// the agent still has it mounted for the guest, and the start notes it
// before it renders the site.
func TestStartRemembersTheFolderBeforeADocrootChange(t *testing.T) {
	f := newSiteFixture(t)
	f.kaspy("")
	f.agent.SetShare(kaspyMount, shopRoot+"/public/kaspy", true)
	f.s.rememberSharedFolders(f.ctx)
	f.s.rememberSharedFolders(f.ctx)
	sh, err := f.db.GetShare(f.ctx, mustUser(t, f, "guest").ID, "kaspy")
	if err != nil || !slices.Equal(sh.Former, []string{"public/kaspy"}) {
		t.Fatalf("the share: %+v %v", sh, err)
	}
	f.siteAction("shop.example.com", "apply")
	if block, _ := f.agent.File(siteBlockPath("shop.example.com")); !strings.Contains(block, "location ~ (?s)^/public/kaspy/") {
		t.Errorf("PHP runs in the folder the guest wrote to:\n%s", block)
	}
	// Another site's folder is no former one of this share's.
	f.agent.SetShare(kaspyMount, "/var/www/alex/data/www/other.example.com/kaspy", true)
	f.s.rememberSharedFolders(f.ctx)
	if sh, err := f.db.GetShare(f.ctx, sh.UserID, "kaspy"); err != nil || len(sh.Former) != 1 {
		t.Errorf("the share: %+v %v", sh, err)
	}
}

// A site whose shared folders cannot be read is not rendered without the
// rules against PHP in them.
func TestSiteIsNotAppliedWithoutItsSharedFolders(t *testing.T) {
	f := newSiteFixture(t)
	f.kaspy("")
	before, _ := f.agent.File(siteBlockPath("shop.example.com"))
	if _, err := f.db.SQL().ExecContext(f.ctx, `ALTER TABLE user_shares RENAME TO shares_away`); err != nil {
		t.Fatal(err)
	}
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/sites/shop.example.com/apply", nil, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobFailed || !strings.Contains(job.Error, "the site's shared folders") {
		t.Errorf("site.apply: %s %s", job.Status, job.Error)
	}
	if after, _ := f.agent.File(siteBlockPath("shop.example.com")); after != before {
		t.Errorf("the block is another:\n%s", after)
	}
}

// The webmail on its port serves the root of the site it lives in: PHP in
// the site's shared folders does not run there either, and until it does not
// the guest has no folder.
func TestWebmailFollowsTheSharedFolders(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.newGuest("guest")
	if err := f.s.saveMailConfig(f.ctx, mailConfig{Installed: true, Hostname: "mail.example.com", Webmail: "shop.example.com", WebmailPort: 2096}); err != nil {
		t.Fatal(err)
	}
	conf := f.s.webmailConfPath()
	old := "server {\n    root  " + shopRoot + ";\n    location / { try_files $uri $uri/ /index.php; }\n    location ~ \\.php$ { fastcgi_pass unix:/run/x.sock; }\n}\n"
	f.hostFiles(map[string][]byte{conf: []byte(old)})
	// The host's file is the test's: the fake agent writes elsewhere, so the
	// block stays without the rule for the panel.
	body := map[string]any{"site": "shop.example.com", "path": "kaspy", "no_php": true}
	if got := f.detail(http.MethodPost, "/users/guest/shares", body, http.StatusBadGateway); !strings.Contains(got, conf+" has no rule for it") {
		t.Errorf("the answer: %s", got)
	}
	got, _ := f.agent.File(conf)
	if !strings.Contains(got, "location ~ (?s)^/kaspy/") || !render.PHPDenied(got, shopRoot+"/kaspy") || f.agent.Mounted(store.MountUnit(kaspyMount)) {
		t.Fatalf("the webmail's block:\n%s", got)
	}
	if left := f.sharesOf("guest"); len(left) != 0 {
		t.Fatalf("a refused folder stays: %+v", left)
	}
	f.settle() // the apply without the folder
	f.hostFiles(map[string][]byte{conf: []byte(got)})
	var st apitypes.ShareStatus
	f.call(http.MethodPost, "/users/guest/shares", body, http.StatusCreated, &st)
	if !st.Mounted || !st.PHPDenied {
		t.Fatalf("once the webmail has the rule: %+v %+v", st, st.Share)
	}
	f.call(http.MethodDelete, "/users/guest/shares/kaspy", nil, http.StatusOK, nil)
	f.settle()
	if got, _ := f.agent.File(conf); !strings.Contains(got, "root  "+shopRoot+";") || strings.Contains(got, "kaspy") || strings.Contains(got, "@monopanel_shared") {
		t.Errorf("the webmail's block without the shared folder:\n%s", got)
	}
}
