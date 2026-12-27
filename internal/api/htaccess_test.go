package api

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/store"
)

// nginx serves the static files of a site in Apache mode itself and does not
// read .htaccess: where one asks for a password the doctor says so, and the
// apply's log names every folder one closes. A site that leaves its files to
// Apache, or has no .htaccess at all, is not even looked at.
func TestHtaccessThatNginxDoesNotRead(t *testing.T) {
	f := newApacheFixture(t)
	for domain, more := range map[string]map[string]any{
		"a.example.com": {"mode": "apache", "docroot": "public"},
		"b.example.com": {"mode": "apache"},
		"c.example.com": {"mode": "apache", "static_by_nginx": false},
		"d.example.com": {},
	} {
		body := map[string]any{"domain": domain, "user": "alex", "php_version": "8.4", "ssl": "none"}
		for k, v := range more {
			body[k] = v
		}
		f.createSite(body)
	}
	answers := map[string]string{
		"/var/www/alex/data/www/a.example.com/public": `{"password":["/","/x\ny"],"denied":["/cache"]}`,
		"/var/www/alex/data/www/b.example.com":        `{"password":[],"denied":["/cache"]}`,
	}
	var looked []string
	f.agent.RunAsHook = func(req agent.RunAsUserRequest) *agent.RunAsUserResponse {
		if req.Login != "alex" || len(req.Args) != 2 || req.Args[0] != "htaccess" {
			return nil
		}
		looked = append(looked, req.Args[1])
		if out, ok := answers[req.Args[1]]; ok {
			return &agent.RunAsUserResponse{StdoutBase64: base64.StdEncoding.EncodeToString([]byte(out + "\n"))}
		}
		return &agent.RunAsUserResponse{ExitCode: 1, Stderr: "Error: no answer"}
	}
	if c := f.doctorCheck("htaccess"); !strings.HasPrefix(c, "warn: ") || !strings.Contains(c, `: a.example.com (/, "/x\ny"); mp site set <site> --static-by-nginx=false`) || strings.Contains(c, "b.example.com") {
		t.Errorf("the doctor: %q", c)
	}
	slices.Sort(looked)
	if want := []string{"/var/www/alex/data/www/a.example.com/public", "/var/www/alex/data/www/b.example.com"}; !slices.Equal(looked, want) {
		t.Errorf("looked at %v, want %v", looked, want)
	}

	apply := func(domain string) string {
		t.Helper()
		f.siteJob(http.MethodPost, "/sites/"+domain+"/apply", nil)
		return f.lastJobLog("site.apply")
	}
	if log := apply("a.example.com"); !strings.Contains(log, `cover such files: /, "/x\ny" (a password), /cache (no access); mp site set a.example.com --static-by-nginx=false`) {
		t.Errorf("the log of a.example.com:\n%s", log)
	}
	if log := apply("b.example.com"); !strings.Contains(log, `cover such files: /cache (no access); mp site set b.example.com `) {
		t.Errorf("the log of b.example.com:\n%s", log)
	}
	for _, domain := range []string{"c.example.com", "d.example.com"} {
		if log := apply(domain); strings.Contains(log, ".htaccess") {
			t.Errorf("the log of %s:\n%s", domain, log)
		}
	}
	// No answer is no failure of the apply, and no line of the doctor.
	clear(answers)
	if log := apply("a.example.com"); strings.Contains(log, ".htaccess") {
		t.Errorf("without an answer:\n%s", log)
	}
	if c := f.doctorCheck("htaccess"); c != "" {
		t.Errorf("without an answer: %q", c)
	}
}

// nginx serves a shared folder given without PHP by itself, all of it, and
// reads no .htaccess: a folder one above it closes answers 403 there, and does
// not open to everybody. The apply's log and the doctor say so; where nobody
// can tell, the site stays as it is.
func TestSharedFolderBehindAHtaccess(t *testing.T) {
	f := newApacheFixture(t)
	site := apacheSite("shop.example.com")
	f.createSite(site)
	f.newGuest("guest")
	answer, asked := `{"password":["kaspy"],"denied":[]}`, 0
	f.agent.RunAsHook = func(req agent.RunAsUserRequest) *agent.RunAsUserResponse {
		if len(req.Args) < 3 || req.Args[0] != "htaccess" {
			return nil
		}
		if asked++; req.Login != "alex" || !slices.Equal(req.Args, []string{"htaccess", "--", shopRoot, "kaspy"}) {
			t.Errorf("asked as %s: %q", req.Login, req.Args)
		}
		if answer == "" {
			return &agent.RunAsUserResponse{ExitCode: 1, Stderr: "Error: no answer"}
		}
		return &agent.RunAsUserResponse{StdoutBase64: base64.StdEncoding.EncodeToString([]byte(answer))}
	}
	const shut = `if ($uri ~ "^/(?:kaspy)(?:/|$)") { return 403; }`
	block := func() string {
		t.Helper()
		b, ok := f.agent.File(siteBlockPath("shop.example.com"))
		if !ok {
			t.Fatal("no server block")
		}
		return b
	}
	f.call(http.MethodPost, "/users/guest/shares", map[string]any{"site": "shop.example.com", "path": "kaspy", "no_php": true}, http.StatusCreated, nil)
	if b := block(); strings.Count(b, shut) != 1 {
		t.Errorf("the folder is open:\n%s", b)
	}
	if log := f.lastJobLog("site.apply"); !strings.Contains(log, "shared folder kaspy: closed to all but the files nginx serves of every folder") || !strings.Contains(log, "a .htaccess above it asks for a password") {
		t.Errorf("the log:\n%s", log)
	}
	if c := f.doctorCheck("htaccess"); !strings.HasPrefix(c, "warn: ") || !strings.Contains(c, "keeps closed (403): shop.example.com (kaspy); ") {
		t.Errorf("the doctor: %q", c)
	}

	// A site the start leaves as it is gets the line with the other guards.
	if err := f.db.SetSiteStatus(f.ctx, mustSite(t, f, "shop.example.com").ID, store.SiteError, "a failed apply"); err != nil {
		t.Fatal(err)
	}
	f.writeAsAgent(siteBlockPath("shop.example.com"), withoutRules(block(), "/var/www/alex"))
	if job := f.firstStart(); job == nil || job.Status != store.JobDone || strings.Count(block(), shut) != 1 {
		t.Errorf("the guards: %+v\n%s", job, block())
	}

	// Nobody can tell: the apply fails, what is served stays as it is, and a
	// folder that waits for the apply says why it is not mounted.
	before := block()
	answer = ""
	guest := mustUser(t, f, "guest")
	sh, err := f.db.GetShare(f.ctx, guest.ID, "kaspy")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetShareStatus(f.ctx, sh.ID, store.ShareWaiting, ""); err != nil {
		t.Fatal(err)
	}
	job, err := f.s.jobs.Enqueue(f.ctx, "site.apply", sitePayload{SiteID: sh.SiteID})
	if err != nil {
		t.Fatal(err)
	}
	const unknown = "whether a .htaccess closes the site's shared folders (kaspy): no answer"
	if job = f.waitJob(job.ID); job.Status != store.JobFailed || !strings.Contains(job.Error, unknown) || block() != before {
		t.Errorf("without an answer: %s %q", job.Status, job.Error)
	}
	if got := mustSite(t, f, "shop.example.com"); got.LastError != "a failed apply" {
		t.Errorf("the site after an apply that changed nothing: %s %q", got.Status, got.LastError)
	}
	if sh, err = f.db.GetShare(f.ctx, guest.ID, "kaspy"); err != nil || sh.Status != store.ShareFailed || !strings.Contains(sh.LastError, unknown) {
		t.Errorf("the folder that waited: %+v, %v", sh, err)
	}

	// Closed for everyone is what the CMS wants: the log says it, not the
	// doctor. Opened again, the doctor finds the block out of date.
	answer = `{"password":[],"denied":["kaspy"]}`
	f.siteJob(http.MethodPost, "/sites/shop.example.com/apply", nil)
	if log := f.lastJobLog("site.apply"); !strings.Contains(log, ", as a .htaccess above it closes it") || strings.Count(block(), shut) != 1 {
		t.Errorf("closed for everyone:\n%s\n%s", log, block())
	}
	if c := f.doctorCheck("htaccess"); c != "" {
		t.Errorf("the doctor: %q", c)
	}
	answer = `{}`
	if c := f.doctorCheck("drift"); !strings.Contains(c, "shop.example.com") {
		t.Errorf("the doctor on a .htaccess that went: %q", c)
	}
	f.siteJob(http.MethodPost, "/sites/shop.example.com/apply", nil)
	if strings.Contains(block(), shut) {
		t.Errorf("the folder stays closed:\n%s", block())
	}

	// No Apache reads a .htaccess of a site of php-fpm.
	f.updateSite("shop.example.com", map[string]any{"mode": "fpm"})
	answer, asked = `{"password":["kaspy"],"denied":[]}`, 0
	f.siteJob(http.MethodPost, "/sites/shop.example.com/apply", nil)
	if c := f.doctorCheck("htaccess"); c != "" || asked != 0 || strings.Contains(block(), shut) {
		t.Errorf("a site of php-fpm: asked %d times, the doctor %q\n%s", asked, c, block())
	}
}

// An account can mount a file system of its own in its home, and one that
// never answers: an apply waits for the account's look at its files no longer
// than homeLook, and the sites after it get their turn.
func TestAHomeThatDoesNotAnswer(t *testing.T) {
	f := newApacheFixture(t)
	for _, domain := range []string{"shop.example.com", "plain.example.com"} {
		f.createSite(apacheSite(domain))
	}
	f.createSite(map[string]any{"domain": "cms.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.newGuest("guest")
	f.call(http.MethodPost, "/users/guest/shares", map[string]any{"site": "shop.example.com", "path": "kaspy", "no_php": true}, http.StatusCreated, nil)
	was := mustSite(t, f, "cms.example.com")
	site := was.Clone()
	site.CMSInstall = &store.CMSInstall{JobID: 9999, CMS: "wordpress", Docroot: "data/www/cms.example.com"}
	if err := f.db.UpdateSiteChanges(f.ctx, was, site); err != nil {
		t.Fatal(err)
	}

	f.s.homeLook = 50 * time.Millisecond
	never := make(chan struct{})
	t.Cleanup(func() { close(never) })
	f.agent.SetBefore(func(p string, _ []byte) {
		if p == "/v1/runas" {
			<-never
		}
	})
	for _, c := range []struct{ domain, status, log string }{
		{"shop.example.com", store.JobFailed, ""},
		{"plain.example.com", store.JobDone, "plain.example.com/ is live"},
		{"cms.example.com", store.JobDone, "that did not finish are gone from /var/www/alex/data/www/cms.example.com is not known"},
	} {
		job, err := f.s.jobs.Enqueue(f.ctx, "site.apply", sitePayload{SiteID: mustSite(t, f, c.domain).ID})
		if err != nil {
			t.Fatal(err)
		}
		job = f.waitJob(job.ID)
		if job.Status != c.status || !strings.Contains(job.Log+job.Message, c.log) || c.status == store.JobFailed && !strings.Contains(job.Error, "closes the site's shared folders (kaspy): ") {
			t.Errorf("%s: %s %q\n%s", c.domain, job.Status, job.Error, job.Log)
		}
	}
}
