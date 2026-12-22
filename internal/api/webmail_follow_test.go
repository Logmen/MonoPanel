package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/store"
)

// webmailRuns counts the mail.webmail jobs so far.
func webmailRuns(f *siteFixture) int {
	f.t.Helper()
	list, err := f.db.ListJobs(f.ctx, 500, "")
	if err != nil {
		f.t.Fatal(err)
	}
	n := 0
	for _, j := range list {
		if j.Type == "mail.webmail" {
			n++
		}
	}
	return n
}

// The webmail follows the certificate of the mail server's name: an ACME
// certificate that expires (or goes) leaves the name with the self-signed
// one, and config.inc.php, which checked the name's certificate, refused
// every login; one issued for a name that had the self-signed one leaves
// the webmail on localhost unchecked. A real change of kind re-runs the
// webmail job, once; nothing else does.
func TestWebmailFollowsTheMailCertificate(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	const file = "/var/www/alex/data/www/webmail.example.com/config/config.inc.php"
	conf := installedWebmail(t, f, home, map[string]any{"port": 2096})
	if !strings.Contains(conf, "'tls://mail.example.com:143'") {
		t.Fatalf("the webmail does not sign in to mail.example.com:\n%s", conf)
	}
	if c := f.s.loadMailConfig(f.ctx); c.WebmailServer != "mail.example.com" {
		t.Fatalf("recorded server %q", c.WebmailServer)
	}
	cert, err := f.db.GetCertificateByName(f.ctx, "mail.example.com")
	if err != nil {
		t.Fatal(err)
	}
	setUntil := func(until time.Time) {
		t.Helper()
		cert.NotAfter = &until
		if err := f.db.UpsertCertificate(f.ctx, cert); err != nil {
			t.Fatal(err)
		}
	}
	runs := webmailRuns(f)

	// Nothing changed: neither mp mail apply nor the hourly look runs it.
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, nil)
	f.settle()
	f.s.webmailFollowsCertificate(f.ctx)
	f.settle()
	if n := webmailRuns(f); n != runs {
		t.Fatalf("mail.webmail ran %d more times without a change of the certificate", n-runs)
	}

	// The certificate expires (renewal failed): the hourly look, twice in a
	// row, queues one run.
	setUntil(time.Now().Add(-time.Hour))
	f.s.webmailFollowsCertificate(f.ctx)
	f.s.webmailFollowsCertificate(f.ctx)
	f.settle()
	if n := webmailRuns(f); n != runs+1 {
		t.Fatalf("after the expiry mail.webmail ran %d times, want once", n-runs)
	}
	again, _ := f.agent.File(file)
	if !strings.Contains(again, "'tls://localhost:143'") || strings.Contains(again, "mail.example.com:143") {
		t.Fatalf("config.inc.php after the expiry:\n%s", again)
	}
	if c := f.s.loadMailConfig(f.ctx); c.WebmailServer != "localhost" {
		t.Fatalf("recorded server %q after the expiry", c.WebmailServer)
	}
	f.s.webmailFollowsCertificate(f.ctx)
	f.settle()
	if n := webmailRuns(f); n != runs+1 {
		t.Fatalf("the next hourly look ran mail.webmail again (%d)", n-runs)
	}

	// A certificate issued again for the name: cert.issue applies the mail
	// configuration, and the webmail checks the name again.
	setUntil(time.Now().Add(60 * 24 * time.Hour))
	if err := f.s.applyMailConfig(f.ctx, nil, true); err != nil {
		t.Fatal(err)
	}
	f.settle()
	if n := webmailRuns(f); n != runs+2 {
		t.Fatalf("after the new certificate mail.webmail ran %d times, want twice", n-runs)
	}
	back, _ := f.agent.File(file)
	if !strings.Contains(back, "'tls://mail.example.com:143'") {
		t.Fatalf("config.inc.php after the new certificate:\n%s", back)
	}

	// A webmail an older panel set up has no record: it is taken as it is,
	// and no job runs for it.
	if _, err := f.s.changeMailConfig(f.ctx, func(c *mailConfig) { c.WebmailServer = "" }); err != nil {
		t.Fatal(err)
	}
	f.s.webmailFollowsCertificate(f.ctx)
	f.settle()
	if c := f.s.loadMailConfig(f.ctx); c.WebmailServer != "mail.example.com" || webmailRuns(f) != runs+2 {
		t.Fatalf("an older webmail: recorded %q, %d runs", c.WebmailServer, webmailRuns(f)-runs)
	}
}

// The webmail's port answers only once its site's pool is there: the block
// on the port passes PHP to the pool's socket, which the site's apply makes.
// mail.apply used to be queued beside the site's apply and wrote the block
// first (404/502 on the port for minutes on ubuntu2604); now the site's
// apply queues it when it is through.
func TestWebmailPortWaitsForItsSite(t *testing.T) {
	f, _, _ := newWebmailFixture(t)
	release := make(chan struct{})
	var once sync.Once
	held := make(chan struct{})
	f.agent.SetBefore(func(path string, body []byte) {
		// The site's apply writing the webmail site's pool.
		if path == "/v1/config/apply" && strings.Contains(string(body), "webmail.example.com.conf") && strings.Contains(string(body), "listen.group") {
			once.Do(func() { close(held) })
			<-release
		}
	})
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/mail/webmail", map[string]any{"domain": "webmail.example.com", "user": "alex", "port": 2096}, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
		close(release)
		t.Fatalf("webmail install: %s %s", job.Status, job.Error)
	}
	select {
	case <-held:
	case <-time.After(20 * time.Second):
		close(release)
		t.Fatal("the site's apply did not write its pool")
	}
	list, err := f.db.ListJobs(f.ctx, 500, "")
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	var apply *store.Job
	for _, j := range list {
		var p sitePayload
		if j.Type == "site.apply" && j.ID > ref.JobID && json.Unmarshal(j.Payload, &p) == nil {
			apply = j
		}
		if j.Type == "mail.apply" && j.ID > ref.JobID {
			close(release)
			t.Fatalf("mail.apply #%d is queued while the site's apply is still at its pool: the port block would come before the socket", j.ID)
		}
	}
	close(release)
	f.agent.SetBefore(nil)
	if apply == nil {
		t.Fatal("no apply of the webmail's site")
	}
	f.settle()
	if _, ok := f.agent.File(f.s.webmailConfPath()); !ok {
		t.Fatal("no server block on the webmail's port after the site's apply")
	}
	list, _ = f.db.ListJobs(f.ctx, 500, "")
	after := false
	for _, j := range list {
		after = after || (j.Type == "mail.apply" && j.ID > apply.ID && j.Status == store.JobDone)
	}
	if !after {
		t.Fatal("no mail.apply after the site's apply")
	}
}

const (
	webmailConfigFile = "/var/www/alex/data/www/webmail.example.com/config/config.inc.php"
	webmailPluginFile = "/var/www/alex/data/www/webmail.example.com/plugins/monopanel_visitor/monopanel_visitor.php"
)

// A new webmail has the panel's plugin, root's file like the rest of
// Roundcube's code: each visitor connects to the mail server from an address
// of their own, and one who guesses passwords slows down only themselves.
// Another plugin an administrator added stays beside it on a rerun.
func TestWebmailTellsItsVisitorsApart(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	conf := installedWebmail(t, f, home)
	if n := strings.Count(conf, "'monopanel_visitor'"); n != 1 {
		t.Fatalf("config.inc.php names the plugin %d times:\n%s", n, conf)
	}
	code, _ := f.agent.File(webmailPluginFile)
	if spec, _ := f.agent.FileSpec(webmailPluginFile); !strings.Contains(code, "class monopanel_visitor extends rcube_plugin") || !strings.Contains(code, "MAIL_HOST = 'mail.example.com';") || spec.Owner != "root" || spec.Mode != 0o644 {
		t.Fatalf("the plugin, %04o of %s:\n%s", spec.Mode, spec.Owner, code)
	}
	runs, sets := webmailRuns(f), len(f.agent.Calls())
	f.s.webmailTellsVisitorsApart(f.ctx)
	if n := len(f.agent.Calls()); n != sets || webmailRuns(f) != runs {
		t.Fatalf("the next start did something about a webmail that has it: %v", f.agent.Calls()[sets:])
	}

	home.with(func(o *ownerSide) {
		o.files["data/www/webmail.example.com/config/config.inc.php"] = strings.Replace(conf, "'archive',", "'archive',\n    'markasjunk',", 1)
	})
	if job := f.webmailJob(map[string]any{"domain": "webmail.example.com", "user": "alex"}); job.Status != store.JobDone || !strings.Contains(job.Log, "plugins added by hand stay on: markasjunk\n") {
		t.Fatalf("the rerun: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	f.settle()
	again, _ := f.agent.File(webmailConfigFile)
	if strings.Count(again, "'monopanel_visitor'") != 1 || !strings.Contains(again, "'markasjunk'") {
		t.Fatalf("config.inc.php after the rerun:\n%s", again)
	}
}

// A webmail an earlier version installed gets the plugin at the first start
// of this one: its file and one line at the end of config.inc.php, whose
// other lines — an administrator's too — stay as they are. No job runs, and
// a plugin taken out afterwards stays out.
func TestAnOlderWebmailGetsTheVisitorPlugin(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	conf := installedWebmail(t, f, home)
	older := strings.Replace(conf, "    'monopanel_visitor',\n", "", 1) + "$config['skin'] = 'larry'; // by hand\n"
	const rel = "data/www/webmail.example.com/config/config.inc.php"
	age := func(conf string) {
		t.Helper()
		home.with(func(o *ownerSide) { o.files[rel] = conf })
		if _, err := f.agent.Client().RemovePaths(f.ctx, &agent.RemovePathsRequest{Paths: []string{webmailPluginFile}}); err != nil {
			t.Fatal(err)
		}
		if err := f.db.DeleteSetting(f.ctx, settingWebmailVisitors); err != nil {
			t.Fatal(err)
		}
	}
	age(older)
	runs := webmailRuns(f)

	// The mail server listens elsewhere, or does not run: the webmail that
	// signs in today is left as it is, and the hourly look tries again.
	loopback := false
	f.s.SetPortProbe(func(port int, _ bool) (bool, string) { return loopback || port != 587, "" })
	f.s.webmailTellsVisitorsApart(f.ctx)
	if now, _ := f.agent.File(webmailConfigFile); now != conf {
		t.Fatalf("config.inc.php was written though nothing answers on 127.0.0.1:587:\n%s", now)
	}
	loopback = true
	f.s.refreshed.Store(true)
	f.s.retryMoves(f.ctx)
	now, _ := f.agent.File(webmailConfigFile)
	if !strings.HasPrefix(now, older) || strings.Count(now, "$config['plugins'][] = 'monopanel_visitor';\n") != 1 {
		t.Fatalf("config.inc.php after the start:\n%s\nbefore it:\n%s", now, older)
	}
	if spec, _ := f.agent.FileSpec(webmailConfigFile); spec.Mode != 0o640 || spec.Owner != "alex" {
		t.Fatalf("config.inc.php is %04o of %q now", spec.Mode, spec.Owner)
	}
	if code, _ := f.agent.File(webmailPluginFile); !strings.Contains(code, "MAIL_HOST = 'mail.example.com';") {
		t.Fatalf("the plugin:\n%s", code)
	}
	if n := webmailRuns(f); n != runs {
		t.Fatalf("mail.webmail ran %d times", n-runs)
	}
	home.with(func(o *ownerSide) { o.files[rel] = older })
	calls := len(f.agent.Calls())
	f.s.webmailTellsVisitorsApart(f.ctx)
	if n := len(f.agent.Calls()); n != calls {
		t.Fatalf("the next start put the plugin back: %v", f.agent.Calls()[calls:])
	}

	// A file that is no configuration is not written over.
	age("")
	f.s.webmailTellsVisitorsApart(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingWebmailVisitors); v != "" {
		t.Fatal("an empty config.inc.php counts as done")
	}
}

func TestWithVisitorPlugin(t *testing.T) {
	const line = "$config['plugins'][] = 'monopanel_visitor';\n"
	for _, c := range []struct{ name, conf, want string }{
		{"the panel's", "<?php\n$config = [];\n", "<?php\n$config = [];\n\n// Added by MonoPanel: a visitor who guesses passwords slows down only themselves.\n" + line},
		{"with a closing tag", "<?php\n$config = [];\n?>\n\n", "<?php\n$config = [];\n\n// Added by MonoPanel: a visitor who guesses passwords slows down only themselves.\n" + line},
		{"with the plugin", "<?php\n$config['plugins'] = ['archive', 'monopanel_visitor'];\n", "<?php\n$config['plugins'] = ['archive', 'monopanel_visitor'];\n"},
		{"empty", "", ""},
		{"no PHP", "$config = 1;", ""},
		{"text after the PHP", "<?php $config = []; ?>\n<html>", ""},
	} {
		got, err := withVisitorPlugin(c.conf)
		if got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%s: %q %v, want %q", c.name, got, err, c.want)
		}
	}
}
