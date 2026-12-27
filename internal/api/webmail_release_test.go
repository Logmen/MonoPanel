package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/agent/agenttest"
	"monopanel/internal/store"
)

// Roundcube's installer takes whoever opens it for the administrator while
// there is no config.inc.php: it is not unpacked at all, one an earlier
// version left is taken away, and a webmail beside which it stays is not put
// into service.
func TestWebmailNeverUnpacksTheInstaller(t *testing.T) {
	f, _, _ := newWebmailFixture(t)
	f.agent.Reset()
	f.agent.SetFail("/v1/paths/remove", "operation not permitted")
	job := f.webmailJob(map[string]any{"domain": "webmail.example.com", "user": "alex"})
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "installer stays in /var/www/alex/data/www/webmail.example.com") {
		t.Fatalf("an installer that cannot be removed: %s %s", job.Status, job.Error)
	}
	if _, ok := f.agent.File("/var/www/alex/data/www/webmail.example.com/config/config.inc.php"); ok || f.s.loadMailConfig(f.ctx).Webmail != "" {
		t.Error("the webmail went into service beside its installer")
	}
	f.agent.SetFail("/v1/paths/remove", "")

	f.agent.Reset()
	if job := f.webmailJob(map[string]any{"domain": "webmail.example.com", "user": "alex"}); job.Status != store.JobDone {
		t.Fatalf("install: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	var members []string
	for _, tool := range f.agent.Tools() {
		if tool.Name == "tar" {
			members = tool.Args[slices.Index(tool.Args, "--no-same-owner")+1:]
		}
	}
	top := "roundcubemail-" + roundcubeVersion + "/"
	want := []string{top + "index.php", top + "public_html/index.php", top + "bin", top + "SQL", top + "plugins"}
	if !slices.Equal(members, want) {
		t.Errorf("unpacked %q, want %q", members, want)
	}
	for _, rel := range []string{"installer", "public_html/installer.php"} {
		if !slices.ContainsFunc(f.agent.Calls(), func(c agenttest.Call) bool {
			var req agent.RemovePathsRequest
			return c.Path == "/v1/paths/remove" && json.Unmarshal(c.Body, &req) == nil && req.Recursive && slices.Contains(req.Paths, "/var/www/alex/data/www/webmail.example.com/"+rel)
		}) {
			t.Errorf("%s of an earlier version stays", rel)
		}
	}
}

// An archive without a release in it is not one to unpack: tar given no
// names takes everything there is.
func TestRoundcubeMembersOfNothing(t *testing.T) {
	file := filepath.Join(t.TempDir(), "empty.tar.gz")
	if err := os.WriteFile(file, tarGz(t, map[string]string{"roundcubemail/installer/index.php": "<?php", "roundcubemail/public_html/installer.php": "<?php"}), 0o600); err != nil {
		t.Fatal(err)
	}
	if m, err := roundcubeMembers(file); err == nil {
		t.Errorf("an archive of the installer alone gives %q", m)
	}
}

// Roundcube needs PHP 8.1: on an older branch every page of the webmail is
// an error. Neither a new site nor one that has the webmail already gets
// this release then, and the webmail that works stays as it is.
func TestWebmailNeedsARecentPHP(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	if err := f.db.UpsertPHPVersion(f.ctx, &store.PHPVersion{Version: "7.4", Source: "sury", Status: store.PHPInstalled}); err != nil {
		t.Fatal(err)
	}
	job := f.webmailJob(map[string]any{"domain": "webmail.example.com", "user": "alex", "php_version": "7.4"})
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "needs PHP 8.1 or newer") {
		t.Fatalf("a new webmail on PHP 7.4: %s %s", job.Status, job.Error)
	}
	if _, err := f.db.GetSiteByDomain(f.ctx, "webmail.example.com"); err == nil {
		t.Error("the refused install left a site")
	}

	installedWebmail(t, f, home)
	site, err := f.db.GetSiteByDomain(f.ctx, "webmail.example.com")
	if err != nil {
		t.Fatal(err)
	}
	was := site.Clone()
	site.PHPVersion = "7.4"
	if err := f.db.UpdateSiteChanges(f.ctx, was, site); err != nil {
		t.Fatal(err)
	}
	f.agent.Reset()
	job = f.webmailJob(map[string]any{"domain": "webmail.example.com", "user": "alex"})
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "mp site set webmail.example.com --php 8.4") {
		t.Fatalf("an update of a webmail on PHP 7.4: %s %s", job.Status, job.Error)
	}
	for _, tool := range f.agent.Tools() {
		if tool.Name == "tar" {
			t.Error("the release was unpacked over the webmail that works")
		}
	}
}

// Roundcube knows its users by the login and the mail server's name in
// config.inc.php. When that name changes — the certificate of the mail
// server came or went — the users come along, before the file names the new
// one: under a name it does not know they were all new, without contacts and
// identities. A run that changes no name touches nobody.
func TestWebmailUsersFollowTheMailServersName(t *testing.T) {
	f, my, home := newWebmailFixture(t)
	const file = "/var/www/alex/data/www/webmail.example.com/config/config.inc.php"
	installedWebmail(t, f, home)
	users := func(n int) []string {
		var out []string
		for _, sql := range my.since(n) {
			if strings.Contains(sql, "`users`") && strings.Contains(sql, "UPDATE") {
				out = append(out, sql)
			}
		}
		return out
	}
	if got := users(0); len(got) != 0 {
		t.Fatalf("a first install changes users: %q", got)
	}
	n := my.batches()
	if job := f.webmailJob(map[string]any{"domain": "webmail.example.com", "user": "alex"}); job.Status != store.JobDone {
		t.Fatalf("reinstall: %s %s", job.Status, job.Error)
	}
	f.settle()
	if got := users(n); len(got) != 0 {
		t.Fatalf("a run without a new name changes users: %q", got)
	}

	cert, err := f.db.GetCertificateByName(f.ctx, "mail.example.com")
	if err != nil {
		t.Fatal(err)
	}
	expired := time.Now().Add(-time.Hour)
	cert.NotAfter = &expired
	if err := f.db.UpsertCertificate(f.ctx, cert); err != nil {
		t.Fatal(err)
	}
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		res := my.hook(req)
		if req.Name == "mysql" && strings.Contains(batchSQL(req), "SELECT ROW_COUNT();") {
			res.Output = "3\n"
		}
		return res
	}
	n = my.batches()
	f.agent.Reset()
	job := f.webmailJob(map[string]any{"domain": "webmail.example.com", "user": "alex"})
	if job.Status != store.JobDone {
		t.Fatalf("after the certificate went: %s %s", job.Status, job.Error)
	}
	if !strings.Contains(job.Log, "3 users keep their contacts") {
		t.Errorf("the log does not say that the users came along:\n%s", job.Log)
	}
	if got := users(n); len(got) != 1 || !strings.Contains(got[0], "UPDATE IGNORE `alex_roundcube`.`users` FORCE INDEX (PRIMARY) SET `mail_host` = 'localhost' WHERE `mail_host` = 'mail.example.com';") {
		t.Errorf("the users' server: %q", got)
	}
	if conf, _ := f.agent.File(file); !strings.Contains(conf, "'tls://localhost:143'") {
		t.Errorf("config.inc.php:\n%s", conf)
	}
	calls := f.agent.Calls()
	moved := slices.IndexFunc(calls, func(c agenttest.Call) bool { return strings.Contains(string(c.Body), "UPDATE IGNORE") })
	written := slices.IndexFunc(calls, func(c agenttest.Call) bool {
		var req agent.EnsureFileRequest
		return c.Path == "/v1/file/ensure" && json.Unmarshal(c.Body, &req) == nil && req.Path == file
	})
	if moved < 0 || written < moved {
		t.Errorf("the file names the new server before the users do (%d, %d)", written, moved)
	}
}
