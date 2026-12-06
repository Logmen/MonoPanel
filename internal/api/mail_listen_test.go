package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"monopanel/internal/store"
)

// mailListenFixture is a panel with mail installed and one send-only
// domain: what a host whose sites only send their domain's mail has.
func mailListenFixture(t *testing.T) *siteFixture {
	t.Helper()
	f := newMailFixture(t)
	f.s.loopback6 = func() bool { return true }
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "shop.example.com", "user": "alex", "send_only": true}, http.StatusCreated, nil)
	return f
}

// putListen asks for a listen mode and answers the status and the body.
func (f *siteFixture) putListen(mode string) (int, string) {
	f.t.Helper()
	status, raw, err := f.send(http.MethodPut, "/mail/settings", map[string]any{"listen": mode})
	if err != nil {
		f.t.Fatal(err)
	}
	return status, raw
}

// restarted says whether the unit got a restart from the n-th service
// action on.
func restarted(f *siteFixture, n int, unit string) bool {
	return slices.Contains(f.agent.ServiceActions()[n:], unit+" restart")
}

// A host that never chose: the stored settings carry no listen, the files
// are the ones of every address, and the status says public.
func TestMailListenDefaultIsPublic(t *testing.T) {
	f := newMailFixture(t)
	raw, err := f.db.GetSetting(f.ctx, settingMail)
	if err != nil || strings.Contains(raw, "listen") {
		t.Fatalf("stored settings name a listen nobody chose: %s %v", raw, err)
	}
	main, _ := f.agent.File("/etc/postfix/main.cf")
	dove, _ := f.agent.File("/etc/dovecot/dovecot.conf")
	if !strings.Contains(main, "\ninet_interfaces = all\n") || !strings.Contains(dove, "\nlisten = *, ::\n") {
		t.Fatalf("public renders other listeners:\n%s\n%s", main, dove)
	}
	var st struct {
		Listen string `json:"listen"`
	}
	f.call(http.MethodGet, "/mail", nil, http.StatusOK, &st)
	if st.Listen != "public" {
		t.Fatalf("listen %q, want public", st.Listen)
	}
	// Settings an older panel stored, without the key, load as public.
	if err := f.db.SetSetting(f.ctx, settingMail, `{"installed":true,"hostname":"mail.example.com","pop3":true,"dkim":true,"port25":true}`); err != nil {
		t.Fatal(err)
	}
	if c := f.s.loadMailConfig(f.ctx); c.local() || c.listenMode() != "public" {
		t.Fatalf("older settings: %+v", c)
	}
}

// listen=local renders the loopback addresses — ::1 only where the host
// has it — starts postfix and dovecot again (a reload keeps their
// listeners), and public brings every address back the same way.
func TestMailListenLocalRendersAndRestarts(t *testing.T) {
	f := mailListenFixture(t)
	n := len(f.agent.ServiceActions())
	if status, raw := f.putListen("local"); status != http.StatusOK || !strings.Contains(raw, `"listen":"local"`) {
		t.Fatalf("PUT listen local: %d %s", status, raw)
	}
	main, _ := f.agent.File("/etc/postfix/main.cf")
	dove, _ := f.agent.File("/etc/dovecot/dovecot.conf")
	if !strings.Contains(main, "\ninet_interfaces = loopback-only\ninet_protocols = all\n") {
		t.Errorf("main.cf on localhost only:\n%s", main)
	}
	if !strings.Contains(dove, "\nlisten = 127.0.0.1, ::1\n") {
		t.Errorf("dovecot.conf on localhost only:\n%s", dove)
	}
	if !restarted(f, n, postfixService) || !restarted(f, n, dovecotService) {
		t.Errorf("postfix and dovecot not started again: %v", f.agent.ServiceActions()[n:])
	}
	if !f.s.loadMailConfig(f.ctx).local() {
		t.Fatal("the setting was not saved")
	}

	// Again with the same value: nothing moved, nothing restarts.
	n = len(f.agent.ServiceActions())
	if status, raw := f.putListen("local"); status != http.StatusOK {
		t.Fatalf("PUT listen local again: %d %s", status, raw)
	}
	if restarted(f, n, postfixService) || restarted(f, n, dovecotService) {
		t.Errorf("a setting that did not change restarted the daemons: %v", f.agent.ServiceActions()[n:])
	}

	// A host without IPv6: dovecot gets the address it can bind.
	f.s.loopback6 = func() bool { return false }
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
		t.Fatalf("mail apply: %s %s", job.Status, job.Error)
	}
	if dove, _ := f.agent.File("/etc/dovecot/dovecot.conf"); !strings.Contains(dove, "\nlisten = 127.0.0.1\n") {
		t.Errorf("dovecot.conf without IPv6:\n%s", dove)
	}

	n = len(f.agent.ServiceActions())
	if status, raw := f.putListen("public"); status != http.StatusOK || !strings.Contains(raw, `"listen":"public"`) {
		t.Fatalf("PUT listen public: %d %s", status, raw)
	}
	main, _ = f.agent.File("/etc/postfix/main.cf")
	dove, _ = f.agent.File("/etc/dovecot/dovecot.conf")
	if !strings.Contains(main, "\ninet_interfaces = all\n") || !strings.Contains(dove, "\nlisten = *, ::\n") {
		t.Errorf("back to public:\n%s\n%s", main, dove)
	}
	if !restarted(f, n, postfixService) || !restarted(f, n, dovecotService) {
		t.Errorf("postfix and dovecot not started again for public: %v", f.agent.ServiceActions()[n:])
	}
	if raw, _ := f.db.GetSetting(f.ctx, settingMail); strings.Contains(raw, "listen") {
		t.Errorf("public is stored as nothing, as before the setting: %s", raw)
	}
}

// Localhost only is refused while mail is received here — a domain that is
// not send-only, a mailbox, an alias — and the answer names what is in the
// way; while it is on, nothing that would receive mail comes in.
func TestMailListenGuards(t *testing.T) {
	f := mailListenFixture(t)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	status, raw := f.putListen("local")
	if status != http.StatusUnprocessableEntity || !strings.Contains(raw, "domains that receive mail here: example.com") || strings.Contains(raw, "shop.example.com") {
		t.Fatalf("a receiving domain: %d %s", status, raw)
	}
	// The way out it names is a command that works: --send-only takes a
	// value (true|false).
	if !strings.Contains(raw, "mp mail domain set <domain> --send-only=true") {
		t.Fatalf("the refusal names no working command: %s", raw)
	}
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "ivan@example.com"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "sales@example.com", "destinations": []string{"ivan@example.com"}}, http.StatusCreated, nil)
	status, raw = f.putListen("local")
	if status != http.StatusUnprocessableEntity || !strings.Contains(raw, "1 mailboxes") || !strings.Contains(raw, "1 aliases") {
		t.Fatalf("a mailbox and an alias: %d %s", status, raw)
	}
	// The install asked for localhost only over the same domains.
	if status, raw, _ := f.send(http.MethodPost, "/mail/install", map[string]any{"listen": "local"}); status != http.StatusUnprocessableEntity || !strings.Contains(raw, "example.com") {
		t.Fatalf("install --listen local over a receiving domain: %d %s", status, raw)
	}
	if f.s.loadMailConfig(f.ctx).local() {
		t.Fatal("a refused switch was saved")
	}

	// Out of the way, the domain send-only: allowed.
	f.call(http.MethodDelete, "/mail/aliases/sales@example.com", nil, http.StatusNoContent, nil)
	f.call(http.MethodDelete, "/mail/mailboxes/ivan@example.com", nil, http.StatusNoContent, nil)
	f.call(http.MethodPatch, "/mail/domains/example.com", map[string]any{"send_only": true}, http.StatusOK, nil)
	if status, raw := f.putListen("local"); status != http.StatusOK {
		t.Fatalf("all send-only: %d %s", status, raw)
	}

	// While local: refused with the same words each time.
	for _, c := range []struct {
		method, path string
		body         map[string]any
	}{
		{http.MethodPost, "/mail/domains", map[string]any{"name": "new.example.com", "user": "alex"}},
		{http.MethodPatch, "/mail/domains/example.com", map[string]any{"send_only": false}},
		{http.MethodPost, "/mail/mailboxes", map[string]any{"address": "ivan@example.com"}},
		{http.MethodPost, "/mail/aliases", map[string]any{"address": "sales@example.com", "destinations": []string{"a@b.example"}}},
	} {
		status, raw, err := f.send(c.method, c.path, c.body)
		if err != nil || status != http.StatusUnprocessableEntity || !strings.Contains(raw, mailLocalRefusal) {
			t.Errorf("%s %s while local: %d %s %v", c.method, c.path, status, raw, err)
		}
	}
	// What still works: a send-only domain, a change that keeps it so.
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "new.example.com", "user": "alex", "send_only": true}, http.StatusCreated, nil)
	f.call(http.MethodPatch, "/mail/domains/new.example.com", map[string]any{"active": false}, http.StatusOK, nil)
	if domains, _ := f.agent.File("/etc/postfix/monopanel/domains"); strings.Contains(domains, "example.com OK") {
		t.Errorf("a domain is received while local:\n%s", domains)
	}
	// And back to public: received again once asked.
	if status, raw := f.putListen("public"); status != http.StatusOK {
		t.Fatalf("back to public: %d %s", status, raw)
	}
	f.call(http.MethodPatch, "/mail/domains/example.com", map[string]any{"send_only": false}, http.StatusOK, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "ivan@example.com"}, http.StatusCreated, nil)
}

// The doctor's "mail" line follows the setting: on localhost only the
// loopback is where the ports belong and one answering outside is the
// warning; on every address a server bound to the loopback alone stays a
// failure, with the hint of what it looks like; a server that receives
// nothing is told it could be on localhost only.
func TestMailDoctorFollowsListen(t *testing.T) {
	f := mailListenFixture(t)
	c := f.s.loadMailConfig(f.ctx)
	probes := func(local, outside bool) map[int]probeResult {
		out := map[int]probeResult{}
		for _, p := range allMailPorts() {
			out[p] = probeResult{Open: true, LocalOnly: local, Outside: outside}
		}
		return out
	}
	loopback, everywhere := probes(true, false), probes(false, true)

	// Public, every port on the loopback alone: the override's picture.
	got := f.s.mailCheck(f.ctx, c, loopback)
	if got.Status != "fail" || !strings.Contains(got.Detail, "(only on 127.0.0.1)") || !strings.Contains(got.Detail, "mp mail settings --listen local") || strings.Contains(got.Detail, "mp mail apply") {
		t.Errorf("public, loopback only: %+v", got)
	}
	// Public, postfix alone on the loopback, dovecot outside: the install
	// stub's picture, not an override.
	mixed := probes(false, true)
	for _, p := range []int{25, 587, 465} {
		mixed[p] = probeResult{Open: true, LocalOnly: true}
	}
	if got := f.s.mailCheck(f.ctx, c, mixed); got.Status != "fail" || !strings.Contains(got.Detail, "then mp mail apply") || strings.Contains(got.Detail, "--listen local") {
		t.Errorf("public, postfix alone on the loopback: %+v", got)
	}
	// Public and listening: ok, with the note — every domain is send-only.
	if got := f.s.mailCheck(f.ctx, c, everywhere); got.Status != "ok" || !strings.Contains(got.Detail, "mail can listen on localhost only: mp mail settings --listen local") {
		t.Errorf("public, send-only only: %+v", got)
	}

	c.Listen = mailListenLocal
	if got := f.s.mailCheck(f.ctx, c, loopback); got.Status != "ok" || !strings.Contains(got.Detail, "listens on localhost only (mp mail settings --listen)") {
		t.Errorf("local, loopback: %+v", got)
	}
	if got := f.s.mailCheck(f.ctx, c, everywhere); got.Status != "warn" || !strings.Contains(got.Detail, "answer on") || !strings.Contains(got.Detail, "993/IMAPS") {
		t.Errorf("local, a listener outside: %+v", got)
	}
	closed := probes(true, false)
	closed[587] = probeResult{}
	if got := f.s.mailCheck(f.ctx, c, closed); got.Status != "fail" || !strings.Contains(got.Detail, "587/Submission") || strings.Contains(got.Detail, "(only on") {
		t.Errorf("local, a port closed: %+v", got)
	}

	// Dovecot 2.4 is rendered from a template of its own: the override to
	// look for has its name.
	c.Listen = ""
	c24 := c
	c24.DovecotVersion = "2.4.1"
	if got := f.s.mailCheck(f.ctx, c24, loopback); !strings.Contains(got.Detail, "mail/dovecot24.conf.tmpl") || strings.Contains(got.Detail, "mail/dovecot.conf.tmpl") {
		t.Errorf("public, loopback only, dovecot 2.4: %+v", got)
	}

	// A domain that receives mail: no note, and on the loopback alone the
	// override has to go — the setting would be refused.
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	if got := f.s.mailCheck(f.ctx, c, everywhere); got.Status != "ok" || strings.Contains(got.Detail, "--listen") {
		t.Errorf("public, a receiving domain: %+v", got)
	}
	if got := f.s.mailCheck(f.ctx, c, loopback); got.Status != "fail" || !strings.Contains(got.Detail, "remove the override, then mp mail apply") || strings.Contains(got.Detail, "--listen local") {
		t.Errorf("public, loopback only, a receiving domain: %+v", got)
	}

	// No domain yet: nothing to say about localhost only either.
	bare := newMailFixture(t)
	if got := bare.s.mailCheck(bare.ctx, bare.s.loadMailConfig(bare.ctx), everywhere); got.Status != "ok" || strings.Contains(got.Detail, "--listen") {
		t.Errorf("public, no domain: %+v", got)
	}
}

// On localhost only no client connects and nothing arrives from outside:
// the status does not ask for a certificate nor for port 25, as on every
// address it does.
func TestMailWarningsOnLocalhostOnly(t *testing.T) {
	f := mailListenFixture(t)
	c := f.s.loadMailConfig(f.ctx)
	c.Port25 = false
	has := func(list []string, part string) bool {
		return slices.ContainsFunc(list, func(w string) bool { return strings.Contains(w, part) })
	}
	for _, tls := range []string{store.CertKindSelfSigned, "none"} {
		public := f.s.mailWarnings(f.ctx, c, tls, nil)
		if !has(public, "certificate") || !has(public, "port 25 is off") {
			t.Errorf("public, %s: %v", tls, public)
		}
		local := c
		local.Listen = mailListenLocal
		if got := f.s.mailWarnings(f.ctx, local, tls, nil); has(got, "certificate") || has(got, "port 25") {
			t.Errorf("local, %s: %v", tls, got)
		}
	}
}

// A switch of listen that stopped half way — the render refused, postfix
// or dovecot not started again — stays pending: the status and the doctor
// say so, and the next change of the settings or mp mail apply finishes it
// (the daemons started again, firewalld brought along), where a switch to
// the same value again found nothing to do.
func TestMailListenUnfinishedSwitch(t *testing.T) {
	f := mailListenFixture(t)
	fw := newFakeFirewalld(true, "22/tcp")
	f.agent.ToolHook = fw.hook
	if err := f.s.firewalldOpenMail(f.ctx, t.Logf, mailPortsFor(f.s.loadMailConfig(f.ctx))); err != nil {
		t.Fatal(err)
	}
	warned := func() bool {
		var st struct {
			Warnings []string `json:"warnings"`
		}
		f.call(http.MethodGet, "/mail", nil, http.StatusOK, &st)
		return slices.Contains(st.Warnings, mailListenUnfinished)
	}

	// The render fails: the setting is saved, nothing started again.
	f.agent.Fail["/v1/config/apply"] = "postfix/postfix-script: fatal: bad configuration"
	n := len(f.agent.ServiceActions())
	if status, raw := f.putListen("local"); status < 400 {
		t.Fatalf("PUT listen local over a failing render: %d %s", status, raw)
	}
	delete(f.agent.Fail, "/v1/config/apply")
	if c := f.s.loadMailConfig(f.ctx); !c.local() || !c.ListenPending {
		t.Fatalf("after the failed render: %+v", c)
	}
	if restarted(f, n, postfixService) {
		t.Fatal("postfix started again over a render that failed")
	}
	if !warned() {
		t.Error("the status does not say the switch did not finish")
	}
	outside := map[int]probeResult{}
	for _, p := range allMailPorts() {
		outside[p] = probeResult{Open: true, Outside: true}
	}
	if got := f.s.mailCheck(f.ctx, f.s.loadMailConfig(f.ctx), outside); got.Status != "warn" || got.Detail != mailListenUnfinished {
		t.Errorf("doctor, the switch not finished: %+v", got)
	}

	// Another change of the settings finishes it.
	n = len(f.agent.ServiceActions())
	if status, raw, _ := f.send(http.MethodPut, "/mail/settings", map[string]any{"max_size_mb": 30}); status != http.StatusOK {
		t.Fatalf("PUT max size: %d %s", status, raw)
	}
	if !restarted(f, n, postfixService) || !restarted(f, n, dovecotService) {
		t.Errorf("the switch was not finished: %v", f.agent.ServiceActions()[n:])
	}
	if rt, perm := fw.state("587/tcp"); rt || perm {
		t.Error("firewalld still lets 587 in after the switch finished")
	}
	if c := f.s.loadMailConfig(f.ctx); c.ListenPending || warned() {
		t.Errorf("still pending after it finished: %+v", c)
	}

	// Back to every address, dovecot does not start again: 502, and
	// firewalld, the step after, has not opened the ports.
	f.agent.ServiceFails[dovecotService+" restart"] = "Job for dovecot.service failed"
	status, raw := f.putListen("public")
	delete(f.agent.ServiceFails, dovecotService+" restart")
	if status != http.StatusBadGateway || !strings.Contains(raw, "mp mail apply finishes the switch") {
		t.Fatalf("PUT listen public, postfix failing: %d %s", status, raw)
	}
	if rt, _ := fw.state("587/tcp"); rt {
		t.Fatal("firewalld opened 587 before postfix listened there")
	}
	// The same switch again before the fix found nothing to do; mp mail
	// apply finishes it.
	n = len(f.agent.ServiceActions())
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
		t.Fatalf("mail apply: %s %s", job.Status, job.Error)
	}
	if !restarted(f, n, postfixService) || !restarted(f, n, dovecotService) {
		t.Errorf("mp mail apply did not finish the switch: %v", f.agent.ServiceActions()[n:])
	}
	if rt, perm := fw.state("587/tcp"); !rt || !perm {
		t.Error("firewalld does not let 587 in after the switch to public finished")
	}
	if c := f.s.loadMailConfig(f.ctx); c.ListenPending {
		t.Errorf("still pending: %+v", c)
	}
	// Done: the next mp mail apply only reloads.
	n = len(f.agent.ServiceActions())
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
	f.waitJob(ref.JobID)
	if restarted(f, n, postfixService) || restarted(f, n, dovecotService) {
		t.Errorf("mp mail apply restarted the daemons with no switch pending: %v", f.agent.ServiceActions()[n:])
	}
}

// firewalld that refuses a rule leaves the switch pending, as a daemon that
// does not start again does: the answer says so, and mp mail apply opens
// the ports once firewalld takes them.
func TestMailListenFirewalldFailure(t *testing.T) {
	f := mailListenFixture(t)
	fw := newFakeFirewalld(true, "22/tcp")
	refuse := true
	var mu sync.Mutex
	f.agent.ToolHook = func(req agentReq) *agentRes {
		mu.Lock()
		r := refuse
		mu.Unlock()
		if r && req.Name == "firewall-cmd" && slices.ContainsFunc(req.Args, func(a string) bool { return strings.HasPrefix(a, "--add-port=") }) {
			return &agentRes{ExitCode: 1, Output: "Error: INVALID_ZONE"}
		}
		return fw.hook(req)
	}
	if status, raw := f.putListen("local"); status != http.StatusOK {
		t.Fatalf("PUT listen local: %d %s", status, raw)
	}
	status, raw := f.putListen("public")
	if status != http.StatusBadGateway || !strings.Contains(raw, "firewalld did not follow them") {
		t.Fatalf("PUT listen public, firewalld refusing: %d %s", status, raw)
	}
	if c := f.s.loadMailConfig(f.ctx); c.local() || !c.ListenPending {
		t.Fatalf("after firewalld refused: %+v", c)
	}
	mu.Lock()
	refuse = false
	mu.Unlock()
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
		t.Fatalf("mail apply: %s %s", job.Status, job.Error)
	}
	if rt, perm := fw.state("587/tcp"); !rt || !perm {
		t.Error("587 not open after mp mail apply")
	}
	if c := f.s.loadMailConfig(f.ctx); c.ListenPending {
		t.Errorf("still pending: %+v", c)
	}
}

// nginx refusing the webmail's block on its port fails the render past
// postfix's and dovecot's files: the answer is nginx's, and the switch of
// listen in the same change goes on all the same — postfix and dovecot
// start again on the loopback, the switch is done. mp mail apply, with
// nginx refusing the block still, finishes a switch left pending as well.
func TestMailListenPastTheWebmailBlock(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	f.s.loopback6 = func() bool { return true }
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "shop.example.com", "user": "alex", "send_only": true}, http.StatusCreated, nil)
	block := f.s.webmailConfPath()
	old, _ := f.agent.File(block)
	f.hostFiles(map[string][]byte{block: []byte(old)})
	f.refuseNginx(applying(":8444 ssl"))

	n := len(f.agent.ServiceActions())
	f.detail(http.MethodPut, "/mail/settings", map[string]any{"listen": "local", "webmail_port": 8444}, http.StatusUnprocessableEntity)
	if !restarted(f, n, postfixService) || !restarted(f, n, dovecotService) {
		t.Errorf("the switch stopped at the webmail's block: %v", f.agent.ServiceActions()[n:])
	}
	if c := f.s.loadMailConfig(f.ctx); !c.local() || c.ListenPending {
		t.Errorf("after the switch past the refused block: %+v", c)
	}
	if main, _ := f.agent.File("/etc/postfix/main.cf"); !strings.Contains(main, "inet_interfaces = loopback-only") {
		t.Error("main.cf not on the loopback")
	}

	// A switch left pending (its restart failed) is finished by mp mail
	// apply while nginx keeps refusing the block: the job fails with
	// nginx's answer, the daemons start again.
	if _, err := f.s.changeMailConfig(f.ctx, func(c *mailConfig) { c.Listen, c.ListenPending, c.WebmailPort = "", true, 8444 }); err != nil {
		t.Fatal(err)
	}
	n = len(f.agent.ServiceActions())
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobFailed || !strings.Contains(job.Error, "webmail's server block") {
		t.Fatalf("mail apply with nginx refusing the block: %s %s", job.Status, job.Error)
	}
	if !restarted(f, n, postfixService) || !restarted(f, n, dovecotService) {
		t.Errorf("mp mail apply did not finish the switch past the block: %v", f.agent.ServiceActions()[n:])
	}
	if c := f.s.loadMailConfig(f.ctx); c.ListenPending {
		t.Errorf("still pending: %+v", c)
	}
}

// The switch to localhost only is checked where the setting is saved, and
// a row that would receive mail is checked where it is written, under the
// same lock (changeMailListen, whileMailReceives).
func TestMailListenCheckedWithTheWrite(t *testing.T) {
	f := mailListenFixture(t)
	ran := false
	if err := f.s.whileMailReceives(f.ctx, func() error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("public: %v, ran %v", err, ran)
	}
	if status, raw := f.putListen("local"); status != http.StatusOK {
		t.Fatalf("PUT listen local: %d %s", status, raw)
	}
	ran = false
	if err := f.s.whileMailReceives(f.ctx, func() error { ran = true; return nil }); err == nil || ran || !strings.Contains(err.Error(), mailLocalRefusal) {
		t.Fatalf("local: %v, ran %v", err, ran)
	}
	if status, raw := f.putListen("public"); status != http.StatusOK {
		t.Fatalf("PUT listen public: %d %s", status, raw)
	}

	// The install checks when its turn comes, and again where it saves
	// the setting: a domain that receives mail came while the packages
	// were installed (here: when the install rebuilds the aliases).
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	f.agent.ToolHook = func(req agentReq) *agentRes {
		if req.Name == "newaliases" {
			if err := f.db.CreateMailDomain(f.ctx, &store.MailDomain{UserID: alex.ID, Name: "late.example.com", Active: true}); err != nil {
				t.Error(err)
			}
		}
		return nil
	}
	job, err := f.s.jobs.Enqueue(f.ctx, "mail.install", mailInstallPayload{Listen: mailListenLocal})
	if err != nil {
		t.Fatal(err)
	}
	if done := f.waitJob(job.ID); done.Status != store.JobFailed || !strings.Contains(done.Error, "domains that receive mail here: late.example.com") {
		t.Fatalf("install over a domain that came meanwhile: %s %s", done.Status, done.Error)
	}
	if f.s.loadMailConfig(f.ctx).local() {
		t.Fatal("the install saved localhost only over a domain that receives mail")
	}
}

// The panel's firewall opens no mail port on localhost only — the status
// and the loaded table alike — and its own openings come back with public;
// the webmail's port, nginx's, stays.
func TestMailListenFirewall(t *testing.T) {
	f := mailListenFixture(t)
	if err := f.db.SetSetting(f.ctx, settingFirewall, "yes"); err != nil {
		t.Fatal(err)
	}
	mailPort := func(sp []string) bool {
		for _, p := range sp {
			if strings.HasPrefix(p, "mail ") {
				return true
			}
		}
		return false
	}
	services := func() []string {
		var out []string
		for _, sp := range f.s.firewallServicePorts(f.ctx) {
			out = append(out, sp.Service+" "+sp.Proto)
		}
		return out
	}
	if !mailPort(services()) {
		t.Fatalf("public opens no mail port: %v", services())
	}
	if status, raw := f.putListen("local"); status != http.StatusOK {
		t.Fatalf("PUT listen local: %d %s", status, raw)
	}
	if mailPort(services()) {
		t.Errorf("local still opens mail ports: %v", services())
	}
	nft, _ := f.agent.File(nftRulesPath)
	for _, p := range []string{"25", "587", "465", "143", "993", "110", "995", "4190"} {
		if strings.Contains(nft, " "+p+",") || strings.Contains(nft, " "+p+" }") {
			t.Errorf("the loaded table lets mail port %s in on localhost only:\n%s", p, nft)
		}
	}
	// The webmail on a port of its own stays reachable.
	c := f.s.loadMailConfig(f.ctx)
	c.Webmail, c.WebmailPort = "webmail.example.com", 2096
	if got := firewallMailPorts(c); !slices.Equal(got, []int{2096}) {
		t.Errorf("local with a webmail port: %v", got)
	}
	if status, raw := f.putListen("public"); status != http.StatusOK {
		t.Fatalf("PUT listen public: %d %s", status, raw)
	}
	if nft, _ := f.agent.File(nftRulesPath); !strings.Contains(nft, "587") {
		t.Errorf("public again, the table has no mail port:\n%s", nft)
	}
}

// Two switches that overlap, local and then public: the one whose turn
// comes last follows the setting as stored then, not as its request saved
// it — its firewalld steps would close the mail ports of a server that
// listens on every address again, with nothing pending to tell.
func TestMailListenOverlappingSwitchesFollowTheStoredSetting(t *testing.T) {
	f := mailListenFixture(t)
	fw := newFakeFirewalld(true, "22/tcp")
	f.agent.ToolHook = fw.hook
	public := f.s.loadMailConfig(f.ctx)
	if err := f.s.firewalldOpenMail(f.ctx, t.Logf, mailPortsFor(public)); err != nil {
		t.Fatal(err)
	}
	// The request for local saved and rendered; the one for public saved
	// after it and is stored now.
	stale := public
	stale.Listen, stale.ListenPending = mailListenLocal, true
	if _, err := f.s.changeMailConfig(f.ctx, func(c *mailConfig) { c.Listen, c.ListenPending = "", true }); err != nil {
		t.Fatal(err)
	}
	if err := f.s.mailListenMoved(f.ctx, stale, t.Logf); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"25/tcp", "587/tcp", "993/tcp"} {
		if rt, perm := fw.state(p); !rt || !perm {
			t.Errorf("%s closed for a switch the setting no longer asks for (runtime %v, permanent %v)", p, rt, perm)
		}
	}
	if c := f.s.loadMailConfig(f.ctx); c.local() || c.ListenPending {
		t.Errorf("after the late switch: %+v", c)
	}
}

// firewalld: a switch to localhost only closes the mail ports the panel
// opened there — recorded when it opened them — and no other: one an
// administrator had open before stays, and the status says how to close
// it, as does SSH's; public opens them again. An earlier panel's openings
// become the panel's at the first start of this version
// (TestMailFirewalldAdoptsEarlierOpenings).
func TestMailListenFirewalld(t *testing.T) {
	f := mailListenFixture(t)
	fw := newFakeFirewalld(true, "22/tcp", "993/tcp")
	f.agent.ToolHook = fw.hook

	c := f.s.loadMailConfig(f.ctx)
	f.s.firewalldOpenMail(f.ctx, t.Logf, mailPortsFor(c))
	own := f.s.mailFirewalldPorts(f.ctx)
	if slices.Contains(own, "993/tcp") || !slices.Contains(own, "587/tcp") || !slices.Contains(own, "25/tcp") {
		t.Fatalf("recorded as the panel's: %v", own)
	}
	for _, p := range []string{"587/tcp", "25/tcp", "4190/tcp"} {
		if rt, perm := fw.state(p); !rt || !perm {
			t.Fatalf("%s not opened on both sides", p)
		}
	}

	if status, raw := f.putListen("local"); status != http.StatusOK {
		t.Fatalf("PUT listen local: %d %s", status, raw)
	}
	for _, p := range []string{"587/tcp", "25/tcp", "4190/tcp", "465/tcp"} {
		if rt, perm := fw.state(p); rt || perm {
			t.Errorf("the panel's %s stays open on localhost only (runtime %v, permanent %v)", p, rt, perm)
		}
	}
	for _, p := range []string{"993/tcp", "22/tcp"} {
		if rt, perm := fw.state(p); !rt || !perm {
			t.Errorf("%s, not the panel's, was closed", p)
		}
	}
	if own := f.s.mailFirewalldPorts(f.ctx); len(own) != 0 {
		t.Errorf("the record outlived the closing: %v", own)
	}
	// The administrator's 993 left open: the status says so.
	var st struct {
		Warnings []string `json:"warnings"`
	}
	f.call(http.MethodGet, "/mail", nil, http.StatusOK, &st)
	if !slices.ContainsFunc(st.Warnings, func(w string) bool {
		return strings.Contains(w, "firewalld lets the mail ports 993/tcp in") && strings.Contains(w, "firewall-cmd --permanent --remove-port=993/tcp and firewall-cmd --remove-port=993/tcp close them")
	}) {
		t.Errorf("no warning of the mail port left open: %v", st.Warnings)
	}

	if status, raw := f.putListen("public"); status != http.StatusOK {
		t.Fatalf("PUT listen public: %d %s", status, raw)
	}
	for _, p := range []string{"587/tcp", "25/tcp", "4190/tcp"} {
		if rt, perm := fw.state(p); !rt || !perm {
			t.Errorf("%s not open again for public", p)
		}
	}

	// A record naming SSH's port (sshd moved onto it since): never closed.
	if err := f.db.SetSetting(f.ctx, settingMailFirewalld, "22/tcp 587/tcp"); err != nil {
		t.Fatal(err)
	}
	f.s.firewalldCloseMail(f.ctx, t.Logf)
	if rt, perm := fw.state("22/tcp"); !rt || !perm {
		t.Error("SSH's port was closed")
	}
	if rt, _ := fw.state("587/tcp"); rt {
		t.Error("587 not closed")
	}
	if own := f.s.mailFirewalldPorts(f.ctx); !slices.Equal(own, []string{"22/tcp"}) {
		t.Errorf("record after the closing: %v", own)
	}
	// Nor the panel's port.
	panel := fmt.Sprintf("%d/tcp", f.s.panelPort())
	fw.set(panel, true, true)
	fw.set("465/tcp", true, true)
	if err := f.db.SetSetting(f.ctx, settingMailFirewalld, panel+" 465/tcp"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.firewalldCloseMail(f.ctx, t.Logf); err != nil {
		t.Fatal(err)
	}
	if rt, perm := fw.state(panel); !rt || !perm {
		t.Error("the panel's port was closed")
	}
	if rt, perm := fw.state("465/tcp"); rt || perm {
		t.Error("465 not closed")
	}
}

// A host whose mail an earlier version installed: firewalld lets the mail
// ports in — for good, or at runtime alone —, and no record says whose they
// are. The first start of this version makes those this configuration opens
// the panel's, so that a switch to localhost only closes them; 110, which
// it does not open with POP3 off, stays the administrator's and the status
// warns of it; public opens and records them again. Once: a later start
// adopts nothing, whatever is open then.
func TestMailFirewalldAdoptsEarlierOpenings(t *testing.T) {
	f := mailListenFixture(t)
	if _, err := f.s.changeMailConfig(f.ctx, func(c *mailConfig) { c.POP3 = false }); err != nil {
		t.Fatal(err)
	}
	fw := newFakeFirewalld(true, "22/tcp", "25/tcp", "587/tcp", "143/tcp", "993/tcp", "110/tcp")
	fw.set("465/tcp", false, true)  // for good, not loaded yet
	fw.set("4190/tcp", true, false) // at runtime alone
	f.agent.ToolHook = fw.hook
	// What an earlier version left: no record, no mark.
	for _, k := range []string{settingMailFirewalld, settingMailFirewalldAdopted} {
		if err := f.db.DeleteSetting(f.ctx, k); err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
	}
	logs := &logBuffer{}
	f.s.log = slog.New(slog.NewTextHandler(logs, nil))

	f.s.startupRefresh(f.ctx)
	own := f.s.mailFirewalldPorts(f.ctx)
	slices.Sort(own)
	if want := []string{"143/tcp", "25/tcp", "4190/tcp", "465/tcp", "587/tcp", "993/tcp"}; !slices.Equal(own, want) {
		t.Fatalf("adopted %v, want %v", own, want)
	}
	if !strings.Contains(logs.String(), "the mail ports an earlier version of the panel opened are the panel's now") {
		t.Errorf("the adoption is not logged:\n%s", logs.String())
	}

	if status, raw := f.putListen("local"); status != http.StatusOK {
		t.Fatalf("PUT listen local: %d %s", status, raw)
	}
	for _, p := range own {
		if rt, perm := fw.state(p); rt || perm {
			t.Errorf("the adopted %s stays open on localhost only (runtime %v, permanent %v)", p, rt, perm)
		}
	}
	for _, p := range []string{"110/tcp", "22/tcp"} {
		if rt, perm := fw.state(p); !rt || !perm {
			t.Errorf("%s, not the panel's, was closed", p)
		}
	}
	var st struct {
		Warnings []string `json:"warnings"`
	}
	f.call(http.MethodGet, "/mail", nil, http.StatusOK, &st)
	if !slices.ContainsFunc(st.Warnings, func(w string) bool { return strings.Contains(w, "firewalld lets the mail ports 110/tcp in,") }) {
		t.Errorf("no warning of the administrator's 110: %v", st.Warnings)
	}

	if status, raw := f.putListen("public"); status != http.StatusOK {
		t.Fatalf("PUT listen public: %d %s", status, raw)
	}
	for _, p := range []string{"25/tcp", "587/tcp", "465/tcp", "4190/tcp"} {
		if rt, perm := fw.state(p); !rt || !perm {
			t.Errorf("%s not open again for public", p)
		}
	}
	if got := f.s.mailFirewalldPorts(f.ctx); len(got) != len(own) {
		t.Errorf("not recorded again: %v", got)
	}

	// Once: with the record gone and another port open, a later start
	// adopts nothing.
	if err := f.db.DeleteSetting(f.ctx, settingMailFirewalld); err != nil {
		t.Fatal(err)
	}
	f.s.adoptMailFirewalld(f.ctx)
	if got := f.s.mailFirewalldPorts(f.ctx); len(got) != 0 {
		t.Errorf("adopted again: %v", got)
	}
}

// Nothing to adopt: a record this version wrote, a host without the
// panel's mail — both decided for good —, and no firewalld running, which
// the next start looks at again.
func TestMailFirewalldAdoptsNothing(t *testing.T) {
	fresh := func(f *siteFixture, fw *fakeFirewalld) {
		f.agent.ToolHook = fw.hook
		for _, k := range []string{settingMailFirewalld, settingMailFirewalldAdopted} {
			if err := f.db.DeleteSetting(f.ctx, k); err != nil && !errors.Is(err, store.ErrNotFound) {
				t.Fatal(err)
			}
		}
	}
	adopted := func(f *siteFixture) string {
		v, _ := f.db.GetSetting(f.ctx, settingMailFirewalldAdopted)
		return v
	}

	f := mailListenFixture(t)
	fw := newFakeFirewalld(true, "22/tcp", "587/tcp", "993/tcp")
	fresh(f, fw)
	if err := f.db.SetSetting(f.ctx, settingMailFirewalld, "465/tcp"); err != nil {
		t.Fatal(err)
	}
	f.s.adoptMailFirewalld(f.ctx)
	if got := f.s.mailFirewalldPorts(f.ctx); !slices.Equal(got, []string{"465/tcp"}) || adopted(f) == "" {
		t.Errorf("over a record: %v, marked %q", got, adopted(f))
	}

	stopped := newFakeFirewalld(false, "22/tcp", "587/tcp")
	fresh(f, stopped)
	f.s.adoptMailFirewalld(f.ctx)
	if got := f.s.mailFirewalldPorts(f.ctx); len(got) != 0 || adopted(f) != "" {
		t.Errorf("without firewalld: %v, marked %q", got, adopted(f))
	}
	stopped.mu.Lock()
	stopped.running = true
	stopped.mu.Unlock()
	f.s.adoptMailFirewalld(f.ctx)
	if got := f.s.mailFirewalldPorts(f.ctx); !slices.Equal(got, []string{"587/tcp"}) || adopted(f) == "" {
		t.Errorf("once firewalld runs: %v, marked %q", got, adopted(f))
	}

	// Without the panel's mail firewalld is not even asked.
	g := newSiteFixture(t)
	fresh(g, newFakeFirewalld(true, "22/tcp", "587/tcp"))
	n := len(g.agent.Tools())
	g.s.adoptMailFirewalld(g.ctx)
	if got := g.s.mailFirewalldPorts(g.ctx); len(got) != 0 || adopted(g) == "" {
		t.Errorf("without the panel's mail: %v, marked %q", got, adopted(g))
	}
	for _, r := range g.agent.Tools()[n:] {
		t.Errorf("without the panel's mail: %s %q", r.Name, r.Args)
	}
}

// A query of firewalld that fails — busy or reloading at boot, its D-Bus
// not answering — is no closed port: nothing is recorded or marked, and the
// next start, whose queries answer, adopts what is open. Marked after a
// failure, the ports would stay out of the record for good, open after a
// switch to localhost only.
func TestMailFirewalldAdoptionWaitsOnFailedQuery(t *testing.T) {
	f := mailListenFixture(t)
	fw := newFakeFirewalld(true, "22/tcp", "587/tcp", "993/tcp")
	// fail is which queries fail: "all", "permanent" (the runtime side
	// answers) or "" (none).
	var failing sync.Mutex
	fail := "all"
	f.agent.ToolHook = func(req agentReq) *agentRes {
		failing.Lock()
		defer failing.Unlock()
		query := slices.ContainsFunc(req.Args, func(a string) bool { return strings.HasPrefix(a, "--query-port=") })
		if req.Name == "firewall-cmd" && query && (fail == "all" || fail == "permanent" && slices.Contains(req.Args, "--permanent")) {
			return &agentRes{ExitCode: 252, Output: "FirewallD is not running\n"}
		}
		return fw.hook(req)
	}
	setFail := func(v string) {
		failing.Lock()
		fail = v
		failing.Unlock()
	}
	for _, k := range []string{settingMailFirewalld, settingMailFirewalldAdopted} {
		if err := f.db.DeleteSetting(f.ctx, k); err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
	}
	logs := &logBuffer{}
	f.s.log = slog.New(slog.NewTextHandler(logs, nil))

	f.s.adoptMailFirewalld(f.ctx)
	if got := f.s.mailFirewalldPorts(f.ctx); len(got) != 0 {
		t.Errorf("adopted on queries that failed: %v", got)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingMailFirewalldAdopted); v != "" {
		t.Errorf("marked done on queries that failed: %q", v)
	}
	if !strings.Contains(logs.String(), "cannot tell whether a mail port an earlier version opened is open; the next start looks again") || !strings.Contains(logs.String(), "exit code 252: FirewallD is not running") {
		t.Errorf("the failure is not logged:\n%s", logs.String())
	}

	// The runtime side answering is not enough: a port open for good
	// alone would stay out of the record.
	setFail("permanent")
	f.s.adoptMailFirewalld(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingMailFirewalldAdopted); v != "" || len(f.s.mailFirewalldPorts(f.ctx)) != 0 {
		t.Errorf("decided with the permanent side unknown: marked %q, adopted %v", v, f.s.mailFirewalldPorts(f.ctx))
	}

	setFail("")
	f.s.adoptMailFirewalld(f.ctx)
	own := f.s.mailFirewalldPorts(f.ctx)
	slices.Sort(own)
	if !slices.Equal(own, []string{"587/tcp", "993/tcp"}) {
		t.Errorf("the next start adopted %v", own)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingMailFirewalldAdopted); v == "" {
		t.Error("not marked done once the queries answer")
	}
}

// earlierMailFirewalld is what an earlier version left of mail in
// firewalld: the ports it opened, no record of them, no adoption.
func earlierMailFirewalld(t *testing.T, f *siteFixture, running bool, ports ...string) *fakeFirewalld {
	t.Helper()
	fw := newFakeFirewalld(running, ports...)
	f.agent.ToolHook = fw.hook
	for _, k := range []string{settingMailFirewalld, settingMailFirewalldAdopted} {
		if err := f.db.DeleteSetting(f.ctx, k); err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
	}
	return fw
}

// A switch to localhost only right after the update, before the start-up
// refresh got to the adoption: the switch adopts first, so the ports the
// earlier version opened close with it — rather than stay out of a record
// it closes by, then be adopted as open with nothing left to close them.
// The adoption the start-up refresh comes to after it, and the next start,
// change nothing.
func TestMailFirewalldSwitchBeforeTheAdoption(t *testing.T) {
	f := mailListenFixture(t)
	earlier := []string{"25/tcp", "587/tcp", "465/tcp", "143/tcp", "993/tcp", "4190/tcp"}
	fw := earlierMailFirewalld(t, f, true, append([]string{"22/tcp"}, earlier...)...)

	if status, raw := f.putListen("local"); status != http.StatusOK {
		t.Fatalf("PUT listen local: %d %s", status, raw)
	}
	closed := func(when string) {
		t.Helper()
		for _, p := range earlier {
			if rt, perm := fw.state(p); rt || perm {
				t.Errorf("%s: %s stays open (runtime %v, permanent %v)", when, p, rt, perm)
			}
		}
		if rt, perm := fw.state("22/tcp"); !rt || !perm {
			t.Errorf("%s: SSH's port was closed", when)
		}
		if own := f.s.mailFirewalldPorts(f.ctx); len(own) != 0 {
			t.Errorf("%s: a record of ports closed: %v", when, own)
		}
		if c := f.s.loadMailConfig(f.ctx); !c.local() || c.ListenPending {
			t.Errorf("%s: %+v", when, c)
		}
	}
	closed("after the switch")
	if v, _ := f.db.GetSetting(f.ctx, settingMailFirewalldAdopted); v == "" {
		t.Error("the switch did not mark the adoption done")
	}

	tools := len(f.agent.Tools())
	f.s.adoptMailFirewalld(f.ctx)
	f.s.startupRefresh(f.ctx)
	closed("after the start-up refresh")
	for _, c := range firewallCalls(f, tools) {
		if strings.Contains(c, "--add-port") || strings.Contains(c, "--remove-port") {
			t.Errorf("a start after the switch changed firewalld: %s", c)
		}
	}
}

// The same switch turning POP3 and port 25 off in the one request: the
// adoption goes by the mail as it was before the request, which opened
// 110, 995 and 25 as well, so they close with the rest — rather than stay
// out of the record, open on localhost only for good.
func TestMailFirewalldSwitchBeforeTheAdoptionTurningPortsOff(t *testing.T) {
	f := mailListenFixture(t)
	if _, err := f.s.changeMailConfig(f.ctx, func(c *mailConfig) { c.POP3, c.Port25 = true, true }); err != nil {
		t.Fatal(err)
	}
	earlier := []string{"25/tcp", "110/tcp", "143/tcp", "465/tcp", "587/tcp", "993/tcp", "995/tcp", "4190/tcp"}
	fw := earlierMailFirewalld(t, f, true, append([]string{"22/tcp"}, earlier...)...)
	status, raw, err := f.send(http.MethodPut, "/mail/settings", map[string]any{"listen": "local", "pop3": false, "port25": false})
	if err != nil || status != http.StatusOK {
		t.Fatalf("PUT listen local, POP3 and port 25 off: %d %s %v", status, raw, err)
	}
	closed := func(when string) {
		t.Helper()
		for _, p := range earlier {
			if rt, perm := fw.state(p); rt || perm {
				t.Errorf("%s: %s stays open (runtime %v, permanent %v)", when, p, rt, perm)
			}
		}
		if rt, perm := fw.state("22/tcp"); !rt || !perm {
			t.Errorf("%s: SSH's port was closed", when)
		}
		if own := f.s.mailFirewalldPorts(f.ctx); len(own) != 0 {
			t.Errorf("%s: a record of ports closed: %v", when, own)
		}
	}
	closed("after the switch")
	if c := f.s.loadMailConfig(f.ctx); !c.local() || c.ListenPending || c.POP3 || c.Port25 {
		t.Errorf("after the switch: %+v", c)
	}
	f.s.startupRefresh(f.ctx)
	closed("after the start-up refresh")

	// Public, a change that turns POP3 off before the adoption leaves its
	// ports the panel's all the same: the next switch closes them.
	g := mailListenFixture(t)
	if _, err := g.s.changeMailConfig(g.ctx, func(c *mailConfig) { c.POP3 = true }); err != nil {
		t.Fatal(err)
	}
	earlierMailFirewalld(t, g, true, "22/tcp", "587/tcp", "110/tcp", "995/tcp")
	if status, raw, err := g.send(http.MethodPut, "/mail/settings", map[string]any{"pop3": false}); err != nil || status != http.StatusOK {
		t.Fatalf("PUT POP3 off: %d %s %v", status, raw, err)
	}
	own := g.s.mailFirewalldPorts(g.ctx)
	slices.Sort(own)
	if want := []string{"110/tcp", "587/tcp", "995/tcp"}; !slices.Equal(own, want) {
		t.Errorf("adopted %v, want %v", own, want)
	}
}

// A switch to localhost only that is left pending — firewalld did not run
// when it was asked for, and postfix did not start again on it — finds the
// earlier version's ports adopted at the next start, open: the daemons may
// still listen outside, and the switch, once mp mail apply finishes it,
// closes them itself (mailFirewalldFollow), as it does with a record.
func TestMailFirewalldAdoptionLeavesAPendingSwitchItsClose(t *testing.T) {
	f := mailListenFixture(t)
	earlier := []string{"25/tcp", "587/tcp", "993/tcp"}
	fw := earlierMailFirewalld(t, f, false, append([]string{"22/tcp"}, earlier...)...)
	f.agent.ServiceFails[postfixService+" restart"] = "Job for postfix.service failed"
	status, raw := f.putListen("local")
	delete(f.agent.ServiceFails, postfixService+" restart")
	if status != http.StatusBadGateway || !strings.Contains(raw, "mp mail apply finishes the switch") {
		t.Fatalf("PUT listen local, postfix failing: %d %s", status, raw)
	}
	if c := f.s.loadMailConfig(f.ctx); !c.local() || !c.ListenPending {
		t.Fatalf("the switch is not pending: %+v", c)
	}
	fw.mu.Lock()
	fw.running = true
	fw.mu.Unlock()
	f.s.adoptMailFirewalld(f.ctx)
	for _, p := range earlier {
		if rt, perm := fw.state(p); !rt || !perm {
			t.Errorf("the adoption closed %s before the pending switch moved the daemons", p)
		}
	}
	own := f.s.mailFirewalldPorts(f.ctx)
	slices.Sort(own)
	if want := []string{"25/tcp", "587/tcp", "993/tcp"}; !slices.Equal(own, want) {
		t.Fatalf("adopted %v, want %v", own, want)
	}

	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
		t.Fatalf("mail apply: %s %s", job.Status, job.Error)
	}
	for _, p := range earlier {
		if rt, perm := fw.state(p); rt || perm {
			t.Errorf("%s stays open after the switch finished", p)
		}
	}
	if own := f.s.mailFirewalldPorts(f.ctx); len(own) != 0 {
		t.Errorf("a record of ports closed: %v", own)
	}
	if c := f.s.loadMailConfig(f.ctx); !c.local() || c.ListenPending {
		t.Errorf("after mp mail apply: %+v", c)
	}
}

// A switch to localhost only while firewalld did not run cannot adopt: it
// settles with nothing to close. The adoption at a start where firewalld
// runs finds mail on localhost only, nothing pending, and closes what it
// adopts right away: no switch is left to do it.
func TestMailFirewalldAdoptionOnLocalCloses(t *testing.T) {
	f := mailListenFixture(t)
	earlier := []string{"25/tcp", "587/tcp", "993/tcp"}
	fw := earlierMailFirewalld(t, f, false, append([]string{"22/tcp"}, earlier...)...)
	if status, raw := f.putListen("local"); status != http.StatusOK {
		t.Fatalf("PUT listen local: %d %s", status, raw)
	}
	if c := f.s.loadMailConfig(f.ctx); !c.local() || c.ListenPending {
		t.Fatalf("the switch without firewalld: %+v", c)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingMailFirewalldAdopted); v != "" {
		t.Fatalf("adopted without firewalld: %q", v)
	}
	fw.mu.Lock()
	fw.running = true
	fw.mu.Unlock()
	logs := &logBuffer{}
	f.s.log = slog.New(slog.NewTextHandler(logs, nil))
	f.s.adoptMailFirewalld(f.ctx)
	for _, p := range earlier {
		if rt, perm := fw.state(p); rt || perm {
			t.Errorf("the adopted %s stays open on localhost only (runtime %v, permanent %v)", p, rt, perm)
		}
	}
	if rt, perm := fw.state("22/tcp"); !rt || !perm {
		t.Error("SSH's port was closed")
	}
	if own := f.s.mailFirewalldPorts(f.ctx); len(own) != 0 {
		t.Errorf("a record of ports closed: %v", own)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingMailFirewalldAdopted); v == "" {
		t.Error("not marked done")
	}
	if !strings.Contains(logs.String(), "firewalld: closed 587/tcp 993/tcp 25/tcp, mail listens on localhost only") {
		t.Errorf("the closing is not logged:\n%s", logs.String())
	}

	// Public, the adoption closes nothing: the ports are the panel's for
	// the next switch.
	g := mailListenFixture(t)
	gw := earlierMailFirewalld(t, g, true, "22/tcp", "587/tcp")
	g.s.adoptMailFirewalld(g.ctx)
	if rt, perm := gw.state("587/tcp"); !rt || !perm {
		t.Error("the adoption closed a port of mail on every address")
	}
	if own := g.s.mailFirewalldPorts(g.ctx); !slices.Equal(own, []string{"587/tcp"}) {
		t.Errorf("adopted %v", own)
	}
}

// An install of mail before the start-up refresh got to the adoption
// decides it first, by the panel's mail as it was before the install: a
// first install adopts nothing — every mail port open is the
// administrator's, even with the install opening none of its own (no
// record) —, and an install again over an earlier version's mail adopts
// what that one opened before it adds and records its own.
func TestMailFirewalldInstallBeforeTheAdoption(t *testing.T) {
	all := []string{"22/tcp", "25/tcp", "110/tcp", "143/tcp", "465/tcp", "587/tcp", "993/tcp", "995/tcp", "4190/tcp"}
	t.Run("first install", func(t *testing.T) {
		f := newSiteFixture(t)
		fw := earlierMailFirewalld(t, f, true, all...)
		f.s.SetPortProbe(func(int, bool) (bool, string) { return true, "220 mail.example.com ESMTP" })
		if job := f.installMail(map[string]any{"hostname": "mail.example.com"}); job.Status != store.JobDone {
			t.Fatalf("install: %s %s", job.Status, job.Error)
		}
		if own := f.s.mailFirewalldPorts(f.ctx); len(own) != 0 {
			t.Errorf("the administrator's ports recorded as the panel's: %v", own)
		}
		if v, _ := f.db.GetSetting(f.ctx, settingMailFirewalldAdopted); v == "" {
			t.Error("the install did not decide the adoption")
		}
		f.s.adoptMailFirewalld(f.ctx)
		if own := f.s.mailFirewalldPorts(f.ctx); len(own) != 0 {
			t.Errorf("the start-up refresh after the install adopted %v", own)
		}
		f.s.loopback6 = func() bool { return true }
		if status, raw := f.putListen("local"); status != http.StatusOK {
			t.Fatalf("PUT listen local: %d %s", status, raw)
		}
		for _, p := range all {
			if rt, perm := fw.state(p); !rt || !perm {
				t.Errorf("the administrator's %s was closed", p)
			}
		}
	})
	t.Run("install again", func(t *testing.T) {
		f := mailListenFixture(t)
		if _, err := f.s.changeMailConfig(f.ctx, func(c *mailConfig) { c.POP3 = false }); err != nil {
			t.Fatal(err)
		}
		earlier := []string{"25/tcp", "143/tcp", "465/tcp", "587/tcp", "993/tcp", "4190/tcp"}
		fw := earlierMailFirewalld(t, f, true, append([]string{"22/tcp"}, earlier...)...)
		if job := f.installMail(map[string]any{"pop3": true}); job.Status != store.JobDone {
			t.Fatalf("install again: %s %s", job.Status, job.Error)
		}
		own := f.s.mailFirewalldPorts(f.ctx)
		slices.Sort(own)
		if want := []string{"110/tcp", "143/tcp", "25/tcp", "4190/tcp", "465/tcp", "587/tcp", "993/tcp", "995/tcp"}; !slices.Equal(own, want) {
			t.Fatalf("recorded %v, want %v", own, want)
		}
		if status, raw := f.putListen("local"); status != http.StatusOK {
			t.Fatalf("PUT listen local: %d %s", status, raw)
		}
		for _, p := range own {
			if rt, perm := fw.state(p); rt || perm {
				t.Errorf("%s stays open on localhost only", p)
			}
		}
	})
}

// mp mail install --listen local: the ports answer on the loopback alone,
// and the install passes; dovecot starts again on the panel's
// configuration, firewalld opens no mail port, and the settings say local.
func TestMailInstallLocal(t *testing.T) {
	f := newSiteFixture(t)
	f.s.loopback6 = func() bool { return false }
	fw := newFakeFirewalld(true, "22/tcp")
	f.agent.ToolHook = fw.hook
	f.s.SetLookup(func(context.Context, string) ([]string, error) { return nil, nil })
	f.s.SetPortProbe(func(int, bool) (bool, string) { return true, "220 mail.example.com ESMTP" })
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	f.s.SetReach(func(string, int) bool { return false })
	job := f.installMail(map[string]any{"hostname": "mail.example.com", "listen": "local"})
	if job.Status != store.JobDone {
		t.Fatalf("install on localhost only: %s %s", job.Status, job.Error)
	}
	if !f.s.loadMailConfig(f.ctx).local() {
		t.Fatal("the install did not save localhost only")
	}
	main, _ := f.agent.File("/etc/postfix/main.cf")
	dove, _ := f.agent.File("/etc/dovecot/dovecot.conf")
	if !strings.Contains(main, "inet_interfaces = loopback-only") || !strings.Contains(dove, "\nlisten = 127.0.0.1\n") {
		t.Errorf("rendered:\n%s\n%s", main, dove)
	}
	if !restarted(f, 0, dovecotService) || !restarted(f, 0, postfixService) {
		t.Errorf("not started again: %v", f.agent.ServiceActions())
	}
	for _, p := range []string{"25/tcp", "587/tcp", "993/tcp"} {
		if rt, perm := fw.state(p); rt || perm {
			t.Errorf("firewalld opened %s for a mail server on localhost only", p)
		}
	}
	// An install again on localhost only, nothing switched: dovecot,
	// which a package installed afresh starts on every address, starts
	// again on the loopback all the same.
	n := len(f.agent.ServiceActions())
	if job := f.installMail(map[string]any{"listen": "local"}); job.Status != store.JobDone {
		t.Fatalf("install again on localhost only: %s %s", job.Status, job.Error)
	}
	if !restarted(f, n, dovecotService) {
		t.Errorf("dovecot not started again by an install on localhost only: %v", f.agent.ServiceActions()[n:])
	}

	// The same ports on every address would have failed the install.
	c := f.s.loadMailConfig(f.ctx)
	c.Listen = ""
	if missing := missingMailPorts(c, f.s.probePorts(allMailPorts())); len(missing) == 0 {
		t.Error("public with the ports on the loopback alone passes")
	}

	// Back to every address by an install: dovecot starts again on it as
	// well, the ports answer outside, firewalld lets them in.
	f.s.SetReach(func(string, int) bool { return true })
	n = len(f.agent.ServiceActions())
	if job := f.installMail(map[string]any{"listen": "public"}); job.Status != store.JobDone {
		t.Fatalf("install back on every address: %s %s", job.Status, job.Error)
	}
	if c := f.s.loadMailConfig(f.ctx); c.local() || c.ListenPending {
		t.Fatalf("after the install on every address: %+v", c)
	}
	if !restarted(f, n, dovecotService) {
		t.Errorf("dovecot not started again on every address: %v", f.agent.ServiceActions()[n:])
	}
	if rt, perm := fw.state("587/tcp"); !rt || !perm {
		t.Error("firewalld does not let 587 in after the install on every address")
	}
}

// An install on every address whose ports come up on the loopback alone —
// overrides of the templates binding postfix and dovecot there — fails
// with what it looks like, not with the daemons' journal alone.
func TestMailInstallOnTheLoopbackAlone(t *testing.T) {
	f := newSiteFixture(t)
	f.s.SetLookup(func(context.Context, string) ([]string, error) { return nil, nil })
	f.s.SetPortProbe(func(int, bool) (bool, string) { return true, "220 mail.example.com ESMTP" })
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	f.s.SetReach(func(string, int) bool { return false })
	job := f.installMail(map[string]any{"hostname": "mail.example.com"})
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "(only on 127.0.0.1)") || !strings.Contains(job.Error, "an override of mail/main.cf.tmpl or mail/dovecot.conf.tmpl") || !strings.Contains(job.Error, "mp mail settings --listen local") {
		t.Fatalf("install on every address, ports on the loopback: %s %s", job.Status, job.Error)
	}
}

// The webmail signs in to localhost while mail listens on localhost only:
// the mail server's name points at an address nothing answers on then.
func TestWebmailServerOnLocalhostOnly(t *testing.T) {
	f := newMailFixture(t)
	c := f.s.loadMailConfig(f.ctx)
	if got := f.s.webmailServer(f.ctx, c); got != "mail.example.com" {
		t.Fatalf("public with a CA certificate: %q", got)
	}
	c.Listen = mailListenLocal
	if got := f.s.webmailServer(f.ctx, c); got != "localhost" {
		t.Fatalf("local: %q", got)
	}
}

// With a certificate of the CA the webmail signs in to the mail server's
// name; on localhost only nothing answers there, and the switch sets the
// webmail up for localhost again (webmailFollowsCertificate), once — and
// for the name again on the way back.
func TestWebmailFollowsTheSwitchToLocalhost(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	logs := &logBuffer{}
	f.s.log = slog.New(slog.NewTextHandler(logs, nil))
	f.s.loopback6 = func() bool { return true }
	const file = "/var/www/alex/data/www/webmail.example.com/config/config.inc.php"
	if conf := installedWebmail(t, f, home, map[string]any{"port": 2096}); !strings.Contains(conf, "'tls://mail.example.com:143'") {
		t.Fatalf("the webmail does not sign in to mail.example.com:\n%s", conf)
	}
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "shop.example.com", "user": "alex", "send_only": true}, http.StatusCreated, nil)
	f.settle()
	runs := webmailRuns(f)
	if status, raw := f.putListen("local"); status != http.StatusOK {
		t.Fatalf("PUT listen local: %d %s", status, raw)
	}
	f.settle()
	if n := webmailRuns(f); n != runs+1 {
		t.Fatalf("the switch to localhost ran mail.webmail %d times, want once", n-runs)
	}
	if conf, _ := f.agent.File(file); !strings.Contains(conf, "'tls://localhost:143'") || strings.Contains(conf, "mail.example.com:143") {
		t.Fatalf("config.inc.php on localhost only:\n%s", conf)
	}
	if c := f.s.loadMailConfig(f.ctx); c.WebmailServer != "localhost" {
		t.Fatalf("recorded server %q", c.WebmailServer)
	}
	// The log gives the reason: the certificate did not change.
	if l := logs.String(); !strings.Contains(l, "mail listens on localhost only now, the webmail is set up for it again") || strings.Contains(l, "self-signed one now") {
		t.Errorf("the log gives another reason:\n%s", l)
	}
	if status, raw := f.putListen("public"); status != http.StatusOK {
		t.Fatalf("PUT listen public: %d %s", status, raw)
	}
	f.settle()
	if n := webmailRuns(f); n != runs+2 {
		t.Fatalf("the way back ran mail.webmail %d times in all, want twice", n-runs)
	}
	if conf, _ := f.agent.File(file); !strings.Contains(conf, "'tls://mail.example.com:143'") {
		t.Fatalf("config.inc.php back on every address:\n%s", conf)
	}
}

// The status names the setting as the API takes it.
func TestMailStatusListen(t *testing.T) {
	f := mailListenFixture(t)
	if status, _ := f.putListen("local"); status != http.StatusOK {
		t.Fatal(status)
	}
	var st map[string]any
	f.call(http.MethodGet, "/mail", nil, http.StatusOK, &st)
	if st["listen"] != "local" {
		b, _ := json.Marshal(st)
		t.Fatalf("status: %s", b)
	}
	// A value the API does not know is refused by the schema.
	if status, raw, _ := f.send(http.MethodPut, "/mail/settings", map[string]any{"listen": "loopback"}); status != http.StatusUnprocessableEntity {
		t.Fatalf("listen loopback: %d %s", status, raw)
	}
}

// The install job checks localhost only once more when its turn comes: a
// domain that receives mail may have come while it waited. It fails then,
// before it installs anything.
func TestMailInstallJobGuard(t *testing.T) {
	f := mailListenFixture(t)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	calls := len(f.agent.Calls())
	job, err := f.s.jobs.Enqueue(f.ctx, "mail.install", mailInstallPayload{Listen: mailListenLocal})
	if err != nil {
		t.Fatal(err)
	}
	if done := f.waitJob(job.ID); done.Status != store.JobFailed || !strings.Contains(done.Error, "domains that receive mail here: example.com") {
		t.Fatalf("install on localhost only over a receiving domain: %s %s", done.Status, done.Error)
	}
	if f.s.loadMailConfig(f.ctx).local() {
		t.Fatal("the refused install saved localhost only")
	}
	for _, c := range f.agent.Calls()[calls:] {
		if c.Path == "/v1/pkg" {
			t.Fatalf("the refused install went on to the packages: %s %s", c.Path, c.Body)
		}
	}
}
