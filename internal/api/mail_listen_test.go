package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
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

	// A domain that receives mail: no note.
	c.Listen = ""
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	if got := f.s.mailCheck(f.ctx, c, everywhere); got.Status != "ok" || strings.Contains(got.Detail, "--listen") {
		t.Errorf("public, a receiving domain: %+v", got)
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

// firewalld: a switch to localhost only closes the mail ports the panel
// opened there — recorded when it opened them — and no other: one an
// administrator had open before stays, as does SSH's; public opens them
// again. An older panel's openings (no record) stay too, and the status
// says how to close them.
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
	// The same ports on every address would have failed the install.
	c := f.s.loadMailConfig(f.ctx)
	c.Listen = ""
	if missing := missingMailPorts(c, f.s.probePorts(allMailPorts())); len(missing) == 0 {
		t.Error("public with the ports on the loopback alone passes")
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
// domain that receives mail may have come while it waited.
func TestMailInstallJobGuard(t *testing.T) {
	f := mailListenFixture(t)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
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
}
