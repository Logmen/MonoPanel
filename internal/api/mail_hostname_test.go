package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/mailpolicy"
)

const (
	destWithHost    = "\nmydestination = $myhostname, localhost.localdomain, localhost\n"
	destWithoutHost = "\nmydestination = localhost.localdomain, localhost\n"
	// The guard of the host's own names' local recipients, which main.cf
	// has whatever the host name, and the table's lines for
	// mail.example.com and for localhost and the address literals.
	hostnameGuard = "\n    reject_unauth_destination\n    check_recipient_access regexp:" + postfixMapsDir + "/hostname_recipients\n    reject_unknown_recipient_domain\n"
	hostnameTable = "\n/^postmaster@mail\\.example\\.com$/ DUNNO\n/@mail\\.example\\.com$/ REJECT\n"
	ownNamesTable = "\n/@localhost(\\.localdomain)?$/ REJECT\n"
	literalsTable = "\n/^postmaster@\\[(ipv6:)?[0-9a-f.:]+\\]$/ DUNNO\n/@\\[.*\\]$/ REJECT\n"
)

// wantDestination checks main.cf's mydestination, the guard of the host's
// own names' local recipients against outside clients with its table — the
// host name's lines in it while the name is local —, and what the render
// recorded of them.
func wantDestination(f *siteFixture, local bool, when string) {
	f.t.Helper()
	main, _ := f.agent.File("/etc/postfix/main.cf")
	want := destWithoutHost
	if local {
		want = destWithHost
	}
	if !strings.Contains(main, want) {
		f.t.Fatalf("%s: main.cf without %q:\n%s", when, strings.TrimSpace(want), main)
	}
	if !strings.Contains(main, hostnameGuard) {
		f.t.Fatalf("%s: main.cf without the guard of the host's own names:\n%s", when, main)
	}
	table, _ := f.agent.File(postfixMapsDir + "/hostname_recipients")
	if strings.Contains(table, hostnameTable) != local || !strings.Contains(table, ownNamesTable) || !strings.Contains(table, literalsTable) || strings.Count(table, "REJECT") != map[bool]int{false: 2, true: 3}[local] {
		f.t.Fatalf("%s: the table hostname_recipients (local %v):\n%s", when, local, table)
	}
	if got, _ := f.db.GetSetting(f.ctx, settingMailHostnameLocal); got != yesNo(local) {
		f.t.Fatalf("%s: recorded %q, want %q", when, got, yesNo(local))
	}
	if got, _ := f.db.GetSetting(f.ctx, settingMailLocalGuard); got != mailLocalGuard {
		f.t.Fatalf("%s: the guard recorded %q, want %q", when, got, mailLocalGuard)
	}
}

// System mail to root — cron's, unattended-upgrades' — is root@<host name>
// (myorigin): the host name is a local destination, so local(8) delivers it
// here instead of postfix sending it by SMTP to this very host, which
// bounced it. Unless an account has the name as a domain: a mail domain of
// the panel (postfix must not find it in mydestination and in the virtual
// domains), receiving, send-only or disabled, or a site's domain or alias;
// mydestination follows each of them both ways, and the doctor says where
// root's mail goes.
func TestMailHostnameIsLocalDestination(t *testing.T) {
	f := newMailFixture(t)
	wantDestination(f, true, "an install")
	if got := f.doctorCheck("mail to root"); !strings.HasPrefix(got, "ok: root@mail.example.com is delivered on this host") {
		t.Fatalf("doctor: %q", got)
	}

	// A receiving mail domain of that very name: its mailboxes take its mail.
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "mail.example.com", "user": "alex"}, http.StatusCreated, nil)
	wantDestination(f, false, "a mail domain of the host name")
	if domains, _ := f.agent.File(postfixMapsDir + "/domains"); !strings.Contains(domains, "\nmail.example.com OK\n") {
		t.Fatalf("the virtual domains: %q", domains)
	}
	if got := f.doctorCheck("mail to root"); !strings.HasPrefix(got, "warn: ") || !strings.Contains(got, "no mailbox root, no alias root and no catch-all: it bounces") {
		t.Fatalf("doctor, nothing takes root: %q", got)
	}
	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "@mail.example.com", "destinations": []string{"admin@example.net"}}, http.StatusCreated, nil)
	if got := f.doctorCheck("mail to root"); got != "ok: root@mail.example.com goes to the catch-all of the mail domain mail.example.com" {
		t.Fatalf("doctor, a catch-all: %q", got)
	}
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "root@mail.example.com"}, http.StatusCreated, nil)
	if got := f.doctorCheck("mail to root"); got != "ok: root@mail.example.com goes to the mailbox of the mail domain mail.example.com" {
		t.Fatalf("doctor, a mailbox: %q", got)
	}
	f.call(http.MethodDelete, "/mail/mailboxes/root@mail.example.com", nil, http.StatusNoContent, nil)
	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "root@mail.example.com", "destinations": []string{"admin@example.net"}}, http.StatusCreated, nil)
	if got := f.doctorCheck("mail to root"); got != "ok: root@mail.example.com goes to the alias of the mail domain mail.example.com" {
		t.Fatalf("doctor, an alias: %q", got)
	}
	// An alias switched off (as an older version could leave one) is in
	// no map: the catch-all takes root's mail.
	d, err := f.db.GetMailDomain(f.ctx, "mail.example.com")
	if err != nil {
		t.Fatal(err)
	}
	a, err := f.db.GetMailAlias(f.ctx, d.ID, "root")
	if err != nil {
		t.Fatal(err)
	}
	a.Active = false
	if err := f.db.UpdateMailAlias(f.ctx, a); err != nil {
		t.Fatal(err)
	}
	if got := f.doctorCheck("mail to root"); got != "ok: root@mail.example.com goes to the catch-all of the mail domain mail.example.com" {
		t.Fatalf("doctor, an alias switched off: %q", got)
	}
	// Disabled, it stays out of mydestination — its system addresses take
	// no mail while it is —, and out of the maps: root's mail goes by SMTP
	// to the domain's MX, this host while its DNS points here, which
	// bounces it as a loop: the doctor warns.
	f.call(http.MethodPatch, "/mail/domains/mail.example.com", map[string]any{"active": false}, http.StatusOK, nil)
	wantDestination(f, false, "a disabled mail domain of the host name")
	if got := f.doctorCheck("mail to root"); got != "warn: system mail to root (cron, unattended upgrades) goes to root@mail.example.com, and the mail domain mail.example.com is disabled, in no map of postfix: it goes by SMTP to the MX of mail.example.com and bounces as a loop while that MX is this host; mp mail domain set mail.example.com --active true takes it here again" {
		t.Fatalf("doctor, disabled: %q", got)
	}
	f.call(http.MethodDelete, "/mail/domains/mail.example.com", nil, http.StatusNoContent, nil)
	wantDestination(f, true, "the mail domain gone")

	// A send-only one: its mail goes to the real MX, root's too.
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "mail.example.com", "user": "alex", "send_only": true}, http.StatusCreated, nil)
	wantDestination(f, false, "a send-only mail domain of the host name")
	if got := f.doctorCheck("mail to root"); got != "ok: root@mail.example.com leaves this host for the MX of mail.example.com: the name is the send-only mail domain mail.example.com" {
		t.Fatalf("doctor, send-only: %q", got)
	}
	f.call(http.MethodDelete, "/mail/domains/mail.example.com", nil, http.StatusNoContent, nil)
	wantDestination(f, true, "the send-only mail domain gone")

	// A site's alias, then a site of that name: its mail is at its MX — the
	// sites' own contact forms included —; the site's job takes the name out
	// of mydestination, and its removal puts it back.
	f.createSite(map[string]any{"domain": "example.com", "aliases": []string{"mail.example.com"}, "user": "alex", "php_version": "8.4", "ssl": "none"})
	wantDestination(f, false, "a site's alias")
	if got := f.doctorCheck("mail to root"); !strings.HasSuffix(got, "the name is an alias of the site example.com") {
		t.Fatalf("doctor, a site's alias: %q", got)
	}
	f.siteJob(http.MethodDelete, "/sites/example.com", nil)
	wantDestination(f, true, "the site gone")
	sets := len(f.agent.ConfigSets())
	f.createSite(map[string]any{"domain": "mail.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	wantDestination(f, false, "a site of the host name")
	// A site of another name changes nothing of the mail server's.
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	mails := 0
	for _, set := range f.agent.ConfigSets()[sets:] {
		if set.Origin == "mail" {
			mails++
		}
	}
	if mails != 1 {
		t.Fatalf("%d renders of main.cf for two sites, one of them of the host name", mails)
	}
	f.siteJob(http.MethodDelete, "/sites/mail.example.com", nil)
	wantDestination(f, true, "the site of the host name gone")
}

// A host whose mail server an earlier version installed — main.cf without
// the host name, nothing recorded — gets it at the API's first start: one
// render, postfix and dovecot reloaded (no restart), and none at the next
// start.
func TestMailHostnameAtTheFirstStart(t *testing.T) {
	f := newMailFixture(t)
	main, _ := f.agent.File("/etc/postfix/main.cf")
	old := strings.Replace(main, destWithHost, destWithoutHost, 1)
	if _, err := f.agent.Client().ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{
		Files: []agent.FileSpec{{Path: "/etc/postfix/main.cf", Content: old, Mode: 0o644}}, Origin: "test",
	}); err != nil {
		t.Fatal(err)
	}
	// A host of 0.9.15 recorded neither the decision nor the guard of the
	// host's own names: one render puts both in place.
	for _, k := range []string{settingMailHostnameLocal, settingMailLocalGuard} {
		if err := f.db.DeleteSetting(f.ctx, k); err != nil {
			t.Fatal(err)
		}
	}
	sets, actions := len(f.agent.ConfigSets()), len(f.agent.ServiceActions())
	f.s.startupRefresh(f.ctx)
	wantDestination(f, true, "the first start")
	var mainSet *agent.ApplyConfigSetRequest
	renders := 0
	for _, set := range f.agent.ConfigSets()[sets:] {
		if set.Origin == "mail" {
			mainSet = &set
			renders++
		}
	}
	if renders != 1 || !slices.Contains(mainSet.Reload, postfixService) || len(mainSet.Restart) > 0 || mainSet.Force {
		t.Fatalf("%d renders at the first start, the last: %+v", renders, mainSet)
	}
	for _, a := range f.agent.ServiceActions()[actions:] {
		if strings.HasPrefix(a, postfixService+" ") || strings.HasPrefix(a, dovecotService+" ") {
			t.Errorf("a service call besides the reload: %s", a)
		}
	}
	sets = len(f.agent.ConfigSets())
	f.s.followMailHostname(f.ctx)
	if n := len(f.agent.ConfigSets()) - sets; n != 0 {
		t.Fatalf("the next start applied %d config sets", n)
	}

	// A render at the start that failed is done again within the hour.
	if err := f.db.DeleteSetting(f.ctx, settingMailHostnameLocal); err != nil {
		t.Fatal(err)
	}
	f.agent.Fail = map[string]string{"/v1/config/apply": "disk full"}
	f.s.followMailHostname(f.ctx)
	f.agent.Fail = nil
	if got, _ := f.db.GetSetting(f.ctx, settingMailHostnameLocal); got != "" {
		t.Fatalf("a render that failed recorded %q", got)
	}
	f.s.refreshed.Store(true)
	f.s.retryMoves(f.ctx)
	wantDestination(f, true, "the hourly retry")

	// One whose maps went in and whose main.cf postfix refused (postfix
	// check): the decision is recorded only with main.cf in place, so the
	// hourly retry renders again — recorded before, root's mail would go
	// on looping with no render to come.
	if _, err := f.agent.Client().ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{
		Files: []agent.FileSpec{{Path: "/etc/postfix/main.cf", Content: old, Mode: 0o644}}, Origin: "test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.DeleteSetting(f.ctx, settingMailHostnameLocal); err != nil {
		t.Fatal(err)
	}
	sets = len(f.agent.ConfigSets())
	f.agent.CheckFails = map[string]string{"/usr/sbin/postfix": "postfix/postconf: fatal: bad boolean"}
	f.s.followMailHostname(f.ctx)
	f.agent.CheckFails = nil
	maps := false
	for _, set := range f.agent.ConfigSets()[sets:] {
		maps = maps || set.Origin == "mail:data"
	}
	if main, _ := f.agent.File("/etc/postfix/main.cf"); !maps || !strings.Contains(main, destWithoutHost) {
		t.Fatalf("the maps applied %v; main.cf:\n%s", maps, main)
	}
	if got, _ := f.db.GetSetting(f.ctx, settingMailHostnameLocal); got != "" {
		t.Fatalf("a main.cf postfix refused recorded %q", got)
	}
	f.s.retryMoves(f.ctx)
	wantDestination(f, true, "the hourly retry after a refused main.cf")
}

// A host whose main.cf an earlier build wrote with the host name in
// mydestination already, but without the guard of the host's other own
// names — main.cf read the table only for the host name, and port 25
// delivered <login>@localhost and <login>@[<its address>] from anywhere —
// gets it at the API's first start: one render, postfix and dovecot
// reloaded (no restart), a line in the log, and none at the next start.
// One that failed is done again within the hour.
func TestMailLocalGuardAtTheFirstStart(t *testing.T) {
	f := newMailFixture(t)
	logs := &logBuffer{}
	f.s.log = slog.New(slog.NewTextHandler(logs, nil))
	main, _ := f.agent.File("/etc/postfix/main.cf")
	guardLine := "    check_recipient_access regexp:" + postfixMapsDir + "/hostname_recipients\n"
	old := strings.Replace(main, guardLine, "", 1)
	oldTable := "# Generated by MonoPanel\n/^postmaster@mail\\.example\\.com$/ DUNNO\n/@mail\\.example\\.com$/ REJECT\n"
	if old == main {
		t.Fatalf("main.cf without the guard:\n%s", main)
	}
	if _, err := f.agent.Client().ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{
		Files: []agent.FileSpec{{Path: "/etc/postfix/main.cf", Content: old, Mode: 0o644}, {Path: postfixMapsDir + "/hostname_recipients", Content: oldTable, Mode: 0o644}}, Origin: "test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.DeleteSetting(f.ctx, settingMailLocalGuard); err != nil {
		t.Fatal(err)
	}
	sets, actions := len(f.agent.ConfigSets()), len(f.agent.ServiceActions())
	f.s.startupRefresh(f.ctx)
	wantDestination(f, true, "the first start")
	var mainSets []agent.ApplyConfigSetRequest
	for _, set := range f.agent.ConfigSets()[sets:] {
		if set.Origin == "mail" {
			mainSets = append(mainSets, set)
		}
	}
	if len(mainSets) != 1 || !slices.Contains(mainSets[0].Reload, postfixService) || len(mainSets[0].Restart) > 0 || mainSets[0].Force {
		t.Fatalf("the renders at the first start: %+v", mainSets)
	}
	for _, a := range f.agent.ServiceActions()[actions:] {
		if strings.HasPrefix(a, postfixService+" ") || strings.HasPrefix(a, dovecotService+" ") {
			t.Errorf("a service call besides the reload: %s", a)
		}
	}
	if log := logs.String(); !strings.Contains(log, "mail: outside clients no longer reach the local recipients of localhost, localhost.localdomain and the host's address literals") ||
		!strings.Contains(log, "which logins exist); the mail configuration is applied again") || strings.Contains(log, "becomes a local destination") {
		t.Fatalf("the log:\n%s", log)
	}
	sets = len(f.agent.ConfigSets())
	f.s.followMailHostname(f.ctx)
	if n := len(f.agent.ConfigSets()) - sets; n != 0 {
		t.Fatalf("the next start applied %d config sets", n)
	}

	// A render that failed records nothing, and the hourly retry renders.
	if err := f.db.DeleteSetting(f.ctx, settingMailLocalGuard); err != nil {
		t.Fatal(err)
	}
	f.agent.CheckFails = map[string]string{"/usr/sbin/postfix": "postfix/postconf: fatal: bad boolean"}
	f.s.followMailHostname(f.ctx)
	f.agent.CheckFails = nil
	if got, _ := f.db.GetSetting(f.ctx, settingMailLocalGuard); got != "" {
		t.Fatalf("a main.cf postfix refused recorded the guard %q", got)
	}
	f.s.refreshed.Store(true)
	f.s.retryMoves(f.ctx)
	wantDestination(f, true, "the hourly retry")
}

// A host name main.cf lists in mydestination anyway — localhost.localdomain,
// which the install takes from the system's host name on many a fresh VM —
// is not added again, and root's mail to it is delivered here: the doctor
// and the start-up log say so (not "leaves this host", not "is :").
func TestMailHostnameListedAnyway(t *testing.T) {
	f := newMailFixture(t)
	logs := &logBuffer{}
	f.s.log = slog.New(slog.NewTextHandler(logs, nil))
	if _, err := f.s.changeMailConfig(f.ctx, func(c *mailConfig) { c.Hostname = "localhost.localdomain" }); err != nil {
		t.Fatal(err)
	}
	if err := f.db.DeleteSetting(f.ctx, settingMailHostnameLocal); err != nil {
		t.Fatal(err)
	}
	f.s.followMailHostname(f.ctx)
	if got, _ := f.db.GetSetting(f.ctx, settingMailHostnameLocal); got != "no" {
		t.Fatalf("recorded %q", got)
	}
	// localhost.localdomain's local recipients are guarded all the same
	// (localhost's lines), and the table has no lines of the host name.
	wantDestination(f, false, "localhost.localdomain")
	if log := logs.String(); !strings.Contains(log, "mail: localhost.localdomain is in mydestination already (main.cf lists it)") || strings.Contains(log, "is :") {
		t.Fatalf("the log:\n%s", log)
	}
	if got := f.doctorCheck("mail to root"); got != "ok: root@localhost.localdomain is delivered on this host (mydestination): /etc/aliases, then /var/mail/root" {
		t.Fatalf("doctor: %q", got)
	}
}

// regexpTable looks an address up as postfix reads a regexp table: the
// first pattern that matches, without regard to case; "" for none.
func regexpTable(t *testing.T, table string) func(addr string) string {
	t.Helper()
	type rule struct {
		re     *regexp.Regexp
		result string
	}
	var rules []rule
	for _, l := range strings.Split(table, "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		pat, result, ok := strings.Cut(l[1:], "/ ")
		if !ok || l[0] != '/' {
			t.Fatalf("not a regexp table line: %q", l)
		}
		rules = append(rules, rule{regexp.MustCompile("(?i)" + pat), result})
	}
	return func(addr string) string {
		for _, r := range rules {
			if r.re.MatchString(addr) {
				return r.result
			}
		}
		return ""
	}
}

// The table of the host's own names' local recipients: outside clients
// reach the host name's postmaster and nobody else of the name — whatever
// the case, whether the recipient exists or not —, and nothing of another
// name: a mail domain below the host name, one whose name only looks like
// it (the dots are literal) or one that ends in it. Of localhost and
// localhost.localdomain nobody at all, the postmaster neither; of an
// address literal (v4 or v6) the postmaster alone. Whatever the host name,
// local destination or not.
func TestHostnameRecipients(t *testing.T) {
	own := map[string]string{
		"root@localhost":                     "REJECT",
		"alex@LocalHost":                     "REJECT",
		"postmaster@localhost":               "REJECT",
		"alex@localhost.localdomain":         "REJECT",
		"postmaster@localhost.localdomain":   "REJECT",
		"\"a@b\"@localhost":                  "REJECT",
		"alex@[192.0.2.10]":                  "REJECT",
		"root@[127.0.0.1]":                   "REJECT",
		"alex@[IPv6:2001:db8::10]":           "REJECT",
		"alex@[ipv6:::1]":                    "REJECT",
		"postmaster+x@[192.0.2.10]":          "REJECT",
		"xpostmaster@[192.0.2.10]":           "REJECT",
		"postmaster@x@[192.0.2.10]":          "REJECT",
		"postmaster@[192.0.2.10]":            "DUNNO",
		"PostMaster@[IPv6:2001:DB8::10]":     "DUNNO",
		"postmaster@[ipv6:::ffff:192.0.2.1]": "DUNNO",
		"box@localhost.example.com":          "",
		"box@mylocalhost":                    "",
		"box@sub.localhost":                  "",
		"box@localhost.localdomain.evil.net": "",
		"\"x@localhost\"@example.com":        "",
		"\"x@[1.2.3.4]\"@example.com":        "",
		"root@example.com":                   "",
	}
	host := map[string]string{
		"root@mail.example.com":          "REJECT",
		"ROOT@Mail.Example.COM":          "REJECT",
		"alex@mail.example.com":          "REJECT",
		"info@mail.example.com":          "REJECT",
		"xpostmaster@mail.example.com":   "REJECT",
		"postmaster+x@mail.example.com":  "REJECT",
		"\"a@b\"@mail.example.com":       "REJECT",
		"postmaster@mail.example.com":    "DUNNO",
		"PostMaster@MAIL.example.com":    "DUNNO",
		"box@sub.mail.example.com":       "",
		"box@mailxexample.com":           "",
		"box@xmail.example.com":          "",
		"root@mail.example.com.evil.net": "",
	}
	for _, tc := range []struct {
		hostname string
		local    bool
	}{{"Mail.Example.com.", true}, {"mail.example.com", false}, {"", true}, {"localhost.localdomain", false}} {
		table := hostnameRecipients(tc.hostname, tc.local)
		lookup := regexpTable(t, table)
		for addr, want := range own {
			if got := lookup(addr); got != want {
				t.Errorf("%q local=%v, %s: %q, want %q\n%s", tc.hostname, tc.local, addr, got, want, table)
			}
		}
		hostLines := tc.local && tc.hostname != ""
		for addr, want := range host {
			if !hostLines {
				want = ""
			}
			if got := lookup(addr); got != want {
				t.Errorf("%q local=%v, %s: %q, want %q\n%s", tc.hostname, tc.local, addr, got, want, table)
			}
		}
	}
}

// The names main.cf lists in mydestination anyway are not listed twice, and
// a host name with a dot at its end or in capitals is the same name.
func TestMailHostnameUse(t *testing.T) {
	for name, want := range map[string]bool{"mail.example.com": true, "localhost.localdomain": false, "localhost": false, "": false} {
		if got := (mailHostnameUse{}).local(mailConfig{Hostname: name}); got != want {
			t.Errorf("%q: local %v, want %v", name, got, want)
		}
	}
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "shop.example.com", "aliases": []string{"www.shop.example.com"}, "user": "alex", "php_version": "8.4", "ssl": "none"})
	for name, want := range map[string]string{
		"Shop.Example.com.":      "the site shop.example.com",
		"www.shop.example.com":   "an alias of the site shop.example.com",
		"mail.shop.example.com":  "",
		"example.com":            "",
		"x.www.shop.example.com": "",
	} {
		u, err := f.s.mailHostnameUse(f.ctx, mailConfig{Hostname: name})
		if err != nil || u.what() != want {
			t.Errorf("%q: %q %v, want %q", name, u.what(), err, want)
		}
	}
}

// A restart of the socket unit that does not bring the listener back is
// made once, without a cycle of stops and restarts: main.cf names the
// policy already, so the change goes through saying that it does not
// answer yet, and mail waits for it.
func TestMailPolicySocketRevivedOnce(t *testing.T) {
	f := newMailFixture(t)
	f.s.mailPolicyWait = time.Millisecond
	f.agent.MailPolicyGone, f.agent.MailPolicyStaysGone = true, true
	from := len(f.agent.ServiceActions())
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
	job := f.waitJob(ref.JobID)
	restarts := 0
	for _, a := range f.agent.ServiceActions()[from:] {
		if a == mailpolicy.SocketUnitUnix+" restart" {
			restarts++
		}
	}
	if restarts != 1 {
		t.Fatalf("%d restarts of the socket unit (job %s %s)", restarts, job.Status, job.Error)
	}
	if log := f.lastJobLog("mail.apply"); job.Status != "done" || !strings.Contains(log, "warning: the mail policy does not answer yet (no socket at "+mailpolicy.SocketPath) {
		t.Fatalf("the job: %s %s\n%s", job.Status, job.Error, f.lastJobLog("mail.apply"))
	}
}

// apt-get purge postfix removes /var/spool/postfix with the policy's socket,
// and PID 1 keeps the socket unit active on a listener nobody can reach:
// mp mail install — and mp mail apply — found "the mail policy does not
// answer" until an administrator stopped the service and restarted the
// socket. Now the install and the apply do it themselves, in that order
// (systemd refuses a socket whose service runs), and the doctor says what
// happened. On EL nothing on the port is mended the same way.
func TestMailPolicySocketGoneAfterPurge(t *testing.T) {
	for _, el := range []bool{false, true} {
		t.Run(map[bool]string{false: "debian", true: "el"}[el], func(t *testing.T) {
			if el {
				old := fixtureOSRelease
				fixtureOSRelease = "ID=almalinux\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=10.0\n"
				defer func() { fixtureOSRelease = old }()
			}
			socket := mailpolicy.ListenerFor(!el).Socket
			cause := "apt-get purge postfix removes it with /var/spool/postfix"
			if el {
				cause = "though " + socket + " runs"
			}
			want := []string{mailpolicy.Unit + " stop", socket + " restart", mailpolicy.Unit + " start"}
			revived := func(f *siteFixture, from int) {
				t.Helper()
				got := []string{}
				for _, a := range f.agent.ServiceActions()[from:] {
					if strings.HasPrefix(a, mailpolicy.Unit+" ") || strings.HasPrefix(a, socket+" ") {
						got = append(got, a)
					}
				}
				i := 0
				for _, a := range got {
					if i < len(want) && a == want[i] {
						i++
					}
				}
				if i < len(want) {
					t.Fatalf("the policy's units: %v, want %v in that order", got, want)
				}
			}
			// The install over a purged postfix.
			f := newMailFixtureOn(t, nil, func(f *siteFixture) { f.agent.MailPolicyGone = true })
			revived(f, 0)
			if log := f.lastJobLog("mail.install"); !strings.Contains(log, cause+": "+socket+" restarts") {
				t.Fatalf("the install's log:\n%s", log)
			}
			// apt-get purge postfix takes main.cf too: the doctor sends the
			// administrator to mp mail install on Debian, where apply would
			// find no postfix.
			main, _ := f.agent.File("/etc/postfix/main.cf")
			f.agent.MailPolicyGone = true
			if _, err := f.agent.Client().ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{
				Files: []agent.FileSpec{{Path: "/etc/postfix/main.cf", Content: "# Debian's\n", Mode: 0o644}}, Origin: "test",
			}); err != nil {
				t.Fatal(err)
			}
			if got := f.doctorCheck("mail policy"); el != !strings.Contains(got, "apt-get purge postfix removes both; mp mail install sets the mail server up again") {
				t.Fatalf("doctor, main.cf and the socket gone: %q", got)
			}
			if _, err := f.agent.Client().ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{
				Files: []agent.FileSpec{{Path: "/etc/postfix/main.cf", Content: main, Mode: 0o644}}, Origin: "test",
			}); err != nil {
				t.Fatal(err)
			}
			// The doctor, then mp mail apply.
			if got := f.doctorCheck("mail policy"); !strings.HasPrefix(got, "fail: nothing listens at ") || !strings.Contains(got, cause+"; mail waits until it is back: mp mail apply binds it again") {
				t.Fatalf("doctor: %q", got)
			}
			from := len(f.agent.ServiceActions())
			var ref struct {
				JobID int64 `json:"job_id"`
			}
			f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
			if job := f.waitJob(ref.JobID); job.Status != "done" {
				t.Fatalf("mail.apply: %s %s", job.Status, job.Error)
			}
			revived(f, from)
			if got := f.doctorCheck("mail policy"); !strings.HasPrefix(got, "ok: ") {
				t.Fatalf("doctor after mp mail apply: %q", got)
			}
		})
	}
}

// apt-get purge postfix also leaves postfix's master running — its package
// and unit file gone — on port 25, where it takes connections and says
// nothing: the install's probe took it for another service and switched
// mail from outside off. The install stops that master first, and port 25
// stays on. A postfix unit whose file is there, or one that does not run
// (a host that never had postfix), is not stopped.
func TestMailInstallStopsThePostfixAPurgeLeft(t *testing.T) {
	for _, tc := range []struct {
		name, load string
		dormant    bool
		left       bool
	}{
		{"left by the purge", "not-found", false, true},
		{"its unit there", "", false, false},
		{"never installed", "not-found", true, false},
	} {
		f := newMailFixtureOn(t, nil, func(f *siteFixture) {
			f.agent.NotInstalled = map[string]bool{"postfix": true}
			if tc.load != "" {
				f.agent.LoadState = map[string]string{"postfix.service": tc.load}
			}
			if tc.dormant {
				f.agent.Dormant = map[string]bool{"postfix.service": true}
			}
			f.s.SetPortProbe(func(port int, _ bool) (bool, string) {
				if port == 25 && tc.left && !slices.Contains(f.agent.ServiceActions(), "postfix.service stop") {
					return true, "" // the purged postfix's master
				}
				return true, "220 mail.example.com ESMTP"
			})
		})
		log := f.lastJobLog("mail.install")
		stopped := slices.Contains(f.agent.ServiceActions(), "postfix.service stop")
		switch {
		case stopped != tc.left:
			t.Fatalf("%s: postfix stopped=%v; actions %v", tc.name, stopped, f.agent.ServiceActions())
		case tc.left && !strings.Contains(log, "postfix runs, though its package is gone (apt-get purge postfix leaves the master running, on port 25 too): it stops"):
			t.Fatalf("the install's log:\n%s", log)
		case strings.Contains(log, "port 25 is taken") || !f.s.loadMailConfig(f.ctx).Port25:
			t.Fatalf("%s: port 25 switched off:\n%s", tc.name, log)
		}
	}
}

// mapReloads are the reloads of postfix a render made for its maps alone
// among the agent's calls from the from-th on, with whether each came after
// the last postmap before it — the daemons must open the tables postmap
// built, not the ones it was rebuilding.
func mapReloads(t *testing.T, f *siteFixture, from int) (n int, afterPostmap bool) {
	t.Helper()
	afterPostmap, postmapped := true, false
	for _, c := range f.agent.Calls()[from:] {
		switch c.Path {
		case "/v1/tool":
			var req agent.ToolRequest
			if err := json.Unmarshal(c.Body, &req); err != nil {
				t.Fatal(err)
			}
			if req.Name == "postmap" {
				postmapped = true
			}
		case "/v1/config/apply":
			var req agent.ApplyConfigSetRequest
			if err := json.Unmarshal(c.Body, &req); err != nil {
				t.Fatal(err)
			}
			if req.Origin != "mail:maps" {
				continue
			}
			if len(req.Files) > 0 || !req.Force || len(req.Reload)+len(req.Restart) > 0 || !slices.Equal(req.TryReload, []string{postfixService}) {
				t.Fatalf("the reload for the maps: %+v", req)
			}
			n++
			afterPostmap = afterPostmap && postmapped
			postmapped = false
		}
	}
	return n, afterPostmap
}

// A change of the maps reaches postfix's running daemons before the answer:
// postfix is reloaded once postmap built them (postfixTakesMaps). A domain
// added a moment ago took no mail for up to ten seconds ("554 Relay access
// denied" from trivial-rewrite's old table), a new mailbox none from an
// smtpd that opened the table within the second it was rebuilt. A change
// that leaves the maps as they are reloads nothing for them; one that
// rewrites main.cf too reloads postfix there, once. A try-reload: a postfix
// that does not run reads the tables at its start (mapReloads checks it).
func TestMailMapsReachPostfixAtOnce(t *testing.T) {
	f := newMailFixture(t)
	for _, step := range []struct {
		what   string
		do     func()
		reload int
	}{
		{"a domain", func() {
			f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "shop.example.net", "user": "alex"}, http.StatusCreated, nil)
		}, 1},
		{"a mailbox", func() {
			f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "info@shop.example.net"}, http.StatusCreated, nil)
		}, 1},
		{"an alias", func() {
			f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "sales@shop.example.net", "destinations": []string{"info@shop.example.net"}}, http.StatusCreated, nil)
		}, 1},
		{"a render that changes no file", func() {
			if err := f.s.applyMail(f.ctx, nil); err != nil {
				t.Fatal(err)
			}
		}, 0},
		{"POP3 off: dovecot's file alone", func() {
			f.call(http.MethodPut, "/mail/settings", map[string]any{"pop3": false}, http.StatusOK, nil)
		}, 0},
		{"a new host name: main.cf and the table of its local recipients", func() {
			if _, err := f.s.changeMailConfig(f.ctx, func(c *mailConfig) { c.Hostname = "mx.example.com" }); err != nil {
				t.Fatal(err)
			}
			if err := f.s.applyMail(f.ctx, nil); err != nil {
				t.Fatal(err)
			}
		}, 0},
		{"the domain gone", func() {
			f.call(http.MethodDelete, "/mail/domains/shop.example.net", nil, http.StatusNoContent, nil)
		}, 1},
	} {
		from := len(f.agent.Calls())
		step.do()
		if n, after := mapReloads(t, f, from); n != step.reload || !after {
			t.Fatalf("%s: %d reloads for the maps (want %d), after postmap %v", step.what, n, step.reload, after)
		}
	}
	if table, _ := f.agent.File(postfixMapsDir + "/hostname_recipients"); !strings.Contains(table, "/@mx\\.example\\.com$/ REJECT\n") {
		t.Fatalf("the table of the new host name:\n%s", table)
	}

	// LMDB's tables (EL 10) are read anew by every lookup: a mailbox there
	// reloads nothing. A regexp table, read at a daemon's start, does.
	if _, err := f.s.changeMailConfig(f.ctx, func(c *mailConfig) { c.MapType = "lmdb" }); err != nil {
		t.Fatal(err)
	}
	if err := f.s.applyMail(f.ctx, nil); err != nil {
		t.Fatal(err)
	}
	from := len(f.agent.Calls())
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "shop.example.org", "user": "alex"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "info@shop.example.org"}, http.StatusCreated, nil)
	if n, _ := mapReloads(t, f, from); n != 0 {
		t.Fatalf("%d reloads for LMDB's maps", n)
	}
	if _, err := f.agent.Client().ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{
		Files: []agent.FileSpec{{Path: postfixMapsDir + "/hostname_recipients", Content: "# an older table\n", Mode: 0o644}}, Origin: "test",
	}); err != nil {
		t.Fatal(err)
	}
	from = len(f.agent.Calls())
	if err := f.s.applyMail(f.ctx, nil); err != nil {
		t.Fatal(err)
	}
	if n, after := mapReloads(t, f, from); n != 1 || !after {
		t.Fatalf("a regexp table on LMDB: %d reloads for the maps, after postmap %v", n, after)
	}
}

// Of the files of the maps a render writes, postfix's daemons go on with
// the old content of a Berkeley DB table and of a regexp table until they
// end, and read an LMDB table anew at every lookup; nothing outside the
// maps' directory is theirs.
func TestPostfixKeepsOld(t *testing.T) {
	maps := []string{"domains", "mailboxes", "aliases", "senders", "lenient"}
	for _, tc := range []struct {
		mapType, p string
		want       bool
	}{
		{"", postfixMapsDir + "/domains", true},
		{"hash", postfixMapsDir + "/mailboxes", true},
		{"btree", postfixMapsDir + "/aliases", true},
		{"lmdb", postfixMapsDir + "/domains", false},
		{"lmdb", postfixMapsDir + "/lenient", false},
		{"lmdb", postfixMapsDir + "/hostname_recipients", true},
		{"lmdb", mailpolicy.HeaderChecksFile, true},
		{"hash", postfixMapsDir + "/submission_header_checks", true},
		{"hash", dovecotUsers, false},
		{"hash", dkimDir + "/KeyTable", false},
		{"hash", postfixMapsDir + "/sub/domains", false},
	} {
		if got := postfixKeepsOld(mailConfig{MapType: tc.mapType}, maps, tc.p); got != tc.want {
			t.Errorf("%s %s: %v, want %v", tc.mapType, tc.p, got, tc.want)
		}
	}
}
