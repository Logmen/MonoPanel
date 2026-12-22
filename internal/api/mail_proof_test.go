package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// proofDNS is the public DNS of these tests: the TXT records by name.
// asked counts the lookups; during, when set, runs in the middle of one.
type proofDNS struct {
	txt    map[string][]string
	err    error
	asked  int
	during func()
}

func newProofDNS(f *siteFixture) *proofDNS {
	d := &proofDNS{txt: map[string][]string{}}
	f.s.SetRecordLookup(func(_ context.Context, name string, qtype uint16) ([]string, error) {
		if qtype != dns.TypeTXT {
			return nil, nil
		}
		d.asked++
		if d.during != nil {
			d.during()
		}
		if d.err != nil {
			return nil, d.err
		}
		return d.txt[name], nil
	})
	return d
}

// publish puts up the record that shows the domain to be the account's.
func (d *proofDNS) publish(f *siteFixture, login, domain string) {
	f.t.Helper()
	u, err := f.db.GetUserByLogin(f.ctx, login)
	if err != nil {
		f.t.Fatal(err)
	}
	name, value := f.s.mailProof(u, domain)
	d.txt[name] = []string{value}
}

// proofAsked sends the request, expects the refusal that asks for the record
// and returns what it asks for.
func (f *siteFixture) proofAsked(method, path string, body any) (name, value, status string) {
	f.t.Helper()
	code, raw := f.do(method, path, body)
	if code != http.StatusUnprocessableEntity {
		f.t.Fatalf("%s %s %v: %d %s", method, path, body, code, raw)
	}
	var e struct {
		Detail string `json:"detail"`
		Errors []struct {
			Location string `json:"location"`
			Value    any    `json:"value"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		f.t.Fatal(err)
	}
	got := map[string]string{}
	for _, x := range e.Errors {
		got[x.Location], _ = x.Value.(string)
	}
	name, value, status = got[apitypes.MailProofName], got[apitypes.MailProofValue], got[apitypes.MailProofStatus]
	if name == "" || value == "" || !strings.Contains(e.Detail, name) || !strings.Contains(e.Detail, value) || !strings.Contains(e.Detail, "administrator") {
		f.t.Fatalf("%s %s %v names no record: %s", method, path, body, raw)
	}
	return name, value, status
}

func (f *siteFixture) noMailDomain(name string) {
	f.t.Helper()
	if _, err := f.db.GetMailDomain(f.ctx, name); !errors.Is(err, store.ErrNotFound) {
		f.t.Errorf("%s was stored: %v", name, err)
	}
	if domains, _ := f.agent.File("/etc/postfix/monopanel/domains"); strings.Contains(domains, name) {
		f.t.Errorf("postfix knows %s:\n%s", name, domains)
	}
}

// An ordinary account adds a mail domain only once a TXT record shows it to
// be its own: this server delivers its sites' mail to its domains itself, and
// signs and refuses senders by them. An administrator needs no record.
func TestMailDomainNeedsProof(t *testing.T) {
	f := newMailFixture(t)
	d := newProofDNS(f)
	f.s.mailProofLimit = newLoginLimiter(100, time.Minute) // more tries than an account has in a minute
	f.userWithPassword("carol", "carol-password", 2001)
	f.userWithPassword("dave", "dave-password", 2002)
	// A name of its own proves nothing: nobody asked for proof of that.
	carol, _ := f.db.GetUserByLogin(f.ctx, "carol")
	if err := f.db.CreateSite(f.ctx, &store.Site{UserID: carol.ID, Domain: "shop.example.net", Aliases: []string{}, Mode: store.ModeFPM, PHPVersion: "8.4", Docroot: "public_html", PHPIni: map[string]string{}}); err != nil {
		t.Fatal(err)
	}

	f.loginAs("carol", "carol-password")
	add := map[string]any{"name": "Shop.Example.net."}
	name, value, status := f.proofAsked(http.MethodPost, "/mail/domains", add)
	if name != "_monopanel.shop.example.net" || !strings.HasPrefix(value, "monopanel-verify=") || status != "missing" {
		t.Errorf("asked for %s = %s (%s)", name, value, status)
	}
	f.noMailDomain("shop.example.net")
	// Send-only the same: other accounts could not send as the name. And the
	// same record at every try.
	if n, v, _ := f.proofAsked(http.MethodPost, "/mail/domains", map[string]any{"name": "shop.example.net", "send_only": true}); n != name || v != value {
		t.Errorf("another try asks for %s = %s, the first for %s = %s", n, v, name, value)
	}
	f.noMailDomain("shop.example.net")

	// Another account's record is no use, and is said to be another value.
	d.publish(f, "dave", "shop.example.net")
	if d.txt[name][0] == value {
		t.Fatal("two accounts share a token")
	}
	if _, _, status := f.proofAsked(http.MethodPost, "/mail/domains", add); status != "mismatch" {
		t.Errorf("another account's record: %s", status)
	}
	// DNS that does not answer proves nothing either.
	d.err = errors.New("i/o timeout")
	if _, _, status := f.proofAsked(http.MethodPost, "/mail/domains", add); status != "unknown" {
		t.Errorf("no answer: %s", status)
	}
	f.noMailDomain("shop.example.net")

	// The record there, beside another one, with the quotes it was typed with.
	d.err = nil
	d.txt[name] = append(d.txt[name], `"`+value+`"`)
	f.call(http.MethodPost, "/mail/domains", add, http.StatusCreated, nil)
	if domains, _ := f.agent.File("/etc/postfix/monopanel/domains"); !strings.Contains(domains, "shop.example.net OK") {
		t.Errorf("postfix does not know the domain:\n%s", domains)
	}
	// A name below it needs no record.
	asked := d.asked
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "lists.shop.example.net"}, http.StatusCreated, nil)
	// Already there: said without asking for a record.
	f.call(http.MethodPost, "/mail/domains", add, http.StatusConflict, nil)
	if d.asked != asked {
		t.Errorf("%d lookups for names that need none", d.asked-asked)
	}

	// An administrator adds any domain, for an account too.
	f.login()
	asked = d.asked
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.org", "user": "carol"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.edu", "user": "carol", "send_only": true}, http.StatusCreated, nil)
	f.call(http.MethodPatch, "/mail/domains/example.edu", map[string]any{"send_only": false}, http.StatusOK, nil)
	if d.asked != asked {
		t.Errorf("%d lookups for an administrator", d.asked-asked)
	}
	// The account has it from now on, names below it included.
	f.loginAs("carol", "carol-password")
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "news.example.org"}, http.StatusCreated, nil)
	if d.asked != asked {
		t.Errorf("a name below a domain the administrator gave was looked up")
	}
	// The name above it is not the account's by that.
	f.proofAsked(http.MethodPost, "/mail/domains", map[string]any{"name": "example.net"})
	if _, err := f.db.GetMailDomain(f.ctx, "example.net"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("example.net was stored: %v", err)
	}
}

// A domain that receives mail is more than a send-only one: turning send-only
// off asks an ordinary account for the record, and so does a receiving name
// below a send-only domain. A domain an earlier version stored keeps working
// and changing in every other way.
func TestMailDomainReceivesAfterProof(t *testing.T) {
	f := newMailFixture(t)
	d := newProofDNS(f)
	u := f.userWithPassword("carol", "carol-password", 2001)
	// As 0.9.16 stored them: no proof was asked for.
	for _, row := range []*store.MailDomain{
		{UserID: u.ID, Name: "old.example.net", Active: true},
		{UserID: u.ID, Name: "example.org", Active: true, SendOnly: true},
	} {
		if err := f.db.CreateMailDomain(f.ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	f.loginAs("carol", "carol-password")
	f.call(http.MethodPatch, "/mail/domains/old.example.net", map[string]any{"lenient": true}, http.StatusOK, nil)
	f.call(http.MethodPatch, "/mail/domains/old.example.net", map[string]any{"active": false}, http.StatusOK, nil)
	f.call(http.MethodPatch, "/mail/domains/old.example.net", map[string]any{"active": true, "send_only": false}, http.StatusOK, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "ivan@old.example.net"}, http.StatusCreated, nil)
	f.call(http.MethodPatch, "/mail/domains/example.org", map[string]any{"active": true, "send_only": true}, http.StatusOK, nil)
	f.call(http.MethodPost, "/mail/domains/example.org/dkim", nil, http.StatusOK, nil)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "out.example.org", "send_only": true}, http.StatusCreated, nil)
	if d.asked != 0 {
		t.Errorf("%d lookups for what needs no proof", d.asked)
	}

	name, _, _ := f.proofAsked(http.MethodPatch, "/mail/domains/example.org", map[string]any{"send_only": false})
	if name != "_monopanel.example.org" {
		t.Errorf("asked for %s", name)
	}
	f.proofAsked(http.MethodPost, "/mail/domains", map[string]any{"name": "in.example.org"})
	if md, err := f.db.GetMailDomain(f.ctx, "example.org"); err != nil || !md.SendOnly {
		t.Fatalf("the refused change was stored: %+v %v", md, err)
	}

	// A key rotated while DNS was asked is not undone by the row read before.
	d.publish(f, "carol", "example.org")
	d.during = func() {
		md, err := f.db.GetMailDomain(f.ctx, "example.org")
		if err != nil {
			t.Error(err)
			return
		}
		md.DKIMSelector = "mpnew"
		if err := f.db.UpdateMailDomain(f.ctx, md); err != nil {
			t.Error(err)
		}
	}
	f.call(http.MethodPatch, "/mail/domains/example.org", map[string]any{"send_only": false}, http.StatusOK, nil)
	d.during = nil
	if md, err := f.db.GetMailDomain(f.ctx, "example.org"); err != nil || md.SendOnly || md.DKIMSelector != "mpnew" {
		t.Errorf("after the change: %+v %v", md, err)
	}
	// Received here now: a name below it needs no record of its own.
	asked := d.asked
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "in.example.org"}, http.StatusCreated, nil)
	if d.asked != asked {
		t.Error("a name below a domain that receives was looked up")
	}
}

// Every lookup is a packet to the public resolvers: an account gets a handful
// a minute. What is refused without one does not count, and one account's
// tries are not another's.
func TestMailDomainProofLookupsAreLimited(t *testing.T) {
	f := newMailFixture(t)
	d := newProofDNS(f)
	f.userWithPassword("carol", "carol-password", 2001)
	f.userWithPassword("dave", "dave-password", 2002)
	f.loginAs("carol", "carol-password")
	for range mailProofTries {
		if code, raw := f.do(http.MethodPost, "/mail/domains", map[string]any{"name": "co.uk"}); code != http.StatusUnprocessableEntity {
			t.Fatalf("a public suffix: %d %s", code, raw)
		}
	}
	for range mailProofTries {
		f.proofAsked(http.MethodPost, "/mail/domains", map[string]any{"name": "example.net"})
	}
	if code, raw := f.do(http.MethodPost, "/mail/domains", map[string]any{"name": "example.net"}); code != http.StatusTooManyRequests {
		t.Errorf("one more try: %d %s", code, raw)
	}
	if d.asked != mailProofTries {
		t.Errorf("%d lookups, want %d", d.asked, mailProofTries)
	}
	f.loginAs("dave", "dave-password")
	f.proofAsked(http.MethodPost, "/mail/domains", map[string]any{"name": "example.net"})
}

// While mail listens on localhost only no domain can receive here: said at
// once, not after the account has published a record in vain.
func TestMailDomainProofComesAfterTheListenRefusal(t *testing.T) {
	f := newMailFixture(t)
	d := newProofDNS(f)
	u := f.userWithPassword("carol", "carol-password", 2001)
	if err := f.db.CreateMailDomain(f.ctx, &store.MailDomain{UserID: u.ID, Name: "example.org", Active: true, SendOnly: true}); err != nil {
		t.Fatal(err)
	}
	if status, raw := f.putListen("local"); status != http.StatusOK {
		t.Fatalf("localhost only: %d %s", status, raw)
	}
	f.loginAs("carol", "carol-password")
	for _, c := range []struct {
		method, path string
		body         map[string]any
	}{
		{http.MethodPost, "/mail/domains", map[string]any{"name": "example.net"}},
		{http.MethodPatch, "/mail/domains/example.org", map[string]any{"send_only": false}},
	} {
		if code, raw := f.do(c.method, c.path, c.body); code != http.StatusUnprocessableEntity || !strings.Contains(string(raw), mailLocalRefusal) {
			t.Errorf("%s %s: %d %s", c.method, c.path, code, raw)
		}
	}
	if d.asked != 0 {
		t.Errorf("%d lookups", d.asked)
	}
}

// Without the panel's key there is no token to ask for: refused, and an
// administrator is not held up.
func TestMailDomainProofWithoutTheKey(t *testing.T) {
	f := newMailFixture(t)
	newProofDNS(f)
	f.userWithPassword("carol", "carol-password", 2001)
	f.s.secrets = nil
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.org", "user": "carol", "dkim": false}, http.StatusCreated, nil)
	f.loginAs("carol", "carol-password")
	if code, raw := f.do(http.MethodPost, "/mail/domains", map[string]any{"name": "example.net", "dkim": false}); code != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "encryption key is unavailable") {
		t.Errorf("no key: %d %s", code, raw)
	}
}

// The newest account's id is given again once it is deleted: the record it
// left in DNS must not speak for the next one.
func TestMailProofOutlivesNoAccount(t *testing.T) {
	f := newSiteFixture(t)
	was := &store.User{ID: 7, CreatedAt: store.Time(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))}
	next := &store.User{ID: 7, CreatedAt: store.Time(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC))}
	_, a := f.s.mailProof(was, "example.net")
	_, b := f.s.mailProof(next, "example.net")
	_, again := f.s.mailProof(was, "example.net")
	_, other := f.s.mailProof(was, "example.org")
	if a == b || a != again || a == other {
		t.Errorf("tokens: %s, the next account's %s, again %s, another domain's %s", a, b, again, other)
	}
}

// A public suffix is no account's own: held as a mail domain, a site or an
// alias, it would keep every other account from the names below it. An
// administrator may use one, and names that somebody owns are no suffixes.
func TestPublicSuffixesAreForAdministrators(t *testing.T) {
	for name, want := range map[string]bool{
		"co.uk": true, "com.kz": true, "foo.ck": true, "xn--55qx5d.cn": true,
		"example.co.uk": false, "example.kz": false, "www.ck": false,
		// The list's private part, and a name with no rule at all.
		"github.io": false, "blogspot.com": false, "corp.test": false,
	} {
		if got := publicSuffix(name); got != want {
			t.Errorf("publicSuffix(%s) = %v", name, got)
		}
	}

	f := newMailFixture(t)
	d := newProofDNS(f)
	u := f.userWithPassword("carol", "carol-password", 2001)
	site := func(domain string, aliases ...string) map[string]any {
		return map[string]any{"domain": domain, "aliases": aliases, "php_version": "8.4", "ssl": "none"}
	}
	f.loginAs("carol", "carol-password")
	for _, c := range []struct {
		path string
		body map[string]any
	}{
		{"/mail/domains", map[string]any{"name": "com.kz"}},
		{"/mail/domains", map[string]any{"name": "com.kz", "send_only": true}},
		{"/sites", site("com.kz")},
		{"/sites", site("example.net", "CO.UK.")},
	} {
		if code, raw := f.do(http.MethodPost, c.path, c.body); code != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "is a public suffix") {
			t.Errorf("%s %v: %d %s", c.path, c.body, code, raw)
		}
	}
	if d.asked != 0 {
		t.Errorf("%d lookups for public suffixes", d.asked)
	}
	created := func(body map[string]any) {
		t.Helper()
		var out struct {
			JobID int64 `json:"job_id"`
		}
		f.call(http.MethodPost, "/sites", body, http.StatusAccepted, &out)
		f.waitJob(out.JobID)
	}
	created(site("example.com.kz", "blogspot.com"))
	if code, raw := f.do(http.MethodPatch, "/sites/example.com.kz", map[string]any{"aliases": []string{"blogspot.com", "co.uk"}}); code != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "co.uk is a public suffix") {
		t.Errorf("an alias added later: %d %s", code, raw)
	}

	// An administrator may, for an account as well.
	f.login()
	admin := site("org.uk", "me.uk")
	admin["user"] = "carol"
	created(admin)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "com.kz", "user": "carol"}, http.StatusCreated, nil)
	// A move of an account keeps its names, whoever chose them.
	if _, err := f.s.validateNames(f.ctx, "net.kz", []string{"org.kz"}, 0, u.ID); err != nil {
		t.Errorf("a site that arrives in a move: %v", err)
	}

	// The site named so stays its account's to change, the alias it has
	// included; a new one is refused.
	f.loginAs("carol", "carol-password")
	f.call(http.MethodPatch, "/sites/org.uk", map[string]any{"aliases": []string{"me.uk", "www.example.net"}}, http.StatusAccepted, nil)
	f.call(http.MethodPatch, "/sites/org.uk", map[string]any{"client_max_body": "32m"}, http.StatusAccepted, nil)
	if code, raw := f.do(http.MethodPatch, "/sites/org.uk", map[string]any{"aliases": []string{"me.uk", "co.uk"}}); code != http.StatusUnprocessableEntity {
		t.Errorf("another suffix: %d %s", code, raw)
	}
	// The suffix it has as a mail domain opens no name below it.
	f.proofAsked(http.MethodPost, "/mail/domains", map[string]any{"name": "victim.com.kz"})
}
