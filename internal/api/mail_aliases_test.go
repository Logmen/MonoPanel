package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/store"
)

// mapLines reads a postfix map the fake agent holds: its value by key, and
// the keys that came twice (postmap keeps one of them and warns).
func mapLines(f *siteFixture, name string) (map[string]string, []string) {
	f.t.Helper()
	body, ok := f.agent.File(postfixMapsDir + "/" + name)
	if !ok {
		f.t.Fatalf("map %s not written", name)
	}
	out, twice := map[string]string{}, []string{}
	for _, l := range strings.Split(body, "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, _ := strings.Cut(l, " ")
		if _, seen := out[k]; seen {
			twice = append(twice, k)
		}
		out[k] = v
	}
	return out, twice
}

// mailApply runs mp mail apply and wants it done.
func mailApply(f *siteFixture) {
	f.t.Helper()
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
		f.t.Fatalf("mail apply: %s %s", job.Status, job.Error)
	}
}

// A catch-all takes only the mail of the addresses that are neither a
// mailbox nor an alias (5.0 of the 0.9.13 test): postfix resolves the aliases
// map before the mailboxes, and "@example.com" there matches every address
// without a line of its own — every mailbox of the domain, and the mailbox an
// alias leads to. Each mailbox of a domain with a catch-all maps to itself.
func TestMailCatchAllLeavesTheMailboxesTheirMail(t *testing.T) {
	f := newMailFixture(t)
	for _, d := range []string{"example.com", "other.example.com"} {
		f.call(http.MethodPost, "/mail/domains", map[string]any{"name": d, "user": "alex"}, http.StatusCreated, nil)
	}
	for _, b := range []string{"box@example.com", "box2@example.com", "off@example.com", "ivan@other.example.com"} {
		f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": b}, http.StatusCreated, nil)
	}
	f.call(http.MethodPatch, "/mail/mailboxes/off@example.com", map[string]any{"active": false}, http.StatusOK, nil)
	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "info@example.com", "destinations": []string{"box2@example.com"}}, http.StatusCreated, nil)

	// No catch-all yet: no line a mailbox would need.
	aliases, _ := mapLines(f, "aliases")
	if _, ok := aliases["box@example.com"]; ok {
		t.Fatalf("a mailbox maps to itself without a catch-all: %v", aliases)
	}

	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "@example.com", "destinations": []string{"box@example.com"}}, http.StatusCreated, nil)
	aliases, twice := mapLines(f, "aliases")
	for key, want := range map[string]string{
		"@example.com":     "box@example.com",
		"box@example.com":  "box@example.com",
		"box2@example.com": "box2@example.com",
		"info@example.com": "box2@example.com",
	} {
		if aliases[key] != want {
			t.Errorf("aliases map: %s → %q, want %q\n%v", key, aliases[key], want, aliases)
		}
	}
	if len(twice) > 0 {
		t.Errorf("keys twice in the aliases map: %v", twice)
	}
	// A disabled mailbox is an address the mail server does not have: the
	// catch-all takes its mail (as it did before 0.9.14). A domain without
	// a catch-all gets no line for its mailboxes.
	for _, key := range []string{"off@example.com", "ivan@other.example.com"} {
		if v, ok := aliases[key]; ok {
			t.Errorf("aliases map has %s → %s", key, v)
		}
	}

	// The catch-all gone, the lines go with it.
	f.call(http.MethodDelete, "/mail/aliases/@example.com", nil, http.StatusNoContent, nil)
	if aliases, _ = mapLines(f, "aliases"); aliases["box@example.com"] != "" || aliases["info@example.com"] != "box2@example.com" {
		t.Errorf("aliases map after the catch-all went: %v", aliases)
	}
}

// A mailbox on an alias's address is refused, as the reverse already was
// (5.1): the alias would take all of its mail. A pair an older version let in
// — or a migration — keeps working without losing a message: the mailbox
// keeps its mail, the alias's recipients get a copy, and the senders map has
// one line for the address.
func TestMailMailboxOverAnAlias(t *testing.T) {
	f := newMailFixture(t)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "box2@example.com"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "fwd@example.com", "destinations": []string{"box2@example.com"}}, http.StatusCreated, nil)
	code, detail := fwCall(f, http.MethodPost, "/mail/mailboxes", map[string]any{"address": "FWD@example.com"})
	if code != http.StatusConflict || !strings.Contains(detail, "an alias with this address already exists") {
		t.Fatalf("a mailbox over an alias: %d %s", code, detail)
	}
	if _, err := f.db.GetMailbox(f.ctx, "fwd@example.com"); err == nil {
		t.Fatal("the mailbox was created anyway")
	}
	// The reverse, as before.
	if code, _ := fwCall(f, http.MethodPost, "/mail/aliases", map[string]any{"address": "box2@example.com", "destinations": []string{"fwd@example.com"}}); code != http.StatusConflict {
		t.Fatalf("an alias over a mailbox: %d", code)
	}

	// What 0.9.13 let in.
	domain, err := f.db.GetMailDomain(f.ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateMailbox(f.ctx, &store.Mailbox{DomainID: domain.ID, LocalPart: "fwd", Address: "fwd@example.com", PasswordHash: "{BLF-CRYPT}$2a$11$abc", Active: true}); err != nil {
		t.Fatal(err)
	}
	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "@example.com", "destinations": []string{"box2@example.com"}}, http.StatusCreated, nil)
	aliases, twice := mapLines(f, "aliases")
	senders, sendersTwice := mapLines(f, "senders")
	if aliases["fwd@example.com"] != "fwd@example.com, box2@example.com" {
		t.Errorf("the alias over a mailbox: %q, want the mailbox and the alias's recipient\n%v", aliases["fwd@example.com"], aliases)
	}
	if senders["fwd@example.com"] != "fwd@example.com,box2@example.com" {
		t.Errorf("senders of the shared address: %q", senders["fwd@example.com"])
	}
	if len(twice)+len(sendersTwice) > 0 {
		t.Errorf("keys twice: aliases %v, senders %v", twice, sendersTwice)
	}
	if boxes, _ := mapLines(f, "mailboxes"); boxes["fwd@example.com"] != "example.com/fwd/" {
		t.Errorf("the mailbox left the mailboxes map: %v", boxes)
	}
}

// Recipients are full addresses, each once (5.8): a repeat — also one in
// another case or with blanks — is folded, and a bare "@domain", which
// postfix would read as "the same name at that domain", is refused. Rows an
// older version stored keep working: a repeat is listed and mapped once, and
// an "@domain" recipient stays in the map as it was.
func TestMailAliasRecipients(t *testing.T) {
	f := newMailFixture(t)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "box@example.com"}, http.StatusCreated, nil)
	var a store.MailAlias
	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "a2@example.com", "destinations": []string{"box@example.com", "BOX@example.com", " box@example.com. ", "ext@example.org"}}, http.StatusCreated, &a)
	if a.Destination != "box@example.com,ext@example.org" {
		t.Fatalf("recipients stored as %q", a.Destination)
	}
	code, detail := fwCall(f, http.MethodPost, "/mail/aliases", map[string]any{"address": "a1@example.com", "destinations": []string{"@other.example.org"}})
	if code != http.StatusUnprocessableEntity || !strings.Contains(detail, "a recipient must be a full address") {
		t.Fatalf("an @domain recipient: %d %s", code, detail)
	}
	for _, bad := range []string{"not-an-address", "user@localhost"} {
		if code, _ := fwCall(f, http.MethodPost, "/mail/aliases", map[string]any{"address": "a1@example.com", "destinations": []string{bad}}); code != http.StatusUnprocessableEntity {
			t.Errorf("recipient %q: %d", bad, code)
		}
	}

	domain, err := f.db.GetMailDomain(f.ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	for source, dest := range map[string]string{"old": "box@example.com,box@example.com, BOX@example.com", "dom": "@other.example.org"} {
		if err := f.db.CreateMailAlias(f.ctx, &store.MailAlias{DomainID: domain.ID, Source: source, Destination: dest, Active: true}); err != nil {
			t.Fatal(err)
		}
	}
	mailApply(f)
	aliases, _ := mapLines(f, "aliases")
	senders, _ := mapLines(f, "senders")
	if aliases["old@example.com"] != "box@example.com" || senders["old@example.com"] != "box@example.com" {
		t.Errorf("an old row with a repeat: aliases %q, senders %q", aliases["old@example.com"], senders["old@example.com"])
	}
	if aliases["dom@example.com"] != "@other.example.org" {
		t.Errorf("an old row with an @domain recipient: %q", aliases["dom@example.com"])
	}
	var list []*store.MailAlias
	f.call(http.MethodGet, "/mail/aliases?domain=example.com", nil, http.StatusOK, &list)
	for _, a := range list {
		if a.Source == "old" && !slices.Equal(a.Destinations(), []string{"box@example.com"}) {
			t.Errorf("an old row with a repeat lists %v", a.Destinations())
		}
	}
}

func TestAliasRecipients(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want []string
		bad  string
	}{
		{[]string{"a@example.com", " A@Example.COM ", "", "b@example.com."}, []string{"a@example.com", "b@example.com"}, ""},
		{[]string{"a@example.com", "@example.org"}, nil, "@example.org"},
		{[]string{"a b@example.com"}, nil, "a b@example.com"},
		{[]string{" "}, []string{}, ""},
	} {
		got, bad, err := aliasRecipients(c.in)
		if bad != c.bad || (err != nil) != (c.bad != "") || !slices.Equal(got, c.want) {
			t.Errorf("aliasRecipients(%q) = %q, %q, %v", c.in, got, bad, err)
		}
	}
	// What a migration takes from a source of 0.9.13: a bare domain too, as
	// it is, once, and listed.
	got, bare, bad, err := recipientsOf([]string{"@Example.org.", "a@example.com", "@example.org", "@two.example.org"}, true)
	if err != nil || bad != "" || !slices.Equal(got, []string{"@example.org", "a@example.com", "@two.example.org"}) || !slices.Equal(bare, []string{"@example.org", "@two.example.org"}) {
		t.Errorf("recipientsOf with bare domains: %q %q %q %v", got, bare, bad, err)
	}
	if _, _, bad, err := recipientsOf([]string{"@example.org", "root"}, true); err == nil || bad != "root" {
		t.Errorf("recipientsOf took %q (%v)", bad, err)
	}
}

// Every command takes a domain the way mp mail domain add does (5.4): in any
// case and with the trailing dot of DNS. Before, add stored "Example.NET."
// as example.net and the other commands answered "not served by the panel"
// to that spelling.
func TestMailDomainNameInAnySpelling(t *testing.T) {
	f := newMailFixture(t)
	f.s.SetRecordLookup(func(context.Context, string, uint16) ([]string, error) { return nil, nil })
	var d store.MailDomain
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": " TMLD.Example.NET. ", "user": "alex"}, http.StatusCreated, &d)
	if d.Name != "tmld.example.net" {
		t.Fatalf("stored as %q", d.Name)
	}
	const dotted = "TMLD.example.net."
	f.call(http.MethodPatch, "/mail/domains/"+dotted, map[string]any{"lenient": true}, http.StatusOK, &d)
	if !d.Lenient || d.Name != "tmld.example.net" {
		t.Fatalf("set with a trailing dot: %+v", d)
	}
	f.call(http.MethodGet, "/mail/domains/"+dotted+"/dns", nil, http.StatusOK, nil)
	f.call(http.MethodPost, "/mail/domains/"+dotted+"/dkim", nil, http.StatusOK, nil)
	var box struct {
		Mailbox *store.Mailbox `json:"mailbox"`
	}
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "X@" + dotted}, http.StatusCreated, &box)
	if box.Mailbox.Address != "x@tmld.example.net" {
		t.Fatalf("mailbox stored as %q", box.Mailbox.Address)
	}
	var boxes []*store.Mailbox
	f.call(http.MethodGet, "/mail/mailboxes?domain="+dotted, nil, http.StatusOK, &boxes)
	if len(boxes) != 1 {
		t.Fatalf("mailboxes by a dotted domain: %v", boxes)
	}
	var a store.MailAlias
	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "info@" + dotted, "destinations": []string{"x@" + dotted}}, http.StatusCreated, &a)
	if a.Address != "info@tmld.example.net" || a.Destination != "x@tmld.example.net" {
		t.Fatalf("alias stored as %s → %s", a.Address, a.Destination)
	}
	f.call(http.MethodGet, "/mail/aliases?domain="+dotted, nil, http.StatusOK, nil)
	f.call(http.MethodDelete, "/mail/aliases/info@"+dotted, nil, http.StatusNoContent, nil)
	f.call(http.MethodPatch, "/mail/mailboxes/x@"+dotted, map[string]any{"quota_mb": 10}, http.StatusOK, nil)
	f.call(http.MethodDelete, "/mail/mailboxes/X@"+dotted, nil, http.StatusNoContent, nil)
	f.call(http.MethodDelete, "/mail/domains/TMLD.EXAMPLE.NET.", nil, http.StatusNoContent, nil)
	if _, err := f.db.GetMailDomain(f.ctx, "tmld.example.net"); err == nil {
		t.Fatal("the domain is still there")
	}
}

// size_bytes is what a mailbox takes on disk (5.3): measured when the
// mailboxes are listed, saved, and kept as measured last when a measurement
// does not come; a Maildir that does not exist yet is empty. A size measured
// within a minute stands — the web page lists the mailboxes after each of its
// actions — and a Maildir slower than the listing is measured all the same,
// for the next one.
func TestMailboxSizeIsMeasured(t *testing.T) {
	f := newMailFixture(t)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "box@example.com"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "box2@example.com"}, http.StatusCreated, nil)
	before, err := f.db.GetMailbox(f.ctx, "box@example.com")
	if err != nil {
		t.Fatal(err)
	}
	box, box2 := mailBase+"/example.com/box", mailBase+"/example.com/box2"
	var mu sync.Mutex
	sizes := map[string]string{box: "18659", box2: "25715"}
	setSize := func(dir, n string) { mu.Lock(); sizes[dir] = n; mu.Unlock() }
	f.agent.ToolHook = func(req agentReq) *agentRes {
		if req.Name != "du" || len(req.Args) != 2 || req.Args[0] != "-sb" {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		// What du says when dovecot moved a message from new/ to cur/
		// under it: a complaint, the total, exit status 1.
		return &agentRes{ExitCode: 1, Output: fmt.Sprintf("du: cannot access 'new/1.eml': No such file or directory\n%s\t/proc/self/fd/3\n", sizes[req.Args[1]])}
	}
	dus := func() int {
		n := 0
		for _, c := range f.agent.Calls() {
			if c.Path == "/v1/tool" && strings.Contains(string(c.Body), `"du"`) {
				n++
			}
		}
		return n
	}
	list := func() map[string]int64 {
		t.Helper()
		var boxes []*store.Mailbox
		f.call(http.MethodGet, "/mail/mailboxes?domain=example.com", nil, http.StatusOK, &boxes)
		out := map[string]int64{}
		for _, b := range boxes {
			out[b.Address] = b.SizeBytes
		}
		return out
	}
	idle := func() {
		t.Helper()
		for range 200 {
			f.s.mailSizes.mu.Lock()
			n := len(f.s.mailSizes.running)
			f.s.mailSizes.mu.Unlock()
			if n == 0 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the measurings do not end")
	}
	if got := list(); got["box@example.com"] != 18659 || got["box2@example.com"] != 25715 {
		t.Fatalf("sizes listed: %v", got)
	}
	saved, err := f.db.GetMailbox(f.ctx, "box@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if saved.SizeBytes != 18659 || saved.UpdatedAt != before.UpdatedAt {
		t.Fatalf("saved: %d bytes, updated %v (was %v)", saved.SizeBytes, saved.UpdatedAt, before.UpdatedAt)
	}
	// Listed again within the minute: the sizes as saved, no du.
	setSize(box, "1")
	if n := dus(); list()["box@example.com"] != 18659 || dus() != n {
		t.Fatalf("a fresh size measured again: %d du calls after %d", dus(), n)
	}

	// From here on each listing measures.
	f.s.mailSizes.mu.Lock()
	f.s.mailSizes.fresh = 0
	f.s.mailSizes.mu.Unlock()
	setSize(box, "18659")
	// The agent does not answer: the size measured last stays.
	f.agent.Fail["/v1/tool"] = "agent busy"
	if got := list(); got["box@example.com"] != 18659 {
		t.Fatalf("a failed measurement changed the size: %v", got)
	}
	// No Maildir yet: dovecot makes it with the first message.
	f.agent.FailStatus = map[string]int{"/v1/tool": http.StatusNotFound}
	if got := list(); got["box@example.com"] != 0 || got["box2@example.com"] != 0 {
		t.Fatalf("a mailbox without a Maildir: %v", got)
	}
	delete(f.agent.Fail, "/v1/tool")
	delete(f.agent.FailStatus, "/v1/tool")

	// A Maildir slower than the listing waits: the listing shows the size
	// measured last, and the measuring goes on and saves the new one.
	f.s.mailSizes.mu.Lock()
	f.s.mailSizes.wait = 50 * time.Millisecond
	f.s.mailSizes.mu.Unlock()
	f.agent.SetBefore(func(path string, body []byte) {
		if path == "/v1/tool" && strings.Contains(string(body), box2) {
			time.Sleep(400 * time.Millisecond)
		}
	})
	defer f.agent.SetBefore(nil)
	setSize(box, "20000")
	setSize(box2, "30000")
	if got := list(); got["box@example.com"] != 20000 || got["box2@example.com"] != 0 {
		t.Fatalf("a slow Maildir held the listing up: %v", got)
	}
	idle()
	if b, err := f.db.GetMailbox(f.ctx, "box2@example.com"); err != nil || b.SizeBytes != 30000 {
		t.Fatalf("the slow Maildir's size is not saved: %+v %v", b, err)
	}
	if got := list(); got["box2@example.com"] != 30000 {
		t.Fatalf("the next listing: %v", got)
	}
	idle()
}

// A host upgraded from 0.9.13 gets the maps of this version at the API's
// first start, without an administrator (mailPolicyGeneration 2): its
// catch-all stops taking the mail of its domain's mailboxes, and a mailbox
// 0.9.13 let in over an alias keeps its own.
func TestMailMapsMoveOnUpgradeFrom0913(t *testing.T) {
	f := newMailFixture(t)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "box@example.com"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "box2@example.com"}, http.StatusCreated, nil)
	// What 0.9.13 left: a catch-all and a mailbox over an alias, its maps
	// without a line for either, and generation 1 in place.
	domain, err := f.db.GetMailDomain(f.ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	for source, dest := range map[string]string{"@": "box@example.com", "fwd": "box2@example.com"} {
		if err := f.db.CreateMailAlias(f.ctx, &store.MailAlias{DomainID: domain.ID, Source: source, Destination: dest, Active: true}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.db.CreateMailbox(f.ctx, &store.Mailbox{DomainID: domain.ID, LocalPart: "fwd", Address: "fwd@example.com", PasswordHash: "{BLF-CRYPT}$2a$11$abc", Active: true}); err != nil {
		t.Fatal(err)
	}
	f.s.saveMailPolicyMove(f.ctx, mailPolicyMove{Done: 1})
	if aliases, _ := mapLines(f, "aliases"); aliases["box2@example.com"] != "" {
		t.Fatalf("the maps of 0.9.13 already have the new lines: %v", aliases)
	}

	f.s.moveMailPolicy(f.ctx)
	m := f.s.mailPolicyMoveState(f.ctx)
	if m.Job == 0 {
		t.Fatalf("no mail.apply queued for a host of generation 1: %+v", m)
	}
	if job := f.waitJob(m.Job); job.Status != store.JobDone {
		t.Fatalf("the move: %s %s", job.Status, job.Error)
	}
	if m = f.s.mailPolicyMoveState(f.ctx); m.Done != mailPolicyGeneration || m.Job != 0 {
		t.Fatalf("after the move: %+v", m)
	}
	aliases, twice := mapLines(f, "aliases")
	for key, want := range map[string]string{
		"@example.com":     "box@example.com",
		"box@example.com":  "box@example.com",
		"box2@example.com": "box2@example.com",
		"fwd@example.com":  "fwd@example.com, box2@example.com",
	} {
		if aliases[key] != want {
			t.Errorf("after the move: %s → %q, want %q", key, aliases[key], want)
		}
	}
	if _, sendersTwice := mapLines(f, "senders"); len(twice)+len(sendersTwice) > 0 {
		t.Errorf("keys twice: %v %v", twice, sendersTwice)
	}
}
