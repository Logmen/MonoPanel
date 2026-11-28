package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// fakeDNS answers the DNS check of the mail domains from a table of
// "TYPE name" → answers; a name it does not know has no records.
func fakeDNS(f *siteFixture, records map[string][]string) {
	f.s.SetMailLookup(func(_ context.Context, name string, qtype uint16) ([]string, error) {
		return records[dns.TypeToString[qtype]+" "+strings.TrimSuffix(name, ".")], nil
	})
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	f.s.SetHostIPv6s(func() []string { return []string{"2001:db8::10"} })
}

func dnsRecord(t *testing.T, out apitypes.MailDNS, typ, name string) apitypes.MailDNSRecord {
	t.Helper()
	for _, r := range out.Records {
		if r.Type == typ && r.Name == name {
			return r
		}
	}
	t.Fatalf("no %s record %s: %+v", typ, name, out.Records)
	return apitypes.MailDNSRecord{}
}

// An MX that reaches this server under another name — the mail.<domain> of a
// server moved from another panel — works, and the check says so (5.6): ok,
// with a word on the certificate, which is the mail server's own. One that
// leads elsewhere stays a mismatch.
func TestMailDNSMXUnderAnotherName(t *testing.T) {
	f := newMailFixture(t)
	var d store.MailDomain
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, &d)
	// Every other required record in place: the MX alone decides.
	records := map[string][]string{
		"A mail.example.com": {"203.0.113.10"},
		"TXT example.com":    {"v=spf1 mx -all"},
		"TXT " + d.DKIMSelector + "._domainkey.example.com": {"v=DKIM1; k=rsa; p=" + d.DKIMPublic},
		"TXT _dmarc.example.com":                            {"v=DMARC1; p=none"},
		"MX example.com":                                    {"10 mail.example.com"},
		"A mx.example.com":                                  {"203.0.113.10"},
		"AAAA mx6.example.com":                              {"2001:db8::10"},
		"A elsewhere.example.org":                           {"198.51.100.8"},
	}
	fakeDNS(f, records)
	get := func() apitypes.MailDNS {
		t.Helper()
		var out apitypes.MailDNS
		f.call(http.MethodGet, "/mail/domains/example.com/dns", nil, http.StatusOK, &out)
		return out
	}
	out := get()
	if mx := dnsRecord(t, out, "MX", "example.com"); mx.Status != "ok" || mx.Warning != "" || !out.OK {
		t.Fatalf("the MX is the mail server's name: %+v (ok %v)", mx, out.OK)
	}

	// Another name whose address is this server's.
	records["MX example.com"] = []string{"10 mx.example.com"}
	out = get()
	mx := dnsRecord(t, out, "MX", "example.com")
	if mx.Status != "ok" || !out.OK || !strings.Contains(mx.Warning, "mx.example.com points to this server") || !strings.Contains(mx.Warning, "MTA-STS") {
		t.Fatalf("an MX that leads here under another name: %+v (ok %v)", mx, out.OK)
	}
	// By its IPv6 address alone.
	records["MX example.com"] = []string{"10 mx6.example.com"}
	if mx := dnsRecord(t, get(), "MX", "example.com"); mx.Status != "ok" || mx.Warning == "" {
		t.Fatalf("an MX that leads here by IPv6: %+v", mx)
	}
	records["MX example.com"] = []string{"10 elsewhere.example.org"}
	out = get()
	if mx := dnsRecord(t, out, "MX", "example.com"); mx.Status != "mismatch" || mx.Warning != "" || out.OK {
		t.Fatalf("an MX that leads elsewhere: %+v (ok %v)", mx, out.OK)
	}
}

// The DMARC record the check suggests asks for reports at postmaster@ of the
// domain only where this server takes that address (5.5): nothing makes it,
// and reports sent to an address the server refuses are lost. A record
// already published that names such an address is ok, with a warning.
func TestMailDNSDMARCReports(t *testing.T) {
	f := newMailFixture(t)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "shop.example.net", "user": "alex", "send_only": true}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "ivan@example.com"}, http.StatusCreated, nil)
	records := map[string][]string{}
	fakeDNS(f, records)
	dmarc := func(domain string) apitypes.MailDNSRecord {
		t.Helper()
		var out apitypes.MailDNS
		f.call(http.MethodGet, "/mail/domains/"+domain+"/dns", nil, http.StatusOK, &out)
		return dnsRecord(t, out, "TXT", "_dmarc."+domain)
	}

	r := dmarc("example.com")
	if strings.Contains(r.Value, "rua=") || !strings.Contains(r.Warning, "postmaster@example.com does not exist here") {
		t.Fatalf("no postmaster@: %+v", r)
	}
	for _, how := range []string{"alias", "catch-all", "mailbox"} {
		switch how {
		case "alias":
			f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "postmaster@example.com", "destinations": []string{"ivan@example.com"}}, http.StatusCreated, nil)
		case "catch-all":
			f.call(http.MethodDelete, "/mail/aliases/postmaster@example.com", nil, http.StatusNoContent, nil)
			f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "@example.com", "destinations": []string{"ivan@example.com"}}, http.StatusCreated, nil)
		case "mailbox":
			f.call(http.MethodDelete, "/mail/aliases/@example.com", nil, http.StatusNoContent, nil)
			f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "postmaster@example.com"}, http.StatusCreated, nil)
		}
		if r := dmarc("example.com"); !strings.Contains(r.Value, "rua=mailto:postmaster@example.com;") || r.Warning != "" {
			t.Fatalf("postmaster@ by a %s: %+v", how, r)
		}
	}
	// A disabled mailbox takes no mail.
	f.call(http.MethodPatch, "/mail/mailboxes/postmaster@example.com", map[string]any{"active": false}, http.StatusOK, nil)
	if r := dmarc("example.com"); strings.Contains(r.Value, "rua=") {
		t.Fatalf("postmaster@ disabled: %+v", r)
	}

	// Published, with reports to an address refused here: ok, and a word.
	records["TXT _dmarc.example.com"] = []string{"v=DMARC1; p=none; rua=mailto:postmaster@example.com,mailto:dmarc@reports.example.org!10m; ruf=mailto:ivan@example.com"}
	r = dmarc("example.com")
	if r.Status != "ok" || !strings.Contains(r.Warning, "sends reports to postmaster@example.com, which this server refuses") || strings.Contains(r.Warning, "reports.example.org") || strings.Contains(r.Warning, "ivan@") {
		t.Fatalf("a published record with reports to a missing address: %+v", r)
	}
	f.call(http.MethodPatch, "/mail/mailboxes/postmaster@example.com", map[string]any{"active": true}, http.StatusOK, nil)
	if r := dmarc("example.com"); r.Status != "ok" || r.Warning != "" {
		t.Fatalf("a published record with reports to an address here: %+v", r)
	}

	// A send-only domain's postmaster@ is the mail provider's.
	if r := dmarc("shop.example.net"); strings.Contains(r.Value, "rua=") || r.Warning != "" || !strings.Contains(r.Note, "your mail provider") {
		t.Fatalf("a send-only domain: %+v", r)
	}
	// And so are the addresses of its published record — the usual setup of
	// a domain whose mail is at Google or Microsoft — and the reports another
	// domain of the account sends there.
	records["TXT _dmarc.shop.example.net"] = []string{"v=DMARC1; p=none; rua=mailto:dmarc@shop.example.net; ruf=mailto:postmaster@shop.example.net"}
	if r := dmarc("shop.example.net"); r.Status != "ok" || r.Warning != "" {
		t.Fatalf("a send-only domain's published record with reports to itself: %+v", r)
	}
	records["TXT _dmarc.example.com"] = []string{"v=DMARC1; p=none; rua=mailto:dmarc@shop.example.net,mailto:nobody@example.com"}
	if r := dmarc("example.com"); r.Status != "ok" || strings.Contains(r.Warning, "shop.example.net") || !strings.Contains(r.Warning, "nobody@example.com") {
		t.Fatalf("reports to a send-only domain of the account: %+v", r)
	}
}

// Every DKIM key has a selector of its own (5.2): a rotation on the day the
// domain was added used to reuse the selector and overwrite the key, so the
// record that verified the mail signed before had to be replaced. The old key
// file goes only once the new one is in place.
func TestMailDKIMRotationGetsANewSelector(t *testing.T) {
	f := newMailFixture(t)
	var d store.MailDomain
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, &d)
	seen := []string{d.DKIMSelector}
	for range 3 {
		old := d.DKIMSelector
		from := len(f.agent.Calls())
		f.call(http.MethodPost, "/mail/domains/example.com/dkim", nil, http.StatusOK, &d)
		if slices.Contains(seen, d.DKIMSelector) {
			t.Fatalf("rotation %d reused selector %s (seen %v)", len(seen), d.DKIMSelector, seen)
		}
		seen = append(seen, d.DKIMSelector)
		keys, _ := f.agent.File(dkimDir + "/KeyTable")
		if !strings.Contains(keys, d.DKIMSelector+"._domainkey.example.com example.com:"+d.DKIMSelector+":") || strings.Contains(keys, old+"._domainkey") {
			t.Fatalf("KeyTable after the rotation to %s:\n%s", d.DKIMSelector, keys)
		}
		if _, ok := f.agent.File(dkimDir + "/keys/example.com/" + d.DKIMSelector + ".private"); !ok {
			t.Fatalf("the new key file is not written")
		}
		// The old file is removed after the tables name the new one.
		wrote, removed := -1, -1
		for i, c := range f.agent.Calls()[from:] {
			body := string(c.Body)
			if wrote < 0 && c.Path == "/v1/config/apply" && strings.Contains(body, d.DKIMSelector+".private") {
				wrote = i
			}
			if c.Path == "/v1/paths/remove" && strings.Contains(body, old+".private") {
				removed = i
			}
		}
		if wrote < 0 || removed < wrote {
			t.Fatalf("new key written at call %d, old one removed at %d", wrote, removed)
		}
	}

	// A rotation whose apply fails leaves the domain on its new selector and
	// the key before it on disk; the next rotation that goes through
	// removes that one as well, not only the key it replaces.
	kept := d.DKIMSelector
	f.agent.Fail["/v1/config/apply"] = "no space left on device"
	f.call(http.MethodPost, "/mail/domains/example.com/dkim", nil, http.StatusBadGateway, nil)
	delete(f.agent.Fail, "/v1/config/apply")
	failed, err := f.db.GetMailDomain(f.ctx, "example.com")
	if err != nil || failed.DKIMSelector == kept {
		t.Fatalf("after the failed rotation: %+v %v", failed, err)
	}
	keys := dkimDir + "/keys/example.com"
	f.agent.DirEntries[keys] = []string{kept + ".private", "notes.txt"}
	from := len(f.agent.Calls())
	f.call(http.MethodPost, "/mail/domains/example.com/dkim", nil, http.StatusOK, &d)
	var removed []string
	for _, c := range f.agent.Calls()[from:] {
		if c.Path == "/v1/paths/remove" {
			var req agent.RemovePathsRequest
			if err := json.Unmarshal(c.Body, &req); err != nil {
				t.Fatal(err)
			}
			for _, p := range req.Paths {
				if strings.HasPrefix(p, keys+"/") {
					removed = append(removed, p)
				}
			}
		}
	}
	slices.Sort(removed)
	want := []string{keys + "/" + failed.DKIMSelector + ".private", keys + "/" + kept + ".private"}
	slices.Sort(want)
	if !slices.Equal(removed, want) {
		t.Fatalf("removed %q, want %q (current %s)", removed, want, d.DKIMSelector)
	}
}

func TestNewDKIMSelector(t *testing.T) {
	at := time.Date(2026, 11, 28, 15, 30, 45, 0, time.UTC)
	for _, c := range []struct{ old, want string }{
		{"", "mp20261128"},
		{"mp20261127", "mp20261128"},
		{"mp20261128", "mp20261128b"},
		{"mp20261128b", "mp20261128c"},
		{"mp20261128y", "mp20261128z"},
		{"mp20261128z", "mp20261128t153045"},
		{"mp20261128t153045", "mp20261128t153045b"},
		{"mp20261128t153045b", "mp20261128t153045c"},
		{"mp20261128t153045z", "mp20261128t153045zb"},
		{"mp20261128t153044c", "mp20261128t153045"},
		{"mp20261128-source", "mp20261128t153045"},
		{"default", "mp20261128"},
	} {
		got := newDKIMSelector(c.old, at)
		if got != c.want || got == c.old || !dkimSelectorRe.MatchString(got) {
			t.Errorf("newDKIMSelector(%q) = %q, want %q", c.old, got, c.want)
		}
	}
	// Rotations one after another, many in the same second: none of the day
	// gets a selector an earlier one had (past z, the second's own stamp
	// came back before).
	seen := map[string]bool{}
	for sel, i := "", 0; i < 80; i++ {
		sel = newDKIMSelector(sel, at)
		if seen[sel] || !dkimSelectorRe.MatchString(sel) {
			t.Fatalf("rotation %d: selector %q again or not a DNS label (seen %d)", i, sel, len(seen))
		}
		seen[sel] = true
	}
	// The day is UTC's, whatever the host's zone.
	if got := newDKIMSelector("", time.Date(2026, 11, 29, 1, 0, 0, 0, time.FixedZone("+05", 5*3600))); got != "mp20261128" {
		t.Errorf("selector by the host's zone: %s", got)
	}
}
