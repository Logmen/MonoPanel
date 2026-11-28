package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The certificates of the toolkit report: a wildcard that also carries the
// bare name, a certificate that carries another's name, and the records of
// those names. The list comes sorted by name, as the API sends it.
func ttlCerts() []any {
	until := time.Now().Add(60 * 24 * time.Hour).UTC().Format(time.RFC3339)
	cert := func(id int, name, kind string, names ...string) map[string]any {
		return map[string]any{"id": id, "name": name, "names": names, "kind": kind, "status": "valid", "not_after": until, "used_by_sites": []string{}}
	}
	return []any{
		cert(10, "*.ttl.example.net", "acme", "*.ttl.example.net", "ttl.example.net"),
		cert(12, "aa.ttl.example.net", "custom", "aa.ttl.example.net", "b.ttl.example.net", "shared.ttl.example.net"),
		cert(11, "b.ttl.example.net", "custom", "b.ttl.example.net"),
		cert(14, "cc.ttl.example.net", "custom", "cc.ttl.example.net", "shared.ttl.example.net"),
		cert(13, "ttl.example.net", "acme", "ttl.example.net"),
	}
}

// A name is the record's name first: mp ssl show/rm b.ttl.example.net took
// aa (which carries b among its names and sorts first), and rm deleted it
// silently with exit code 0.
func TestSSLNameMeansTheRecord(t *testing.T) {
	routes := map[string]fakeResp{
		"GET /certificates":           {body: ttlCerts()},
		"DELETE /certificates/11":     {status: 204},
		"DELETE /certificates/13":     {status: 204},
		"GET /certificates/9999":      {status: 404, body: map[string]any{"status": 404, "title": "Not Found", "detail": "certificate not found"}},
		"POST /certificates/12/renew": {status: 422, body: map[string]any{"status": 422, "detail": "only ACME certificates can be renewed"}},
	}
	for ref, want := range map[string]float64{"b.ttl.example.net": 11, "TTL.example.net.": 13, "*.ttl.example.net": 10, "cc.ttl.example.net": 14} {
		newFakeAPI(t, routes)
		out, err := mp(t, "", "--json", "ssl", "show", ref)
		if err != nil {
			t.Fatalf("show %s: %v", ref, err)
		}
		var c map[string]any
		if err := json.Unmarshal([]byte(out), &c); err != nil || c["id"] != want {
			t.Errorf("show %s: %v (%v), want #%v", ref, c["id"], err, want)
		}
	}

	f := newFakeAPI(t, routes)
	out, err := mp(t, "", "ssl", "rm", "b.ttl.example.net")
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, "DELETE", "/certificates/11")
	f.none(t, "DELETE", "/certificates/12")
	if strings.TrimSpace(out) != "certificate #11 b.ttl.example.net deleted" {
		t.Errorf("rm says %q", out)
	}
	f = newFakeAPI(t, routes)
	if _, err := mp(t, "", "ssl", "rm", "ttl.example.net"); err != nil {
		t.Fatal(err)
	}
	f.call(t, "DELETE", "/certificates/13")
	f.none(t, "DELETE", "/certificates/10")

	// Two certificates carry the name and neither is named so: a question.
	f = newFakeAPI(t, routes)
	_, err = mp(t, "", "ssl", "rm", "shared.ttl.example.net")
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "#12 aa.ttl.example.net, #14 cc.ttl.example.net") {
		t.Errorf("ambiguous: %d %v", exitCode(err), err)
	}
	f.none(t, "DELETE", "/certificates/12")
	f.none(t, "DELETE", "/certificates/14")
}

// A certificate that is not there exits 1 with the same words, by id or by
// name (it exited 2 by name, 1 by id).
func TestSSLNotFoundExitsTheSameByIDAndName(t *testing.T) {
	routes := map[string]fakeResp{
		"GET /certificates":      {body: ttlCerts()},
		"GET /certificates/9999": {status: 404, body: map[string]any{"status": 404, "title": "Not Found", "detail": "certificate not found"}},
	}
	for _, cmd := range []string{"show", "rm", "renew"} {
		for _, ref := range []string{"9999", "nosuch.ttl.example.net"} {
			newFakeAPI(t, routes)
			_, err := mp(t, "", "ssl", cmd, ref)
			if exitCode(err) != 1 || err.Error() != "certificate not found: "+ref {
				t.Errorf("ssl %s %s: %d %v", cmd, ref, exitCode(err), err)
			}
		}
	}
}

// Renewing one named certificate that is not an ACME one is refused (it
// printed nothing and exited 0); --all renews the ACME ones and says how
// many it left.
func TestSSLRenewNamesWhatItCannotRenew(t *testing.T) {
	routes := map[string]fakeResp{
		"GET /certificates":           {body: ttlCerts()},
		"POST /certificates/10/renew": {status: 202, body: map[string]any{"certificate": map[string]any{"id": 10}, "job_id": 70}},
		"POST /certificates/13/renew": {status: 202, body: map[string]any{"certificate": map[string]any{"id": 13}, "job_id": 71}},
	}
	f := newFakeAPI(t, routes)
	_, err := mp(t, "", "ssl", "renew", "b.ttl.example.net")
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "certificate #11 b.ttl.example.net is imported: only ACME certificates can be renewed") {
		t.Errorf("renew an imported one: %d %v", exitCode(err), err)
	}
	f.none(t, "POST", "/certificates/11/renew")

	f = newFakeAPI(t, routes)
	out, err := mp(t, "", "--no-wait", "ssl", "renew", "--all")
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, "POST", "/certificates/10/renew")
	f.call(t, "POST", "/certificates/13/renew")
	f.none(t, "POST", "/certificates/12/renew")
	if !strings.Contains(out, "ACME certificates: 2 (renewal ordered), others skipped: 3") {
		t.Errorf("renew --all says %q", out)
	}
}

// mp ssl show reads like the other detail views; --json gives the record.
// An expired certificate says so, and every date is the UTC day.
func TestSSLShowReadable(t *testing.T) {
	cert := map[string]any{"id": 9, "name": "a.ttl.example.net", "names": []string{"a.ttl.example.net"}, "kind": "custom", "status": "expired",
		"issuer": "vttl test CA\x1b[31m", "serial": "092AADA53E924F0AFB23B9D5C43C3AF0", "key_type": "ec256",
		"not_before": "2026-11-28T16:45:22Z", "not_after": "2026-11-28T16:47:52Z", "used_by_panel": true, "used_by_sites": []string{"a.ttl.example.net"},
		"cert_path": "/var/lib/monopanel/certs/a.ttl.example.net/fullchain.pem", "key_path": "/var/lib/monopanel/certs/a.ttl.example.net/privkey.pem"}
	routes := map[string]fakeResp{"GET /certificates/9": {body: cert}}
	newFakeAPI(t, routes)
	out, err := mp(t, "", "ssl", "show", "9")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"#9 a.ttl.example.net\n", "kind:", "imported", "status:     expired", "serial:     092AADA53E924F0AFB23B9D5C43C3AF0",
		"valid:      2026-11-28 UTC — 2026-11-28 UTC (expired)", "used by:    the panel (HTTPS port), a.ttl.example.net", "files:      /var/lib/monopanel/certs/a.ttl.example.net/fullchain.pem"} {
		if !strings.Contains(out, want) {
			t.Errorf("show lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") || strings.HasPrefix(strings.TrimSpace(out), "{") {
		t.Errorf("show:\n%q", out)
	}
	newFakeAPI(t, routes)
	out, err = mp(t, "", "--json", "ssl", "show", "9")
	var c map[string]any
	if err != nil || json.Unmarshal([]byte(out), &c) != nil || c["name"] != "a.ttl.example.net" {
		t.Errorf("--json: %v %s", err, out)
	}
}

// The expiry in the list: the UTC day (a host east of UTC showed the next
// day here and the UTC one in the doctor), whole days left, or expired.
func TestDaysLeft(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	if got := daysLeft(&past); got != past.UTC().Format("2006-01-02")+" UTC (expired)" {
		t.Errorf("past: %s", got)
	}
	ahead := time.Now().Add(35*24*time.Hour + time.Hour)
	if got := daysLeft(&ahead); got != ahead.UTC().Format("2006-01-02")+" UTC (35d)" {
		t.Errorf("ahead: %s", got)
	}
}

// An imported certificate the panel serves is "imported", not "issued
// (Let's Encrypt / ACME)" (vyazma.kz, a GoGetSSL certificate); /web/tls,
// which has no record to tell, says neither.
func TestSSLPanelSaysImported(t *testing.T) {
	info := map[string]any{"hostname": "vyazma.example.kz", "source": "acme", "certificate": map[string]any{"subject": "vyazma.example.kz", "issuer": "GoGetSSL RSA DV CA",
		"not_before": "2026-06-18T00:00:00Z", "not_after": "2027-01-02T23:59:59Z", "fingerprint_sha256": "AA:BB"}}
	panel := map[string]any{}
	for k, v := range info {
		panel[k] = v
	}
	panel["record"] = map[string]any{"id": 1, "name": "vyazma.example.kz", "kind": "custom", "status": "valid", "used_by_sites": []string{}}
	panel["dns_providers"] = []string{}
	newFakeAPI(t, map[string]fakeResp{"GET /ssl/panel": {body: panel}, "GET /web/tls": {body: info}})
	out, err := mp(t, "", "ssl", "panel")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "serving:    imported\n") || strings.Contains(out, "Let's Encrypt") || !strings.Contains(out, "valid:      2026-06-18 UTC — 2027-01-02 UTC") {
		t.Errorf("ssl panel:\n%s", out)
	}
	out, err = mp(t, "", "web", "tls")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "source:     the hostname's certificate (issued or imported)") || strings.Contains(out, "Let's Encrypt") {
		t.Errorf("web tls:\n%s", out)
	}
}

// A DNS provider's credential is taken whole, commas and all.
func TestDNSProviderCredKeepsCommas(t *testing.T) {
	f := newFakeAPI(t, map[string]fakeResp{"POST /dns-providers": {status: 201, body: map[string]any{"name": "ns", "type": "rfc2136"}}})
	if _, err := mp(t, "", "dns-provider", "add", "ns", "--type", "rfc2136", "--cred", "RFC2136_NAMESERVER=ns1.example.com", "--cred", "RFC2136_TSIG_SECRET=a,b=c"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "POST", "/dns-providers"), map[string]any{"name": "ns", "type": "rfc2136",
		"credentials": map[string]any{"RFC2136_NAMESERVER": "ns1.example.com", "RFC2136_TSIG_SECRET": "a,b=c"}})
}
