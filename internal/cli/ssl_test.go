package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"monopanel/internal/i18n"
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

// The key a new certificate gets: --key-type names it, --rsa is RSA-3072
// (the minimum), not the RSA-2048 of 0.9.15; with neither the API's default
// (ECDSA P-384) applies. --rsa with an EC type is refused before any order.
func TestSSLIssueKeyType(t *testing.T) {
	issued := fakeResp{status: 202, body: map[string]any{"certificate": map[string]any{"id": 5, "name": "a.example.com", "names": []string{"a.example.com"}}, "job_id": 50}}
	for _, c := range []struct {
		args []string
		want any
	}{
		{nil, nil},
		{[]string{"--rsa"}, "rsa3072"},
		{[]string{"--key-type", "rsa4096"}, "rsa4096"},
		{[]string{"--rsa", "--key-type", "rsa4096"}, "rsa4096"},
		{[]string{"--key-type", "ec384"}, "ec384"},
	} {
		f := newFakeAPI(t, map[string]fakeResp{"POST /certificates": issued, "POST /ssl/panel/issue": issued})
		if _, err := mp(t, "", append([]string{"--no-wait", "ssl", "issue", "a.example.com"}, c.args...)...); err != nil {
			t.Fatalf("ssl issue %v: %v", c.args, err)
		}
		if got := f.call(t, "POST", "/certificates").body(t)["key_type"]; got != c.want {
			t.Errorf("ssl issue %v: key_type %v, want %v", c.args, got, c.want)
		}
		if _, err := mp(t, "", append([]string{"--no-wait", "ssl", "panel", "issue"}, c.args...)...); err != nil {
			t.Fatalf("ssl panel issue %v: %v", c.args, err)
		}
		if got := f.call(t, "POST", "/ssl/panel/issue").body(t)["key_type"]; got != c.want {
			t.Errorf("ssl panel issue %v: key_type %v, want %v", c.args, got, c.want)
		}
	}
	f := newFakeAPI(t, map[string]fakeResp{"POST /certificates": issued})
	_, err := mp(t, "", "ssl", "issue", "a.example.com", "--rsa", "--key-type", "ec384")
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "--rsa contradicts --key-type ec384") {
		t.Errorf("--rsa --key-type ec384: %d %v", exitCode(err), err)
	}
	f.none(t, "POST", "/certificates")
}

// A certificate below the minimum says so, and what becomes of it: the
// panel replaces an ACME one ahead of time, with the key of its next order.
func TestSSLShowBelowMinimum(t *testing.T) {
	until := time.Now().Add(60 * 24 * time.Hour).UTC().Format(time.RFC3339)
	cert := map[string]any{"id": 3, "name": "b.example.com", "names": []string{"b.example.com"}, "kind": "acme", "status": "valid", "auto_renew": true,
		"key_type": "ec384", "leaf_key": "ec256", "below_minimum": true, "early_renewal": true, "not_after": until, "used_by_sites": []string{}}
	newFakeAPI(t, map[string]fakeResp{"GET /certificates/3": {body: cert}, "GET /certificates": {body: []any{cert}}})
	out, err := mp(t, "", "ssl", "show", "3")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ECDSA P-256 — below the minimum (ECDSA P-384 / RSA-3072): the panel reissues it ahead of time", "next order: ECDSA P-384"} {
		if !strings.Contains(strings.Join(strings.Fields(out), " "), want) {
			t.Errorf("show lacks %q:\n%s", want, out)
		}
	}
	out, err = mp(t, "", "ssl", "list")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ECDSA P-256 (below the minimum)") {
		t.Errorf("list:\n%s", out)
	}

	// Within the 30 days before its end the ordinary renewal takes it, at
	// the key of its next order, whether the early renewal is on or off:
	// show says that (as the doctor's "renew within 30 days"), and asks
	// for no mp ssl renew.
	soon := time.Now().Add(10 * 24 * time.Hour).UTC().Format(time.RFC3339)
	for _, early := range []bool{true, false} {
		c := map[string]any{"id": 4, "name": "s.example.com", "names": []string{"s.example.com"}, "kind": "acme", "status": "valid", "auto_renew": true,
			"key_type": "rsa3072", "leaf_key": "rsa2048", "below_minimum": true, "early_renewal": early, "renews_soon": true, "not_after": soon, "used_by_sites": []string{}}
		newFakeAPI(t, map[string]fakeResp{"GET /certificates/4": {body: c}, "GET /certificates": {body: []any{c}}})
		out, err := mp(t, "", "ssl", "show", "4")
		if err != nil {
			t.Fatal(err)
		}
		flat := strings.Join(strings.Fields(out), " ")
		if !strings.Contains(flat, "RSA-2048 — below the minimum (ECDSA P-384 / RSA-3072): renews within 30 days with RSA-3072") || strings.Contains(flat, "ahead of time") || strings.Contains(flat, "mp ssl renew") {
			t.Errorf("show within 30 days (early renewal %v):\n%s", early, out)
		}
		was := i18n.RU()
		i18n.Set("ru")
		newFakeAPI(t, map[string]fakeResp{"GET /certificates/4": {body: c}, "GET /certificates": {body: []any{c}}})
		out, err = mp(t, "", "ssl", "show", "4")
		i18n.Set(map[bool]string{true: "ru", false: "en"}[was])
		if err != nil {
			t.Fatal(err)
		}
		if flat := strings.Join(strings.Fields(out), " "); !strings.Contains(flat, "ниже минимума (ECDSA P-384 / RSA-3072): продлится в ближайшие 30 дней с ключом RSA-3072") {
			t.Errorf("show within 30 days in Russian (early renewal %v):\n%s", early, out)
		}
	}
}

// mp ssl policy shows the policy; --pq and --early-renew change only what
// they name (--pq applies it: a job), and a word other than on/off is
// refused before anything is sent.
func TestSSLPolicy(t *testing.T) {
	policy := map[string]any{"post_quantum": true, "early_renewal": true, "minimum": "ECDSA P-384 / RSA-3072",
		"endpoints": []any{
			map[string]any{"name": "nginx", "state": "unavailable", "reason": "openssl", "version": "3.0.13", "upgrade": "Ubuntu 26.04", "detail": "OpenSSL 3.0.13 has no ML-KEM"},
			map[string]any{"name": "panel", "state": "active", "group": "X25519MLKEM768", "detail": "Go crypto/tls"},
			map[string]any{"name": "ssh", "state": "active", "group": "sntrup761x25519-sha512"},
		},
		"below_minimum": 5, "waiting_early_renewal": 2, "early_failed": 1, "renew_soon": 2, "renew_soon_failed": 1, "imported_below_minimum": 1}
	routes := map[string]fakeResp{
		"GET /ssl/policy": {body: policy},
		"PUT /ssl/policy": {body: map[string]any{"policy": policy, "job_id": 77}},
	}
	f := newFakeAPI(t, routes)
	out, err := mp(t, "", "ssl", "policy")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"post-quantum key exchange: on", "X25519MLKEM768", "unavailable", "OpenSSL 3.0.13 has no ML-KEM", "sntrup761x25519-sha512",
		"certificate minimum: ECDSA P-384 / RSA-3072", "below the minimum: 5 (renewed early by the panel: 2, of which wait a week after the last try: 1; renew within 30 days: 2, of which failed the last try: 1; imported: 1)"} {
		if !strings.Contains(out, want) {
			t.Errorf("policy lacks %q:\n%s", want, out)
		}
	}
	f.none(t, "PUT", "/ssl/policy")

	// In Russian the reason of an unavailable endpoint is Russian too: the
	// API's English sentence does not land in a Russian table.
	was := i18n.RU()
	i18n.Set("ru")
	f = newFakeAPI(t, routes)
	out, err = mp(t, "", "ssl", "policy")
	i18n.Set(map[bool]string{true: "ru", false: "en"}[was])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "в OpenSSL 3.0.13 нет ML-KEM (он есть с OpenSSL 3.5); появится с Ubuntu 26.04") || strings.Contains(out, "has no ML-KEM") || !strings.Contains(out, "Go crypto/tls") ||
		!strings.Contains(out, "продлятся в ближайшие 30 дней: 2, из них не продлились в прошлый раз: 1") {
		t.Errorf("policy in Russian:\n%s", out)
	}
	f.none(t, "PUT", "/ssl/policy")

	// So are sshd's own hybrid with the switch off, the panel's list not
	// applied yet, an nginx that needs a restart, one that refuses its
	// configuration on reload for another cause and FIPS of either kind:
	// the API gives each a reason.
	reasons := map[string]any{"post_quantum": true, "early_renewal": true, "minimum": "ECDSA P-384 / RSA-3072", "endpoints": []any{
		map[string]any{"name": "nginx", "state": "refused", "reason": "restart", "detail": "nginx runs with the OpenSSL it was started with (/usr/lib64/libssl.so.3.2.2; OpenSSL 3.5.1 is on disk): restart nginx (systemctl restart nginx.service), then mp ssl policy --pq on"},
		map[string]any{"name": "nginx", "state": "refused", "reason": "reload", "detail": "nginx refuses its configuration on reload although nginx -t passes, even without the panel's key exchange groups, and serves on with the configuration it read before: nginx's error log says why"},
		map[string]any{"name": "smtp", "state": "unavailable", "reason": "fips", "detail": "the crypto policy is FIPS:OSPP, where X25519 and its hybrids are not allowed"},
		map[string]any{"name": "imap", "state": "unavailable", "reason": "fips", "detail": "the kernel is in FIPS mode, where X25519 and its hybrids are not allowed"},
		map[string]any{"name": "ssh", "state": "off", "reason": "own", "group": "mlkem768x25519-sha256", "detail": "the server's own list offers mlkem768x25519-sha256"},
		map[string]any{"name": "ssh", "state": "refused", "reason": "pending", "detail": "sshd offers no hybrid key exchange yet"},
		map[string]any{"name": "ssh", "state": "refused", "reason": "not_reloaded", "detail": "sshd was not reloaded after the panel took its key exchange list back, and offers that list until it is: files applied but reload failed: Job for sshd.service failed"},
		map[string]any{"name": "ssh", "state": "refused", "detail": "sshd -t: /etc/ssh/sshd_config.d/30-monopanel-kex.conf line 2: Bad key exchange"},
	}}
	i18n.Set("ru")
	newFakeAPI(t, map[string]fakeResp{"GET /ssl/policy": {body: reasons}})
	out, err = mp(t, "", "ssl", "policy")
	i18n.Set(map[bool]string{true: "ru", false: "en"}[was])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"nginx работает с OpenSSL, с которой был запущен", "не перезапускайте nginx, пока она не устранена", "криптополитика FIPS:OSPP: X25519 и гибриды с ним там не разрешены", "ядро в режиме FIPS",
		"сервер сам предлагает mlkem768x25519-sha256", "sshd пока не предлагает гибридного обмена ключами", "sshd не перезагружен после того, как панель убрала свой список обмена ключами", "Bad key exchange"} {
		if !strings.Contains(out, want) {
			t.Errorf("Russian lacks %q:\n%s", want, out)
		}
	}
	for _, english := range []string{"runs with the OpenSSL", "refuses its configuration", "the crypto policy is", "the kernel is in", "own list offers", "offers no hybrid", "was not reloaded"} {
		if strings.Contains(out, english) {
			t.Errorf("English %q in Russian:\n%s", english, out)
		}
	}
	newFakeAPI(t, map[string]fakeResp{"GET /ssl/policy": {body: reasons}})
	if out, err = mp(t, "", "ssl", "policy"); err != nil || !strings.Contains(out, "the server's own list offers mlkem768x25519-sha256") || !strings.Contains(out, "the crypto policy is FIPS:OSPP") || !strings.Contains(out, "(/usr/lib64/libssl.so.3.2.2; OpenSSL 3.5.1 is on disk)") ||
		!strings.Contains(out, "sshd was not reloaded after the panel took its key exchange list back") {
		t.Errorf("English: %v\n%s", err, out)
	}

	f = newFakeAPI(t, routes)
	out, err = mp(t, "", "--no-wait", "ssl", "policy", "--pq", "off")
	if err != nil {
		t.Fatal(err)
	}
	if b := f.call(t, "PUT", "/ssl/policy").body(t); b["post_quantum"] != false || b["early_renewal"] != nil {
		t.Errorf("--pq off sent %v", b)
	}
	if !strings.Contains(out, "job #77 queued") {
		t.Errorf("--pq off: %s", out)
	}

	f = newFakeAPI(t, map[string]fakeResp{"PUT /ssl/policy": {body: map[string]any{"policy": policy}}})
	out, err = mp(t, "", "ssl", "policy", "--early-renew", "off")
	if err != nil {
		t.Fatal(err)
	}
	if b := f.call(t, "PUT", "/ssl/policy").body(t); b["early_renewal"] != false || b["post_quantum"] != nil {
		t.Errorf("--early-renew off sent %v", b)
	}
	if !strings.Contains(out, "certificate minimum:") {
		t.Errorf("--early-renew off prints no policy: %s", out)
	}

	f = newFakeAPI(t, routes)
	_, err = mp(t, "", "ssl", "policy", "--pq", "maybe")
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "--pq: must be on or off") {
		t.Errorf("--pq maybe: %d %v", exitCode(err), err)
	}
	f.none(t, "PUT", "/ssl/policy")
}

// The certificate authorities: Let's Encrypt, built in, first; then those
// added with their keys, the default marked. mp ssl show names the CA a
// certificate is renewed at.
func TestSSLAuthorities(t *testing.T) {
	routes := map[string]fakeResp{
		"GET /ssl/authorities": {body: map[string]any{"default": "sectigo", "authorities": []map[string]any{
			{"name": "sectigo", "directory_url": "https://acme.sectigo.com/v2/DV", "eab_kid": "kid-1", "default": true, "certificates": []string{"a.example.com", "b.example.com"}},
		}}},
		"DELETE /ssl/authorities/sectigo": {status: 409, body: map[string]any{"status": 409, "detail": "sectigo renews certificates of this server: a.example.com, b.example.com"}},
		"GET /certificates/5":             {body: map[string]any{"id": 5, "name": "a.example.com", "names": []string{"a.example.com"}, "kind": "acme", "status": "valid", "key_type": "ec384", "ca": "sectigo", "directory_url": "https://acme.sectigo.com/v2/DV"}},
	}
	newFakeAPI(t, routes)
	out, err := mp(t, "", "ssl", "ca", "list")
	if err != nil {
		t.Fatal(err)
	}
	var rows [][]string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		rows = append(rows, strings.Fields(l))
	}
	if len(rows) != 3 || strings.Join(rows[1], " ") != "letsencrypt https://acme-v02.api.letsencrypt.org/directory -" || strings.Join(rows[2], " ") != "sectigo https://acme.sectigo.com/v2/DV kid-1 yes 2" {
		t.Errorf("list:\n%s", out)
	}
	if out, err = mp(t, "", "ssl", "show", "5"); err != nil || !strings.Contains(out, "sectigo (https://acme.sectigo.com/v2/DV)") {
		t.Errorf("show: %v\n%s", err, out)
	}
	if _, err = mp(t, "", "ssl", "ca", "rm", "sectigo"); err == nil || !strings.Contains(err.Error(), "a.example.com, b.example.com") {
		t.Errorf("rm in use: %v", err)
	}
}
