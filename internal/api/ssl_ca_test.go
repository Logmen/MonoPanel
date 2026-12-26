package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/acme"
	"monopanel/internal/acme/acmetest"
	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

var (
	eabKey      = base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef-one"))
	eabOtherKey = base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef-two"))
)

// subscriptionCA is a CA that orders with a subscription's keys, reached by
// the panel's own ACME client; every name points here and its challenges
// are read from the panel's webroot.
func (f *siteFixture) subscriptionCA(names ...string) (*acmetest.CA, string) {
	f.t.Helper()
	ca := acmetest.New("Sectigo Limited")
	ca.Subscriptions = map[string][]string{"kid-1": names, "kid-2": names}
	ca.Keys = map[string]string{"kid-1": eabKey, "kid-2": eabOtherKey}
	ca.Fetch = func(_ context.Context, _, path string) (string, error) {
		b, err := os.ReadFile(filepath.Join(f.s.acme.Webroot, path))
		return string(b), err
	}
	srv := httptest.NewTLSServer(ca)
	f.t.Cleanup(srv.Close)
	trust := filepath.Join(f.t.TempDir(), "ca.pem")
	if err := os.WriteFile(trust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		f.t.Fatal(err)
	}
	f.t.Setenv("LEGO_CA_CERTIFICATES", trust)
	f.s.SetHostIPs(func() []string { return []string{"198.51.100.7"} })
	f.s.SetLookup(func(context.Context, string) ([]string, error) { return []string{"198.51.100.7"}, nil })
	f.s.acmeProbe = func(context.Context, string, string) error { return nil }
	return ca, srv.URL + "/directory"
}

// acmeAccounts lists the files of the ACME accounts on this server.
func (f *siteFixture) acmeAccounts() []string {
	f.t.Helper()
	var out []string
	root := filepath.Join(f.s.acme.Dir, "accounts")
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error { //nolint:errcheck // none yet
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(root, p)
			out = append(out, rel)
		}
		return nil
	})
	return out
}

func (f *siteFixture) refusedCA(method, path string, body any, status int, want string) {
	f.t.Helper()
	got, raw := f.do(method, path, body)
	if got != status || !strings.Contains(string(raw), want) {
		f.t.Errorf("%s %s %v: %d %s, want %d %q", method, path, body, got, raw, status, want)
	}
}

// An authority from its keys to its removal, against a CA that checks all of
// it: keys it refuses leave nothing behind, those it takes are stored
// encrypted and shown nowhere, its certificates are ordered with them and
// keep it from being removed.
func TestAuthorityFromItsKeysToItsRemoval(t *testing.T) {
	f := newSiteFixture(t)
	ca, dir := f.subscriptionCA("shop.example.com")
	add := func(name, kid, key string) map[string]any {
		return map[string]any{"name": name, "directory_url": dir, "eab_kid": kid, "eab_hmac_key": key}
	}
	f.refusedCA("POST", "/ssl/authorities", add("sectigo", "kid-1", eabOtherKey), 422, "does not take these keys: The external account binding is signed with another key. Copy")
	f.refusedCA("POST", "/ssl/authorities", add("sectigo", "nobody", eabKey), 422, "key identifier in the external account binding is unknown")
	f.refusedCA("POST", "/ssl/authorities", add("sectigo", "kid-1", "c2hvcnQ"), 422, "too short")
	f.refusedCA("POST", "/ssl/authorities", add("sectigo", "", eabKey), 422, "EAB MAC ID) is missing")
	for _, name := range []string{"letsencrypt", "letsencrypt-staging", "default"} {
		f.refusedCA("POST", "/ssl/authorities", add(name, "kid-1", eabKey), 422, "is taken by the panel itself")
	}
	f.refusedCA("POST", "/ssl/authorities", add("Bad Name", "kid-1", eabKey), 422, "pattern")
	for url, want := range map[string]string{"http://ca.example/dir": "https:// address", "https://user:pw@ca.example/dir": "https:// address", acme.LetsEncrypt: "Let's Encrypt is built in", "https://127.0.0.1:1/directory": ""} {
		body := add("sectigo", "kid-1", eabKey)
		body["directory_url"] = url
		status := 422
		if want == "" {
			status, want = 502, "could not be asked"
		}
		f.refusedCA("POST", "/ssl/authorities", body, status, want)
	}
	var list apitypes.Authorities
	if f.call("GET", "/ssl/authorities", nil, 200, &list); len(list.Authorities) != 0 || list.Default != "letsencrypt" || len(f.acmeAccounts()) != 0 {
		t.Fatalf("refused authorities left something: %+v %v", list, f.acmeAccounts())
	}

	var a apitypes.Authority
	body := add("sectigo", " kid-1 ", eabKey+"=\n")
	body["email"] = "ops@example.com"
	f.call("POST", "/ssl/authorities", body, 201, &a)
	if a.Name != "sectigo" || a.EABKeyID != "kid-1" || a.DirectoryURL != dir || !strings.HasSuffix(a.AccountURL, "/account/0") || a.Default || len(a.Certificates) != 0 {
		t.Fatalf("added: %+v", a)
	}
	if mail, _ := f.db.GetSetting(f.ctx, settingACMEEmail); mail != "ops@example.com" {
		t.Errorf("the contact is not remembered: %q", mail)
	}
	f.refusedCA("POST", "/ssl/authorities", add("sectigo", "kid-2", eabOtherKey), 409, "mp ssl ca keys sectigo")
	f.refusedCA("POST", "/ssl/authorities", add("again", "kid-1", eabKey), 409, "is here already, as sectigo")
	stored, err := f.db.GetAuthority(f.ctx, "sectigo")
	if err != nil || stored.EABKeyEnc == "" || strings.Contains(stored.EABKeyEnc, eabKey[:12]) {
		t.Fatalf("the key as it is stored: %+v %v", stored, err)
	}

	// The site's certificate comes from it.
	f.createSite(map[string]any{"domain": "shop.example.com", "aliases": []string{"www.shop.example.com"}, "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.refusedCA("POST", "/sites/shop.example.com/tls/issue", map[string]any{"ca": "nosuch"}, 422, "unknown certificate authority nosuch")
	if site, _ := f.db.GetSiteByDomain(f.ctx, "shop.example.com"); site.SSL != "none" {
		t.Errorf("a refused order switched the site to HTTPS: %s", site.SSL)
	}
	order := func(path string, body map[string]any) (*store.Certificate, *store.Job) {
		t.Helper()
		var out apitypes.CertificateWithJob
		f.call("POST", path, body, 202, &out)
		job := f.waitJob(out.JobID)
		c, err := f.db.GetCertificate(f.ctx, out.Certificate.ID)
		if err != nil {
			t.Fatal(err)
		}
		return c, job
	}
	c, job := order("/sites/shop.example.com/tls/issue", map[string]any{"ca": "sectigo"})
	if job.Status != store.JobDone || c.Status != store.CertValid || c.CA != "sectigo" || c.DirectoryURL != dir || c.Issuer != "Sectigo Limited Test DV" || ca.AccountsOf("kid-1") != 1 {
		t.Fatalf("the order: %s %s\n%+v\n%s", job.Status, job.Error, c, job.Log)
	}
	if !strings.Contains(job.Log, "certificate authority: sectigo ("+dir+")") {
		t.Errorf("the log does not say where it was ordered:\n%s", job.Log)
	}

	// A name that is not in the subscription.
	c, job = order("/certificates", map[string]any{"names": []string{"other.example.com"}, "ca": "sectigo"})
	for _, want := range []string{"sectigo refused the order: The domain other.example.com is not in the subscription. It issues", "mp ssl issue other.example.com --ca letsencrypt"} {
		if job.Status != store.JobFailed || c.Status != store.CertError || !strings.Contains(c.LastError, want) || !strings.Contains(job.Error, want) {
			t.Errorf("a name out of the subscription: %s %q, want %q", job.Status, job.Error, want)
		}
	}

	f.refusedCA("DELETE", "/ssl/authorities/sectigo", nil, 409, "renews certificates of this server: other.example.com, shop.example.com;")
	if f.call("GET", "/ssl/authorities", nil, 200, &list); len(list.Authorities) != 1 || !slices.Equal(list.Authorities[0].Certificates, []string{"other.example.com", "shop.example.com"}) {
		t.Errorf("list: %+v", list)
	}

	// Other keys: a new account in the place of the old one, and the
	// renewal goes out with it.
	before := f.acmeAccounts()
	f.refusedCA("PUT", "/ssl/authorities/sectigo", map[string]any{"eab_kid": "kid-2", "eab_hmac_key": eabKey}, 422, "does not take these keys")
	if now := f.acmeAccounts(); !slices.Equal(now, before) {
		t.Errorf("refused keys changed the account: %v, were %v", now, before)
	}
	f.call("PUT", "/ssl/authorities/sectigo", map[string]any{"eab_kid": "kid-2", "eab_hmac_key": eabOtherKey}, 200, &a)
	if now := f.acmeAccounts(); a.EABKeyID != "kid-2" || len(now) != 2 || now[0] == before[0] || len(a.Certificates) != 2 {
		t.Errorf("after new keys: %+v, files %v, were %v", a, now, before)
	}
	f.refusedCA("PUT", "/ssl/authorities/nosuch", map[string]any{"eab_kid": "kid-2", "eab_hmac_key": eabOtherKey}, 404, "not found")
	shop, _ := f.db.GetCertificateByName(f.ctx, "shop.example.com")
	issued := ca.Certificates()
	if _, job = order("/certificates/"+itoa(shop.ID)+"/renew", nil); job.Status != store.JobDone || ca.Certificates() != issued+1 || ca.AccountsOf("kid-2") != 1 {
		t.Errorf("the renewal with the new keys: %s %s, accounts %d", job.Status, job.Error, ca.AccountsOf("kid-2"))
	}

	// Removed once nothing is ordered from it; with it goes the default.
	f.call("PUT", "/ssl/authorities", map[string]any{"default": "sectigo"}, 200, nil)
	for _, name := range []string{"shop.example.com", "other.example.com"} {
		c, _ := f.db.GetCertificateByName(f.ctx, name)
		c.CA, c.DirectoryURL = "", acme.LetsEncrypt
		if err := f.db.UpsertCertificate(f.ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	f.call("DELETE", "/ssl/authorities/sectigo", nil, 204, nil)
	f.refusedCA("DELETE", "/ssl/authorities/sectigo", nil, 404, "not found")
	if f.call("GET", "/ssl/authorities", nil, 200, &list); len(list.Authorities) != 0 || list.Default != "letsencrypt" || len(f.acmeAccounts()) != 0 {
		t.Errorf("after the removal: %+v, files %v", list, f.acmeAccounts())
	}

	// The keys are nowhere to be read: no answer, no job, no audit entry.
	log, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Limit: 500})
	jobsNow, _ := f.db.ListJobs(f.ctx, 500, "")
	all, _ := json.Marshal([]any{log, jobsNow, list, a})
	for _, key := range []string{eabKey, eabOtherKey} {
		if strings.Contains(string(all), key[:16]) {
			t.Error("a key of the subscription is in the audit log, a job or an answer")
		}
	}
	for _, action := range []string{"ssl.ca.create", "ssl.ca.keys", "ssl.ca.default", "ssl.ca.delete"} {
		if !strings.Contains(string(all), action) {
			t.Errorf("%s is not in the audit log", action)
		}
	}
}

// authority stores an authority as if its keys had been proved.
func (f *siteFixture) authority(name, directory, kid string) *store.Authority {
	f.t.Helper()
	enc, err := f.s.secrets.Encrypt(eabKey)
	if err != nil {
		f.t.Fatal(err)
	}
	a := &store.Authority{Name: name, DirectoryURL: directory, EABKeyID: kid, EABKeyEnc: enc}
	if err := f.db.CreateAuthority(f.ctx, a); err != nil {
		f.t.Fatal(err)
	}
	return a
}

// Where a certificate is ordered: the CA the request names, else the one it
// is renewed at already, else the default.
func TestOrderCA(t *testing.T) {
	f := newSiteFixture(t)
	const one, two = "https://one.example/dir", "https://two.example/dir"
	f.authority("first", one, "a")
	f.authority("second", two, "a")
	f.authority("third", two, "b")
	rec := func(kind, ca, directory string) *store.Certificate {
		return &store.Certificate{Kind: kind, CA: ca, DirectoryURL: directory}
	}
	le, atFirst := rec(store.CertKindACME, "", acme.LetsEncrypt), rec(store.CertKindACME, "first", one)
	for _, tc := range []struct {
		name     string
		def      string
		want     caChoice
		c        *store.Certificate
		ca, dir  string
		problems string
	}{
		{"a new one", "", caChoice{}, nil, "", acme.LetsEncrypt, ""},
		{"a new one, another default", "first", caChoice{}, nil, "first", one, ""},
		{"a default that is gone", "gone", caChoice{}, nil, "", acme.LetsEncrypt, ""},
		{"named", "", caChoice{CA: "second"}, nil, "second", two, ""},
		{"named, against its record and the default", "first", caChoice{CA: "letsencrypt"}, atFirst, "", acme.LetsEncrypt, ""},
		{"renewed where it was", "", caChoice{}, atFirst, "first", one, ""},
		{"Let's Encrypt's stays there", "first", caChoice{}, le, "", acme.LetsEncrypt, ""},
		{"after a test order", "first", caChoice{}, rec(store.CertKindACME, "", acme.LetsEncryptStaging), "", acme.LetsEncrypt, ""},
		{"an imported one is new to ACME", "first", caChoice{}, rec(store.CertKindCustom, "", ""), "first", one, ""},
		{"a test order", "first", caChoice{Staging: true}, atFirst, "", acme.LetsEncryptStaging, ""},
		{"a test order by name", "", caChoice{CA: "letsencrypt-staging"}, nil, "", acme.LetsEncryptStaging, ""},
		{"a directory of its own", "first", caChoice{Directory: "https://ca.internal/dir"}, atFirst, "", "https://ca.internal/dir", ""},
		{"a directory with its keys here", "", caChoice{Directory: one}, nil, "first", one, ""},
		{"a directory of several subscriptions", "", caChoice{Directory: two}, nil, "", "", "name one with ca (second, third)"},
		{"unknown", "", caChoice{CA: "nosuch"}, nil, "", "", "unknown certificate authority nosuch"},
		{"named twice", "", caChoice{CA: "first", Staging: true}, nil, "", "", "leave out staging and directory"},
		{"named twice by directory", "", caChoice{CA: "first", Directory: one}, nil, "", "", "leave out staging and directory"},
	} {
		if err := f.db.SetSetting(f.ctx, settingACMECA, tc.def); err != nil {
			t.Fatal(err)
		}
		ca, dir, err := f.s.orderCA(f.ctx, tc.want, tc.c)
		switch {
		case tc.problems == "" && (err != nil || ca != tc.ca || dir != tc.dir):
			t.Errorf("%s: %q %q %v, want %q %q", tc.name, ca, dir, err, tc.ca, tc.dir)
		case tc.problems != "" && (err == nil || !strings.Contains(err.Error(), tc.problems)):
			t.Errorf("%s: %q %v, want %q", tc.name, ca, err, tc.problems)
		}
	}
	f.refusedCA("PUT", "/ssl/authorities", map[string]any{"default": "nosuch"}, 422, "unknown certificate authority nosuch")
	f.refusedCA("PUT", "/ssl/authorities", map[string]any{"default": "letsencrypt-staging"}, 422, "unknown certificate authority letsencrypt-staging")
}

// What the panel orders by itself follows the same rule: a new site and the
// mail server at the default CA with its keys, one whose certificate is
// somewhere already at that CA.
func TestAutomaticOrdersFollowTheCA(t *testing.T) {
	f := newSiteFixture(t)
	f.authority("sectigo", "https://ca.example/dir", "kid")
	f.call("PUT", "/ssl/authorities", map[string]any{"default": "sectigo"}, 200, nil)
	orders := f.fakeOrders()
	last := func() acme.IssueRequest {
		t.Helper()
		f.lastJobOf("cert.issue")
		all := orders()
		if len(all) == 0 {
			t.Fatal("nothing was ordered")
		}
		return all[len(all)-1]
	}
	at := func(what string, req acme.IssueRequest, sectigo bool) {
		t.Helper()
		if sectigo != (req.EAB != nil && req.EAB.KID == "kid" && req.EAB.HMAC == eabKey) || sectigo != (req.Directory == "https://ca.example/dir") {
			t.Errorf("%s: ordered at %s with %+v", what, req.Directory, req.EAB)
		}
	}
	f.createSite(map[string]any{"domain": "new.example.com", "user": "alex", "php_version": "8.4", "ssl": "auto"})
	at("a new site", last(), true)
	if c, err := f.db.GetCertificateByName(f.ctx, "new.example.com"); err != nil || c.CA != "sectigo" || c.Status != store.CertValid {
		t.Errorf("its record: %+v %v", c, err)
	}

	// Another alias on a site whose certificate is Let's Encrypt's.
	f.call("PUT", "/ssl/authorities", map[string]any{"default": "letsencrypt"}, 200, nil)
	f.createSite(map[string]any{"domain": "old.example.com", "user": "alex", "php_version": "8.4", "ssl": "auto"})
	at("at Let's Encrypt by default", last(), false)
	f.call("PUT", "/ssl/authorities", map[string]any{"default": "sectigo"}, 200, nil)
	f.updateSite("old.example.com", map[string]any{"aliases": []string{"www.old.example.com"}})
	if req := last(); !slices.Contains(req.Names, "www.old.example.com") {
		t.Errorf("the alias is not ordered: %v", req.Names)
	} else {
		at("an alias of a site at Let's Encrypt", req, false)
	}

	// The mail server's name.
	f.s.jobs.Register("test.mail", func(ctx context.Context, jc *jobs.Context) error {
		f.s.orderMailCertificate(ctx, jc, mailConfig{Hostname: "mx.example.org"})
		return nil
	})
	job, err := f.s.jobs.Enqueue(f.ctx, "test.mail", struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	f.waitJob(job.ID)
	if req := last(); !slices.Equal(req.Names, []string{"mx.example.org"}) {
		t.Errorf("the mail order: %v", req.Names)
	} else {
		at("the mail server", req, true)
	}
}

// Another CA chosen while an order runs: the record goes to the one asked
// for last, and the order behind issues there.
func TestTheCAChosenMeanwhileStays(t *testing.T) {
	f := newSiteFixture(t)
	f.authority("sectigo", "https://ca.example/dir", "kid")
	orders := f.fakeOrders()
	issue := f.s.acmeIssue
	started, goOn := make(chan struct{}), make(chan struct{})
	n := 0
	f.s.acmeIssue = func(ctx context.Context, req acme.IssueRequest) (*acme.Result, error) {
		if n++; n == 1 {
			close(started)
			<-goOn
		}
		return issue(ctx, req)
	}
	var first, second apitypes.CertificateWithJob
	f.call("POST", "/certificates", map[string]any{"names": []string{"a.example.com"}}, 202, &first)
	<-started
	f.call("POST", "/certificates", map[string]any{"names": []string{"a.example.com"}, "ca": "sectigo"}, 202, &second)
	close(goOn)
	if job := f.waitJob(first.JobID); job.Status != store.JobDone || !strings.Contains(job.Log, "another certificate authority was chosen meanwhile") {
		t.Errorf("the first order: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	f.waitJob(second.JobID)
	c, err := f.db.GetCertificateByName(f.ctx, "a.example.com")
	all := orders()
	if err != nil || c.CA != "sectigo" || c.Status != store.CertValid || len(all) != 2 || all[0].EAB != nil || all[1].EAB == nil {
		t.Errorf("%+v %v, %d orders", c, err, len(all))
	}
}

// What a CA answers an order is put in words by whose fault it is.
func TestExplainCA(t *testing.T) {
	c := &store.Certificate{Name: "*.example.com", Names: []string{"*.example.com", "example.com"}, CA: "sectigo", DNSProvider: "cf"}
	plain := errors.New("dial tcp: no route to host")
	if got := explainCA(c, plain); got != plain {
		t.Errorf("no answer: %v", got)
	}
	if got := explainCA(&store.Certificate{Name: "a.example.com"}, plain); got != plain {
		t.Errorf("without an authority: %v", got)
	}
	if got := orderCommand(c); got != "mp ssl issue '*.example.com' example.com --dns cf" {
		t.Errorf("the command: %s", got)
	}
}

// A certificate one panel renews with a subscription's keys renews on, at
// the authority here with the same directory; without one, at Let's Encrypt,
// and the plan says so. The keys stay on the source.
func TestMigratedCertificateOfAnAuthority(t *testing.T) {
	const dir = "https://ca.example/dir"
	src := newSiteFixture(t)
	src.authority("auto-ssl", dir, "kid")
	alex, err := src.db.GetUserByLogin(src.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	src.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	pemCert, pemKey := keyCert(t, rsaKey(t, 3072), "Sectigo Limited", time.Now().Add(60*24*time.Hour), "shop.example.com")
	c := src.certOf(alex, store.CertKindACME, "shop.example.com")
	for p, content := range map[string]string{c.CertPath: pemCert, c.KeyPath: pemKey} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c.CA, c.DirectoryURL, c.AutoRenew = "auto-ssl", dir, true
	if err := src.db.UpsertCertificate(src.ctx, c); err != nil {
		t.Fatal(err)
	}
	bundle, err := src.s.buildMigrationBundle(src.ctx, alex, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Certificates) != 1 || bundle.Certificates[0].CA != "auto-ssl" || bundle.Certificates[0].DirectoryURL != dir {
		t.Fatalf("the bundle: %+v", bundle.Certificates)
	}
	if raw, _ := json.Marshal(bundle); strings.Contains(string(raw), eabKey) {
		t.Error("the subscription's key is in the bundle")
	}

	for name, tc := range map[string]struct {
		here    [][2]string // authorities: name, key id
		ca, dir string
		warns   bool
	}{
		"none here":              {nil, "", acme.LetsEncrypt, true},
		"another name":           {[][2]string{{"sectigo", "other"}}, "sectigo", dir, false},
		"two, one of the name":   {[][2]string{{"auto-ssl", "x"}, {"sectigo", "y"}}, "auto-ssl", dir, false},
		"two, none of the name":  {[][2]string{{"one", "x"}, {"two", "y"}}, "", acme.LetsEncrypt, true},
		"one of another address": {[][2]string{{"auto-ssl", ""}}, "", acme.LetsEncrypt, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSiteFixture(t)
			for _, a := range tc.here {
				at := dir
				if a[1] == "" {
					at = "https://elsewhere.example/dir"
				}
				f.authority(a[0], at, a[1]+"kid")
			}
			b := *bundle
			b.Certificates = slices.Clone(bundle.Certificates)
			v := &migrateVet{refused: map[any]string{}, skipped: map[any]string{}, auth: map[string]dbAuth{}}
			f.s.vetCerts(f.ctx, v, &b, map[string]bool{"shop.example.com": true}, 0)
			warned := slices.ContainsFunc(v.warnings, func(i apitypes.MigrationIssue) bool {
				return strings.Contains(i.Text, "which this panel does not have: it renews at Let's Encrypt here")
			})
			if mc := b.Certificates[0]; warned != tc.warns || mc.Kind != store.CertKindACME || !mc.AutoRenew {
				t.Errorf("the plan: %+v, warnings %v", mc, v.warnings)
			}
			u, _ := f.db.GetUserByLogin(f.ctx, "alex")
			f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
			if err := f.s.importCertificate(f.ctx, u, b.Certificates[0]); err != nil {
				t.Fatal(err)
			}
			got, err := f.db.GetCertificateByName(f.ctx, "shop.example.com")
			if err != nil || got.CA != tc.ca || got.DirectoryURL != tc.dir || got.Kind != store.CertKindACME || !got.AutoRenew {
				t.Errorf("%+v %v", got, err)
			}
		})
	}
}

// The answers of the API are for administrators.
func TestAuthoritiesAreTheAdministrators(t *testing.T) {
	f := newSiteFixture(t)
	f.userWithPassword("bob", "bob-password", 1501)
	f.loginAs("bob", "bob-password")
	for _, r := range [][2]string{{http.MethodGet, "/ssl/authorities"}, {http.MethodPost, "/ssl/authorities"}, {http.MethodPut, "/ssl/authorities"}, {http.MethodPut, "/ssl/authorities/x"}, {http.MethodDelete, "/ssl/authorities/x"}} {
		if status, body := f.do(r[0], r[1], map[string]any{"name": "x", "default": "letsencrypt", "eab_kid": "k", "eab_hmac_key": eabKey}); status != http.StatusForbidden {
			t.Errorf("%s %s: %d %s", r[0], r[1], status, body)
		}
	}
}
