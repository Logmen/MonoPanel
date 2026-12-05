package api

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/acme"
	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/config"
	"monopanel/internal/store"
)

// keyCert makes a certificate for names with the given key, issued by an
// organization (Let's Encrypt's name is all a certificate needs to look like
// one of theirs), valid until notAfter.
func keyCert(t *testing.T, priv crypto.Signer, org string, notAfter time.Time, names ...string) (cert, key string) {
	t.Helper()
	subject := pkix.Name{CommonName: names[0]}
	if org != "" {
		subject.Organization = []string{org}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: subject, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}))
}

// issuedCert is a certificate for names with the key priv, issued by a CA
// whose name is issuer (P-384): an issuer that differs from the subject, as
// Let's Encrypt's intermediates.
func issuedCert(t *testing.T, issuer pkix.Name, priv crypto.Signer, names ...string) (cert, key string) {
	t.Helper()
	caKey := ecKey(t, elliptic.P384())
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: issuer, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 3, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, priv.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}))
}

func ecKey(t *testing.T, c elliptic.Curve) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func rsaKey(t *testing.T, bits int) crypto.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// acmeRecord stores an ACME certificate that renews itself, its files with
// the given key, valid for the given time.
func (f *siteFixture) acmeRecord(name string, priv crypto.Signer, valid time.Duration, keyType string) *store.Certificate {
	f.t.Helper()
	cert, key := keyCert(f.t, priv, "Let's Encrypt", time.Now().Add(valid), name)
	dir := filepath.Join(f.t.TempDir(), name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		f.t.Fatal(err)
	}
	cp, kp := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	os.WriteFile(cp, []byte(cert), 0o600) //nolint:errcheck // a test's temporary file
	os.WriteFile(kp, []byte(key), 0o600)  //nolint:errcheck // a test's temporary file
	na := time.Now().Add(valid)
	c := &store.Certificate{Name: name, Names: []string{name}, Kind: store.CertKindACME, DirectoryURL: acme.LetsEncryptStaging, KeyType: keyType,
		AutoRenew: true, Status: store.CertValid, NotAfter: &na, CertPath: cp, KeyPath: kp}
	if err := f.db.UpsertCertificate(f.ctx, c); err != nil {
		f.t.Fatal(err)
	}
	return c
}

// A new upload — bought, or Let's Encrypt's without auto-renew, which the
// panel never orders again — has to meet the minimum: the refusal names
// the key it has and the minimum. One the panel renews itself is taken
// whatever its key and orders at the minimum (ec256 → ec384, rsa2048 →
// rsa3072); its renewal goes to the directory that issued it.
func TestCertificateImportMinimum(t *testing.T) {
	f := newSiteFixture(t)
	year := time.Now().Add(365 * 24 * time.Hour)
	imp := func(cert, key string, extra map[string]any, status int) store.Certificate {
		t.Helper()
		body := map[string]any{"certificate": cert, "private_key": key}
		for k, v := range extra {
			body[k] = v
		}
		var c store.Certificate
		if status != http.StatusCreated {
			code, raw := f.do(http.MethodPost, "/certificates/import", body)
			if code != status {
				t.Fatalf("import: %d %s", code, raw)
			}
			c.LastError = string(raw)
			return c
		}
		f.call(http.MethodPost, "/certificates/import", body, status, &c)
		return c
	}
	for _, tc := range []struct {
		name string
		key  crypto.Signer
		text string
	}{
		{"p256.example.com", ecKey(t, elliptic.P256()), "ECDSA P-256"},
		{"rsa2048.example.com", rsaKey(t, 2048), "RSA-2048"},
	} {
		cert, key := keyCert(t, tc.key, "Some CA", year, tc.name)
		refusal := imp(cert, key, nil, http.StatusUnprocessableEntity).LastError
		if !strings.Contains(refusal, "the certificate's key is "+tc.text+", below the minimum of ECDSA P-384 / RSA-3072") {
			t.Errorf("%s: %s", tc.name, refusal)
		}
	}
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	edCert, edKey := keyCert(t, edPriv, "Some CA", year, "ed.example.com")
	if code, raw := f.do(http.MethodPost, "/certificates/import", map[string]any{"certificate": edCert, "private_key": edKey}); code != http.StatusUnprocessableEntity {
		t.Errorf("Ed25519: %d %s", code, raw)
	}
	for _, tc := range []struct {
		name, keyType string
		key           crypto.Signer
	}{
		{"p384.example.com", "ec384", ecKey(t, elliptic.P384())},
		{"p521.example.com", "ec521", ecKey(t, elliptic.P521())},
		{"rsa3072.example.com", "rsa3072", rsaKey(t, 3072)},
	} {
		cert, key := keyCert(t, tc.key, "Some CA", year, tc.name)
		c := imp(cert, key, nil, http.StatusCreated)
		if c.Kind != store.CertKindCustom || c.KeyType != tc.keyType || c.LeafKey != tc.keyType || c.BelowMinimum {
			t.Errorf("%s: %+v", tc.name, c)
		}
	}

	// Let's Encrypt's, renewed by the panel: taken, ordered at the minimum,
	// replaced ahead of time.
	cert, key := keyCert(t, ecKey(t, elliptic.P256()), "Let's Encrypt", year, "le.example.com")
	c := imp(cert, key, nil, http.StatusCreated)
	if c.Kind != store.CertKindACME || c.KeyType != "ec384" || c.LeafKey != "ec256" || !c.BelowMinimum || !c.EarlyRenewal || c.DirectoryURL != acme.LetsEncrypt {
		t.Errorf("Let's Encrypt P-256: %+v", c)
	}
	cert, key = keyCert(t, rsaKey(t, 2048), "Let's Encrypt", year, "lersa.example.com")
	if c := imp(cert, key, nil, http.StatusCreated); c.KeyType != "rsa3072" || c.LeafKey != "rsa2048" {
		t.Errorf("Let's Encrypt RSA-2048: %+v", c)
	}
	cert, key = keyCert(t, ecKey(t, elliptic.P256()), "(STAGING) Let's Encrypt", year, "staging.example.com")
	if c := imp(cert, key, nil, http.StatusCreated); c.DirectoryURL != acme.LetsEncryptStaging {
		t.Errorf("a staging certificate renews at the staging CA: %+v", c)
	}
	// Today's staging intermediates keep O=Let's Encrypt and say "(STAGING)"
	// in the common name alone (the testbed's of 2026-12: "(STAGING)
	// Baloney Bulgur YE2"): one taken for a real CA's would be renewed ahead
	// of time at the real CA.
	cert, key = issuedCert(t, pkix.Name{Country: []string{"US"}, Organization: []string{"Let's Encrypt"}, CommonName: "(STAGING) Baloney Bulgur YE2"}, ecKey(t, elliptic.P256()), "stagingy.example.com")
	if c := imp(cert, key, nil, http.StatusCreated); c.Kind != store.CertKindACME || c.DirectoryURL != acme.LetsEncryptStaging {
		t.Errorf("a staging certificate of Gen Y renews at the staging CA: %+v", c)
	}
	cert, key = issuedCert(t, pkix.Name{Country: []string{"US"}, Organization: []string{"Let's Encrypt"}, CommonName: "YE2"}, ecKey(t, elliptic.P384()), "prody.example.com")
	if c := imp(cert, key, nil, http.StatusCreated); c.DirectoryURL != acme.LetsEncrypt {
		t.Errorf("a certificate of the real CA renews there: %+v", c)
	}
	// Without auto-renew nobody replaces it: refused like a bought one.
	cert, key = keyCert(t, ecKey(t, elliptic.P256()), "Let's Encrypt", year, "manual.example.com")
	if refusal := imp(cert, key, map[string]any{"auto_renew": false}, http.StatusUnprocessableEntity).LastError; !strings.Contains(refusal, "below the minimum") {
		t.Errorf("Let's Encrypt without auto-renew: %s", refusal)
	}
}

// A move never fails for a certificate's key: the site keeps answering by
// HTTPS. One the panel renews orders at the minimum; any other keeps its
// key in the record and the doctor names it.
func TestMigratedCertificateBelowMinimum(t *testing.T) {
	f := newSiteFixture(t)
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	year := time.Now().Add(365 * 24 * time.Hour)
	for _, tc := range []struct {
		domain, org, kind, keyType string
	}{
		{"le.example.org", "Let's Encrypt", store.CertKindACME, "ec384"},
		{"bought.example.org", "Some CA", store.CertKindCustom, "ec256"},
	} {
		f.createSite(map[string]any{"domain": tc.domain, "user": "alex", "php_version": "8.4", "ssl": "none"})
		cert, key := keyCert(t, ecKey(t, elliptic.P256()), tc.org, year, tc.domain)
		if err := f.s.importCertificate(f.ctx, alex, apitypes.MigrationCert{Name: tc.domain, Names: []string{tc.domain}, Kind: tc.kind, AutoRenew: tc.kind == store.CertKindACME, Cert: cert, Key: key}); err != nil {
			t.Fatalf("%s: %v", tc.domain, err)
		}
		c, err := f.db.GetCertificateByName(f.ctx, tc.domain)
		if err != nil || c.Kind != tc.kind || c.KeyType != tc.keyType {
			t.Errorf("%s: %+v %v", tc.domain, c, err)
		}
		// Waiting for the early renewal alone asks nothing of the
		// administrator: ok, with the count.
		if tc.kind == store.CertKindACME {
			if got := f.doctorCheck("certificate minimum"); got != "ok: 1 below ECDSA P-384 / RSA-3072: 1 renewed ahead of time by the panel, a few a day" {
				t.Errorf("doctor with only a waiting certificate: %q", got)
			}
		}
	}
	got := f.doctorCheck("certificate minimum")
	if got != "warn: 2 below ECDSA P-384 / RSA-3072: 1 renewed ahead of time by the panel, a few a day; 1 imported: import one with a stronger key (mp ssl import)" {
		t.Errorf("doctor: %q", got)
	}
	p := f.tlsPolicyNow()
	if p.BelowMinimum != 2 || p.WaitingEarlyRenewal != 1 || p.ImportedBelowMinimum != 1 || p.EarlyFailed != 0 {
		t.Errorf("policy counts: %+v", p)
	}
	// A test certificate of Let's Encrypt's staging CA (Gen Y: "(STAGING)"
	// in the common name only) moves with its directory.
	f.createSite(map[string]any{"domain": "staging.example.org", "user": "alex", "php_version": "8.4", "ssl": "none"})
	cert, key := issuedCert(t, pkix.Name{Organization: []string{"Let's Encrypt"}, CommonName: "(STAGING) Baloney Bulgur YE2"}, ecKey(t, elliptic.P256()), "staging.example.org")
	if err := f.s.importCertificate(f.ctx, alex, apitypes.MigrationCert{Name: "staging.example.org", Names: []string{"staging.example.org"}, Kind: store.CertKindACME, AutoRenew: true, Cert: cert, Key: key}); err != nil {
		t.Fatal(err)
	}
	if c, err := f.db.GetCertificateByName(f.ctx, "staging.example.org"); err != nil || c.DirectoryURL != acme.LetsEncryptStaging {
		t.Errorf("a migrated staging certificate: %+v %v", c, err)
	}
}

// The key type an imported or older record orders next.
func TestOrderKeyTypes(t *testing.T) {
	for _, tc := range []struct{ leaf, acmeKind, other string }{
		{"ec256", "ec384", "ec256"},
		{"ec384", "ec384", "ec384"},
		{"ec521", "ec384", "ec521"}, // Let's Encrypt signs no P-521
		{"rsa2048", "rsa3072", "rsa2048"},
		{"rsa3072", "rsa3072", "rsa3072"},
		{"rsa4096", "rsa4096", "rsa4096"},
		{"rsa8192", "rsa4096", "rsa8192"},
		{"ed25519", "ec384", "ed25519"},
	} {
		if got := importedKeyType(tc.leaf, true); got != tc.acmeKind {
			t.Errorf("ACME %s orders %s, want %s", tc.leaf, got, tc.acmeKind)
		}
		if got := importedKeyType(tc.leaf, false); got != tc.other {
			t.Errorf("custom %s: %s", tc.leaf, got)
		}
	}
	for in, want := range map[string]string{"": "ec384", "ec256": "ec384", "rsa2048": "rsa3072", "rsa4096": "rsa4096", "ec521": "ec384", "rsa8192": "rsa4096"} {
		if got := orderKeyTypeOf(&store.Certificate{KeyType: in}); got != want {
			t.Errorf("orderKeyTypeOf(%q) = %q, want %q", in, got, want)
		}
	}
	if orderKeyTypeOf(nil) != acme.DefaultKeyType {
		t.Error("a new record")
	}
}

// One default everywhere: the store's, the ACME client's, the API's.
func TestDefaultKeyTypeAgrees(t *testing.T) {
	if store.DefaultCertKeyType != acme.DefaultKeyType || acme.KeyTypes[0] != acme.DefaultKeyType {
		t.Fatalf("store %s, acme %s %v", store.DefaultCertKeyType, acme.DefaultKeyType, acme.KeyTypes)
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[apitypes.IssueCertificateRequest](), reflect.TypeFor[apitypes.PanelTLSIssueRequest]()} {
		f, _ := typ.FieldByName("KeyType")
		if f.Tag.Get("default") != acme.DefaultKeyType {
			t.Errorf("%s: default %q", typ.Name(), f.Tag.Get("default"))
		}
		enum := strings.Split(f.Tag.Get("enum"), ",")
		for _, k := range append(slices.Clone(acme.KeyTypes), "ec256", "rsa2048") {
			if !slices.Contains(enum, k) {
				t.Errorf("%s: %s missing from the enum %v", typ.Name(), k, enum)
			}
		}
	}
}

// An order that names ec256 or rsa2048 — a billing integration or a script
// of the 0.9.15 days — is not refused: it is ordered one step up, and the
// job says so. Anything else is refused.
func TestIssueUpgradesOldKeyTypes(t *testing.T) {
	f := newSiteFixture(t)
	f.s.SetLookup(func(context.Context, string) ([]string, error) { return nil, errNXDOMAIN })
	for _, tc := range []struct{ asked, ordered, note string }{
		{"ec256", "ec384", "key type ec256 is below the minimum (ECDSA P-384 / RSA-3072): ordering ec384"},
		{"rsa2048", "rsa3072", "key type rsa2048 is below the minimum (ECDSA P-384 / RSA-3072): ordering rsa3072"},
		{"", "ec384", ""},
		{"rsa4096", "rsa4096", ""},
	} {
		name := "k" + tc.asked + ".example.com"
		body := map[string]any{"names": []string{name}, "staging": true, "email": "ops@example.com"}
		if tc.asked != "" {
			body["key_type"] = tc.asked
		}
		var out struct {
			Certificate store.Certificate `json:"certificate"`
			JobID       int64             `json:"job_id"`
		}
		f.call(http.MethodPost, "/certificates", body, http.StatusAccepted, &out)
		if out.Certificate.KeyType != tc.ordered {
			t.Errorf("%q: the record orders %s", tc.asked, out.Certificate.KeyType)
		}
		job := f.waitJob(out.JobID)
		if tc.note != "" && !strings.Contains(job.Log, tc.note) || tc.note == "" && strings.Contains(job.Log, "below the minimum") {
			t.Errorf("%q: job log\n%s", tc.asked, job.Log)
		}
	}
	if code, raw := f.do(http.MethodPost, "/certificates", map[string]any{"names": []string{"x.example.com"}, "key_type": "rsa1024"}); code != http.StatusUnprocessableEntity {
		t.Errorf("rsa1024: %d %s", code, raw)
	}

	// A record of an older database that still says ec256 (the migration
	// moved every one up; a restore of an old dump would not).
	old := f.acmeRecord("old.example.com", ecKey(t, elliptic.P256()), 10*24*time.Hour, "ec256")
	var ref apitypes.JobRef
	f.call(http.MethodPost, "/certificates/"+itoa(old.ID)+"/renew", nil, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); !strings.Contains(job.Log, "key type ec256 is below the minimum (ECDSA P-384 / RSA-3072): ordering ec384") {
		t.Errorf("renewal of an ec256 record:\n%s", job.Log)
	}
}

// The early renewal picks the ACME certificates below the minimum that
// renew themselves, are valid and not yet due for the ordinary renewal,
// the oldest first, three at a time; one that failed waits a week.
func TestPickEarly(t *testing.T) {
	now := time.Now()
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	day := 24 * time.Hour
	c := func(id int64, notAfter time.Duration, mod func(*store.Certificate)) *store.Certificate {
		cert := &store.Certificate{ID: id, Name: "c" + itoa(id), Kind: store.CertKindACME, AutoRenew: true, Status: store.CertValid, BelowMinimum: true, NotAfter: at(notAfter)}
		if mod != nil {
			mod(cert)
		}
		return cert
	}
	certs := []*store.Certificate{
		c(1, 80*day, nil),
		c(2, 40*day, nil),
		c(3, 20*day, nil), // the ordinary renewal's, at the new key type
		c(4, 60*day, func(x *store.Certificate) { x.Kind = store.CertKindCustom }),
		c(5, 50*day, func(x *store.Certificate) { x.AutoRenew = false }),
		c(6, 45*day, func(x *store.Certificate) { x.BelowMinimum = false }),
		c(7, 42*day, func(x *store.Certificate) { x.LastError, x.LastAttempt = "early renewal waits", at(-2*day) }),
		c(8, 70*day, func(x *store.Certificate) { x.LastError, x.LastAttempt = "early renewal waits", at(-8*day) }),
		c(9, 41*day, func(x *store.Certificate) { x.Status = store.CertPending }),
		c(10, 75*day, nil),
	}
	var ids []int64
	for _, x := range pickEarly(certs, now) {
		ids = append(ids, x.ID)
	}
	if !slices.Equal(ids, []int64{2, 8, 10, 1}) {
		t.Errorf("picked %v, want [2 8 10 1]", ids)
	}
}

// finishedEarlyJobs waits until want cert.issue jobs have finished and
// says how many of them failed.
func (f *siteFixture) finishedEarlyJobs(want int) (finished, failed int) {
	f.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		jobs, _ := f.db.ListJobs(f.ctx, 100, "")
		finished, failed = 0, 0
		for _, j := range jobs {
			if j.Type == "cert.issue" && (j.Status == store.JobDone || j.Status == store.JobFailed) {
				finished++
				if j.Status == store.JobFailed {
					failed++
				}
			}
		}
		if finished >= want {
			return finished, failed
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("%d early jobs finished, want %d", finished, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The pace holds across the loop's runs and the API's restarts: a batch
// of three every 11 hours at most, the time kept in the store; one whose
// order failed waits a week; switched off, none. The records renew over
// DNS-01 with a provider that is not there: each job fails before any
// order, as a CA's refusal would.
func TestEarlyRenewalPace(t *testing.T) {
	f := newSiteFixture(t)
	for i := range 5 {
		c := f.acmeRecord("e"+itoa(int64(i))+".example.com", ecKey(t, elliptic.P256()), time.Duration(60+i)*24*time.Hour, "ec384")
		c.DNSProvider = "gone"
		if err := f.db.UpsertCertificate(f.ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	strong := f.acmeRecord("strong.example.com", ecKey(t, elliptic.P384()), 50*24*time.Hour, "ec384")
	now := time.Now()
	if n := f.s.renewEarly(f.ctx, now); n != 3 {
		t.Fatalf("first batch: %d", n)
	}
	f.finishedEarlyJobs(3)
	if n := f.s.renewEarly(f.ctx, now.Add(time.Hour)); n != 0 {
		t.Fatalf("an hour later: %d", n)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingEarlyRenewalLast); v == "" {
		t.Fatal("the batch's time is not kept")
	}
	certs, _ := f.db.ListCertificates(f.ctx)
	failed := 0
	for _, c := range certs {
		if strings.Contains(c.LastError, "DNS provider gone") {
			failed++
			if c.Status != store.CertValid {
				t.Errorf("%s: %s after a failed early renewal", c.Name, c.Status)
			}
		}
	}
	if failed != 3 {
		t.Errorf("%d early renewals failed, want 3", failed)
	}
	// Twelve hours on: the two that are left; the failed ones wait.
	if n := f.s.renewEarly(f.ctx, now.Add(12*time.Hour)); n != 2 {
		t.Fatalf("the second batch: %d", n)
	}
	f.finishedEarlyJobs(5)
	if n := f.s.renewEarly(f.ctx, now.Add(24*time.Hour)); n != 0 {
		t.Fatalf("a day on, all waiting after a failure: %d", n)
	}
	if c, _ := f.db.GetCertificate(f.ctx, strong.ID); c.LastError != "" {
		t.Errorf("the P-384 one was ordered: %+v", c)
	}
	// Off: nothing, whenever.
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"early_renewal": false}, http.StatusOK, nil)
	if n := f.s.renewEarly(f.ctx, now.Add(30*24*time.Hour)); n != 0 {
		t.Fatalf("off: %d", n)
	}
	var list []store.Certificate
	f.call(http.MethodGet, "/certificates", nil, http.StatusOK, &list)
	for _, c := range list {
		if c.Name != "strong.example.com" && (c.LeafKey != "ec256" || !c.BelowMinimum || c.EarlyRenewal) {
			t.Errorf("list with the early renewal off: %+v", c)
		}
	}
}

// waitHost makes the fixture's host 198.51.100.7 and 2001:db8::7, and
// answers DNS for the names the early renewal tests use.
func (f *siteFixture) waitHost() {
	f.s.SetHostIPs(func() []string { return []string{"198.51.100.7"} })
	f.s.SetHostIPv6s(func() []string { return []string{"2001:db8::7"} })
	f.s.SetLookup(func(_ context.Context, name string) ([]string, error) {
		switch name {
		case "here.example.com":
			return []string{"198.51.100.7"}, nil
		case "v6.example.com": // AAAA of this host only, written out long
			return []string{"2001:db8:0:0:0:0:0:7"}, nil
		case "cf.example.com":
			return []string{"104.16.1.1"}, nil
		case "gone.example.com":
			return nil, errNXDOMAIN
		}
		return []string{"203.0.113.9"}, nil
	})
}

// An early renewal over HTTP-01 waits while a name does not point here (a
// site moved here before its DNS, or one whose DNS moved away; a name that
// does not resolve; a wildcard, DNS-01 only): no job is made for it — the
// CA would refuse the order, and a failed job would stand in the jobs list
// and the doctor every week for nothing — it waits a week, valid, and its
// place in the batch goes to the next one. A name with an AAAA record of
// this host points here; one behind Cloudflare's proxy goes ahead.
func TestEarlyRenewalWaitsForDNS(t *testing.T) {
	f := newSiteFixture(t)
	f.waitHost()
	for name, want := range map[string]string{
		"here.example.com": "", "v6.example.com": "", "cf.example.com": "",
		"away.example.com":   "away.example.com does not point to this host (203.0.113.9, not 198.51.100.7, 2001:db8::7)",
		"gone.example.com":   "gone.example.com does not resolve",
		"*.wild.example.com": "is a wildcard: it renews through DNS-01 only",
	} {
		if got := f.s.earlyDNSWait(f.ctx, &store.Certificate{Name: name, Names: []string{name}}); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if got := f.s.earlyDNSWait(f.ctx, &store.Certificate{Name: "here.example.com", Names: []string{"here.example.com", "away.example.com"}}); !strings.Contains(got, "away.example.com does not point") {
		t.Errorf("one name of two away: %q", got)
	}
	if got := f.s.earlyDNSWait(f.ctx, &store.Certificate{Name: "away.example.com", Names: []string{"away.example.com"}, DNSProvider: "cf"}); got != "" {
		t.Errorf("DNS-01 need not point here: %q", got)
	}

	day := 24 * time.Hour
	var waiting []*store.Certificate
	for i, name := range []string{"away.example.com", "gone.example.com", "*.wild.example.com"} {
		waiting = append(waiting, f.acmeRecord(name, ecKey(t, elliptic.P256()), time.Duration(60+i)*day, "ec384"))
	}
	dns01 := f.acmeRecord("dns01.example.com", ecKey(t, elliptic.P256()), 70*day, "ec384")
	dns01.DNSProvider = "gone"
	if err := f.db.UpsertCertificate(f.ctx, dns01); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if n := f.s.renewEarly(f.ctx, now); n != 1 {
		t.Fatalf("queued %d, want only the DNS-01 one", n)
	}
	jobs, _ := f.db.ListJobs(f.ctx, 100, "")
	if len(jobs) != 1 || !strings.Contains(string(jobs[0].Payload), `"cert_id":`+itoa(dns01.ID)) {
		t.Errorf("jobs: %+v", jobs)
	}
	for _, w := range waiting {
		c, _ := f.db.GetCertificate(f.ctx, w.ID)
		if c.Status != store.CertValid || !strings.HasPrefix(c.LastError, earlyWaitPrefix) || c.LastAttempt == nil {
			t.Errorf("%s: %s %q", c.Name, c.Status, c.LastError)
		}
	}
	// They wait a week: the next batches pass them over.
	f.finishedEarlyJobs(1)
	if n := f.s.renewEarly(f.ctx, now.Add(12*time.Hour)); n != 0 {
		t.Errorf("12 hours on: %d", n)
	}
	if got := f.doctorCheck("certificate minimum"); got != "warn: 4 below ECDSA P-384 / RSA-3072: 4 renewed ahead of time by the panel, a few a day (4 not renewed on the last try, which waits a week: mp ssl list says why)" {
		t.Errorf("doctor: %q", got)
	}
}

// A run of the early renewal looks up the names of earlyRenewDNSChecks
// certificates at most: a host with many whose DNS moved away, or whose
// resolver does not answer, is not held up; the rest come in the next run.
func TestEarlyRenewalDNSChecksCapped(t *testing.T) {
	f := newSiteFixture(t)
	f.waitHost()
	lookups := 0
	f.s.SetLookup(func(context.Context, string) ([]string, error) { lookups++; return []string{"203.0.113.9"}, nil })
	for i := range earlyRenewDNSChecks + 2 {
		f.acmeRecord("away"+itoa(int64(i))+".example.com", ecKey(t, elliptic.P256()), time.Duration(60+i)*24*time.Hour, "ec384")
	}
	now := time.Now()
	if n := f.s.renewEarly(f.ctx, now); n != 0 || lookups != earlyRenewDNSChecks {
		t.Fatalf("queued %d after %d lookups, want 0 after %d", n, lookups, earlyRenewDNSChecks)
	}
	// Nothing was queued: the next run is not held back by the gap, and
	// looks up the two that are left.
	if n := f.s.renewEarly(f.ctx, now.Add(time.Minute)); n != 0 || lookups != earlyRenewDNSChecks+2 {
		t.Fatalf("the next run: queued %d, %d lookups", n, lookups)
	}
	if jobs, _ := f.db.ListJobs(f.ctx, 100, ""); len(jobs) != 0 {
		t.Errorf("%d jobs", len(jobs))
	}
}

// An early job that finds a name no longer pointing here when it runs
// (queued hours before) orders nothing and is done, not failed: the
// certificate stays valid and waits a week, and the doctor's jobs line
// stays ok — the early renewal is optional, nothing went wrong.
func TestEarlyJobWaitsWithoutFailing(t *testing.T) {
	f := newSiteFixture(t)
	f.waitHost()
	c := f.acmeRecord("away.example.com", ecKey(t, elliptic.P256()), 60*24*time.Hour, "ec384")
	job, err := f.s.jobs.Enqueue(f.ctx, "cert.issue", certIssuePayload{CertID: c.ID, Early: true})
	if err != nil {
		t.Fatal(err)
	}
	done := f.waitJob(job.ID)
	if done.Status != store.JobDone || !strings.Contains(done.Log, "early renewal waits: away.example.com does not point to this host") {
		t.Fatalf("%s %s\n%s", done.Status, done.Error, done.Log)
	}
	got, _ := f.db.GetCertificate(f.ctx, c.ID)
	if got.Status != store.CertValid || !strings.HasPrefix(got.LastError, earlyWaitPrefix) || got.CertPath != c.CertPath {
		t.Errorf("after the wait: %+v", got)
	}
	if line := f.doctorCheck("jobs"); !strings.HasPrefix(line, "ok") {
		t.Errorf("doctor jobs: %q", line)
	}
	if line := f.doctorCheck("certificate minimum"); !strings.Contains(line, "1 not renewed on the last try, which waits a week") {
		t.Errorf("doctor: %q", line)
	}
}

// An early job checks again when it runs: a certificate that meets the
// minimum by then (renewed meanwhile) is not ordered again.
func TestEarlyJobChecksAgain(t *testing.T) {
	f := newSiteFixture(t)
	c := f.acmeRecord("now-strong.example.com", ecKey(t, elliptic.P384()), 60*24*time.Hour, "ec384")
	job, err := f.s.jobs.Enqueue(f.ctx, "cert.issue", certIssuePayload{CertID: c.ID, Early: true})
	if err != nil {
		t.Fatal(err)
	}
	done := f.waitJob(job.ID)
	if done.Status != store.JobDone || !strings.Contains(done.Log, "nothing to order") {
		t.Fatalf("%s %s\n%s", done.Status, done.Error, done.Log)
	}
}

// oldSelfSigned writes a self-signed pair of the panel's own as panels up
// to 0.9.15 made it: ECDSA P-256.
func oldSelfSigned(t *testing.T, certPath, keyPath string, names ...string) {
	t.Helper()
	priv := ecKey(t, elliptic.P256())
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "MonoPanel", Organization: []string{acme.SelfSignedOrg}},
		DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := x509.MarshalECPrivateKey(priv.(*ecdsa.PrivateKey))
	if err := os.MkdirAll(filepath.Dir(certPath), 0o750); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: k}), 0o600) //nolint:errcheck // test
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644) //nolint:errcheck // test
}

func leafKeyOf(t *testing.T, certPath string) string {
	t.Helper()
	b, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	name, _, err := acme.LeafKeyPEM(b)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

// The panel's own self-signed fallbacks are made again at P-384: the mail
// server's at its next apply (the services reload with it), the panel's at
// its next load. A certificate of somebody else's under the same name
// stays.
func TestSelfSignedFallbacksMadeAgain(t *testing.T) {
	f := newSiteFixture(t)
	f.s.SetLookup(func(context.Context, string) ([]string, error) { return nil, nil })
	f.s.SetPortProbe(func(int, bool) (bool, string) { return true, "220 mail.example.com ESMTP" })
	if job := f.installMail(map[string]any{"hostname": "mail.example.com"}); job.Status != store.JobDone {
		t.Fatalf("mail install: %s %s", job.Status, job.Error)
	}
	cp, kp := filepath.Join(f.s.cfg.DataDir, "mail", "tls.crt"), filepath.Join(f.s.cfg.DataDir, "mail", "tls.key")
	if got := leafKeyOf(t, cp); got != "ec384" {
		t.Fatalf("a new mail self-signed certificate: %s", got)
	}
	// At the start of an upgraded panel, also where the groups of the mail
	// services stay as they were (OpenSSL 3.0: toolkit's Ubuntu 24.04).
	oldSelfSigned(t, cp, kp, "mail.example.com")
	n := len(f.agent.ConfigSets())
	f.s.refreshTLSPolicy(f.ctx)
	if got := leafKeyOf(t, cp); got != "ec384" {
		t.Fatalf("the mail self-signed certificate after the start: %s", got)
	}
	if !slices.ContainsFunc(f.agent.ConfigSets()[n:], func(s agent.ApplyConfigSetRequest) bool { return s.Force && s.Origin == "mail" }) {
		t.Error("the start did not reload postfix and dovecot with the new pair")
	}
	n = len(f.agent.ConfigSets())
	f.s.refreshTLSPolicy(f.ctx)
	if len(f.agent.ConfigSets()) != n {
		t.Errorf("a second start applied the mail configuration again: %d sets", len(f.agent.ConfigSets())-n)
	}
	oldSelfSigned(t, cp, kp, "mail.example.com")
	var ref apitypes.JobRef
	n = len(f.agent.ConfigSets())
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
	job := f.waitJob(ref.JobID)
	if job.Status != store.JobDone || !strings.Contains(job.Log, "self-signed certificate is made again with an ECDSA P-384 key") {
		t.Fatalf("mail.apply: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if got := leafKeyOf(t, cp); got != "ec384" {
		t.Fatalf("the mail self-signed certificate after an apply: %s", got)
	}
	if !slices.ContainsFunc(f.agent.ConfigSets()[n:], func(s agent.ApplyConfigSetRequest) bool { return s.Force && s.Origin == "mail" }) {
		t.Error("postfix and dovecot were not reloaded with the new pair")
	}
	// Somebody else's: left alone.
	theirs, theirKey := keyCert(t, ecKey(t, elliptic.P256()), "Their CA", time.Now().Add(time.Hour*24*30), "mail.example.com")
	os.WriteFile(cp, []byte(theirs), 0o644)   //nolint:errcheck // test
	os.WriteFile(kp, []byte(theirKey), 0o600) //nolint:errcheck // test
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); strings.Contains(job.Log, "made again") {
		t.Errorf("somebody else's certificate was replaced:\n%s", job.Log)
	}

	// The panel's own.
	pc, pk := f.s.cfg.TLSCertPath(), f.s.cfg.TLSKeyPath()
	oldSelfSigned(t, pc, pk, PanelNames(f.s.cfg)...)
	if err := f.s.tls.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := leafKeyOf(t, pc); got != "ec384" {
		t.Errorf("the panel's self-signed certificate after a reload: %s", got)
	}
}

// fakeOrders answers the ACME client's HTTP-01 check and its orders: an
// order gets a certificate with a key of the type it names, valid for 90
// days; one of a type below the minimum fails. Every name points here.
// orders lists what was ordered.
func (f *siteFixture) fakeOrders() (orders func() []acme.IssueRequest) {
	var mu sync.Mutex
	var got []acme.IssueRequest
	f.s.SetHostIPs(func() []string { return []string{"198.51.100.7"} })
	f.s.SetLookup(func(context.Context, string) ([]string, error) { return []string{"198.51.100.7"}, nil })
	f.s.acmeProbe = func(context.Context, string, string) error { return nil }
	f.s.acmeIssue = func(_ context.Context, req acme.IssueRequest) (*acme.Result, error) {
		mu.Lock()
		got = append(got, req)
		mu.Unlock()
		var priv crypto.Signer
		switch req.KeyType {
		case "ec384":
			priv = ecKey(f.t, elliptic.P384())
		case "rsa3072":
			priv = rsaKey(f.t, 3072)
		default:
			return nil, fmt.Errorf("an order of key type %q", req.KeyType)
		}
		na := time.Now().Add(90 * 24 * time.Hour)
		cert, key := keyCert(f.t, priv, "Let's Encrypt", na, req.Names...)
		dir, err := os.MkdirTemp(f.t.TempDir(), "order")
		if err != nil {
			return nil, err
		}
		cp, kp := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
		if err := os.WriteFile(cp, []byte(cert), 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(kp, []byte(key), 0o600); err != nil {
			return nil, err
		}
		return &acme.Result{Name: req.Names[0], Names: req.Names, CertPath: cp, KeyPath: kp, ChainPath: cp,
			CertInfo: &acme.CertInfo{Issuer: "Let's Encrypt", Serial: "0A", NotBefore: time.Now(), NotAfter: na}}, nil
	}
	return func() []acme.IssueRequest {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

// lastJobOf waits for the last job of a type and returns it done.
func (f *siteFixture) lastJobOf(typ string) *store.Job {
	f.t.Helper()
	jobs, err := f.db.ListJobs(f.ctx, 100, "")
	if err != nil {
		f.t.Fatal(err)
	}
	for _, j := range jobs {
		if j.Type == typ {
			return f.waitJob(j.ID)
		}
	}
	f.t.Fatalf("no %s job", typ)
	return nil
}

// Every order of a record moves its key type up to the minimum (ec256 →
// ec384, rsa2048 → rsa3072) and the record keeps the type it has — the
// renewal, the early renewal, the panel's own certificate's: a panel up to
// 0.9.15, back after a downgrade, renews it still (it refuses any other
// type). The API shows the type the next order uses and the key the
// certificate has. A record a move brought (mp migrate) orders at the
// minimum as well.
func TestOrdersAtTheMinimumKeepTheRecord(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Web.Hostname = "panel.example.com" })
	orders := f.fakeOrders()
	day := 24 * time.Hour
	stored := func(name string) string {
		t.Helper()
		c, err := f.db.GetCertificateByName(f.ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		return c.KeyType
	}
	lastOrder := func(name string) string {
		t.Helper()
		for _, o := range slices.Backward(orders()) {
			if o.Names[0] == name {
				return o.KeyType
			}
		}
		return ""
	}
	renew := func(c *store.Certificate) *store.Job {
		t.Helper()
		var ref apitypes.JobRef
		f.call(http.MethodPost, "/certificates/"+itoa(c.ID)+"/renew", nil, http.StatusAccepted, &ref)
		job := f.waitJob(ref.JobID)
		if job.Status != store.JobDone {
			t.Fatalf("%s: %s %s\n%s", c.Name, job.Status, job.Error, job.Log)
		}
		return job
	}

	for _, tc := range []struct {
		name, keyType, order string
		priv                 crypto.Signer
	}{
		{"ec.example.com", "ec256", "ec384", ecKey(t, elliptic.P256())},
		{"rsa.example.com", "rsa2048", "rsa3072", rsaKey(t, 2048)},
		{"new.example.com", "ec384", "ec384", ecKey(t, elliptic.P384())},
	} {
		c := f.acmeRecord(tc.name, tc.priv, 10*day, tc.keyType)
		job := renew(c)
		if got := lastOrder(tc.name); got != tc.order {
			t.Errorf("%s: ordered %q, want %q", tc.name, got, tc.order)
		}
		if got := stored(tc.name); got != tc.keyType {
			t.Errorf("%s: the record says %q after the renewal, want %q", tc.name, got, tc.keyType)
		}
		if up := tc.keyType != tc.order; up != strings.Contains(job.Log, "key type "+tc.keyType+" is below the minimum") {
			t.Errorf("%s: log\n%s", tc.name, job.Log)
		}
		var shown store.Certificate
		f.call(http.MethodGet, "/certificates/"+itoa(c.ID), nil, http.StatusOK, &shown)
		if shown.KeyType != tc.order || shown.LeafKey != tc.order || shown.BelowMinimum {
			t.Errorf("%s shown: key type %q, leaf %q, below %v", tc.name, shown.KeyType, shown.LeafKey, shown.BelowMinimum)
		}
	}

	// A record of a panel older still, without a key type: ordered at the
	// default, kept as what it meant then (ec256), which an older panel
	// takes; the store would make it the new default.
	blank := f.acmeRecord("blank.example.com", ecKey(t, elliptic.P256()), 10*day, "ec256")
	if _, err := f.db.SQL().ExecContext(f.ctx, `UPDATE certificates SET key_type='' WHERE id=?`, blank.ID); err != nil {
		t.Fatal(err)
	}
	renew(blank)
	if got := lastOrder("blank.example.com"); got != "ec384" {
		t.Errorf("blank: ordered %q", got)
	}
	if got := stored("blank.example.com"); got != "ec256" {
		t.Errorf("blank: the record says %q", got)
	}

	// mp ssl issue --key-type rsa4096 while a renewal of the record runs:
	// the record keeps the type asked for, which its queued order uses.
	asked := f.acmeRecord("asked.example.com", ecKey(t, elliptic.P256()), 10*day, "ec256")
	issue := f.s.acmeIssue
	f.s.acmeIssue = func(ctx context.Context, req acme.IssueRequest) (*acme.Result, error) {
		if req.Names[0] == "asked.example.com" {
			if _, err := f.db.SQL().ExecContext(ctx, `UPDATE certificates SET key_type='rsa4096' WHERE id=?`, asked.ID); err != nil {
				return nil, err
			}
		}
		return issue(ctx, req)
	}
	renew(asked)
	f.s.acmeIssue = issue
	if got, st := lastOrder("asked.example.com"), stored("asked.example.com"); got != "ec384" || st != "rsa4096" {
		t.Errorf("asked meanwhile: ordered %q, the record says %q", got, st)
	}

	// The early renewal: queued by the loop, the record shown with the
	// type it orders before and after.
	early := f.acmeRecord("early.example.com", ecKey(t, elliptic.P256()), 60*day, "ec256")
	var list []store.Certificate
	f.call(http.MethodGet, "/certificates", nil, http.StatusOK, &list)
	for _, c := range list {
		if c.Name == "early.example.com" && (c.KeyType != "ec384" || c.LeafKey != "ec256" || !c.EarlyRenewal) {
			t.Errorf("early before: %+v", c)
		}
	}
	job, err := f.s.jobs.Enqueue(f.ctx, "cert.issue", certIssuePayload{CertID: early.ID, Early: true})
	if err != nil {
		t.Fatal(err)
	}
	if done := f.waitJob(job.ID); done.Status != store.JobDone || !strings.Contains(done.Log, "the new certificate gets ECDSA P-384") {
		t.Fatalf("early: %s %s\n%s", done.Status, done.Error, done.Log)
	}
	if got, st := lastOrder("early.example.com"), stored("early.example.com"); got != "ec384" || st != "ec256" {
		t.Errorf("early: ordered %q, the record says %q", got, st)
	}

	// The panel's own certificate, renewed by the loop.
	f.acmeRecord("panel.example.com", ecKey(t, elliptic.P256()), 10*day, "ec256")
	f.s.renewDue(f.ctx)
	if done := f.lastJobOf("cert.issue"); done.Status != store.JobDone || !strings.Contains(done.Log, "panel HTTPS") {
		t.Fatalf("panel: %s %s\n%s", done.Status, done.Error, done.Log)
	}
	if got, st := lastOrder("panel.example.com"), stored("panel.example.com"); got != "ec384" || st != "ec256" {
		t.Errorf("panel: ordered %q, the record says %q", got, st)
	}

	// A move brings a Let's Encrypt certificate with a P-256 key: a new
	// record, which names the type it orders.
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	f.createSite(map[string]any{"domain": "moved.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	cert, key := keyCert(t, ecKey(t, elliptic.P256()), "Let's Encrypt", time.Now().Add(10*day), "moved.example.com")
	if err := f.s.importCertificate(f.ctx, alex, apitypes.MigrationCert{Name: "moved.example.com", Names: []string{"moved.example.com"}, Kind: store.CertKindACME, AutoRenew: true, Cert: cert, Key: key}); err != nil {
		t.Fatal(err)
	}
	moved, err := f.db.GetCertificateByName(f.ctx, "moved.example.com")
	if err != nil || moved.KeyType != "ec384" {
		t.Fatalf("moved: %+v %v", moved, err)
	}
	renew(moved)
	if got, st := lastOrder("moved.example.com"), stored("moved.example.com"); got != "ec384" || st != "ec384" {
		t.Errorf("moved: ordered %q, the record says %q", got, st)
	}
}

// A site's certificate extended to a new alias: the record keeps its key
// type, the order moves it up. An early renewal that waits (a name that did
// not point here) does not hold the extension back — it ordered nothing
// and failed nothing — while a failed order still does, for its back-off.
func TestSiteCertificateExtension(t *testing.T) {
	f := newSiteFixture(t)
	orders := f.fakeOrders()
	for _, tc := range []struct {
		domain, lastError string
		ordered           bool
	}{
		{"wait.example.com", earlyWaitPrefix + "wait.example.com does not point to this host (203.0.113.9, not 198.51.100.7)", true},
		{"failed.example.com", "acme: error: 429 :: too many failed authorizations recently", false},
	} {
		c := f.acmeRecord(tc.domain, ecKey(t, elliptic.P256()), 60*24*time.Hour, "ec256")
		if err := f.db.SetCertificateStatus(f.ctx, c.ID, store.CertValid, tc.lastError); err != nil {
			t.Fatal(err)
		}
		before := len(orders())
		f.createSite(map[string]any{"domain": tc.domain, "aliases": []string{"www." + tc.domain}, "user": "alex", "php_version": "8.4", "ssl": "auto"})
		got, err := f.db.GetCertificateByName(f.ctx, tc.domain)
		if err != nil {
			t.Fatal(err)
		}
		if !tc.ordered {
			if got.Status != store.CertValid || len(orders()) != before || got.LastError != tc.lastError {
				t.Errorf("%s: ordered within the back-off: %+v", tc.domain, got)
			}
			continue
		}
		if done := f.lastJobOf("cert.issue"); done.Status != store.JobDone {
			t.Fatalf("%s: %s %s\n%s", tc.domain, done.Status, done.Error, done.Log)
		}
		o := orders()
		if len(o) != before+1 || !slices.Equal(o[len(o)-1].Names, []string{tc.domain, "www." + tc.domain}) || o[len(o)-1].KeyType != "ec384" {
			t.Fatalf("%s: orders %+v", tc.domain, o[before:])
		}
		got, _ = f.db.GetCertificateByName(f.ctx, tc.domain)
		if got.KeyType != "ec256" || got.LastError != "" || len(got.Names) != 2 {
			t.Errorf("%s after the order: %+v", tc.domain, got)
		}
	}
}

// The mail host's certificate, ordered again over a record of an older
// panel's that failed: the record keeps its key type, the order moves it up.
func TestMailCertificateOrderKeepsTheRecord(t *testing.T) {
	f := newSiteFixture(t)
	orders := f.fakeOrders()
	f.s.SetPortProbe(func(int, bool) (bool, string) { return true, "220 mail.example.com ESMTP" })
	if err := f.db.UpsertCertificate(f.ctx, &store.Certificate{Name: "mail.example.com", Names: []string{"mail.example.com"}, Kind: store.CertKindACME,
		KeyType: "rsa2048", AutoRenew: true, Status: store.CertError, LastError: "acme: timeout"}); err != nil {
		t.Fatal(err)
	}
	if job := f.installMail(map[string]any{"hostname": "mail.example.com"}); job.Status != store.JobDone {
		t.Fatalf("mail install: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if done := f.lastJobOf("cert.issue"); done.Status != store.JobDone {
		t.Fatalf("order: %s %s\n%s", done.Status, done.Error, done.Log)
	}
	o := orders()
	if len(o) != 1 || o[0].KeyType != "rsa3072" {
		t.Fatalf("orders: %+v", o)
	}
	if c, err := f.db.GetCertificateByName(f.ctx, "mail.example.com"); err != nil || c.KeyType != "rsa2048" || c.Status != store.CertValid {
		t.Errorf("the record: %+v %v", c, err)
	}
}

// The counts of the certificates below the minimum are what the renewals
// will take: the early renewal the valid ones more than 30 days from their
// end (of which those whose try of the past week ordered nothing wait), and
// one being ordered; the ordinary renewal those within the 30 days, at the
// minimum (a failed try said); the imported ones; the rest the panel does
// not replace by itself.
func TestCertMinimumCounts(t *testing.T) {
	now := time.Now()
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	day := 24 * time.Hour
	acmeBelow := func(status string, left time.Duration, lastError string, attempt time.Duration) *store.Certificate {
		return &store.Certificate{Kind: store.CertKindACME, AutoRenew: true, BelowMinimum: true, EarlyRenewal: true, Status: status, NotAfter: at(left), LastError: lastError, LastAttempt: at(-attempt)}
	}
	certs := []*store.Certificate{
		acmeBelow(store.CertValid, 60*day, "", 0),                                                                                                            // waiting
		acmeBelow(store.CertValid, 60*day, earlyWaitPrefix+"x does not point", day),                                                                          // waiting, failed
		acmeBelow(store.CertValid, 60*day, "acme: 429", 8*day),                                                                                               // waiting: the week is over
		acmeBelow(store.CertPending, 60*day, "", 0),                                                                                                          // waiting: being ordered
		acmeBelow(store.CertValid, 10*day, "", 0),                                                                                                            // soon
		acmeBelow(store.CertValid, 10*day, "acme: timeout", 12*time.Hour),                                                                                    // soon, failed
		acmeBelow(store.CertError, -day, "acme: timeout", time.Hour),                                                                                         // soon, failed: run out
		{Kind: store.CertKindCustom, BelowMinimum: true, Status: store.CertValid, NotAfter: at(60 * day)},                                                    // imported
		{Kind: store.CertKindACME, BelowMinimum: true, Status: store.CertValid, NotAfter: at(60 * day)},                                                      // rest: no auto-renew
		{Kind: store.CertKindACME, AutoRenew: true, BelowMinimum: true, Status: store.CertValid, NotAfter: at(60 * day)},                                     // rest: early renewal off
		{Kind: store.CertKindACME, AutoRenew: true, Status: store.CertValid, NotAfter: at(10 * day), LastError: "acme: x"},                                   // meets the minimum
		{Kind: store.CertKindACME, AutoRenew: true, BelowMinimum: true, EarlyRenewal: true, Status: store.CertError, NotAfter: at(60 * day), LastError: "x"}, // rest: an error, not taken early
	}
	got := certMinimumCounts(certs, now)
	want := certMinimum{below: 11, waiting: 4, failed: 1, soon: 3, soonFailed: 2, imported: 1}
	if got != want || got.rest() != 3 {
		t.Errorf("counts %+v (rest %d), want %+v (rest 3)", got, got.rest(), want)
	}
	// What the early renewal takes (with it on) is the waiting ones that
	// are neither failed nor being ordered.
	n := 0
	for _, c := range pickEarly(certs, now) {
		if c.EarlyRenewal {
			n++
		}
	}
	if n != want.waiting-want.failed-1 {
		t.Errorf("picked %d", n)
	}
}

// The doctor's line: certificates that only wait — for the early renewal or
// the ordinary one within 30 days — are ok; a failed try of either is a
// warning, and the policy counts them apart.
func TestCertMinimumDoctorWithin30Days(t *testing.T) {
	f := newSiteFixture(t)
	day := 24 * time.Hour
	f.acmeRecord("early.example.com", ecKey(t, elliptic.P256()), 60*day, "ec256")
	soon := f.acmeRecord("soon.example.com", ecKey(t, elliptic.P256()), 10*day, "ec256")
	if got := f.doctorCheck("certificate minimum"); got != "ok: 2 below ECDSA P-384 / RSA-3072: 1 renewed ahead of time by the panel, a few a day; 1 renew within 30 days with ECDSA P-384 / RSA-3072" {
		t.Errorf("doctor: %q", got)
	}
	if err := f.db.SetCertificateStatus(f.ctx, soon.ID, store.CertValid, "acme: urn:ietf:params:acme:error:connection"); err != nil {
		t.Fatal(err)
	}
	if got := f.doctorCheck("certificate minimum"); got != "warn: 2 below ECDSA P-384 / RSA-3072: 1 renewed ahead of time by the panel, a few a day; 1 renew within 30 days with ECDSA P-384 / RSA-3072 (1 not renewed on the last try: mp ssl list says why)" {
		t.Errorf("doctor after a failed renewal: %q", got)
	}
	p := f.tlsPolicyNow()
	if p.BelowMinimum != 2 || p.WaitingEarlyRenewal != 1 || p.EarlyFailed != 0 || p.RenewSoon != 1 || p.RenewSoonFailed != 1 || p.ImportedBelowMinimum != 0 {
		t.Errorf("policy counts: %+v", p)
	}
}

// A certificate below the minimum within the 30 days before its end is the
// ordinary renewal's, at the minimum, with the early renewal on or off:
// renews_soon says so for mp ssl show and the Web UI, in step with the
// doctor's "renew within 30 days". early_renewal keeps its meaning (the
// early renewal is on and the certificate renews itself): pickEarly and the
// counts look at the end themselves.
func TestCertRenewsSoon(t *testing.T) {
	f := newSiteFixture(t)
	day := 24 * time.Hour
	f.acmeRecord("early.example.com", ecKey(t, elliptic.P256()), 60*day, "ec256")
	f.acmeRecord("soon.example.com", ecKey(t, elliptic.P256()), 10*day, "ec256")
	f.acmeRecord("strong.example.com", ecKey(t, elliptic.P384()), 10*day, "ec384")
	manual := f.acmeRecord("manual.example.com", ecKey(t, elliptic.P256()), 10*day, "ec256")
	manual.AutoRenew = false
	if err := f.db.UpsertCertificate(f.ctx, manual); err != nil {
		t.Fatal(err)
	}
	check := func(early bool) {
		t.Helper()
		var list []store.Certificate
		f.call(http.MethodGet, "/certificates", nil, http.StatusOK, &list)
		want := map[string][2]bool{ // renews_soon, early_renewal
			"early.example.com": {false, early}, "soon.example.com": {true, early}, "strong.example.com": {false, false}, "manual.example.com": {false, false},
		}
		for _, c := range list {
			if w, ok := want[c.Name]; ok && (c.RenewsSoon != w[0] || c.EarlyRenewal != w[1]) {
				t.Errorf("early renewal %v: %s renews_soon %v early_renewal %v, want %v", early, c.Name, c.RenewsSoon, c.EarlyRenewal, w)
			}
		}
		var one store.Certificate
		id := list[slices.IndexFunc(list, func(c store.Certificate) bool { return c.Name == "soon.example.com" })].ID
		f.call(http.MethodGet, fmt.Sprintf("/certificates/%d", id), nil, http.StatusOK, &one)
		if !one.RenewsSoon {
			t.Errorf("early renewal %v: GET /certificates/%d: %+v", early, id, one)
		}
	}
	check(true)
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"early_renewal": false}, http.StatusOK, nil)
	check(false)
}
