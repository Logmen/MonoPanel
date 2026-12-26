package acme

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"monopanel/internal/acme/acmetest"
)

var testKey = base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef-the-key"))

// subscriptionCA is a CA with two subscriptions whose challenges are read
// from the manager's webroot, and the manager.
func subscriptionCA(t *testing.T) (*acmetest.CA, string, *Manager) {
	t.Helper()
	dir := t.TempDir()
	m := New(filepath.Join(dir, "acme"), filepath.Join(dir, "webroot"), filepath.Join(dir, "certs"), "test", nil)
	ca := acmetest.New("Sectigo Limited")
	ca.Subscriptions = map[string][]string{"Kid-One": {"example.kz", "shop.example.kz"}, "kid-one": {"other.kz"}}
	ca.Keys = map[string]string{"Kid-One": testKey, "kid-one": testKey}
	ca.Fetch = func(_ context.Context, _, path string) (string, error) {
		b, err := os.ReadFile(filepath.Join(m.Webroot, path))
		return string(b), err
	}
	srv := httptest.NewTLSServer(ca)
	t.Cleanup(srv.Close)
	trust := filepath.Join(dir, "server.pem")
	if err := os.WriteFile(trust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEGO_CA_CERTIFICATES", trust)
	return ca, srv.URL + "/directory", m
}

func accountFiles(t *testing.T, m *Manager) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(filepath.Join(m.Dir, "accounts"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(m.Dir, p)
			out = append(out, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The keys are taken as people paste them, and told apart from what is no
// key before the CA is asked.
func TestParseEAB(t *testing.T) {
	std := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\xfb\xff", 20)))
	if !strings.ContainsAny(std, "+/") {
		t.Fatal("the sample has none of base64's own characters")
	}
	for _, c := range []struct{ kid, hmac, want, err string }{
		{" kid_1 \n", testKey, testKey, ""},
		{"kid", testKey[:20] + "\n  " + testKey[20:] + " ", testKey, ""},
		{"kid", std, strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(std), "="), ""},
		{"", testKey, "", "EAB MAC ID) is missing"},
		{"two words", testKey, "", "one word"},
		{"ключ", testKey, "", "one word"},
		{strings.Repeat("a", 257), testKey, "", "one word"},
		{"kid", "", "", "EAB MAC key) is missing"},
		{"kid", "не ключ", "", "not base64"},
		{"kid", "c2hvcnQ", "", "too short (5 bytes of 32"},
	} {
		got, err := ParseEAB(c.kid, c.hmac)
		switch {
		case c.err == "" && (err != nil || got.HMAC != c.want || got.KID != strings.TrimSpace(c.kid)):
			t.Errorf("%q %q: %+v %v", c.kid, c.hmac, got, err)
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err) || strings.Contains(err.Error(), "c2hvcnQ")):
			t.Errorf("%q: %v, want %q", c.kid, err, c.err)
		}
	}
}

// Keys are proved by registering an account with them: wrong ones change
// nothing, good ones put a new account in the place of the old one.
func TestRegisterProvesTheKeys(t *testing.T) {
	ca, directory, m := subscriptionCA(t)
	good := EAB{KID: "Kid-One", HMAC: testKey}
	url, err := m.Register(directory, "", good)
	if err != nil || !strings.HasSuffix(url, "/account/0") {
		t.Fatalf("%q %v", url, err)
	}
	files := accountFiles(t, m)
	if len(files) != 2 || !strings.Contains(files[0], "/eab-") {
		t.Fatalf("the account's files: %v", files)
	}
	key, _ := os.ReadFile(filepath.Join(m.Dir, files[0]))
	for name, bad := range map[string]EAB{
		"another key":   {KID: "Kid-One", HMAC: base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 40)))},
		"an unknown id": {KID: "nobody", HMAC: testKey},
	} {
		_, err := m.Register(directory, "", bad)
		detail, refused := Refused(err)
		if err == nil || !refused || !strings.Contains(detail, "external account binding") {
			t.Errorf("%s: %v (%q %v)", name, err, detail, refused)
		}
	}
	if now, _ := os.ReadFile(filepath.Join(m.Dir, files[0])); string(now) != string(key) || len(accountFiles(t, m)) != 2 {
		t.Fatalf("a refusal changed the account: %v", accountFiles(t, m))
	}
	if url, err = m.Register(directory, "ops@example.com", good); err != nil || !strings.HasSuffix(url, "/account/1") {
		t.Fatalf("the same keys again: %q %v", url, err)
	}
	if now, _ := os.ReadFile(filepath.Join(m.Dir, files[0])); string(now) == string(key) || len(accountFiles(t, m)) != 2 || ca.AccountsOf("Kid-One") != 2 {
		t.Fatalf("no new account: %v, %d at the CA", accountFiles(t, m), ca.AccountsOf("Kid-One"))
	}
	// Key ids differ by case: two subscriptions, two accounts.
	if _, err := m.Register(directory, "", EAB{KID: "kid-one", HMAC: testKey}); err != nil || len(accountFiles(t, m)) != 4 {
		t.Fatalf("the second subscription: %v %v", err, accountFiles(t, m))
	}
	if err := m.Forget(directory, "Kid-One"); err != nil || len(accountFiles(t, m)) != 2 {
		t.Fatalf("forget: %v %v", err, accountFiles(t, m))
	}
	// No CA at all: not a refusal.
	if _, err := m.Register("https://127.0.0.1:1/directory", "", good); err == nil {
		t.Error("registered with nobody")
	} else if _, refused := Refused(err); refused {
		t.Errorf("no connection is no refusal: %v", err)
	}
	// A CA has no directory before its first account and after its last one.
	if err := m.Forget(directory, "kid-one"); err != nil {
		t.Fatal(err)
	}
	if left, err := os.ReadDir(filepath.Join(m.Dir, "accounts")); err != nil || len(left) != 0 {
		t.Errorf("left without accounts: %v %v", left, err)
	}
}

// An order goes to the subscription's account and brings its certificate,
// also when the CA takes its time; what is not in the subscription is
// refused in the CA's words, and a site that does not answer is not taken
// for a refusal.
func TestIssueWithASubscription(t *testing.T) {
	ca, directory, m := subscriptionCA(t)
	eab := &EAB{KID: "Kid-One", HMAC: testKey}
	if _, err := m.Register(directory, "", *eab); err != nil {
		t.Fatal(err)
	}
	var logs []string
	logf := func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	ca.Lock()
	ca.Processing = 2 * time.Second
	ca.Unlock()
	req := IssueRequest{Names: []string{"example.kz", "www.example.kz"}, Email: "ops@example.com", Directory: directory, EAB: eab, Logf: logf}
	res, err := m.Issue(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if res.CertInfo.IssuerOrg != "Sectigo Limited" || !sameSet(res.CertInfo.Names, req.Names) || res.CertInfo.Key != "ec384" {
		t.Fatalf("the certificate: %+v", res.CertInfo)
	}
	if chain, err := os.ReadFile(res.CertPath); err != nil || strings.Count(string(chain), "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("the chain: %v", err)
	}
	if ca.AccountsOf("Kid-One") != 1 || !strings.Contains(strings.Join(logs, "\n"), "ACME account: "+strings.TrimSuffix(directory, "directory")+"account/0") {
		t.Fatalf("the order used another account: %d, %q", ca.AccountsOf("Kid-One"), logs)
	}
	ca.Lock()
	ca.Processing = 0
	ca.Unlock()

	req.Names = []string{"stranger.kz"}
	_, err = m.Issue(context.Background(), req)
	if detail, refused := Refused(err); !refused || detail != "The domain stranger.kz is not in the subscription" {
		t.Errorf("a name out of the subscription: %v (%q %v)", err, detail, refused)
	}
	req.Names = []string{"shop.example.kz"}
	ca.Lock()
	fetch := ca.Fetch
	ca.Fetch = func(context.Context, string, string) (string, error) { return "<html>parked</html>", nil }
	ca.Unlock()
	_, err = m.Issue(context.Background(), req)
	if _, refused := Refused(err); err == nil || refused || !strings.Contains(err.Error(), "answered something else than the challenge") {
		t.Errorf("a site that is not here: %v (refused: %v)", err, refused)
	}
	ca.Lock()
	ca.Fetch = fetch
	ca.Unlock()

	// The account's files are gone (a data directory put back without them):
	// the keys make another one.
	if err := m.Forget(directory, "Kid-One"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Issue(context.Background(), req); err != nil || ca.AccountsOf("Kid-One") != 2 {
		t.Fatalf("without the account's files: %v, %d accounts", err, ca.AccountsOf("Kid-One"))
	}

	// Without the keys such a CA is not asked for anything.
	req.EAB = nil
	if _, err := m.Issue(context.Background(), req); err == nil || !strings.Contains(err.Error(), "mp ssl ca add") {
		t.Errorf("without keys: %v", err)
	}
}

func sameSet(a, b []string) bool {
	seen := map[string]bool{}
	for _, n := range a {
		seen[n] = true
	}
	for _, n := range b {
		if !seen[n] {
			return false
		}
	}
	return len(a) == len(b)
}
