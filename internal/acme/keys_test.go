package acme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
)

// A key type an order names is ordered as one of the three the minimum
// allows: the old ec256 and rsa2048 move up (and say so), anything else is
// refused.
func TestNormalizeKeyType(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		upgraded bool
		lego     certcrypto.KeyType
	}{
		{"", "ec384", false, certcrypto.EC384},
		{"ec384", "ec384", false, certcrypto.EC384},
		{"EC384", "ec384", false, certcrypto.EC384},
		{"rsa3072", "rsa3072", false, certcrypto.RSA3072},
		{"rsa4096", "rsa4096", false, certcrypto.RSA4096},
		{"ec256", "ec384", true, certcrypto.EC384},
		{"rsa2048", "rsa3072", true, certcrypto.RSA3072},
	} {
		got, up, err := NormalizeKeyType(tc.in)
		if err != nil || got != tc.want || up != tc.upgraded || legoKeyType(got) != tc.lego {
			t.Errorf("%q: %q upgraded %v (%v), lego %s; want %q %v %s", tc.in, got, up, err, legoKeyType(got), tc.want, tc.upgraded, tc.lego)
		}
	}
	for _, bad := range []string{"rsa1024", "ec521", "ed25519", "rsa", "p384"} {
		if got, _, err := NormalizeKeyType(bad); err == nil {
			t.Errorf("%q is ordered as %q, want an error", bad, got)
		}
	}
	if DefaultKeyType != KeyTypes[0] {
		t.Errorf("the default %s is not the first of %v", DefaultKeyType, KeyTypes)
	}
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

// leafPEM is a certificate for k's public half, signed by a P-384 CA key
// (a leaf's key and its issuer's are not the same thing).
func leafPEM(t *testing.T, k crypto.Signer) []byte {
	t.Helper()
	ca := ecKey(t, elliptic.P384())
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "key.example.com"}, DNSNames: []string{"key.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), ca)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// The minimum is ECDSA P-384 (P-521 too) or RSA of 3072 bits and more; P-256,
// RSA-2048 (and one bit short of 3072) and Ed25519 are below it — read from a
// key and from a certificate alike.
func TestKeyStrength(t *testing.T) {
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	// An RSA modulus of 3071 bits: a key one bit short of the minimum.
	short := rsaKey(t, 3071)
	for _, tc := range []struct {
		key  crypto.Signer
		name string
		ok   bool
		text string
	}{
		{ecKey(t, elliptic.P256()), "ec256", false, "ECDSA P-256"},
		{ecKey(t, elliptic.P384()), "ec384", true, "ECDSA P-384"},
		{ecKey(t, elliptic.P521()), "ec521", true, "ECDSA P-521"},
		{rsaKey(t, 2048), "rsa2048", false, "RSA-2048"},
		{short, "rsa3071", false, "RSA-3071"},
		{rsaKey(t, 3072), "rsa3072", true, "RSA-3072"},
		{rsaKey(t, 4096), "rsa4096", true, "RSA-4096"},
		{edPriv, "ed25519", false, "Ed25519"},
	} {
		name, ok := KeyStrength(tc.key.Public())
		if name != tc.name || ok != tc.ok || KeyTypeText(name) != tc.text {
			t.Errorf("key %s: %s ok %v (%s), want %s %v (%s)", tc.name, name, ok, KeyTypeText(name), tc.name, tc.ok, tc.text)
		}
		cert := leafPEM(t, tc.key)
		if name, ok, err := LeafKeyPEM(cert); err != nil || name != tc.name || ok != tc.ok {
			t.Errorf("certificate of %s: %s ok %v (%v)", tc.name, name, ok, err)
		}
		if info, err := ParseCertificatePEM(cert); err != nil || info.Key != tc.name || info.KeyOK != tc.ok {
			t.Errorf("parsed certificate of %s: %+v (%v)", tc.name, info, err)
		}
	}
	if name, ok := KeyStrength("not a key"); name != "unknown" || ok {
		t.Errorf("a key of no known kind: %s %v", name, ok)
	}
	if _, _, err := LeafKeyPEM([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")); err == nil {
		t.Error("a PEM without a certificate")
	}
}

// What an ACME record orders next for the key its certificate has: RSA stays
// RSA, at 3072 bits or at 4096 for a larger one, and everything else is
// ECDSA P-384 (Let's Encrypt does not sign P-521).
func TestOrderKeyType(t *testing.T) {
	for leaf, want := range map[string]string{
		"ec256": "ec384", "ec384": "ec384", "ec521": "ec384", "ed25519": "ec384", "unknown": "ec384", "": "ec384",
		"rsa2048": "rsa3072", "rsa3072": "rsa3072", "rsa4096": "rsa4096", "rsa8192": "rsa4096",
	} {
		if got := OrderKeyType(leaf); got != want {
			t.Errorf("%s: orders %s, want %s", leaf, got, want)
		}
	}
}

// A new ACME account's key is P-384; one already on disk, P-256 from an older
// panel, is kept as it is: another key would be another account.
func TestAccountKeyCurve(t *testing.T) {
	m := New(t.TempDir(), t.TempDir(), t.TempDir(), "test", nil)
	acct, created, err := loadOrCreateAccount(m.accountDir("https://acme.example/dir", "a@example.com"), "a@example.com")
	if err != nil || !created {
		t.Fatalf("new account: created %v (%v)", created, err)
	}
	if k, ok := acct.key.(*ecdsa.PrivateKey); !ok || k.Curve != elliptic.P384() {
		t.Fatalf("a new account key: %T", acct.key)
	}
	dir := m.accountDir("https://old.example/dir", "a@example.com")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	old, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(old)
	if err := os.WriteFile(filepath.Join(dir, "account.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	acct, created, err = loadOrCreateAccount(m.accountDir("https://old.example/dir", "a@example.com"), "a@example.com")
	if err != nil || created {
		t.Fatalf("the old account: created %v (%v)", created, err)
	}
	if k, ok := acct.key.(*ecdsa.PrivateKey); !ok || k.Curve != elliptic.P256() || !k.Equal(old) {
		t.Error("an account's key on disk must be kept")
	}
}
