package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// selfSignedWith makes a self-signed certificate with the given serial and
// organization, and its key (PEM).
func selfSignedWith(t *testing.T, serial *big.Int, org string, names ...string) (cert, key []byte) {
	t.Helper()
	return selfSignedOn(t, elliptic.P384(), serial, org, names...)
}

// selfSignedOn is selfSignedWith with a key on the given curve.
func selfSignedOn(t *testing.T, curve elliptic.Curve, serial *big.Int, org string, names ...string) (cert, key []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: names[0], Organization: []string{org}}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: k})
}

// The serial is written as openssl and the CA write it: a first byte below
// 0x10 keeps its zero (new.qaj.kz: 092AADA5… was shown as 92aada5…).
func TestSerialKeepsItsLeadingZero(t *testing.T) {
	for hexs, want := range map[string]string{
		"092aada53e924f0afb23b9d5c43c3af0": "092AADA53E924F0AFB23B9D5C43C3AF0",
		"8a01":                             "8A01",
		"3f2c":                             "3F2C",
		"5":                                "05",
	} {
		n, _ := new(big.Int).SetString(hexs, 16)
		cert, _ := selfSignedWith(t, n, "Example", "serial.example.com")
		info, err := ParseCertificatePEM(cert)
		if err != nil || info.Serial != want {
			t.Errorf("%s: serial %q (%v), want %q", hexs, info.Serial, err, want)
		}
	}
}

// A name the certificate carries twice, or in capitals, is listed once.
func TestParsedNamesOnce(t *testing.T) {
	cert, _ := selfSignedWith(t, big.NewInt(9), "Example", "b.ttl.example.net", "B.TTL.example.net.", "aa.ttl.example.net", "b.ttl.example.net")
	info, err := ParseCertificatePEM(cert)
	if err != nil || !slices.Equal(info.Names, []string{"b.ttl.example.net", "aa.ttl.example.net"}) {
		t.Errorf("names %v (%v)", info.Names, err)
	}
}

// The panel's own self-signed certificate is made again when one of the
// host's names or addresses is missing from it (an address moved, one more),
// or its key does not go with it; the same names in another order, a name it
// carries that the host gave up (a VIP that went to the other node: every
// certificate made again is a new fingerprint), or a certificate the panel
// did not make, stay.
func TestSelfSignedStale(t *testing.T) {
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "panel.crt"), filepath.Join(dir, "panel.key")
	names := []string{"new.qaj.example", "10.14.16.163", "2001:db8::163"}
	if err := WriteSelfSigned(cp, kp, names); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(kp); st.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", st.Mode())
	}
	if st, _ := os.Stat(cp); st.Mode().Perm() != 0o644 {
		t.Errorf("certificate mode %v", st.Mode())
	}
	for _, tc := range []struct {
		names []string
		stale bool
	}{
		{names, false},
		{[]string{"2001:db8:0:0::163", "10.14.16.163", "New.Qaj.Example.", "localhost", "127.0.0.1"}, false},
		{[]string{"new.qaj.example", "10.14.16.162", "2001:db8::163"}, true},                 // the address moved
		{[]string{"new.qaj.example", "10.14.16.163", "10.14.16.162", "2001:db8::163"}, true}, // one more
		{[]string{"new.qaj.example", "2001:db8::163"}, false},                                // one given up
		{[]string{"new.qaj.example"}, false},                                                 // all given up
		{[]string{"panel.qaj.example", "10.14.16.163", "2001:db8::163"}, true},               // another hostname
	} {
		if got := SelfSignedFileStale(cp, kp, tc.names); got != tc.stale {
			t.Errorf("%v: stale %v, want %v", tc.names, got, tc.stale)
		}
	}
	info, err := ParseCertificateFile(cp)
	if err != nil || !slices.Equal(info.Names, []string{"new.qaj.example", "localhost", "10.14.16.163", "2001:db8::163", "127.0.0.1"}) {
		t.Errorf("names %v (%v)", info.Names, err)
	}

	// A key of another pair under the name: made again.
	other := filepath.Join(dir, "other.key")
	if err := WriteSelfSigned(filepath.Join(dir, "other.crt"), other, names); err != nil {
		t.Fatal(err)
	}
	if !SelfSignedFileStale(cp, other, names) {
		t.Error("a key that does not go with the certificate")
	}

	// The panel's own, but on P-256 as up to 0.9.15: below the minimum,
	// made again once; the new one is P-384 and stays.
	weakCert, weakKey := selfSignedOn(t, elliptic.P256(), big.NewInt(8), SelfSignedOrg, "new.qaj.example", "localhost")
	if !SelfSignedStale(weakCert, weakKey, []string{"new.qaj.example"}) {
		t.Error("the panel's own P-256 certificate is below the minimum and must be made again")
	}
	if info.Key != "ec384" || !info.KeyOK {
		t.Errorf("a new self-signed certificate's key: %s (ok %v), want ec384", info.Key, info.KeyOK)
	}

	// Somebody else's self-signed certificate, and files that are not there.
	cert, key := selfSignedWith(t, big.NewInt(7), "Example Ops", "panel.qaj.example")
	if SelfSignedStale(cert, key, names) {
		t.Error("a certificate the panel did not make")
	}
	if SelfSignedFileStale(filepath.Join(dir, "none.crt"), kp, names) {
		t.Error("no certificate")
	}
}
