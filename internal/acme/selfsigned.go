package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// SelfSignedOrg is the organization of the certificates EnsureSelfSigned
// makes: it tells the panel's own fallback from a certificate somebody put
// in its place, which the panel never makes again.
const SelfSignedOrg = "MonoPanel self-signed"

// EnsureSelfSigned creates an ECDSA P-384 self-signed certificate when the
// files are missing. names may contain hostnames and IP addresses.
func EnsureSelfSigned(certPath, keyPath string, names []string) (created bool, err error) {
	if _, err := os.Stat(certPath); err == nil {
		if _, err := os.Stat(keyPath); err == nil {
			return false, nil
		}
	}
	if err := WriteSelfSigned(certPath, keyPath, names); err != nil {
		return false, err
	}
	return true, nil
}

// selfSignedNames are the names a self-signed certificate for names
// carries, in order and once each: names, then localhost and 127.0.0.1.
func selfSignedNames(names []string) (dns []string, ips []net.IP) {
	seen := map[string]bool{}
	for _, n := range append(append([]string{}, names...), "localhost", "127.0.0.1") {
		n = strings.TrimSpace(n)
		if ip := net.ParseIP(n); ip != nil {
			n = ip.String()
		} else {
			n = NormalizeName(n)
		}
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, n)
		}
	}
	return dns, ips
}

// WriteSelfSigned makes a new self-signed certificate for names and writes
// it over certPath and keyPath, each through a temporary file renamed into
// place: a reader never sees half a file, and a symlink under the name is
// replaced, not written through.
func WriteSelfSigned(certPath, keyPath string, names []string) error {
	// P-384: the certificate minimum holds for the panel's own fallback too.
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "MonoPanel", Organization: []string{SelfSignedOrg}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	tmpl.DNSNames, tmpl.IPAddresses = selfSignedNames(names)
	if len(tmpl.DNSNames) > 0 {
		tmpl.Subject.CommonName = tmpl.DNSNames[0]
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	for _, p := range []string{certPath, keyPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
	}
	if err := atomicWrite(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	return atomicWrite(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

// SelfSignedStale says whether a certificate and its key (PEM) are a
// self-signed certificate of the panel's own (SelfSignedOrg) that has to be
// made again: a name or an address of names is missing from it — the host
// got another address (an IP moved, mp site move-ip) or another name — or
// the key does not go with it. A name it carries that names no longer has
// is no reason: an address that went to the other node (a keepalived VIP)
// or with a tunnel comes back, and every certificate made again is a new
// fingerprint, which the browsers that accepted the old one warn about. A
// certificate of anybody else's, or one that does not parse, is left alone
// (false).
func SelfSignedStale(certPEM, keyPEM []byte, names []string) bool {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return false
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !slices.Equal(leaf.Subject.Organization, []string{SelfSignedOrg}) || leaf.Issuer.String() != leaf.Subject.String() {
		return false
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return true
	}
	if _, ok := KeyStrength(leaf.PublicKey); !ok {
		return true
	}
	dns, ips := selfSignedNames(names)
	return !subset(dns, normalizedDNS(leaf.DNSNames)) || !subset(ipStrings(ips), ipStrings(leaf.IPAddresses))
}

// SelfSignedFileStale is SelfSignedStale for the files of a pair; files
// that cannot be read are left alone.
func SelfSignedFileStale(certPath, keyPath string, names []string) bool {
	cert, err := os.ReadFile(certPath)
	if err != nil {
		return false
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return false
	}
	return SelfSignedStale(cert, key, names)
}

func normalizedDNS(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, NormalizeName(n))
	}
	return out
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

// subset reports whether every one of a is in b.
func subset(a, b []string) bool {
	for _, n := range a {
		if !slices.Contains(b, n) {
			return false
		}
	}
	return true
}
