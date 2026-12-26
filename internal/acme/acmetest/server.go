package acmetest

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"time"
)

// ServerCertificate is the certificate to serve the CA over TLS with, as
// name: signed by its root, so a client that trusts the root reaches both the
// CA and what it issues.
func (ca *CA) ServerCertificate(name string) tls.Certificate {
	key := newKey()
	leaf := sign(&x509.Certificate{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotAfter: time.Now().AddDate(0, 0, 90)}, ca.issuer, key.Public(), ca.key, 3)
	return tls.Certificate{Certificate: [][]byte{leaf.Raw, ca.issuer.Raw}, PrivateKey: key, Leaf: leaf}
}
