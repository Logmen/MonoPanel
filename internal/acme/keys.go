package acme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/go-acme/lego/v4/certcrypto"
)

// The certificate minimum: an ECDSA key on P-384 (or P-521) or an RSA key of
// 3072 bits or more. P-256 and RSA-2048 are what most CAs still issue, and
// browsers take them, but the panel's owner set a stronger floor for every
// key it makes or orders and for every certificate it is handed.
const (
	// DefaultKeyType is the key a new ACME order gets unless told otherwise.
	DefaultKeyType = "ec384"
	// Minimum names the floor in messages.
	Minimum = "ECDSA P-384 / RSA-3072"
	// minRSABits is the smallest RSA modulus the minimum allows.
	minRSABits = 3072
)

// KeyTypes are the key types an ACME order may name, the default first.
// Let's Encrypt signs ECDSA P-256/P-384 and RSA 2048/3072/4096 keys; P-521
// is not among them, so no order names it.
var KeyTypes = []string{"ec384", "rsa3072", "rsa4096"}

// NormalizeKeyType maps a requested key type to the one ordered. The empty
// type is the default; ec256 and rsa2048 — the only choices up to 0.9.15,
// which billing integrations and scripts still send — are below the minimum
// and are ordered as ec384 and rsa3072 instead (upgraded says so, for the
// job's log), not refused. Anything else is an error.
func NormalizeKeyType(s string) (canon string, upgraded bool, err error) {
	switch k := strings.ToLower(strings.TrimSpace(s)); k {
	case "":
		return DefaultKeyType, false, nil
	case "ec384", "rsa3072", "rsa4096":
		return k, false, nil
	case "ec256":
		return "ec384", true, nil
	case "rsa2048":
		return "rsa3072", true, nil
	}
	return "", false, fmt.Errorf("unsupported key type %q (%s)", s, strings.Join(KeyTypes, ", "))
}

// legoKeyType is the lego key type of a normalised one.
func legoKeyType(canon string) certcrypto.KeyType {
	switch canon {
	case "rsa3072":
		return certcrypto.RSA3072
	case "rsa4096":
		return certcrypto.RSA4096
	}
	return certcrypto.EC384
}

// KeyStrength names a public key the way the panel stores key types (ec256,
// ec384, ec521, rsa2048, rsa3072, …, ed25519) and says whether it meets the
// minimum. A key of a kind the panel does not know is "unknown", below it.
func KeyStrength(pub crypto.PublicKey) (name string, ok bool) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		bits := k.Curve.Params().BitSize
		return fmt.Sprintf("ec%d", bits), bits >= 384
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		return fmt.Sprintf("rsa%d", bits), bits >= minRSABits
	case ed25519.PublicKey:
		// A fine key, but no CA the panel orders from issues one and no
		// browser of today takes it; outside the minimum's two families.
		return "ed25519", false
	}
	return "unknown", false
}

// KeyTypeText names a key type for people: "ECDSA P-384", "RSA-3072".
func KeyTypeText(k string) string {
	switch {
	case strings.HasPrefix(k, "ec") && len(k) > 2:
		return "ECDSA P-" + k[2:]
	case strings.HasPrefix(k, "rsa") && len(k) > 3:
		return "RSA-" + k[3:]
	case k == "ed25519":
		return "Ed25519"
	}
	return k
}

// OrderKeyType is the key type an ACME record orders next for a certificate
// whose key is leaf (a KeyStrength name): the same family at the minimum or
// above — RSA stays RSA, a key already above the minimum keeps its size —
// and ECDSA P-384 for the rest (P-521, which Let's Encrypt does not sign, and
// keys of other kinds).
func OrderKeyType(leaf string) string {
	if strings.HasPrefix(leaf, "rsa") {
		var bits int
		if _, err := fmt.Sscanf(leaf, "rsa%d", &bits); err == nil {
			if bits > minRSABits {
				return "rsa4096"
			}
			return "rsa3072"
		}
	}
	return DefaultKeyType
}

// LeafKeyPEM reads the key of the first certificate of a PEM bundle.
func LeafKeyPEM(b []byte) (name string, ok bool, err error) {
	for rest := b; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return "", false, errors.New("no PEM certificate found")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", false, err
		}
		name, ok = KeyStrength(leaf.PublicKey)
		return name, ok, nil
	}
}
