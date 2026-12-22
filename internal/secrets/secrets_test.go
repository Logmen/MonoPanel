package secrets

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret.key")
	os.WriteFile(p, []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"), 0o600)
	b, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := b.Encrypt("hunter2")
	if enc == "hunter2" || enc == "" {
		t.Fatal("not encrypted")
	}
	dec, err := b.Decrypt(enc)
	if err != nil || dec != "hunter2" {
		t.Fatalf("decrypt: %q %v", dec, err)
	}
	if _, err := b.Decrypt("v1:garbage"); err == nil {
		t.Fatal("garbage accepted")
	}
	if e, _ := b.Encrypt(""); e != "" {
		t.Fatal("empty must stay empty")
	}
	os.WriteFile(p, []byte("short"), 0o600)
	if _, err := Open(p); err == nil {
		t.Fatal("short key accepted")
	}
}

// A MAC is the same at every call, and another one for another purpose,
// another split of the parts and another panel's key.
func TestMAC(t *testing.T) {
	open := func(key string) *Box {
		p := filepath.Join(t.TempDir(), "secret.key")
		os.WriteFile(p, []byte(key), 0o600)
		b, err := Open(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := open("0123456789abcdef0123456789abcdef")
	seen := map[string]string{string(b.MAC("a", "x", "yz")): "itself"}
	if _, same := seen[string(b.MAC("a", "x", "yz"))]; !same {
		t.Error("two calls differ")
	}
	for what, mac := range map[string][]byte{
		"another purpose": b.MAC("b", "x", "yz"),
		"another split":   b.MAC("a", "xy", "z"),
		"fewer parts":     b.MAC("a", "xyz"),
		"another key":     open("fedcba9876543210fedcba9876543210").MAC("a", "x", "yz"),
	} {
		if len(mac) != 32 {
			t.Errorf("%s: %d bytes", what, len(mac))
		}
		if other, taken := seen[string(mac)]; taken {
			t.Errorf("%s has the MAC of %s", what, other)
		}
		seen[string(mac)] = what
	}
}
