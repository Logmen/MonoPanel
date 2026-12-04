package pgpkey

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// The fixtures are the vendors' public key files as their sites served them
// on 2026-12-05; the expected values are what gpg --show-keys --with-colons
// printed for them.
const (
	mysqlFpr     = "BCA43417C3B485DD128EC6D4B7B3B788A8D3785C"
	mysqlCreated = 1698082010 // 2023-10-23
	mysql2023Exp = 1761154010 // 2025-10-22T17:26:50Z, the expiry apt and rpm-sequoia refuse
	mysql2025Exp = 1824293027 // 2027-10-23, the same key extended
	mysqlUID     = "MySQL Release Engineering <mysql-build@oss.oracle.com>"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func one(t *testing.T, data []byte) Key {
	t.Helper()
	keys, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 {
		t.Fatalf("%d keys, want 1: %+v", len(keys), keys)
	}
	return keys[0]
}

func TestParseMySQLKeys(t *testing.T) {
	for _, tc := range []struct {
		file    string
		expires int64
	}{
		{"RPM-GPG-KEY-mysql-2023", mysql2023Exp},
		{"RPM-GPG-KEY-mysql-2025", mysql2025Exp},
	} {
		k := one(t, fixture(t, tc.file))
		if k.Version != 4 || k.Fingerprint != mysqlFpr || k.KeyID() != "B7B3B788A8D3785C" || k.UserID != mysqlUID || k.Revoked {
			t.Errorf("%s: %+v", tc.file, k)
		}
		if k.Created.Unix() != mysqlCreated || k.Expires.Unix() != tc.expires {
			t.Errorf("%s: created %v expires %v, want %v and %v", tc.file, k.Created, k.Expires, time.Unix(mysqlCreated, 0).UTC(), time.Unix(tc.expires, 0).UTC())
		}
	}
}

// The binary form of the same key reads the same: apt keyrings are either.
func TestParseBinary(t *testing.T) {
	bin := dearmored(t, fixture(t, "RPM-GPG-KEY-mysql-2025"))
	if k := one(t, bin); k.Fingerprint != mysqlFpr || k.Expires.Unix() != mysql2025Exp {
		t.Fatalf("binary: %+v", k)
	}
	// Sury's apt.gpg is a binary keyring of one key with a subkey.
	k := one(t, fixture(t, "sury-apt.gpg"))
	if k.Fingerprint != "15058500A0235D97F5D10063B188E2B695BD4743" || k.Expires.Unix() != 1833274803 {
		t.Fatalf("sury: %+v", k)
	}
}

// nginx.org's file holds three keys, the old one with an expiry.
func TestParseSeveralKeys(t *testing.T) {
	keys, err := Parse(fixture(t, "nginx_signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		fpr     string
		expires int64
	}{
		{"8540A6F18833A80E9C1653A42FD21310B49F6B46", 0},
		{"573BFD6B3D8FBC641079A6ABABF5BD827BD9BF62", 1811172661},
		{"9E9BE90EACBCDE69FE9B204CBCDCD8A38D88A2B3", 0},
	}
	if len(keys) != len(want) {
		t.Fatalf("%d keys: %+v", len(keys), keys)
	}
	for i, w := range want {
		k := keys[i]
		exp := int64(0)
		if !k.Expires.IsZero() {
			exp = k.Expires.Unix()
		}
		if k.Fingerprint != w.fpr || exp != w.expires {
			t.Errorf("key %d: %s expires %d, want %s %d", i, k.Fingerprint, exp, w.fpr, w.expires)
		}
	}
}

func TestCheck(t *testing.T) {
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	k2025, k2023 := fixture(t, "RPM-GPG-KEY-mysql-2025"), fixture(t, "RPM-GPG-KEY-mysql-2023")
	if k, err := Check(k2025, mysqlFpr, now); err != nil || k.Expires.Unix() != mysql2025Exp {
		t.Fatalf("the 2025 key: %+v %v", k, err)
	}
	// The fingerprint as gpg prints it for people, in groups and lower case.
	if _, err := Check(k2025, "bca4 3417 c3b4 85dd 128e  c6d4 b7b3 b788 a8d3 785c", now); err != nil {
		t.Fatalf("grouped fingerprint: %v", err)
	}
	_, err := Check(k2023, mysqlFpr, now)
	if !errors.Is(err, ErrExpired) || !strings.Contains(err.Error(), "2025-10-22") {
		t.Fatalf("the 2023 key now: %v", err)
	}
	// Before its expiry the 2023 key was fine.
	if _, err := Check(k2023, mysqlFpr, time.Unix(mysql2023Exp-1, 0)); err != nil {
		t.Fatalf("the 2023 key before its expiry: %v", err)
	}
	if _, err := Check(k2023, mysqlFpr, time.Unix(mysql2023Exp, 0)); !errors.Is(err, ErrExpired) {
		t.Fatalf("the 2023 key at its expiry: %v", err)
	}
	// The 2025 key once it runs out too.
	if _, err := Check(k2025, mysqlFpr, time.Unix(mysql2025Exp+1, 0)); !errors.Is(err, ErrExpired) {
		t.Fatalf("the 2025 key after 2027-10-23: %v", err)
	}
	// Another vendor's key under the MySQL name.
	_, err = Check(fixture(t, "sury-apt.gpg"), mysqlFpr, now)
	if !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), "15058500A0235D97F5D10063B188E2B695BD4743") {
		t.Fatalf("Sury's key for MySQL's: %v", err)
	}
	// A second key beside the right one would be trusted for the
	// repository as well.
	both := append(append([]byte{}, k2025...), fixture(t, "sury-apt.gpg")...)
	if _, err := Check(both, mysqlFpr, now); err == nil {
		t.Fatal("binary after armored: accepted")
	}
	// Parse, for the doctor, reads what it can of such a file.
	if k := one(t, both); k.Fingerprint != mysqlFpr {
		t.Fatalf("parse of armored and binary: %+v", k)
	}
	if _, err := Check(append([]byte("Oracle's key\n"), k2025...), mysqlFpr, now); err == nil {
		t.Fatal("text before the armor: accepted")
	}
	both = append(append([]byte{}, k2025...), fixture(t, "nginx_signing.key")...)
	if _, err := Check(both, mysqlFpr, now); !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), "4 keys") {
		t.Fatalf("MySQL's and nginx's keys in one file: %v", err)
	}
	if _, err := Check([]byte("<html>Not Found</html>"), mysqlFpr, now); err == nil {
		t.Fatal("an HTML page: accepted")
	}
	if _, err := Check(nil, mysqlFpr, now); !errors.Is(err, ErrMismatch) {
		t.Fatalf("an empty file: %v", err)
	}
}

func TestCheckRevoked(t *testing.T) {
	pk := packetsOf(t, dearmored(t, fixture(t, "RPM-GPG-KEY-mysql-2025")))
	rev := sigPacket(0x20, time.Now(), 0, mysqlFpr, true)
	data := join(append([]packet{pk[0], rev}, pk[1:]...))
	k, err := Check(data, mysqlFpr, time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC))
	if !errors.Is(err, ErrRevoked) || !k.Revoked {
		t.Fatalf("revoked: %+v %v", k, err)
	}
	// A revocation somebody else made is not the owner's.
	rev = sigPacket(0x20, time.Now(), 0, strings.Repeat("AB", 20), true)
	if k := one(t, join(append([]packet{pk[0], rev}, pk[1:]...))); k.Revoked {
		t.Fatal("a revocation by another key counted")
	}
	// What follows a subkey is about the subkey: a stray revocation there
	// is not the primary key's.
	rev = sigPacket(0x20, time.Now(), 0, mysqlFpr, true)
	if pk[len(pk)-2].tag != tagPublicSubkey {
		t.Fatalf("fixture layout: packet %d is %d", len(pk)-2, pk[len(pk)-2].tag)
	}
	if k := one(t, join(append(append([]packet{}, pk...), rev))); k.Revoked {
		t.Fatal("a signature after the subkey revoked the primary key")
	}
}

// The newest self-signature decides the expiry: an extension adds one, and
// the older one may stay in the file.
func TestNewestSelfSignature(t *testing.T) {
	pk := packetsOf(t, dearmored(t, fixture(t, "RPM-GPG-KEY-mysql-2023")))
	uidEnd := 3 // key, user ID, its self-signature
	if pk[0].tag != tagPublicKey || pk[1].tag != tagUserID || pk[2].tag != tagSignature {
		t.Fatalf("fixture layout: %d %d %d", pk[0].tag, pk[1].tag, pk[2].tag)
	}
	with := func(extra ...packet) Key {
		var all []packet
		all = append(all, pk[:uidEnd]...)
		all = append(all, extra...)
		all = append(all, pk[uidEnd:]...)
		return one(t, join(all))
	}
	created := time.Unix(mysqlCreated, 0)
	// A newer self-signature without an expiry: valid for good.
	if k := with(sigPacket(0x13, time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC), 0, mysqlFpr, true)); !k.Expires.IsZero() {
		t.Fatalf("newer self-signature without expiry: expires %v", k.Expires)
	}
	// A key expiry in the unhashed area, which the signature does not
	// cover and anybody may add to, counts for nothing.
	forged := sigPacket(0x13, time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC), 0, mysqlFpr, true)
	forged.body = withUnhashed(t, forged.body, sub32(subKeyExpires, 86400))
	if k := with(forged); !k.Expires.IsZero() {
		t.Fatalf("an expiry in the unhashed area counted: expires %v", k.Expires)
	}
	// A newer one with an expiry, issuer named by the key ID alone in the
	// unhashed area, as older tools write it.
	ext := uint32(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC).Sub(created) / time.Second)
	if k := with(sigPacket(0x13, time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC), ext, mysqlFpr[24:], false)); k.Expires.Year() != 2030 {
		t.Fatalf("newer self-signature by key ID: expires %v", k.Expires)
	}
	// An older self-signature after the newest one changes nothing.
	if k := with(sigPacket(0x13, time.Unix(mysqlCreated-3600, 0), 86400, mysqlFpr, true)); k.Expires.Unix() != mysql2023Exp {
		t.Fatalf("older self-signature: expires %v", k.Expires)
	}
	// Somebody else's certification of the user ID says nothing of the
	// key's expiry.
	if k := with(sigPacket(0x10, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), ext, strings.Repeat("CD", 20), true)); k.Expires.Unix() != mysql2023Exp {
		t.Fatalf("third-party certification: expires %v", k.Expires)
	}
	// A subkey's binding signature is the subkey's expiry, not the key's.
	sub := -1
	for i, p := range pk {
		if p.tag == tagPublicSubkey {
			sub = i
		}
	}
	if sub < 0 {
		t.Fatal("no subkey in the fixture")
	}
	var all []packet
	all = append(all, pk[:sub+1]...)
	all = append(all, sigPacket(0x18, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), ext, mysqlFpr, true))
	all = append(all, pk[sub+1:]...)
	if k := one(t, join(all)); k.Expires.Unix() != mysql2023Exp {
		t.Fatalf("subkey binding: expires %v", k.Expires)
	}
}

func TestV6Key(t *testing.T) {
	// A v6 key packet: version, creation, algorithm (27, Ed25519), the
	// length of the key material and the material.
	body := []byte{6, 0x65, 0x36, 0xac, 0xda, 27, 0, 0, 0, 32}
	body = append(body, bytes.Repeat([]byte{7}, 32)...)
	k, err := parseKey(body)
	if err != nil {
		t.Fatal(err)
	}
	// RFC 9580 5.5.4.3: SHA-256 over 0x9B, the 4-octet length and the body.
	if len(k.Fingerprint) != 64 || k.KeyID() != k.Fingerprint[:16] {
		t.Fatalf("v6 fingerprint %q, key ID %q", k.Fingerprint, k.KeyID())
	}
	exp := uint32(400 * 24 * 3600)
	sig := packet{tag: tagSignature, body: v6Sig(0x1f, time.Unix(0x6536acdb, 0), exp, k.Fingerprint)}
	data := join([]packet{{tag: tagPublicKey, body: body}, sig})
	got := one(t, data)
	if got.Fingerprint != k.Fingerprint || got.Expires.Sub(got.Created) != time.Duration(exp)*time.Second {
		t.Fatalf("v6 key: %+v", got)
	}
}

func TestMalformed(t *testing.T) {
	good := fixture(t, "RPM-GPG-KEY-mysql-2025")
	bin := dearmored(t, good)
	cases := map[string][]byte{
		"truncated binary": bin[:len(bin)-10],
		"text":             []byte("hello\n"),
		"no end line":      good[:len(good)-40],
		"secret key":       join([]packet{{tag: tagSecretKey, body: []byte{4, 0, 0, 0, 0, 1}}}),
		"signature first":  join([]packet{sigPacket(0x13, time.Now(), 0, mysqlFpr, true)}),
		"bad base64":       bytes.Replace(good, []byte("mQINBGU2"), []byte("mQ!NBGU2"), 1),
		// One character of the body changed: base64 still, the checksum
		// tells.
		"damaged":           bytes.Replace(good, []byte("mQINBGU2rNoBEACSi5t0"), []byte("mQINBGU2rNoBEACSi5t1"), 1),
		"a signature block": []byte("-----BEGIN PGP SIGNATURE-----\n\niQ==\n-----END PGP SIGNATURE-----\n"),
	}
	for name, data := range cases {
		if bytes.Equal(data, good) {
			t.Fatalf("%s: the fixture did not change", name)
		}
		if _, err := Parse(data); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// Armor without the optional checksum line and with CRLF line ends.
	var lines []string
	for _, l := range strings.Split(string(good), "\n") {
		if strings.HasPrefix(l, "=") {
			continue
		}
		lines = append(lines, l)
	}
	if k := one(t, []byte(strings.Join(lines, "\r\n"))); k.Fingerprint != mysqlFpr {
		t.Fatalf("no checksum, CRLF: %+v", k)
	}
}

// dearmored is the binary form of an armored fixture, decoded here
// independently of dearmor.
func dearmored(t *testing.T, armored []byte) []byte {
	t.Helper()
	var b64 strings.Builder
	in := false
	for _, l := range strings.Split(string(armored), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "-----BEGIN"):
			in = true
		case strings.HasPrefix(l, "-----END"):
			in = false
		case in && l != "" && !strings.HasPrefix(l, "=") && !strings.Contains(l, ": "):
			b64.WriteString(l)
		}
	}
	raw, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func packetsOf(t *testing.T, data []byte) []packet {
	t.Helper()
	p, err := packets(data)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// join writes packets with new-format headers.
func join(pkts []packet) []byte {
	var out []byte
	for _, p := range pkts {
		out = append(out, 0xc0|byte(p.tag))
		switch n := len(p.body); {
		case n < 192:
			out = append(out, byte(n))
		case n < 8384:
			n -= 192
			out = append(out, byte(n>>8)+192, byte(n))
		default:
			out = append(out, 255, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
		}
		out = append(out, p.body...)
	}
	return out
}

// sigPacket makes a v4 signature packet with a creation time, a key expiry
// (0: none) and an issuer — a fingerprint in the hashed area, or a key ID in
// the unhashed one. Its signature value is filler: nothing here checks it.
// withUnhashed appends subpackets to the unhashed area of a v4 signature
// packet's body.
func withUnhashed(t *testing.T, body, sub []byte) []byte {
	t.Helper()
	hashedEnd := 6 + int(binary.BigEndian.Uint16(body[4:6]))
	n := int(binary.BigEndian.Uint16(body[hashedEnd : hashedEnd+2]))
	out := append([]byte{}, body[:hashedEnd]...)
	out = binary.BigEndian.AppendUint16(out, uint16(n+len(sub)))
	out = append(out, body[hashedEnd+2:hashedEnd+2+n]...)
	out = append(out, sub...)
	return append(out, body[hashedEnd+2+n:]...)
}

func sigPacket(typ byte, created time.Time, keyExpires uint32, issuer string, fprIssuer bool) packet {
	var hashed, unhashed []byte
	hashed = append(hashed, sub32(subCreated, uint32(created.Unix()))...)
	if keyExpires > 0 {
		hashed = append(hashed, sub32(subKeyExpires, keyExpires)...)
	}
	id, _ := hex.DecodeString(issuer)
	if fprIssuer {
		hashed = append(hashed, append([]byte{byte(1 + 1 + len(id)), subIssuerFpr, 4}, id...)...)
	} else {
		unhashed = append(unhashed, append([]byte{byte(1 + len(id)), subIssuer}, id...)...)
	}
	body := []byte{4, typ, 1, 8}
	body = binary.BigEndian.AppendUint16(body, uint16(len(hashed)))
	body = append(body, hashed...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(unhashed)))
	body = append(body, unhashed...)
	body = append(body, 0xab, 0xcd, 0, 8, 0xff)
	return packet{tag: tagSignature, body: body}
}

func v6Sig(typ byte, created time.Time, keyExpires uint32, issuer string) []byte {
	var hashed []byte
	hashed = append(hashed, sub32(subCreated, uint32(created.Unix()))...)
	hashed = append(hashed, sub32(subKeyExpires, keyExpires)...)
	id, _ := hex.DecodeString(issuer)
	hashed = append(hashed, append([]byte{byte(1 + 1 + len(id)), subIssuerFpr, 6}, id...)...)
	body := []byte{6, typ, 27, 10}
	body = binary.BigEndian.AppendUint32(body, uint32(len(hashed)))
	body = append(body, hashed...)
	body = binary.BigEndian.AppendUint32(body, 0)
	return append(body, 0xab, 0xcd, 16)
}

func sub32(typ byte, v uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte{5, typ}, v)
}
