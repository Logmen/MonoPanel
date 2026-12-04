// Package pgpkey reads what the panel needs to know of a vendor's OpenPGP
// signing key — which key a file holds and until when it is valid — from the
// files apt and dnf trust: transferable public keys (RFC 4880, RFC 9580),
// armored or binary, one or more in a file.
//
// It verifies no signature. A key the panel downloads comes over TLS from the
// vendor's site and is pinned by its fingerprint (Check), which is a hash of
// the key itself: whatever else such a file carries, apt and rpm trust only
// signatures that the key, or a subkey it bound with its own signature, made.
// The dates read here come from self-signatures this package does not check;
// a forged one could only make apt or rpm refuse the key, which whoever can
// alter the download can bring about anyway.
//
// Its verdict is advice, and apt and rpm remain the authority: it judges
// primary keys only, by the newest self-signature in its place, and skips a
// signature that stands after a subkey, where sqv and rpm-sequoia take back
// one they can verify. A revocation or a shorter expiry Oracle placed there
// would pass here and fail in apt or rpm, with their own message.
package pgpkey

import (
	"bytes"
	"crypto/sha1" // the v4 fingerprint is SHA-1 by definition (RFC 9580 5.5.4.2)
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Key is a primary key of a keyring, as apt and rpm see its validity.
type Key struct {
	// Version is the key packet's version: 4 (RFC 4880) or 6 (RFC 9580).
	// For any other the key is listed with its version alone.
	Version int
	// Fingerprint is the key's fingerprint in upper-case hex, as
	// gpg --with-colons prints it; empty for a version not read.
	Fingerprint string
	Created     time.Time
	// Expires is when the newest self-signature says the key stops being
	// valid; zero when it never does.
	Expires time.Time
	// Revoked: the key carries a revocation signature of its own.
	Revoked bool
	// UserID is the first user ID ("MySQL Release Engineering <…>").
	UserID string
}

// KeyID is the long key ID gpg and rpm print: the last 16 hex digits of a v4
// fingerprint, the first 16 of a v6 one.
func (k Key) KeyID() string {
	switch {
	case k.Version == 6 && len(k.Fingerprint) == 64:
		return k.Fingerprint[:16]
	case len(k.Fingerprint) == 40:
		return k.Fingerprint[24:]
	}
	return k.Fingerprint
}

// ExpiredAt tells whether the key is past its expiry at t.
func (k Key) ExpiredAt(t time.Time) bool {
	return !k.Expires.IsZero() && !t.Before(k.Expires)
}

// ValidAt tells whether apt and rpm would take the key at t: not revoked,
// not expired.
func (k Key) ValidAt(t time.Time) bool { return !k.Revoked && !k.ExpiredAt(t) }

// Errors of Check, for callers that explain them.
var (
	ErrExpired  = errors.New("expired")
	ErrRevoked  = errors.New("revoked")
	ErrMismatch = errors.New("not the expected key")
)

// Check tells whether data is exactly the key with the given fingerprint (hex,
// blanks and case ignored), valid at now: what a vendor's key file must be
// before apt is told to trust it. A second key in the file is refused as well
// — apt would trust that one for the vendor's repository too.
func Check(data []byte, fingerprint string, now time.Time) (Key, error) {
	want := strings.ToUpper(strings.Join(strings.Fields(fingerprint), ""))
	keys, err := parse(data, true)
	if err != nil {
		return Key{}, err
	}
	switch len(keys) {
	case 0:
		return Key{}, fmt.Errorf("%w: no public key in it", ErrMismatch)
	case 1:
	default:
		fprs := make([]string, len(keys))
		for i, k := range keys {
			fprs[i] = k.describe()
		}
		return Key{}, fmt.Errorf("%w: %d keys in it (%s), where the vendor publishes one, %s", ErrMismatch, len(keys), strings.Join(fprs, ", "), want)
	}
	k := keys[0]
	switch {
	case k.Fingerprint != want:
		return k, fmt.Errorf("%w: the key in it is %s, not %s", ErrMismatch, k.describe(), want)
	case k.Revoked:
		return k, fmt.Errorf("key %s is %w", k.Fingerprint, ErrRevoked)
	case k.ExpiredAt(now):
		return k, fmt.Errorf("key %s %w on %s", k.Fingerprint, ErrExpired, Day(k.Expires))
	}
	return k, nil
}

// Day is how the panel writes a key's dates: the UTC day.
func Day(t time.Time) string { return t.UTC().Format("2006-01-02") }

func (k Key) describe() string {
	if k.Fingerprint == "" {
		return fmt.Sprintf("a version %d key", k.Version)
	}
	return k.Fingerprint
}

// Parse lists the primary keys of an armored or binary keyring, in order.
// Text around the armored blocks is passed over, as gpg does.
func Parse(data []byte) ([]Key, error) { return parse(data, false) }

// parse is Parse; strict refuses anything but blanks outside the armored
// blocks: what apt would make of a downloaded file with more in it is its
// parser's business, and the panel does not hand it such a file.
func parse(data []byte, strict bool) ([]Key, error) {
	var pkts []packet
	if bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("-----BEGIN PGP")) {
		blocks, err := dearmor(data, strict)
		if err != nil {
			return nil, err
		}
		for _, b := range blocks {
			p, err := packets(b)
			if err != nil {
				return nil, err
			}
			pkts = append(pkts, p...)
		}
	} else {
		var err error
		if pkts, err = packets(data); err != nil {
			return nil, err
		}
	}
	var keys []*keyState
	var cur *keyState
	// onSubkey: the signatures that follow a subkey bind or revoke it, and
	// its own expiry is not the primary key's.
	onSubkey := false
	for _, p := range pkts {
		switch p.tag {
		case tagPublicKey:
			k, err := parseKey(p.body)
			if err != nil {
				return nil, err
			}
			cur, onSubkey = &keyState{Key: k}, false
			keys = append(keys, cur)
		case tagPublicSubkey:
			if cur == nil {
				return nil, errors.New("a subkey before any primary key")
			}
			onSubkey = true
		case tagUserID, tagUserAttribute:
			if cur == nil {
				return nil, errors.New("a user ID before any primary key")
			}
			onSubkey = false
			if p.tag == tagUserID && cur.UserID == "" {
				cur.UserID = string(p.body)
			}
		case tagSignature:
			if cur == nil {
				return nil, errors.New("a signature before any primary key: not a public key")
			}
			if onSubkey || cur.Fingerprint == "" {
				continue
			}
			sg, err := parseSig(p.body)
			if err != nil {
				return nil, err
			}
			cur.sig(sg)
		case tagSecretKey, tagSecretSubkey:
			return nil, errors.New("a secret key: a keyring holds public keys")
		}
		// Other packets — trust, markers, what a newer standard adds — say
		// nothing of a key's validity.
	}
	out := make([]Key, len(keys))
	for i, k := range keys {
		out[i] = k.Key
	}
	return out, nil
}

// Packet tags (RFC 9580 5).
const (
	tagSignature     = 2
	tagSecretKey     = 5
	tagPublicKey     = 6
	tagSecretSubkey  = 7
	tagUserID        = 13
	tagPublicSubkey  = 14
	tagUserAttribute = 17
)

// Signature types (RFC 9580 5.2.1) and subpacket types (5.2.3.7).
const (
	sigCertGeneric  = 0x10
	sigCertPositive = 0x13
	sigDirectKey    = 0x1f
	sigKeyRevoke    = 0x20

	subCreated     = 2
	subKeyExpires  = 9
	subIssuer      = 16
	subIssuerFpr   = 33
	criticalBitOff = 0x7f
)

type keyState struct {
	Key
	// newest is the creation time of the newest self-signature read so far,
	// whose key expiry stands.
	newest time.Time
	seen   bool
}

// sig applies a signature on the primary key or one of its user IDs. Only
// the key's own count: a certification by somebody else says nothing of
// its expiry, and a revocation by somebody else is not the owner's.
func (k *keyState) sig(s sigInfo) {
	if !s.issuedBy(k.Fingerprint) {
		return
	}
	switch {
	case s.typ == sigKeyRevoke:
		k.Revoked = true
	case s.typ >= sigCertGeneric && s.typ <= sigCertPositive, s.typ == sigDirectKey:
		// The newest self-signature decides the expiry, as in gpg: an
		// extension is a new self-signature with a later expiry (or
		// none), and older ones may stay in the file beside it.
		if k.seen && s.created.Before(k.newest) {
			return
		}
		k.seen, k.newest = true, s.created
		k.Expires = time.Time{}
		if s.keyExpires > 0 {
			k.Expires = k.Created.Add(time.Duration(s.keyExpires) * time.Second)
		}
	}
}

type packet struct {
	tag  int
	body []byte
}

var errTruncated = errors.New("truncated OpenPGP data")

// packets splits binary OpenPGP data into its packets, old and new headers.
func packets(data []byte) ([]packet, error) {
	var out []packet
	for len(data) > 0 {
		b := data[0]
		if b&0x80 == 0 {
			return nil, errors.New("not OpenPGP data")
		}
		var tag, hdr int
		var n uint64
		if b&0x40 != 0 {
			tag = int(b & 0x3f)
			if len(data) < 2 {
				return nil, errTruncated
			}
			switch l := data[1]; {
			case l < 192:
				n, hdr = uint64(l), 2
			case l < 224:
				if len(data) < 3 {
					return nil, errTruncated
				}
				n, hdr = uint64(l-192)<<8+uint64(data[2])+192, 3
			case l == 255:
				if len(data) < 6 {
					return nil, errTruncated
				}
				n, hdr = uint64(binary.BigEndian.Uint32(data[2:6])), 6
			default:
				// Partial lengths are for data streams, never for keys.
				return nil, errors.New("a partial-length packet in a keyring")
			}
		} else {
			tag = int(b>>2) & 0x0f
			switch b & 3 {
			case 0:
				hdr = 2
			case 1:
				hdr = 3
			case 2:
				hdr = 5
			default:
				hdr = 1
			}
			if len(data) < hdr {
				return nil, errTruncated
			}
			switch hdr {
			case 2:
				n = uint64(data[1])
			case 3:
				n = uint64(binary.BigEndian.Uint16(data[1:3]))
			case 5:
				n = uint64(binary.BigEndian.Uint32(data[1:5]))
			default:
				n = uint64(len(data) - 1) // the rest
			}
		}
		if n > uint64(len(data)-hdr) {
			return nil, errTruncated
		}
		out = append(out, packet{tag: tag, body: data[hdr : hdr+int(n)]})
		data = data[hdr+int(n):]
	}
	return out, nil
}

// parseKey reads a public key packet: its version, creation time and
// fingerprint.
func parseKey(body []byte) (Key, error) {
	if len(body) < 6 {
		return Key{}, errTruncated
	}
	k := Key{Version: int(body[0]), Created: time.Unix(int64(binary.BigEndian.Uint32(body[1:5])), 0).UTC()}
	switch k.Version {
	case 4:
		if len(body) > 0xffff {
			return Key{}, errors.New("a v4 key packet longer than 65535 bytes")
		}
		h := sha1.New()
		h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
		h.Write(body)
		k.Fingerprint = strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
	case 6:
		h := sha256.New()
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(body)))
		h.Write([]byte{0x9b})
		h.Write(n[:])
		h.Write(body)
		k.Fingerprint = strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
	}
	return k, nil
}

type sigInfo struct {
	typ        byte
	created    time.Time
	keyExpires uint32
	// issuerFpr and issuerID name the key that made it, from the issuer
	// subpackets (in either area: they only say where to look).
	issuerFpr, issuerID string
}

func (s sigInfo) issuedBy(fpr string) bool {
	if s.issuerFpr != "" {
		return s.issuerFpr == fpr
	}
	if s.issuerID == "" {
		return false
	}
	return (len(fpr) == 40 && strings.HasSuffix(fpr, s.issuerID)) || (len(fpr) == 64 && strings.HasPrefix(fpr, s.issuerID))
}

// parseSig reads the parts of a v4 or v6 signature packet the validity of
// a key depends on; a signature of another version yields nothing.
func parseSig(body []byte) (sigInfo, error) {
	var s sigInfo
	if len(body) < 1 || (body[0] != 4 && body[0] != 6) {
		return s, nil
	}
	// v4: version, type, key algorithm, hash algorithm, 2-octet lengths of
	// the subpacket areas; v6: 4-octet lengths.
	width := 2
	if body[0] == 6 {
		width = 4
	}
	if len(body) < 4+width {
		return s, errTruncated
	}
	s.typ = body[1]
	rest := body[4:]
	area := func() ([]byte, error) {
		if len(rest) < width {
			return nil, errTruncated
		}
		var n uint64
		if width == 2 {
			n = uint64(binary.BigEndian.Uint16(rest))
		} else {
			n = uint64(binary.BigEndian.Uint32(rest))
		}
		rest = rest[width:]
		if n > uint64(len(rest)) {
			return nil, errTruncated
		}
		a := rest[:n]
		rest = rest[n:]
		return a, nil
	}
	hashed, err := area()
	if err != nil {
		return s, err
	}
	unhashed, err := area()
	if err != nil {
		return s, err
	}
	// Creation and expiry count from the hashed area alone, which the
	// signature covers; the unhashed one is anybody's to add to.
	if err := subpackets(hashed, func(typ byte, d []byte) {
		switch typ {
		case subCreated:
			if len(d) == 4 {
				s.created = time.Unix(int64(binary.BigEndian.Uint32(d)), 0).UTC()
			}
		case subKeyExpires:
			if len(d) == 4 {
				s.keyExpires = binary.BigEndian.Uint32(d)
			}
		}
		s.issuer(typ, d)
	}); err != nil {
		return s, err
	}
	if err := subpackets(unhashed, s.issuer); err != nil {
		return s, err
	}
	return s, nil
}

func (s *sigInfo) issuer(typ byte, d []byte) {
	switch {
	case typ == subIssuer && len(d) == 8 && s.issuerID == "":
		s.issuerID = strings.ToUpper(hex.EncodeToString(d))
	case typ == subIssuerFpr && len(d) > 1 && s.issuerFpr == "":
		s.issuerFpr = strings.ToUpper(hex.EncodeToString(d[1:]))
	}
}

// subpackets walks a signature's subpacket area.
func subpackets(b []byte, f func(typ byte, data []byte)) error {
	for len(b) > 0 {
		var n uint64
		var hdr int
		switch l := b[0]; {
		case l < 192:
			n, hdr = uint64(l), 1
		case l < 255:
			if len(b) < 2 {
				return errTruncated
			}
			n, hdr = uint64(l-192)<<8+uint64(b[1])+192, 2
		default:
			if len(b) < 5 {
				return errTruncated
			}
			n, hdr = uint64(binary.BigEndian.Uint32(b[1:5])), 5
		}
		if n == 0 || n > uint64(len(b)-hdr) {
			return errTruncated
		}
		f(b[hdr]&criticalBitOff, b[hdr+1:hdr+int(n)])
		b = b[hdr+int(n):]
	}
	return nil
}

const armorEnd = "-----END PGP PUBLIC KEY BLOCK-----"

// dearmor decodes the public key blocks of an armored file (RFC 9580 6),
// checking their CRC-24 where they carry one; strict, nothing but blank
// lines may stand outside them.
func dearmor(data []byte, strict bool) ([][]byte, error) {
	var blocks [][]byte
	lines := strings.Split(string(data), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], " \t\r")
		if !strings.HasPrefix(line, "-----BEGIN PGP ") {
			if strict && strings.TrimSpace(line) != "" {
				return nil, errors.New("more than public key blocks in the armored file")
			}
			continue
		}
		if line != "-----BEGIN PGP PUBLIC KEY BLOCK-----" {
			return nil, fmt.Errorf("%s where a public key block was expected", strings.Trim(line, "-"))
		}
		// The armor headers (Version:, Comment:) up to a blank line.
		i++
		for ; i < len(lines); i++ {
			l := strings.TrimRight(lines[i], " \t\r")
			if l == "" {
				i++
				break
			}
			if !strings.Contains(l, ": ") {
				break // no blank line after the headers, or no headers
			}
		}
		var body []string
		ended := false
		for ; i < len(lines); i++ {
			l := strings.TrimSpace(lines[i])
			if l == armorEnd {
				ended = true
				break
			}
			if l != "" {
				body = append(body, l)
			}
		}
		if !ended {
			return nil, errors.New("a public key block without its end line")
		}
		var crc string
		if n := len(body); n > 0 && strings.HasPrefix(body[n-1], "=") && len(body[n-1]) == 5 {
			crc, body = body[n-1][1:], body[:n-1]
		}
		raw, err := base64.StdEncoding.DecodeString(strings.Join(body, ""))
		if err != nil {
			return nil, fmt.Errorf("a public key block: %w", err)
		}
		if crc != "" {
			sum, err := base64.StdEncoding.DecodeString(crc)
			if err != nil || len(sum) != 3 {
				return nil, errors.New("a public key block with a bad checksum line")
			}
			if uint32(sum[0])<<16|uint32(sum[1])<<8|uint32(sum[2]) != crc24(raw) {
				return nil, errors.New("a public key block whose checksum does not match: the file is damaged")
			}
		}
		blocks = append(blocks, raw)
	}
	if len(blocks) == 0 {
		return nil, errors.New("no public key block in the armored file")
	}
	return blocks, nil
}

// crc24 is the armor's checksum (RFC 9580 6.1).
func crc24(d []byte) uint32 {
	crc := uint32(0xb704ce)
	for _, b := range d {
		crc ^= uint32(b) << 16
		for range 8 {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= 0x1864cfb
			}
		}
	}
	return crc & 0xffffff
}
