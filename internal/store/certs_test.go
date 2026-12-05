package store

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestCertificates(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	c := &Certificate{Name: "panel.example.com", Names: []string{"panel.example.com", "www.panel.example.com"}, DirectoryURL: "https://acme.example/dir", AutoRenew: true}
	if err := db.UpsertCertificate(ctx, c); err != nil || c.ID == 0 {
		t.Fatalf("upsert: %v id=%d", err, c.ID)
	}
	// pending certs are not renewal candidates
	if list, _ := db.ListCertificatesForRenewal(ctx, time.Now().Add(365*24*time.Hour)); len(list) != 0 {
		t.Fatalf("pending must not be renewed: %d", len(list))
	}
	soon := time.Now().Add(10 * 24 * time.Hour)
	c.Status = CertValid
	c.NotAfter = &soon
	c.Issuer = "R11"
	if err := db.UpsertCertificate(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetCertificateByName(ctx, "panel.example.com")
	if err != nil || got.ID != c.ID || got.Issuer != "R11" || len(got.Names) != 2 || !got.AutoRenew {
		t.Fatalf("get: %+v %v", got, err)
	}
	list, _ := db.ListCertificatesForRenewal(ctx, time.Now().Add(30*24*time.Hour))
	if len(list) != 1 || list[0].ID != c.ID {
		t.Fatalf("renewal list: %v", list)
	}
	if list, _ := db.ListCertificatesForRenewal(ctx, time.Now().Add(24*time.Hour)); len(list) != 0 {
		t.Fatalf("not yet due: %d", len(list))
	}
	db.SetCertificateStatus(ctx, c.ID, CertError, "boom")
	got, _ = db.GetCertificate(ctx, c.ID)
	if got.Status != CertError || got.LastError != "boom" || got.LastAttempt == nil {
		t.Fatalf("status: %+v", got)
	}
	if err := db.DeleteCertificate(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteCertificate(ctx, c.ID); err != ErrNotFound {
		t.Fatalf("second delete: %v", err)
	}
}

// A name given by a person means the certificate whose record has that
// name, whatever sorts first; a name only other certificates carry picks
// the one that carries it, and several of them are a question, not a pick.
func TestFindCertificate(t *testing.T) {
	wild := &Certificate{ID: 10, Name: "*.ttl.example.net", Names: []string{"*.ttl.example.net", "ttl.example.net"}}
	aa := &Certificate{ID: 12, Name: "aa.ttl.example.net", Names: []string{"aa.ttl.example.net", "b.ttl.example.net"}}
	b := &Certificate{ID: 11, Name: "b.ttl.example.net", Names: []string{"b.ttl.example.net"}}
	bare := &Certificate{ID: 13, Name: "ttl.example.net", Names: []string{"ttl.example.net"}}
	cc := &Certificate{ID: 14, Name: "cc.ttl.example.net", Names: []string{"cc.ttl.example.net", "shared.ttl.example.net"}}
	dd := &Certificate{ID: 15, Name: "dd.ttl.example.net", Names: []string{"dd.ttl.example.net", "shared.ttl.example.net"}}
	// The order of ListCertificates: by name, so '*' and "aa" come first.
	certs := []*Certificate{wild, aa, b, cc, dd, bare}
	for _, tc := range []struct {
		ref   string
		want  *Certificate
		cands int
	}{
		{"b.ttl.example.net", b, 0},
		{"B.TTL.example.net.", b, 0},
		{"ttl.example.net", bare, 0},
		{"*.ttl.example.net", wild, 0},
		{"shared.ttl.example.net", nil, 2},
		{"x.ttl.example.net", nil, 0}, // the wildcard covers it, but does not carry it
		{"nosuch.example.org", nil, 0},
	} {
		got, cands := FindCertificate(certs, tc.ref)
		if got != tc.want || len(cands) != tc.cands {
			t.Errorf("%s: %v (candidates %d), want %v (%d)", tc.ref, got, len(cands), tc.want, tc.cands)
		}
	}
	// Without the record of its own name, the one that carries it.
	if got, _ := FindCertificate([]*Certificate{wild, aa}, "ttl.example.net"); got != wild {
		t.Errorf("by a name it carries: %v", got)
	}
	if got, _ := FindCertificate([]*Certificate{wild, aa}, "b.ttl.example.net"); got != aa {
		t.Errorf("by a name it carries: %v", got)
	}
}

// A site that was given a certificate by hand loses the claim with the
// certificate: its next apply must not hold on to whatever takes its place.
func TestDeleteCertificateTakesTheSitesClaim(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	if err := db.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	c := &Certificate{Name: "example.com", Status: CertValid}
	if err := db.UpsertCertificate(ctx, c); err != nil {
		t.Fatal(err)
	}
	other := &Certificate{Name: "example.org", Status: CertValid}
	if err := db.UpsertCertificate(ctx, other); err != nil {
		t.Fatal(err)
	}
	id, oid := c.ID, other.ID
	pinned := &Site{UserID: u.ID, Domain: "example.com", PHPVersion: "8.4", SSL: "none", CertificateID: &id, CertPinned: true}
	kept := &Site{UserID: u.ID, Domain: "example.org", PHPVersion: "8.4", CertificateID: &oid, CertPinned: true}
	for _, s := range []*Site{pinned, kept} {
		if err := db.CreateSite(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.DeleteCertificate(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := db.GetSite(ctx, pinned.ID)
	if got.CertificateID != nil || got.CertPinned {
		t.Errorf("the site of the deleted certificate: cert %v pinned %v", got.CertificateID, got.CertPinned)
	}
	if got, _ := db.GetSite(ctx, kept.ID); got.CertificateID == nil || *got.CertificateID != oid || !got.CertPinned {
		t.Errorf("another site lost its own: cert %v pinned %v", got.CertificateID, got.CertPinned)
	}
}

// The cert_serial_bytes migration rewrites the serials 0.9.13 stored (the
// shortest lower-case hex) the way they are written now: whole bytes, upper
// case.
func TestCertSerialMigration(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	for name, serial := range map[string]string{"a.example.com": "92aada53e924f0afb23b9d5c43c3af0", "b.example.com": "3f2c", "c.example.com": ""} {
		if err := db.UpsertCertificate(ctx, &Certificate{Name: name, Serial: serial}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.SQL().ExecContext(ctx, `DELETE FROM schema_migrations WHERE name LIKE '%\_cert\_serial\_bytes.sql' ESCAPE '\'`); err != nil {
		t.Fatal(err)
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"a.example.com": "092AADA53E924F0AFB23B9D5C43C3AF0", "b.example.com": "3F2C", "c.example.com": ""} {
		if c, err := db.GetCertificateByName(ctx, name); err != nil || c.Serial != want {
			t.Errorf("%s: serial %q (%v), want %q", name, c.Serial, err, want)
		}
	}
}

// The cert_key_minimum migration changes nothing: every record keeps the
// key type it has — a panel up to 0.9.15, back after a downgrade, refuses
// to renew a record whose type it does not know (ec384, rsa3072), and the
// order moves the type up to the minimum instead. A second run changes
// nothing either.
func TestCertKeyTypeMigration(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	rows := []struct{ name, kind, key, want string }{
		{"a.example.com", CertKindACME, "ec256", "ec256"},
		{"b.example.com", CertKindACME, "rsa2048", "rsa2048"},
		{"c.example.com", CertKindACME, "rsa4096", "rsa4096"},
		{"d.example.com", CertKindACME, "ec384", ""},
		{"e.example.com", CertKindCustom, "ec256", "ec256"},
		{"f.example.com", CertKindCustom, "rsa2048", "rsa2048"},
		{"g.example.com", CertKindSelfSigned, "ec256", "ec256"},
	}
	for _, r := range rows {
		if err := db.UpsertCertificate(ctx, &Certificate{Name: r.name, Kind: r.kind, KeyType: r.key}); err != nil {
			t.Fatal(err)
		}
	}
	// A record an older panel wrote with no key type at all.
	if _, err := db.SQL().ExecContext(ctx, `UPDATE certificates SET key_type='' WHERE name='d.example.com'`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := db.SQL().ExecContext(ctx, `DELETE FROM schema_migrations WHERE name LIKE '%\_cert\_key\_minimum.sql' ESCAPE '\'`); err != nil {
			t.Fatal(err)
		}
		if err := db.migrate(ctx); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE name LIKE '%\_cert\_key\_minimum.sql' ESCAPE '\'`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("the migration's version row: %d %v", n, err)
		}
		for _, r := range rows {
			if c, err := db.GetCertificateByName(ctx, r.name); err != nil || c.KeyType != r.want {
				t.Errorf("%s (%s %s): key type %q (%v), want %q", r.name, r.kind, r.key, c.KeyType, err, r.want)
			}
		}
	}
	// A record that names no key type gets the minimum's default.
	if err := db.UpsertCertificate(ctx, &Certificate{Name: "h.example.com"}); err != nil {
		t.Fatal(err)
	}
	if c, _ := db.GetCertificateByName(ctx, "h.example.com"); c.KeyType != DefaultCertKeyType || DefaultCertKeyType != "ec384" {
		t.Errorf("a new record's key type %q", c.KeyType)
	}
}

// Records of certificates OpenSSL 4 made list their first name twice (it
// copies the CN into the SAN): CertNamesOnce lists each name once, the first
// spelling kept, and leaves the other records as they are.
func TestCertNamesOnce(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	for name, names := range map[string][]string{
		"a.example.com": {"a.example.com", "a.example.com", "www.a.example.com"},
		"b.example.com": {"B.example.com", "www.b.example.com", "b.example.com.", "2001:db8::1", "2001:db8:0::1"},
		"c.example.com": {"c.example.com", "www.c.example.com"},
	} {
		if err := db.UpsertCertificate(ctx, &Certificate{Name: name, Names: names}); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := db.GetCertificateByName(ctx, "c.example.com")
	changed, err := db.CertNamesOnce(ctx)
	if err != nil || !slices.Equal(changed, []string{"a.example.com", "b.example.com"}) && !slices.Equal(changed, []string{"b.example.com", "a.example.com"}) {
		t.Fatalf("changed %v (%v)", changed, err)
	}
	for name, want := range map[string][]string{
		"a.example.com": {"a.example.com", "www.a.example.com"},
		"b.example.com": {"B.example.com", "www.b.example.com", "2001:db8::1"},
		"c.example.com": {"c.example.com", "www.c.example.com"},
	} {
		if c, err := db.GetCertificateByName(ctx, name); err != nil || !slices.Equal(c.Names, want) {
			t.Errorf("%s: %v (%v), want %v", name, c.Names, err, want)
		}
	}
	if after, _ := db.GetCertificateByName(ctx, "c.example.com"); after.UpdatedAt != before.UpdatedAt {
		t.Error("a record without a repeat was written")
	}
	if changed, err := db.CertNamesOnce(ctx); err != nil || len(changed) != 0 {
		t.Errorf("again: %v %v", changed, err)
	}
}

func TestCertDay(t *testing.T) {
	almaty := time.FixedZone("+05", 5*3600)
	// 2027-01-02T23:59:59Z is the 3rd in Almaty: the day is the UTC one,
	// named so, wherever the value came from.
	at := time.Date(2027, 1, 3, 4, 59, 59, 0, almaty)
	if got := CertDay(at); got != "2027-01-02 UTC" {
		t.Errorf("CertDay: %s", got)
	}
	now := time.Date(2027, 1, 2, 23, 59, 59, 0, time.UTC)
	if CertExpiredAt(nil, now) || CertExpiredAt(&now, now.Add(-time.Second)) || !CertExpiredAt(&now, now) {
		t.Error("CertExpiredAt")
	}
}
