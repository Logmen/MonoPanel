package api

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

// certOf stores a certificate of an account's with files of its own.
func (f *siteFixture) certOf(u *store.User, kind string, names ...string) *store.Certificate {
	f.t.Helper()
	cert, key := testCert(f.t, names...)
	dir := f.t.TempDir()
	until := time.Now().Add(60 * 24 * time.Hour)
	c := &store.Certificate{Name: names[0], Names: names, Kind: kind, Status: store.CertValid, NotAfter: &until,
		CertPath: filepath.Join(dir, "fullchain.pem"), KeyPath: filepath.Join(dir, "privkey.pem")}
	if u != nil {
		c.UserID = &u.ID
	}
	for p, content := range map[string]string{c.CertPath: cert, c.KeyPath: key} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			f.t.Fatal(err)
		}
	}
	if err := f.db.UpsertCertificate(f.ctx, c); err != nil {
		f.t.Fatal(err)
	}
	return c
}

// siteOn makes a site of an account's that is on a certificate, nil for none.
func (f *siteFixture) siteOn(domain, login string, c *store.Certificate) *store.Site {
	f.t.Helper()
	site := f.createSite(map[string]any{"domain": domain, "user": login, "php_version": "8.4", "ssl": "none"})
	site.SSL = "auto"
	if c != nil {
		site.CertificateID = &c.ID
	}
	if err := f.db.UpdateSite(f.ctx, site); err != nil {
		f.t.Fatal(err)
	}
	return site
}

// order runs orderSiteCertificate in a job, with every name pointing here
// while the site asks and none once the CA would be: nothing is ordered
// from a real one, and the order fails.
func (f *siteFixture) order(site *store.Site, extend bool) {
	f.t.Helper()
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	asking := true
	f.s.SetLookup(func(context.Context, string) ([]string, error) {
		if asking {
			return []string{"203.0.113.10"}, nil
		}
		return nil, errors.New("no such host")
	})
	f.s.jobs.Register("test.order", func(ctx context.Context, jc *jobs.Context) error {
		f.s.orderSiteCertificate(ctx, jc, site, extend)
		asking = false
		return nil
	})
	job, err := f.s.jobs.Enqueue(f.ctx, "test.order", struct{}{}, jobs.WithLockKey("cert:"+site.Domain))
	if err != nil {
		f.t.Fatal(err)
	}
	f.waitJob(job.ID)
	f.waitJobOfType("cert.issue")
}

// The certificates of an account go with it, those of sites it had before
// too: without an owner they would serve anybody's site. One that serves
// another account's site goes on as that account's.
func TestAccountRemovalTakesTheCertificatesItLeft(t *testing.T) {
	f := newSiteFixture(t)
	bob := f.secondAccount("bob")
	left := f.certOf(bob, store.CertKindCustom, "left.example.com")
	served := f.certOf(bob, store.CertKindCustom, "served.example.com", "blog.example.com")
	blog := f.siteOn("blog.example.com", "alex", served)
	var del apitypes.JobRef
	f.call("DELETE", "/users/bob", nil, 202, &del)
	if job := f.waitJob(del.JobID); job.Status != store.JobDone {
		t.Fatalf("the removal: %s %s", job.Status, job.Error)
	}
	if c, err := f.db.GetCertificate(f.ctx, left.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a certificate without an owner stays: %+v %v", c, err)
	}
	if c, err := f.db.GetCertificate(f.ctx, served.ID); err != nil || c.UserID == nil || *c.UserID != blog.UserID {
		t.Errorf("the certificate that serves alex's site: %+v %v", c, err)
	}
	site := f.siteOn("left.example.com", "alex", nil)
	if c := f.s.certForSite(f.ctx, site); c != nil {
		t.Errorf("the site of that name is served #%d", c.ID)
	}
}

// A record taken over for the new site of its name renews itself, though it
// held a bought certificate that did not.
func TestTakenOverCertificateRenews(t *testing.T) {
	f := newSiteFixture(t)
	c := f.certOf(f.secondAccount("bob"), store.CertKindCustom, "left.example.com")
	f.order(f.siteOn("left.example.com", "alex", nil), false)
	got, err := f.db.GetCertificate(f.ctx, c.ID)
	if err != nil || !got.AutoRenew || got.Kind != store.CertKindACME || got.CertPath != "" {
		t.Errorf("%+v %v", got, err)
	}
}

// A site an earlier version put on another account's certificate keeps
// answering by HTTPS while one with its new alias is ordered, and after the
// order failed.
func TestExtendKeepsTheServedCertificate(t *testing.T) {
	f := newSiteFixture(t)
	c := f.certOf(f.secondAccount("bob"), store.CertKindCustom, "blog.example.com")
	site := f.siteOn("blog.example.com", "alex", c)
	site.Aliases = []string{"www.blog.example.com"}
	if err := f.db.UpdateSite(f.ctx, site); err != nil {
		t.Fatal(err)
	}
	f.order(site, true)
	got, err := f.db.GetCertificate(f.ctx, c.ID)
	if err != nil || got.UserID == nil || *got.UserID != site.UserID {
		t.Fatalf("not ordered: %+v %v", got, err)
	}
	if served := f.s.certForSite(f.ctx, site); served == nil || served.CertPath != c.CertPath {
		t.Errorf("the site fell back to HTTP: %+v", served)
	}
}

// The other sites of the account that left the name go on with their
// certificate, under a name of their own.
func TestTakeoverLeavesTheOwnersOtherSitesTheirCertificate(t *testing.T) {
	f := newSiteFixture(t)
	c := f.certOf(f.secondAccount("bob"), store.CertKindCustom, "left.example.com", "shop.example.net")
	shop := f.siteOn("shop.example.net", "bob", c)
	old, err := os.ReadFile(c.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	f.order(f.siteOn("left.example.com", "alex", nil), false)
	moved, err := f.db.GetCertificateByName(f.ctx, "shop.example.net")
	if err != nil || moved.UserID == nil || *moved.UserID != shop.UserID || moved.Status != store.CertValid {
		t.Fatalf("%+v %v", moved, err)
	}
	if key, err := os.ReadFile(moved.KeyPath); err != nil || string(key) != string(old) || moved.KeyPath == c.KeyPath {
		t.Errorf("its files: %s %v", moved.KeyPath, err)
	}
	if on, err := f.db.GetSite(f.ctx, shop.ID); err != nil || on.CertificateID == nil || *on.CertificateID != moved.ID {
		t.Errorf("the site is on %v, want %d (%v)", on.CertificateID, moved.ID, err)
	}
	if taken, err := f.db.GetCertificate(f.ctx, c.ID); err != nil || taken.CertPath != "" || *taken.UserID == shop.UserID {
		t.Errorf("the name's record: %+v %v", taken, err)
	}
}

// With no name to move it to, the certificate stays where it is and the job
// says what to do.
func TestTakeoverStopsWhereTheOwnersSiteWouldLoseItsCertificate(t *testing.T) {
	f := newSiteFixture(t)
	bob := f.secondAccount("bob")
	c := f.certOf(bob, store.CertKindCustom, "left.example.com", "shop.example.net")
	f.certOf(bob, store.CertKindCustom, "shop.example.net")
	f.siteOn("shop.example.net", "bob", c)
	var said []string
	err := f.s.freeCertName(f.ctx, func(format string, _ ...any) { said = append(said, format) }, c, 0)
	if err == nil || !strings.Contains(err.Error(), "mp site set shop.example.net --cert") || len(said) != 0 {
		t.Errorf("%v %v", err, said)
	}
}

// What root imports or orders at the console is the panel's, whoever's the
// record was.
func TestRootsCertificateIsThePanels(t *testing.T) {
	f := newSiteFixture(t)
	c := f.certOf(f.secondAccount("bob"), store.CertKindCustom, "shop.example.net")
	cert, key := testCert(t, "shop.example.net")
	root := &principal{Principal: apitypes.Principal{Login: "root", Role: store.RoleAdmin}}
	got, err := f.s.importCertificatePEM(f.ctx, root, apitypes.ImportCertificateRequest{Name: "shop.example.net", Certificate: cert, PrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != c.ID || got.UserID != nil {
		t.Errorf("imported: %+v", got)
	}
	ordered := f.certOf(f.secondAccount("carol"), store.CertKindCustom, "order.example.net")
	f.fakeOrders()
	if got, _, err = f.s.issueCertificate(f.ctx, root, apitypes.IssueCertificateRequest{Names: []string{"order.example.net"}}); err != nil {
		t.Fatal(err)
	}
	if got.ID != ordered.ID || got.UserID != nil {
		t.Errorf("ordered: %+v", got)
	}
	f.waitJobOfType("cert.issue")
}

// A certificate left from another account's site is no use of the site that
// has the name now: it can be deleted.
func TestLeftCertificateIsNotTheNewSitesUse(t *testing.T) {
	f := newSiteFixture(t)
	c := f.certOf(f.secondAccount("bob"), store.CertKindCustom, "left.example.com")
	f.siteOn("left.example.com", "alex", nil)
	f.s.decorateCertUsage(f.ctx, []*store.Certificate{c})
	if len(c.UsedBySites) != 0 {
		t.Errorf("used by %v", c.UsedBySites)
	}
}

// A move takes the account's certificates and the one that serves its site,
// not what another account left under the name; and where the record of the
// name is such a leftover, the account's own takes its place.
func TestMoveAndACertificateLeftUnderTheName(t *testing.T) {
	f := newSiteFixture(t)
	bob := f.secondAccount("bob")
	left := f.certOf(bob, store.CertKindCustom, "left.example.com", "shop.example.net")
	f.siteOn("left.example.com", "alex", nil)
	f.siteOn("shop.example.net", "bob", left)
	served := f.certOf(bob, store.CertKindCustom, "blog.example.com")
	f.siteOn("blog.example.com", "alex", served)
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	f.certOf(alex, store.CertKindCustom, "own.example.com")
	f.siteOn("own.example.com", "alex", nil)
	b, err := f.s.buildMigrationBundle(f.ctx, alex, true)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range b.Certificates {
		names = append(names, c.Name)
	}
	slices.Sort(names)
	if want := []string{"blog.example.com", "own.example.com"}; !slices.Equal(names, want) {
		t.Errorf("the bundle carries %v, want %v", names, want)
	}

	cert, key := testCert(t, "left.example.com")
	in := &apitypes.MigrationBundle{Secrets: &apitypes.MigrationSecrets{}, Certificates: []apitypes.MigrationCert{{Name: "left.example.com", Cert: cert, Key: key}}}
	v := &migrateVet{refused: map[any]string{}, skipped: map[any]string{}, auth: map[string]dbAuth{}}
	f.s.vetCerts(f.ctx, v, in, map[string]bool{"left.example.com": true}, alex.ID)
	if why := v.why(&in.Certificates[0]); why != "" {
		t.Fatalf("stays behind: %s", why)
	}
	if err := f.s.importCertificate(f.ctx, alex, in.Certificates[0]); err != nil {
		t.Fatal(err)
	}
	got, err := f.db.GetCertificateByName(f.ctx, "left.example.com")
	if err != nil || got.UserID == nil || *got.UserID != alex.ID || got.Status != store.CertValid {
		t.Errorf("%+v %v", got, err)
	}
	if moved, err := f.db.GetCertificateByName(f.ctx, "shop.example.net"); err != nil || *moved.UserID != bob.ID {
		t.Errorf("bob's site: %+v %v", moved, err)
	}

	// Nothing else makes way: not a certificate whose owner has the site of
	// that name, not the account's own, not an administrator's or the panel's.
	bobs := f.certOf(bob, store.CertKindCustom, "bobs.example.net")
	f.siteOn("bobs.example.net", "bob", nil)
	admin, err := f.db.GetUserByLogin(f.ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*store.Certificate{bobs, got, f.certOf(admin, store.CertKindCustom, "a.example.org"), f.certOf(nil, store.CertKindCustom, "b.example.org")} {
		if f.s.certLeftBehind(f.ctx, c, alex.ID) {
			t.Errorf("%s would be replaced", c.Name)
		}
	}
}
