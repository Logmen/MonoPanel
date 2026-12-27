package api

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/acme"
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
		f.s.orderSiteCertificate(ctx, jc.Logf, jc.RequestedBy, site, extend)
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
	// An earlier version put alex's site on it: that is no reason to keep it.
	f.siteOn("left.example.com", "alex", left)
	f.siteOn("shop.example.net", "bob", left)
	served := f.certOf(bob, store.CertKindCustom, "blog.example.com")
	f.siteOn("blog.example.com", "alex", served)
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	f.certOf(alex, store.CertKindCustom, "own.example.com")
	f.siteOn("own.example.com", "alex", nil)
	f.certOf(bob, store.CertKindCustom, "again.example.com")
	f.siteOn("again.example.com", "alex", nil)
	b, err := f.s.buildMigrationBundle(f.ctx, alex, true)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range b.Certificates {
		names = append(names, c.Name)
	}
	slices.Sort(names)
	if want := []string{"blog.example.com", "left.example.com", "own.example.com"}; !slices.Equal(names, want) {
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
	if site, err := f.db.GetSiteByDomain(f.ctx, "left.example.com"); err != nil || site.CertificateID == nil || *site.CertificateID != got.ID {
		t.Errorf("alex's site is on %v, want %d (%v)", site.CertificateID, got.ID, err)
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

// A certificate of Let's Encrypt that serves sites of two accounts when its
// name goes to a third: both stay on it, and what it renews are their names
// and no others.
func TestTakeoverKeepsEverySiteTheCertificateServes(t *testing.T) {
	f := newSiteFixture(t)
	bob := f.secondAccount("bob")
	f.secondAccount("carol")
	names := []string{"left.example.com", "*.left.example.com", "www.left.example.com", "shop.example.net", "docs.example.org", "*.wild.example.org", "free.example.org", "alexs.example.org"}
	c := f.certOf(bob, store.CertKindACME, names...)
	f.siteOn("alexs.example.org", "alex", nil)
	shop, docs := f.siteOn("shop.example.net", "bob", c), f.siteOn("docs.example.org", "carol", c)
	wild := f.siteOn("a.wild.example.org", "carol", c)
	docs.CertPinned = true
	if err := f.db.UpdateSite(f.ctx, docs); err != nil {
		t.Fatal(err)
	}
	if err := f.s.freeCertName(f.ctx, t.Logf, c, 0); err != nil {
		t.Fatal(err)
	}
	for _, site := range []*store.Site{shop, docs, wild} {
		on, err := f.db.GetSite(f.ctx, site.ID)
		if err != nil {
			t.Fatal(err)
		}
		served := f.s.certForSite(f.ctx, on)
		if served == nil || served.ID == c.ID || on.CertPinned != site.CertPinned {
			t.Errorf("%s: %+v, pinned %v", site.Domain, served, on.CertPinned)
			continue
		}
		if want := []string{"shop.example.net", "docs.example.org", "*.wild.example.org", "free.example.org"}; !slices.Equal(served.Names, want) {
			t.Errorf("it renews %v, want %v", served.Names, want)
		}
	}
}

// Only a site the certificate serves holds the name: one with SSL off, or
// one it does not name, lets go of it.
func TestTakeoverPastSitesThatDoNotUseTheCertificate(t *testing.T) {
	f := newSiteFixture(t)
	bob := f.secondAccount("bob")
	c := f.certOf(bob, store.CertKindCustom, "left.example.com", "shop.example.net")
	f.certOf(bob, store.CertKindCustom, "shop.example.net") // no name to move to
	shop, other := f.siteOn("shop.example.net", "bob", c), f.siteOn("other.example.net", "bob", c)
	shop.SSL, shop.CertPinned = "none", true
	if err := f.db.UpdateSite(f.ctx, shop); err != nil {
		t.Fatal(err)
	}
	if err := f.s.freeCertName(f.ctx, t.Logf, c, 0); err != nil {
		t.Fatal(err)
	}
	for _, site := range []*store.Site{shop, other} {
		if on, err := f.db.GetSite(f.ctx, site.ID); err != nil || on.CertificateID != nil || on.CertPinned {
			t.Errorf("%s: %v pinned %v (%v)", site.Domain, on.CertificateID, on.CertPinned, err)
		}
	}
	if _, err := f.db.GetCertificateByName(f.ctx, "other.example.net"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a record for a site the certificate does not name: %v", err)
	}
}

// A name of the panel's own is no name for the certificate: the panel keeps
// its own files there, without a record.
func TestTakeoverKeepsOffThePanelsName(t *testing.T) {
	f := newSiteFixture(t)
	c := f.certOf(f.secondAccount("bob"), store.CertKindCustom, "left.example.com", "cp.example.net")
	f.siteOn("cp.example.net", "bob", c)
	f.s.cfg.Web.Hostname = "cp.example.net"
	if err := f.s.freeCertName(f.ctx, t.Logf, c, 0); err == nil || !strings.Contains(err.Error(), "still serves cp.example.net") {
		t.Errorf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(f.s.acme.CertsDir, "cp.example.net")); !os.IsNotExist(err) {
		t.Errorf("files under the panel's name: %v", err)
	}
}

// The old owner's renewal is under way when the new site of the name orders:
// the record is the new site's once both are done, and serves it.
func TestTakeoverDuringARenewal(t *testing.T) {
	f := newSiteFixture(t)
	c := f.certOf(f.secondAccount("bob"), store.CertKindACME, "left.example.com")
	c.AutoRenew, c.KeyType = true, "ec384"
	if err := f.db.UpsertCertificate(f.ctx, c); err != nil {
		t.Fatal(err)
	}
	site := f.siteOn("left.example.com", "alex", nil)
	orders := f.fakeOrders()
	issue := f.s.acmeIssue
	started, goOn := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.s.acmeIssue = func(ctx context.Context, req acme.IssueRequest) (*acme.Result, error) {
		once.Do(func() { close(started); <-goOn })
		return issue(ctx, req)
	}
	if err := f.db.SetCertificateStatus(f.ctx, c.ID, store.CertPending, ""); err != nil {
		t.Fatal(err)
	}
	renewal, err := f.s.jobs.Enqueue(f.ctx, "cert.issue", certIssuePayload{CertID: c.ID}, jobs.WithLockKey("cert:"+c.Name))
	if err != nil {
		t.Fatal(err)
	}
	<-started
	f.s.jobs.Register("test.order", func(ctx context.Context, jc *jobs.Context) error {
		f.s.orderSiteCertificate(ctx, jc.Logf, jc.RequestedBy, site, false)
		return nil
	})
	job, err := f.s.jobs.Enqueue(f.ctx, "test.order", struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	f.waitJob(job.ID)
	close(goOn)
	f.waitJob(renewal.ID)
	f.lastJobOf("cert.issue")
	got, err := f.db.GetCertificate(f.ctx, c.ID)
	if err != nil || got.UserID == nil || *got.UserID != site.UserID || got.Status != store.CertValid || len(orders()) != 2 {
		t.Fatalf("%+v %v, %d orders", got, err, len(orders()))
	}
	if served := f.s.certForSite(f.ctx, site); served == nil || served.ID != c.ID {
		t.Errorf("the site is served %+v", served)
	}
}

// How a certificate is renewed changes while its renewal runs — a taken-over
// name's record, mp ssl's settings: the renewal saves the record's own.
func TestRenewalKeepsWhatChangedMeanwhile(t *testing.T) {
	f := newSiteFixture(t)
	c := f.certOf(f.secondAccount("bob"), store.CertKindACME, "left.example.com")
	c.AutoRenew, c.KeyType = true, "ec384"
	if err := f.db.UpsertCertificate(f.ctx, c); err != nil {
		t.Fatal(err)
	}
	f.fakeOrders()
	issue := f.s.acmeIssue
	f.s.acmeIssue = func(ctx context.Context, req acme.IssueRequest) (*acme.Result, error) {
		cur, err := f.db.GetCertificate(ctx, c.ID)
		if err != nil {
			return nil, err
		}
		cur.AutoRenew, cur.DNSProvider = false, "new-dns"
		if err := f.db.UpsertCertificate(ctx, cur); err != nil {
			return nil, err
		}
		return issue(ctx, req)
	}
	if err := f.db.SetCertificateStatus(f.ctx, c.ID, store.CertPending, ""); err != nil {
		t.Fatal(err)
	}
	job, err := f.s.jobs.Enqueue(f.ctx, "cert.issue", certIssuePayload{CertID: c.ID}, jobs.WithLockKey("cert:"+c.Name))
	if err != nil {
		t.Fatal(err)
	}
	if j := f.waitJob(job.ID); j.Status != store.JobDone {
		t.Fatalf("%s %s", j.Status, j.Error)
	}
	got, err := f.db.GetCertificate(f.ctx, c.ID)
	if err != nil || got.Status != store.CertValid || got.AutoRenew || got.DNSProvider != "new-dns" {
		t.Errorf("%+v %v", got, err)
	}
}

// What another account's order of the name failed on a while ago does not
// hold back the site the name belongs to now.
func TestAnothersFailureDoesNotHoldTheOrderBack(t *testing.T) {
	f := newSiteFixture(t)
	c := f.certOf(f.secondAccount("bob"), store.CertKindACME, "left.example.com")
	now := time.Now()
	c.Status, c.CertPath, c.KeyPath, c.LastError, c.LastAttempt = store.CertError, "", "", "acme order: refused", &now
	if err := f.db.UpsertCertificate(f.ctx, c); err != nil {
		t.Fatal(err)
	}
	if !renewalBackoff(c) {
		t.Fatal("the record is not held back: the test shows nothing")
	}
	site := f.siteOn("left.example.com", "alex", nil)
	orders := f.fakeOrders()
	f.s.jobs.Register("test.order", func(ctx context.Context, jc *jobs.Context) error {
		f.s.orderSiteCertificate(ctx, jc.Logf, jc.RequestedBy, site, false)
		return nil
	})
	job, err := f.s.jobs.Enqueue(f.ctx, "test.order", struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	f.waitJob(job.ID)
	f.waitJobOfType("cert.issue")
	got, err := f.db.GetCertificate(f.ctx, c.ID)
	if err != nil || len(orders()) != 1 || got.UserID == nil || *got.UserID != site.UserID || got.Status != store.CertValid {
		t.Errorf("%+v %v, %d orders", got, err, len(orders()))
	}
}

// A record that went while it was ordered — with its account, say — does not
// come back, and nothing fails.
func TestCertificateDeletedWhileOrdered(t *testing.T) {
	f := newSiteFixture(t)
	bob := f.secondAccount("bob")
	c := f.certOf(bob, store.CertKindACME, "left.example.com")
	c.KeyType = "ec384"
	if err := f.db.UpsertCertificate(f.ctx, c); err != nil {
		t.Fatal(err)
	}
	f.fakeOrders()
	issue := f.s.acmeIssue
	f.s.acmeIssue = func(ctx context.Context, req acme.IssueRequest) (*acme.Result, error) {
		if err := f.db.DeleteCertificate(ctx, c.ID); err != nil {
			t.Error(err)
		}
		if _, err := f.db.DeleteUser(ctx, bob.ID); err != nil {
			t.Error(err)
		}
		if _, _, _, err := f.s.acme.WriteFiles(c.Name, []byte("certificate"), []byte("key"), nil); err != nil {
			t.Error(err)
		}
		return issue(ctx, req)
	}
	job, err := f.s.jobs.Enqueue(f.ctx, "cert.issue", certIssuePayload{CertID: c.ID}, jobs.WithLockKey("cert:"+c.Name))
	if err != nil {
		t.Fatal(err)
	}
	if j := f.waitJob(job.ID); j.Status != store.JobDone {
		t.Errorf("%s %s", j.Status, j.Error)
	}
	if got, err := f.db.GetCertificateByName(f.ctx, "left.example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("it came back: %+v %v", got, err)
	}
	if left, err := os.ReadDir(filepath.Join(f.s.acme.CertsDir, "left.example.com")); err == nil {
		t.Errorf("its files are still there: %v", left)
	}
}

// An alias added to a site orders its certificate anew under the record of the
// site's name. The administrator may have ordered that record for more than
// the site — with a wildcard, for the mail server, for other sites — and an
// account must not take it away from them: not its names, not its owner.
func TestAliasLeavesTheAdministratorsCertificate(t *testing.T) {
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	f.s.SetLookup(func(context.Context, string) ([]string, error) { return []string{"203.0.113.10"}, nil })
	later := time.Now().Add(60 * 24 * time.Hour)
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		domain  string
		names   []string // beside the domain
		owner   *int64
		files   bool
		reorder bool
	}{
		{"wild.example.com", []string{"*.wild.example.com"}, nil, true, false},
		{"mail.example.com", []string{"imap.example.com"}, nil, true, false},
		{"plain.example.com", nil, nil, true, true},
		{"own.example.com", []string{"gone.example.com"}, &alex.ID, true, true},
		{"ownwild.example.com", []string{"*.ownwild.example.com"}, &alex.ID, true, false},
		// Ordered and failed: the site has no certificate at all yet.
		{"failed.example.com", []string{"*.failed.example.com"}, nil, false, false},
	} {
		rec := &store.Certificate{Name: c.domain, Names: append([]string{c.domain}, c.names...), Kind: store.CertKindACME, Status: store.CertValid, UserID: c.owner, DNSProvider: "cf", AutoRenew: true}
		if c.files {
			dir := "/var/lib/monopanel/certs/" + c.domain
			rec.CertPath, rec.KeyPath, rec.NotAfter = dir+"/fullchain.pem", dir+"/privkey.pem", &later
		} else {
			rec.Status, rec.LastError = store.CertError, "the zone is not there"
		}
		if err := f.db.UpsertCertificate(f.ctx, rec); err != nil {
			t.Fatal(err)
		}
		site := f.createSite(map[string]any{"domain": c.domain, "user": "alex", "php_version": "8.4", "ssl": "auto"})
		before := certJobs(f)
		var out apitypes.JobRef
		f.call("PATCH", "/sites/"+site.Domain, map[string]any{"aliases": []string{"alias-" + c.domain}}, 202, &out)
		if job := f.waitJob(out.JobID); job.Status != store.JobDone {
			t.Fatalf("%s: %s %s", c.domain, job.Status, job.Error)
		}
		got, err := f.db.GetCertificateByName(f.ctx, c.domain)
		if err != nil {
			t.Fatal(err)
		}
		if ordered := certJobs(f) > before; ordered != c.reorder {
			t.Errorf("%s: ordered anew: %v", c.domain, ordered)
		}
		if (got.UserID == nil) != (c.owner == nil) {
			t.Errorf("%s changed hands: %v", c.domain, got.UserID)
		}
		if !c.reorder {
			if !sameNames(got.Names, rec.Names) {
				t.Errorf("%s: names %v, were %v", c.domain, got.Names, rec.Names)
			}
			if log := f.lastJobLog("site.apply"); !strings.Contains(log, "is not only this site's") || !strings.Contains(log, "mp ssl issue "+c.domain) || !strings.Contains(log, "alias-"+c.domain+" --dns cf\n") {
				t.Errorf("%s: the log does not say what to do:\n%s", c.domain, log)
			}
		} else if !slices.Contains(got.Names, "alias-"+c.domain) {
			t.Errorf("%s: names %v", c.domain, got.Names)
		}
	}
}

// A certificate that ran out and that the panel cannot renew serves nobody: a
// wildcard a move brought along, which has no DNS provider here, or an imported
// one. It does not keep the site of its name without HTTPS for good; one that
// is still served, or that the daily renewal may yet get, is left alone.
func TestASiteOrdersPastACertificateNobodyRenews(t *testing.T) {
	f := newSiteFixture(t)
	f.fakeOrders()
	// Nothing is issued: the apply that orders is the last one of its site.
	f.s.acmeProbe = func(context.Context, string, string) error { return errors.New("not reached") }
	past, later := time.Now().Add(-24*time.Hour), time.Now().Add(60*24*time.Hour)
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		domain, kind string
		names        []string // beside the domain
		owner        *int64
		provider     string
		until        *time.Time
		order        bool
		says         string // the command of a record that stays
	}{
		{"moved.example.com", store.CertKindACME, []string{"*.moved.example.com"}, &alex.ID, "", &past, true, ""},
		{"moved-admin.example.com", store.CertKindACME, []string{"*.moved-admin.example.com"}, nil, "", &past, true, ""},
		{"imported.example.com", store.CertKindCustom, []string{"*.imported.example.com"}, &alex.ID, "", &past, true, ""},
		{"imported-admin.example.com", store.CertKindCustom, []string{"mail.example.net"}, nil, "", &past, true, ""},
		{"never.example.com", store.CertKindACME, []string{"*.never.example.com"}, nil, "", nil, true, ""},
		{"dns.example.com", store.CertKindACME, []string{"*.dns.example.com"}, nil, "cf", &past, false, "mp ssl issue dns.example.com '*.dns.example.com' --dns cf"},
		{"http.example.com", store.CertKindACME, []string{"mail.http.example.com"}, nil, "", &past, false, "mp ssl issue http.example.com mail.http.example.com"},
		{"served.example.com", store.CertKindACME, []string{"*.served.example.com"}, &alex.ID, "", &later, false, ""},
	} {
		rec := &store.Certificate{Name: c.domain, Names: append([]string{c.domain}, c.names...), Kind: c.kind, Status: store.CertValid, UserID: c.owner, DNSProvider: c.provider, AutoRenew: c.kind == store.CertKindACME, NotAfter: c.until}
		if c.until != nil {
			dir := "/var/lib/monopanel/certs/" + c.domain
			rec.CertPath, rec.KeyPath = dir+"/fullchain.pem", dir+"/privkey.pem"
		}
		if err := f.db.UpsertCertificate(f.ctx, rec); err != nil {
			t.Fatal(err)
		}
		before := certJobs(f)
		f.createSite(map[string]any{"domain": c.domain, "user": "alex", "php_version": "8.4", "ssl": "auto"})
		got, err := f.db.GetCertificateByName(f.ctx, c.domain)
		if err != nil {
			t.Fatal(err)
		}
		if ordered := certJobs(f) > before; ordered != c.order {
			t.Errorf("%s: ordered: %v", c.domain, ordered)
		}
		if (got.UserID == nil) != (c.owner == nil) {
			t.Errorf("%s changed hands: %v", c.domain, got.UserID)
		}
		log := f.lastJobLog("site.apply")
		if c.order {
			if !slices.Equal(got.Names, []string{c.domain}) || got.Kind != store.CertKindACME || !got.AutoRenew || !strings.Contains(log, "the new one is for this site's names alone") {
				t.Errorf("%s: %s, renewed %v, names %v, log:\n%s", c.domain, got.Kind, got.AutoRenew, got.Names, log)
			}
			continue
		}
		if !sameNames(got.Names, rec.Names) || strings.Contains(log, "is not only this site's") != (c.says != "") || c.says != "" && !strings.Contains(log, c.says+"\n") {
			t.Errorf("%s: names %v, log:\n%s", c.domain, got.Names, log)
		}
	}
}

// Nothing has a site applied when its certificate runs out, so the daily look
// orders the new one. Until that is there the site stays as it is.
func TestTheDailyLookOrdersPastACertificateNobodyRenews(t *testing.T) {
	f := newSiteFixture(t)
	orders := f.fakeOrders()
	here := f.s.lookup
	f.s.SetLookup(func(ctx context.Context, name string) ([]string, error) {
		if name == "elsewhere.example.com" {
			return []string{"203.0.113.9"}, nil
		}
		return here(ctx, name)
	})
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	past, now := time.Now().Add(-24*time.Hour), time.Now()
	ranOut := func(kind, domain string, change func(*store.Certificate)) *store.Certificate {
		c := f.certOf(alex, kind, domain, "*."+domain)
		if c.NotAfter, c.AutoRenew = &past, kind == store.CertKindACME; change != nil {
			change(c)
		}
		if err := f.db.UpsertCertificate(f.ctx, c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	sites := map[string]*store.Site{}
	for _, c := range []struct {
		domain, kind string
		cert         func(*store.Certificate)
		site         func(*store.Site)
	}{
		{"moved.example.com", store.CertKindACME, nil, nil},
		{"imported.example.com", store.CertKindCustom, nil, nil},
		{"elsewhere.example.com", store.CertKindACME, nil, nil},
		{"chosen.example.com", store.CertKindCustom, nil, func(s *store.Site) { s.CertPinned = true }},
		{"suspended.example.com", store.CertKindACME, nil, func(s *store.Site) { s.Status = store.SiteSuspended }},
		{"plain.example.com", store.CertKindACME, nil, func(s *store.Site) { s.SSL = "none" }},
		{"failed.example.com", store.CertKindACME, func(c *store.Certificate) { c.LastError, c.LastAttempt = "it renews through DNS-01 only", &now }, nil},
		{"off.example.com", store.CertKindACME, func(c *store.Certificate) { c.AutoRenew = false }, nil},
		{"valid.example.com", store.CertKindACME, func(c *store.Certificate) { until := now.Add(40 * 24 * time.Hour); c.NotAfter = &until }, nil},
		{"dns.example.com", store.CertKindACME, func(c *store.Certificate) { c.DNSProvider = "cf" }, nil},
	} {
		site := f.siteOn(c.domain, "alex", ranOut(c.kind, c.domain, c.cert))
		if c.site != nil {
			c.site(site)
			if err := f.db.UpdateSite(f.ctx, site); err != nil {
				t.Fatal(err)
			}
		}
		sites[c.domain] = site
	}
	// One with a good certificate besides takes that: no order.
	f.certOf(alex, store.CertKindACME, "other.example.com", "www.other.example.com")
	other := f.certOf(alex, store.CertKindCustom, "*.other.example.com", "other.example.com")
	other.NotAfter = &past
	if err := f.db.UpsertCertificate(f.ctx, other); err != nil {
		t.Fatal(err)
	}
	sites["other.example.com"] = f.siteOn("other.example.com", "alex", other)
	// A site on somebody's expired wildcard has its own ordered; one whose own
	// failed before leaves that to the renewal.
	wild := f.certOf(nil, store.CertKindCustom, "*.wild.example.com")
	wild.NotAfter = &past
	if err := f.db.UpsertCertificate(f.ctx, wild); err != nil {
		t.Fatal(err)
	}
	sites["a.wild.example.com"] = f.siteOn("a.wild.example.com", "alex", wild)
	sites["b.wild.example.com"] = f.siteOn("b.wild.example.com", "alex", wild)
	sites["c.wild.example.com"] = f.siteOn("c.wild.example.com", "alex", wild)
	ago := now.Add(-13 * time.Hour)
	if err := f.db.UpsertCertificate(f.ctx, &store.Certificate{Name: "b.wild.example.com", Names: []string{"b.wild.example.com"}, Kind: store.CertKindACME, AutoRenew: true, Status: store.CertError, LastError: "acme: timeout", LastAttempt: &ago, UserID: &alex.ID, KeyType: "ec384"}); err != nil {
		t.Fatal(err)
	}

	// One of the site's names alone the renewal has just tried, whether the site
	// is on it or not: it tries again when it is time to.
	for _, name := range []string{"own.example.com", "c.wild.example.com"} {
		c := f.certOf(alex, store.CertKindACME, name)
		c.NotAfter, c.AutoRenew, c.Status, c.LastError, c.LastAttempt = &past, true, store.CertError, "acme: timeout", &now
		if err := f.db.UpsertCertificate(f.ctx, c); err != nil {
			t.Fatal(err)
		}
		if sites[name] == nil {
			sites[name] = f.siteOn(name, "alex", c)
		}
	}

	last := f.lastJobID()
	f.s.renewDue(f.ctx)
	f.s.renewDue(f.ctx) // the second look finds the orders under way
	f.settled(last)
	ordered := map[string]int{}
	for _, o := range orders() {
		ordered[strings.Join(o.Names, " ")]++
	}
	if want := map[string]int{"moved.example.com": 1, "imported.example.com": 1, "failed.example.com": 1, "a.wild.example.com": 1, "b.wild.example.com": 1}; !maps.Equal(ordered, want) {
		t.Errorf("orders for %v, want %v", ordered, want)
	}
	count := map[string]int{}
	for _, j := range f.jobsSince(last) {
		if j.Type == "cert.issue" {
			count[j.LockKey]++
		}
	}
	for key, n := range count {
		if n != 1 {
			t.Errorf("%d orders under %s", n, key)
		}
	}
	for domain, was := range sites {
		site, err := f.db.GetSite(f.ctx, was.ID)
		if err != nil {
			t.Fatal(err)
		}
		c, err := f.db.GetCertificate(f.ctx, *site.CertificateID)
		if err != nil {
			t.Fatal(err)
		}
		applied := slices.ContainsFunc(f.jobsSince(last), func(j *store.Job) bool { return j.Type == "site.apply" && j.LockKey == "site:"+domain })
		switch domain {
		case "moved.example.com", "imported.example.com", "failed.example.com", "a.wild.example.com", "b.wild.example.com":
			if !certUsable(c) || !slices.Equal(c.Names, []string{domain}) || !c.AutoRenew || c.Kind != store.CertKindACME || !applied {
				t.Errorf("%s: %+v, applied %v", domain, c, applied)
			}
		case "other.example.com":
			if c.Name != "other.example.com" || !certUsable(c) || !applied {
				t.Errorf("%s: %+v, applied %v", domain, c, applied)
			}
		default:
			if *site.CertificateID != *was.CertificateID || applied {
				t.Errorf("%s was not left as it was: %+v, applied %v", domain, c, applied)
			}
		}
	}
}

// lastJobID is the newest job, and jobsSince are those after one.
func (f *siteFixture) lastJobID() int64 {
	f.t.Helper()
	list, err := f.db.ListJobs(f.ctx, 1, "")
	if err != nil || len(list) == 0 {
		f.t.Fatalf("the newest job: %v, %v", list, err)
	}
	return list[0].ID
}

func (f *siteFixture) jobsSince(id int64) (out []*store.Job) {
	f.t.Helper()
	list, err := f.db.ListJobs(f.ctx, 500, "")
	if err != nil {
		f.t.Fatal(err)
	}
	for _, j := range list {
		if j.ID > id {
			out = append(out, j)
		}
	}
	return out
}

// settled waits for the jobs after one, those they queue themselves too.
func (f *siteFixture) settled(id int64) {
	f.t.Helper()
	for done := map[int64]bool{}; ; {
		list := f.jobsSince(id)
		if len(list) == len(done) {
			return
		}
		for _, j := range list {
			f.waitJob(j.ID)
			done[j.ID] = true
		}
	}
}
