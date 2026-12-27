package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestPHPAndSites(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	db.CreateUser(ctx, u)
	if err := db.UpsertPHPVersion(ctx, &PHPVersion{Version: "8.4", Source: "sury", Status: PHPInstalled, Extensions: []string{"mysql"}}); err != nil {
		t.Fatal(err)
	}
	db.UpsertPHPVersion(ctx, &PHPVersion{Version: "7.4", Source: "sury", Status: PHPInstalling})
	db.UpsertPHPVersion(ctx, &PHPVersion{Version: "8.4", Source: "sury", Status: PHPInstalled, PackageVersion: "8.4.12", Extensions: []string{"mysql", "gd"}})
	list, _ := db.ListPHPVersions(ctx)
	if len(list) != 2 || list[0].Version != "7.4" || list[1].PackageVersion != "8.4.12" || len(list[1].Extensions) != 2 {
		t.Fatalf("php list: %+v %+v", list[0], list[1])
	}
	s := &Site{UserID: u.ID, Domain: "example.com", Aliases: []string{"www.example.com"}, PHPVersion: "8.4", HTTP2: true, PHPIni: map[string]string{"memory_limit": "256M"}}
	if err := db.CreateSite(ctx, s); err != nil || s.ID == 0 {
		t.Fatalf("create site: %v", err)
	}
	if err := db.CreateSite(ctx, &Site{UserID: u.ID, Domain: "example.com", PHPVersion: "8.4"}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate: %v", err)
	}
	got, err := db.GetSiteByDomain(ctx, "example.com")
	if err != nil || got.Login != "alex" || got.Mode != ModeFPM || got.SSL != "auto" || got.FPMMaxChildren != 8 || got.PHPIni["memory_limit"] != "256M" || !got.HTTP2 {
		t.Fatalf("get site: %+v %v", got, err)
	}
	// The owner's home comes with the site, once the account has one: the
	// web UI shows the docroot under it, wherever www_root is.
	if got.Home != "" {
		t.Fatalf("home of an account without one: %q", got.Home)
	}
	if err := db.SetUserUnix(ctx, u.ID, 1500, 1500, "/srv/www/alex"); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetSiteByDomain(ctx, "example.com"); got == nil || got.Home != "/srv/www/alex" {
		t.Fatalf("home of the owner: %+v", got)
	}
	if list, _ := db.ListSites(ctx, 0); len(list) != 1 || list[0].Home != "/srv/www/alex" {
		t.Fatalf("home in the list: %+v", list)
	}
	got.Mode, got.HTTP3, got.Status = ModeApache, true, SiteActive
	if err := db.UpdateSite(ctx, got); err != nil {
		t.Fatal(err)
	}
	found, _ := db.FindSitesByName(ctx, "www.example.com")
	if len(found) != 1 || !found[0].HTTP3 || found[0].Mode != ModeApache {
		t.Fatalf("find by alias: %+v", found)
	}
	if n, _ := db.CountSitesByPHP(ctx, "8.4"); n != 1 {
		t.Fatalf("count by php: %d", n)
	}
	mine, _ := db.ListSites(ctx, u.ID)
	if len(mine) != 1 {
		t.Fatalf("list for user: %d", len(mine))
	}
	if err := db.DeleteSite(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetSite(ctx, s.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("site must be gone")
	}
	db.DeletePHPVersion(ctx, "7.4")
	if _, err := db.GetPHPVersion(ctx, "7.4"); !errors.Is(err, ErrNotFound) {
		t.Fatal("php version must be gone")
	}
}

// What a site.apply saves is what it decided — an address for a site without
// one, the certificate it serves, the status — and nothing it merely read: a
// change made while it ran (the mode, the PHP branch, an address) stays.
func TestSaveAppliedSite(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	db.CreateUser(ctx, u)
	s := &Site{UserID: u.ID, Domain: "example.com", PHPVersion: "8.4", Mode: ModeApache}
	if err := db.CreateSite(ctx, s); err != nil {
		t.Fatal(err)
	}
	read, _ := db.GetSite(ctx, s.ID)
	changed, _ := db.GetSite(ctx, s.ID)
	changed.Mode, changed.PHPVersion = ModeFPM, "8.3"
	if err := db.UpdateSite(ctx, changed); err != nil {
		t.Fatal(err)
	}
	c := &Certificate{Name: "example.com", Names: []string{"example.com"}}
	if err := db.UpsertCertificate(ctx, c); err != nil {
		t.Fatal(err)
	}
	cert := c.ID
	from := read.Status
	read.IP, read.CertificateID, read.Status, read.LastError = "192.0.2.10", &cert, SiteActive, ""
	if err := db.SaveAppliedSite(ctx, read, from, false, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := db.GetSite(ctx, s.ID)
	if got.Mode != ModeFPM || got.PHPVersion != "8.3" || got.Status != SiteActive || got.IP != "192.0.2.10" || got.CertificateID != nil {
		t.Fatalf("after the apply: mode %s php %s status %s ip %s cert %v", got.Mode, got.PHPVersion, got.Status, got.IP, got.CertificateID)
	}
	read.IP, read.Status, read.LastError = "198.51.100.1", SiteError, "boom"
	if err := db.SaveAppliedSite(ctx, read, SiteActive, true, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetSite(ctx, s.ID); got.IP != "192.0.2.10" || got.CertificateID == nil || *got.CertificateID != cert || got.Status != SiteError || got.LastError != "boom" {
		t.Fatalf("second apply: ip %s cert %v status %s %q", got.IP, got.CertificateID, got.Status, got.LastError)
	}
	// A certificate given meanwhile (by hand) stays: the apply read none.
	c2 := &Certificate{Name: "www.example.com", Names: []string{"www.example.com"}}
	if err := db.UpsertCertificate(ctx, c2); err != nil {
		t.Fatal(err)
	}
	hand, _ := db.GetSite(ctx, s.ID)
	was := hand.Clone()
	hand.CertificateID = &c2.ID
	if err := db.UpdateSiteChanges(ctx, was, hand); err != nil {
		t.Fatal(err)
	}
	read.CertificateID = &cert
	if err := db.SaveAppliedSite(ctx, read, SiteError, true, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetSite(ctx, s.ID); got.CertificateID == nil || *got.CertificateID != c2.ID {
		t.Fatalf("the certificate given meanwhile was overwritten: %v", got.CertificateID)
	}
	if err := db.SaveAppliedSite(ctx, &Site{ID: 999}, SiteActive, false, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a site that is gone: %v", err)
	}
}

// A status asked for while a job ran — a suspension, a removal — stays: the
// job's own goes in only over the status it read at its start, its error
// with it.
func TestSiteStatusOnlyOverWhatTheJobRead(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	db.CreateUser(ctx, u)
	s := &Site{UserID: u.ID, Domain: "example.com", PHPVersion: "8.4", Mode: ModeFPM}
	if err := db.CreateSite(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSiteStatus(ctx, s.ID, SiteActive, ""); err != nil {
		t.Fatal(err)
	}
	read, _ := db.GetSite(ctx, s.ID)
	from := read.Status
	if err := db.SetSiteStatus(ctx, s.ID, SiteSuspended, ""); err != nil {
		t.Fatal(err)
	}
	read.Status, read.LastError = SiteActive, ""
	if err := db.SaveAppliedSite(ctx, read, from, false, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetSite(ctx, s.ID); got.Status != SiteSuspended {
		t.Fatalf("the apply overwrote the suspension: %s", got.Status)
	}
	if err := db.SetSiteStatusFrom(ctx, s.ID, from, SiteError, "boom"); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetSite(ctx, s.ID); got.Status != SiteSuspended || got.LastError != "" {
		t.Fatalf("the failure overwrote the suspension: %s %q", got.Status, got.LastError)
	}
	if err := db.SetSiteStatus(ctx, s.ID, SiteActive, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSiteStatusFrom(ctx, s.ID, SiteActive, SiteError, "boom"); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetSite(ctx, s.ID); got.Status != SiteError || got.LastError != "boom" {
		t.Fatalf("a failure over what the job read: %s %q", got.Status, got.LastError)
	}
}

// sites.move-ip moves the address and nothing else: a change made since the
// job read the site stays, an error goes back to pending (and nothing else
// does), and a site that left the address or is being removed stays where
// it is.
func TestMoveSiteIP(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	db.CreateUser(ctx, u)
	site := func(domain, status string) *Site {
		t.Helper()
		s := &Site{UserID: u.ID, Domain: domain, PHPVersion: "8.4", IP: "192.0.2.1", Status: status, LastError: "nginx: bind() failed"}
		if err := db.CreateSite(ctx, s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	failed, active, suspended, deleting := site("a.example.com", SiteError), site("b.example.com", SiteActive), site("c.example.com", SiteSuspended), site("d.example.com", SiteDeleting)
	changed, _ := db.GetSite(ctx, active.ID)
	changed.PHPVersion, changed.ClientMaxBody = "8.3", "128m"
	if err := db.UpdateSite(ctx, changed); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		site   *Site
		moved  bool
		ip     string
		status string
	}{
		{failed, true, "198.51.100.7", SitePending},
		{active, true, "198.51.100.7", SiteActive},
		{suspended, true, "198.51.100.7", SiteSuspended},
		{deleting, false, "192.0.2.1", SiteDeleting},
	} {
		moved, err := db.MoveSiteIP(ctx, c.site.ID, "192.0.2.1", "198.51.100.7")
		if err != nil || moved != c.moved {
			t.Fatalf("%s: moved %v, %v", c.site.Domain, moved, err)
		}
		got, _ := db.GetSite(ctx, c.site.ID)
		if got.IP != c.ip || got.Status != c.status || got.LastError != "nginx: bind() failed" {
			t.Errorf("%s: ip %s status %s error %q", c.site.Domain, got.IP, got.Status, got.LastError)
		}
	}
	if got, _ := db.GetSite(ctx, active.ID); got.PHPVersion != "8.3" || got.ClientMaxBody != "128m" {
		t.Errorf("the change made meanwhile is lost: php %s, client_max_body %s", got.PHPVersion, got.ClientMaxBody)
	}
	// Moved once already, or put elsewhere by hand: no longer on the address.
	if moved, err := db.MoveSiteIP(ctx, active.ID, "192.0.2.1", "203.0.113.9"); err != nil || moved {
		t.Fatalf("a site no longer on the address: moved %v, %v", moved, err)
	}
	if got, _ := db.GetSite(ctx, active.ID); got.IP != "198.51.100.7" {
		t.Fatalf("a site no longer on the address moved to %s", got.IP)
	}
	if moved, err := db.MoveSiteIP(ctx, 999, "192.0.2.1", "198.51.100.7"); err != nil || moved {
		t.Fatalf("a site that is gone: moved %v, %v", moved, err)
	}
}

// A site given to another account keeps everything about it but what names
// the account it leaves: that account's session store and the databases linked
// with the site. Only the account the caller read can give it away, and
// neither a site nor an account being removed takes part.
func TestMoveSiteToAccount(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	user := func(login, status string) *User {
		t.Helper()
		u := &User{Login: login, Status: status}
		if err := db.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	alex, webmail, leaving := user("alex", UserActive), user("webmail", UserActive), user("bob", UserDeleting)
	site := func(domain, status string) *Site {
		t.Helper()
		s := &Site{UserID: alex.ID, Domain: domain, Aliases: []string{"www." + domain}, PHPVersion: "8.4", IP: "192.0.2.1", Docroot: "public_html", SessionStore: SessionStoreValkey, Status: status, LastError: "nginx: bind() failed"}
		if err := db.CreateSite(ctx, s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	active, failed, deleting := site("a.example.com", SiteActive), site("b.example.com", SiteError), site("d.example.com", SiteDeleting)
	database := func(name string, u *User, s *Site) *Database {
		t.Helper()
		d := &Database{UserID: u.ID, Name: name}
		if err := db.CreateDatabase(ctx, d); err != nil {
			t.Fatal(err)
		}
		if err := db.SetDatabaseSite(ctx, d.ID, &s.ID); err != nil {
			t.Fatal(err)
		}
		return d
	}
	database("alex_shop", alex, active)
	database("alex_blog", alex, failed)

	for _, c := range []struct {
		site   *Site
		status string
	}{{active, SiteActive}, {failed, SitePending}} {
		if err := db.MoveSiteToAccount(ctx, c.site.ID, alex.ID, webmail.ID); err != nil {
			t.Fatal(err)
		}
		got, _ := db.GetSite(ctx, c.site.ID)
		if got.UserID != webmail.ID || got.Login != "webmail" || got.Status != c.status || got.SessionStore != "" {
			t.Errorf("%s: owner %s, status %s, sessions %q", got.Domain, got.Login, got.Status, got.SessionStore)
		}
		if got.IP != "192.0.2.1" || got.PHPVersion != "8.4" || got.Docroot != "public_html" || len(got.Aliases) != 1 {
			t.Errorf("%s: what the site is changed with its owner: %+v", got.Domain, got)
		}
	}
	for _, name := range []string{"alex_shop", "alex_blog"} {
		if d, err := db.GetDatabaseByName(ctx, name); err != nil || d.SiteID != nil || d.UserID != alex.ID {
			t.Errorf("%s is still linked with a site of another account: %+v %v", name, d, err)
		}
	}

	third := site("c.example.com", SiteActive)
	database("alex_forum", alex, third)
	for name, c := range map[string]struct {
		id, from, to int64
		want         error
	}{
		"a site another account has by now":  {active.ID, alex.ID, webmail.ID, ErrOtherAccount},
		"a site being removed":               {deleting.ID, alex.ID, webmail.ID, ErrBeingRemoved},
		"an account being removed":           {third.ID, alex.ID, leaving.ID, ErrBeingRemoved},
		"an account that is not there":       {third.ID, alex.ID, 999, ErrBeingRemoved},
		"a site that is gone":                {999, alex.ID, webmail.ID, ErrNotFound},
		"an account that never had the site": {third.ID, webmail.ID, webmail.ID, ErrOtherAccount},
	} {
		if err := db.MoveSiteToAccount(ctx, c.id, c.from, c.to); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if got, _ := db.GetSite(ctx, third.ID); got.UserID != alex.ID || got.SessionStore != SessionStoreValkey {
		t.Errorf("a refused move changed the site: %+v", got)
	}
	if d, err := db.GetDatabaseByName(ctx, "alex_forum"); err != nil || d.SiteID == nil {
		t.Errorf("a refused move took the database from its site: %+v %v", d, err)
	}
}

// A change written as what differs from the site as it was read goes in
// alone: the address sites.move-ip gave the site meanwhile and a field
// another request changed stay. The way back from a failure goes in only
// while the site is still failed, a status asked for over any other, and
// nothing over a removal asked for meanwhile.
func TestUpdateSiteChanges(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	db.CreateUser(ctx, u)
	s := &Site{UserID: u.ID, Domain: "example.com", PHPVersion: "8.4", IP: "192.0.2.1", Status: SiteError, LastError: "nginx: bind() failed", PHPIni: map[string]string{"memory_limit": "256M"}}
	if err := db.CreateSite(ctx, s); err != nil {
		t.Fatal(err)
	}
	read, _ := db.GetSite(ctx, s.ID)
	was := read.Clone()
	read.ClientMaxBody, read.PHPIni["upload_max_filesize"], read.Aliases, read.Status = "128m", "64M", []string{"www.example.com"}, SitePending
	if len(was.PHPIni) != 1 || len(was.Aliases) != 0 || was.Status != SiteError {
		t.Fatalf("the copy shares the site's fields: %+v", was)
	}
	// Meanwhile: sites.move-ip, and another request changes the mode.
	if moved, err := db.MoveSiteIP(ctx, s.ID, "192.0.2.1", "198.51.100.7"); err != nil || !moved {
		t.Fatalf("move: %v %v", moved, err)
	}
	other, _ := db.GetSite(ctx, s.ID)
	other.Mode = ModeApache
	if err := db.UpdateSite(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateSiteChanges(ctx, was, read); err != nil {
		t.Fatal(err)
	}
	got, _ := db.GetSite(ctx, s.ID)
	if got.IP != "198.51.100.7" || got.Mode != ModeApache {
		t.Errorf("what changed meanwhile is lost: ip %s, mode %s", got.IP, got.Mode)
	}
	if got.ClientMaxBody != "128m" || got.PHPIni["upload_max_filesize"] != "64M" || got.PHPIni["memory_limit"] != "256M" || len(got.Aliases) != 1 || got.Status != SitePending || got.LastError != "nginx: bind() failed" {
		t.Errorf("the change: client_max_body %s, php_ini %v, aliases %v, status %s %q", got.ClientMaxBody, got.PHPIni, got.Aliases, got.Status, got.LastError)
	}

	// The way back from a failure, read as failed, over a suspension given
	// after the read: the suspension stays, the rest of the change goes in.
	if err := db.SetSiteStatus(ctx, s.ID, SiteError, "boom"); err != nil {
		t.Fatal(err)
	}
	read, _ = db.GetSite(ctx, s.ID)
	was = read.Clone()
	read.Status, read.HTTP2 = SitePending, true
	if err := db.SetSiteStatus(ctx, s.ID, SiteSuspended, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateSiteChanges(ctx, was, read); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetSite(ctx, s.ID); got.Status != SiteSuspended || !got.HTTP2 {
		t.Errorf("the way back from a failure over a suspension: status %s, http2 %v", got.Status, got.HTTP2)
	}
	// A status asked for — the end of the suspension — goes in over one
	// given meanwhile.
	read, _ = db.GetSite(ctx, s.ID)
	was = read.Clone()
	read.Status = SitePending
	if err := db.SetSiteStatus(ctx, s.ID, SiteError, "boom"); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateSiteChanges(ctx, was, read); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetSite(ctx, s.ID); got.Status != SitePending {
		t.Errorf("a status asked for over another: %s", got.Status)
	}
	// Nothing changed is no error.
	if err := db.UpdateSiteChanges(ctx, read, read); err != nil {
		t.Fatalf("nothing to change: %v", err)
	}

	// A removal asked for after the read: nothing goes in, the site stays
	// being removed, and the caller hears it — nothing to change included.
	read, _ = db.GetSite(ctx, s.ID)
	was = read.Clone()
	read.Status, read.HTTP3 = SiteSuspended, true
	if err := db.MarkSiteDeleting(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateSiteChanges(ctx, was, read); !errors.Is(err, ErrBeingRemoved) {
		t.Fatalf("over a removal: %v", err)
	}
	if got, _ := db.GetSite(ctx, s.ID); got.Status != SiteDeleting || got.HTTP3 {
		t.Errorf("over a removal: status %s, http3 %v", got.Status, got.HTTP3)
	}
	if err := db.UpdateSiteChanges(ctx, was, was); !errors.Is(err, ErrBeingRemoved) {
		t.Fatalf("nothing to change over a removal: %v", err)
	}
	// A site that is gone is ErrNotFound.
	gone := read.Clone()
	gone.ID = 999
	if err := db.UpdateSiteChanges(ctx, gone, gone); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a site that is gone: %v", err)
	}
}

// A change a request asks for goes in neither onto a site being removed nor
// onto a site whose account is being removed (ErrBeingRemoved): the
// account's removal marks the account alone. A job's write (UpdateSiteChanges)
// still goes in for the account's removal, which waits for it and takes it.
func TestUpdateSiteChangesIfOwnerStays(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	alex, bob := &User{Login: "alex"}, &User{Login: "bob"}
	db.CreateUser(ctx, alex)
	db.CreateUser(ctx, bob)
	a := &Site{UserID: alex.ID, Domain: "a.example.com", PHPVersion: "8.4", ClientMaxBody: "64m", Status: SiteActive}
	b := &Site{UserID: bob.ID, Domain: "b.example.com", PHPVersion: "8.4", ClientMaxBody: "64m", Status: SiteActive}
	for _, s := range []*Site{a, b} {
		if err := db.CreateSite(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	read, _ := db.GetSite(ctx, a.ID)
	was := read.Clone()
	read.ClientMaxBody = "128m"
	if err := db.SetUserStatus(ctx, alex.ID, UserDeleting); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateSiteChangesIfOwnerStays(ctx, was, read); !errors.Is(err, ErrBeingRemoved) {
		t.Fatalf("a change onto the site of an account being removed: %v", err)
	}
	if got, _ := db.GetSite(ctx, a.ID); got.ClientMaxBody != "64m" {
		t.Fatalf("written onto the site of an account being removed: %s", got.ClientMaxBody)
	}
	// Bob's site, the same change: in.
	readB, _ := db.GetSite(ctx, b.ID)
	wasB := readB.Clone()
	readB.ClientMaxBody = "128m"
	if err := db.UpdateSiteChangesIfOwnerStays(ctx, wasB, readB); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetSite(ctx, b.ID); got.ClientMaxBody != "128m" {
		t.Fatalf("bob's site: %s", got.ClientMaxBody)
	}
	// The job's write goes in for the account's removal.
	if err := db.UpdateSiteChanges(ctx, was, read); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetSite(ctx, a.ID); got.ClientMaxBody != "128m" {
		t.Fatalf("the job's write: %s", got.ClientMaxBody)
	}
	// The site's own removal, and a site gone.
	if err := db.SetUserStatus(ctx, alex.ID, UserActive); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkSiteDeleting(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	readB.ClientMaxBody = "256m"
	if err := db.UpdateSiteChangesIfOwnerStays(ctx, wasB, readB); !errors.Is(err, ErrBeingRemoved) {
		t.Fatalf("a change onto a site being removed: %v", err)
	}
	if err := db.DeleteSite(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateSiteChangesIfOwnerStays(ctx, was, read); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a site that is gone: %v", err)
	}
}

// The removal's mark changes the status alone: what another request changed
// after the removal read the site stays. A site marked already is marked
// again; a site that is gone is ErrNotFound.
func TestMarkSiteDeleting(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	db.CreateUser(ctx, u)
	s := &Site{UserID: u.ID, Domain: "example.com", PHPVersion: "8.4", IP: "192.0.2.1", Status: SiteError, LastError: "boom"}
	if err := db.CreateSite(ctx, s); err != nil {
		t.Fatal(err)
	}
	if moved, err := db.MoveSiteIP(ctx, s.ID, "192.0.2.1", "198.51.100.7"); err != nil || !moved {
		t.Fatalf("move: %v %v", moved, err)
	}
	for range 2 {
		if err := db.MarkSiteDeleting(ctx, s.ID); err != nil {
			t.Fatal(err)
		}
		if got, _ := db.GetSite(ctx, s.ID); got.Status != SiteDeleting || got.IP != "198.51.100.7" || got.LastError != "boom" {
			t.Fatalf("after the mark: status %s, ip %s, last error %q", got.Status, got.IP, got.LastError)
		}
	}
	if err := db.MarkSiteDeleting(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a site that is gone: %v", err)
	}
}

// A site and its untouched copy are the same in every column: a column in
// which they differed would be written by every UpdateSiteChanges, over
// what another writer put there meanwhile. So for a site read from the
// store, with its empty lists and map, and for one made in code without
// them: to the store, none is the empty one.
func TestSiteCloneComparesEqualToTheSite(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	db.CreateUser(ctx, u)
	s := &Site{UserID: u.ID, Domain: "example.com", PHPVersion: "8.4"}
	if err := db.CreateSite(ctx, s); err != nil {
		t.Fatal(err)
	}
	read, err := db.GetSite(ctx, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	same := func(what string, a, b *Site) {
		t.Helper()
		x, y := siteColumns(a), siteColumns(b)
		for i := range x {
			if x[i].value != y[i].value {
				t.Errorf("%s: column %s: %v against %v", what, x[i].name, x[i].value, y[i].value)
			}
		}
	}
	same("read from the store", read, read.Clone())
	none := &Site{Domain: "example.com"}
	same("made in code", none, none.Clone())
	same("none and empty", none, &Site{Domain: "example.com", Aliases: []string{}, AllowFrom: []string{}, PHPIni: map[string]string{}})
}

// A site without aliases — every site as created, until one is added: a
// change read before another request added an alias leaves the alias alone.
func TestUpdateSiteChangesKeepsAnAliasAddedMeanwhile(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	db.CreateUser(ctx, u)
	s := &Site{UserID: u.ID, Domain: "example.com", PHPVersion: "8.4"}
	if err := db.CreateSite(ctx, s); err != nil {
		t.Fatal(err)
	}
	read, _ := db.GetSite(ctx, s.ID)
	was := read.Clone()
	read.ClientMaxBody = "128m"
	other, _ := db.GetSite(ctx, s.ID)
	otherWas := other.Clone()
	other.Aliases = []string{"www.example.com"}
	if err := db.UpdateSiteChanges(ctx, otherWas, other); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateSiteChanges(ctx, was, read); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetSite(ctx, s.ID); got.ClientMaxBody != "128m" || len(got.Aliases) != 1 || got.Aliases[0] != "www.example.com" {
		t.Errorf("client_max_body %s, aliases %v (want 128m, [www.example.com])", got.ClientMaxBody, got.Aliases)
	}
}

// Setting a field back to nothing — "", 0, false, no certificate, an empty
// list or map — is a change, and it goes in.
func TestUpdateSiteChangesWritesZeroValues(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	db.CreateUser(ctx, u)
	c := &Certificate{Name: "example.com", Names: []string{"example.com"}, Kind: CertKindACME, KeyType: "ec256", Status: CertPending}
	if err := db.UpsertCertificate(ctx, c); err != nil {
		t.Fatal(err)
	}
	cid := c.ID
	s := &Site{UserID: u.ID, Domain: "example.com", PHPVersion: "8.4", Aliases: []string{"www.example.com"}, AllowFrom: []string{"192.0.2.0/24"},
		PHPIni: map[string]string{"memory_limit": "256M"}, IPv6: "2001:db8::1", HTTP2: true, HTTP3: true, RedirectHTTPS: true, StaticByNginx: true,
		AllowExec: true, SecurityHeaders: true, RateLimit: 10, CertificateID: &cid, Backend: "http://127.0.0.1:3000", Preset: "wordpress",
		CMS: "wordpress", CMSVersion: "6.9", CMSAt: "2026-01-01T00:00:00Z", CMSDatabase: "alex_wordpress", SessionStore: SessionStoreValkey,
		Docroot: "public_html", IP: "192.0.2.1", LastError: "boom", Status: SiteError}
	if err := db.CreateSite(ctx, s); err != nil {
		t.Fatal(err)
	}
	read, _ := db.GetSite(ctx, s.ID)
	was := read.Clone()
	read.Aliases, read.AllowFrom, read.PHPIni = nil, nil, nil
	read.IPv6, read.HTTP2, read.HTTP3, read.RedirectHTTPS, read.StaticByNginx, read.AllowExec, read.SecurityHeaders, read.RateLimit = "", false, false, false, false, false, false, 0
	read.CertificateID, read.Backend, read.Preset, read.CMS, read.CMSVersion, read.CMSAt, read.CMSDatabase, read.SessionStore = nil, "", "", "", "", "", "", ""
	read.Docroot, read.IP, read.LastError, read.Status = "", "", "", SitePending
	if err := db.UpdateSiteChanges(ctx, was, read); err != nil {
		t.Fatal(err)
	}
	got, _ := db.GetSite(ctx, s.ID)
	if len(got.Aliases) != 0 || len(got.AllowFrom) != 0 || len(got.PHPIni) != 0 || got.IPv6 != "" || got.HTTP2 || got.HTTP3 || got.RedirectHTTPS ||
		got.StaticByNginx || got.AllowExec || got.SecurityHeaders || got.RateLimit != 0 || got.CertificateID != nil || got.Backend != "" ||
		got.Preset != "" || got.CMS != "" || got.CMSVersion != "" || got.CMSAt != "" || got.CMSDatabase != "" || got.SessionStore != "" ||
		got.Docroot != "" || got.IP != "" || got.LastError != "" || got.Status != SitePending {
		t.Errorf("not set back: %+v", got)
	}
}

// An address goes in only while default_tls is as the request read it: what
// was checked — an account does not move the site that has it — is no longer
// so once an administrator gave it to the site.
func TestAddressOnlyWithTheDefaultTLSRead(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	db.CreateUser(ctx, u)
	s := &Site{UserID: u.ID, Domain: "example.com", PHPVersion: "8.4", IP: "192.0.2.1", Status: SiteActive}
	if err := db.CreateSite(ctx, s); err != nil {
		t.Fatal(err)
	}
	was, _ := db.GetSite(ctx, s.ID)
	given := was.Clone()
	given.DefaultTLS = true
	if err := db.UpdateSiteChanges(ctx, was, given); err != nil {
		t.Fatal(err)
	}
	for _, move := range []func(*Site){func(s *Site) { s.IP = "192.0.2.2" }, func(s *Site) { s.IPv6 = "2001:db8::1" }} {
		moved := was.Clone()
		move(moved)
		if err := db.UpdateSiteChangesIfOwnerStays(ctx, was, moved); !errors.Is(err, ErrChanged) {
			t.Fatalf("an address over a default_tls given meanwhile: %v", err)
		}
	}
	other := was.Clone()
	other.ClientMaxBody = "128m"
	if err := db.UpdateSiteChangesIfOwnerStays(ctx, was, other); err != nil {
		t.Fatalf("what is no address: %v", err)
	}
	if got, _ := db.GetSite(ctx, s.ID); got.IP != "192.0.2.1" || got.IPv6 != "" || !got.DefaultTLS || got.ClientMaxBody != "128m" {
		t.Fatalf("site: %+v", got)
	}
}

// The unfinished install of a CMS is kept as it was given, a copy of the
// site has its own, and one that cannot be read keeps the site closed.
func TestSiteCMSInstall(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	u := &User{Login: "alex"}
	if err := db.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	in := CMSInstall{JobID: 7, CMS: "wordpress", Docroot: "data/www/a.example.com"}
	site := &Site{UserID: u.ID, Domain: "a.example.com", PHPVersion: "8.4", Status: SitePending, CMSInstall: &in}
	if err := db.CreateSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	read := func() *Site {
		t.Helper()
		got, err := db.GetSite(ctx, site.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	got := read()
	if got.CMSInstall == nil || *got.CMSInstall != in || !got.CMSInstall.Closed() {
		t.Fatalf("as given: %+v", got.CMSInstall)
	}
	was := got.Clone()
	got.CMSInstall.Database, got.CMSInstall.Installed = "alex_wordpress", true
	if *was.CMSInstall != in {
		t.Fatalf("a change of the site changes its copy: %+v", was.CMSInstall)
	}
	if err := db.UpdateSiteChanges(ctx, was, got); err != nil {
		t.Fatal(err)
	}
	if got = read(); got.CMSInstall == nil || got.CMSInstall.Database != "alex_wordpress" || got.CMSInstall.Closed() {
		t.Fatalf("as changed: %+v", got.CMSInstall)
	}
	was = got.Clone()
	got.CMSInstall = nil
	if err := db.UpdateSiteChanges(ctx, was, got); err != nil {
		t.Fatal(err)
	}
	if got = read(); got.CMSInstall != nil || got.CMSInstall.Closed() {
		t.Fatalf("once it is over: %+v", got.CMSInstall)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE sites SET cms_install='{' WHERE id=?`, site.ID); err != nil {
		t.Fatal(err)
	}
	if got = read(); !got.CMSInstall.Closed() {
		t.Fatal("an install that cannot be read opens the site")
	}
}
