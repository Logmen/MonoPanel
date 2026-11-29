package api

import (
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/acme"
	"monopanel/internal/config"
	"monopanel/internal/store"
)

type certUsage struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	UsedByPanel bool     `json:"used_by_panel"`
	UsedBySites []string `json:"used_by_sites"`
}

// GET /certificates/{id} (mp ssl show, the details in the Web UI) carries
// the same usage as the list: the panel's own certificate and a site's did
// show as unused there (toolkit, vyazma.kz), and used_by_sites as null.
func TestCertificateByIDCarriesItsUsage(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Web.Hostname = "panel.example.com" })
	site := f.createSite(map[string]any{"domain": "tel1.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	pcert, pkey := testCert(t, "panel.example.com")
	f.call(http.MethodPost, "/certificates/import", map[string]any{"certificate": pcert, "private_key": pkey}, http.StatusCreated, nil)
	scert, skey := testCert(t, "tel1.example.com")
	f.call(http.MethodPost, "/certificates/import", map[string]any{"certificate": scert, "private_key": skey, "sites": []string{site.Domain}}, http.StatusCreated, nil)
	spare, sparekey := testCert(t, "spare.example.com")
	f.call(http.MethodPost, "/certificates/import", map[string]any{"certificate": spare, "private_key": sparekey}, http.StatusCreated, nil)

	var list []certUsage
	f.call(http.MethodGet, "/certificates", nil, http.StatusOK, &list)
	if len(list) != 3 {
		t.Fatalf("list: %+v", list)
	}
	for _, c := range list {
		var one certUsage
		_, raw := f.do(http.MethodGet, "/certificates/"+itoa(c.ID), nil)
		f.call(http.MethodGet, "/certificates/"+itoa(c.ID), nil, http.StatusOK, &one)
		if one.UsedByPanel != c.UsedByPanel || !slices.Equal(one.UsedBySites, c.UsedBySites) || one.Status != c.Status {
			t.Errorf("%s: by id %+v, in the list %+v", c.Name, one, c)
		}
		if strings.Contains(string(raw), `"used_by_sites":null`) {
			t.Errorf("%s: used_by_sites is null: %s", c.Name, raw)
		}
		switch c.Name {
		case "panel.example.com":
			if !one.UsedByPanel {
				t.Errorf("the panel's certificate: %+v", one)
			}
		case "tel1.example.com":
			if !slices.Equal(one.UsedBySites, []string{"tel1.example.com"}) {
				t.Errorf("the site's certificate: %+v", one)
			}
		}
	}
}

// A site with SSL off serves no certificate: the one it still references
// can go (toolkit: "turn their SSL off first" was the advice while SSL was
// off already), and with it the site's claim to it. One a site serves is
// refused, with the site named in the right number.
func TestHTTPOnlySiteDoesNotHoldItsCertificate(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "b.ttl.example.net", "user": "alex", "php_version": "8.4", "ssl": "none"})
	cert, key := testCert(t, "b.ttl.example.net")
	var c certUsage
	f.call(http.MethodPost, "/certificates/import", map[string]any{"certificate": cert, "private_key": key, "sites": []string{site.Domain}}, http.StatusCreated, &c)
	status, raw := f.do(http.MethodDelete, "/certificates/"+itoa(c.ID), nil)
	if status != http.StatusConflict || !strings.Contains(string(raw), "the site b.ttl.example.net serves this certificate; give it another certificate") {
		t.Fatalf("deleting the certificate a site serves: %d %s", status, raw)
	}

	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPatch, "/sites/"+site.Domain, map[string]any{"ssl": "none"}, http.StatusAccepted, &out)
	f.waitJob(out.JobID)
	if got, _ := f.db.GetSite(f.ctx, site.ID); got.CertificateID == nil || *got.CertificateID != c.ID || !got.CertPinned {
		t.Fatalf("--ssl none keeps the reference: cert %v pinned %v", got.CertificateID, got.CertPinned)
	}
	var one certUsage
	f.call(http.MethodGet, "/certificates/"+itoa(c.ID), nil, http.StatusOK, &one)
	if len(one.UsedBySites) != 0 {
		t.Errorf("an HTTP-only site counted as serving it: %+v", one)
	}
	f.call(http.MethodDelete, "/certificates/"+itoa(c.ID), nil, http.StatusNoContent, nil)
	if got, _ := f.db.GetSite(f.ctx, site.ID); got.CertificateID != nil || got.CertPinned {
		t.Errorf("after the delete: cert %v pinned %v", got.CertificateID, got.CertPinned)
	}

	// Two sites: the plural.
	a := f.createSite(map[string]any{"domain": "w1.ttl.example.net", "user": "alex", "php_version": "8.4", "ssl": "none"})
	b := f.createSite(map[string]any{"domain": "w2.ttl.example.net", "user": "alex", "php_version": "8.4", "ssl": "none"})
	wcert, wkey := testCert(t, "*.ttl.example.net")
	f.call(http.MethodPost, "/certificates/import", map[string]any{"certificate": wcert, "private_key": wkey, "sites": []string{a.Domain, b.Domain}}, http.StatusCreated, &c)
	status, raw = f.do(http.MethodDelete, "/certificates/"+itoa(c.ID), nil)
	if status != http.StatusConflict || !strings.Contains(string(raw), "the sites w1.ttl.example.net, w2.ttl.example.net serve this certificate; give them another certificate") {
		t.Fatalf("two sites: %d %s", status, raw)
	}
}

// The 409 for a certificate a site serves names only what frees the site:
// --cert auto does not when the certificate is the record of the site's own
// name, which the next apply picks again (mp ssl rm went on refusing after
// the advice was followed).
func TestCertInUseHintFreesTheSite(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "b.ttl.example.net", "user": "alex", "php_version": "8.4", "ssl": "auto"})
	cert, key := testCert(t, "b.ttl.example.net")
	var c certUsage
	f.call(http.MethodPost, "/certificates/import", map[string]any{"certificate": cert, "private_key": key}, http.StatusCreated, &c)
	status, raw := f.do(http.MethodDelete, "/certificates/"+itoa(c.ID), nil)
	if status != http.StatusConflict || !strings.Contains(string(raw), "(mp site set <site> --cert <id|name>) or turn its SSL off (--ssl none)") || strings.Contains(string(raw), "auto") {
		t.Fatalf("the advice: %d %s", status, raw)
	}
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPatch, "/sites/"+site.Domain, map[string]any{"certificate": "auto"}, http.StatusAccepted, &out)
	f.waitJob(out.JobID)
	if status, raw := f.do(http.MethodDelete, "/certificates/"+itoa(c.ID), nil); status != http.StatusConflict {
		t.Fatalf("--cert auto freed the record of the site's name: %d %s", status, raw)
	}
	f.call(http.MethodPatch, "/sites/"+site.Domain, map[string]any{"ssl": "none"}, http.StatusAccepted, &out)
	f.waitJob(out.JobID)
	f.call(http.MethodDelete, "/certificates/"+itoa(c.ID), nil, http.StatusNoContent, nil)
}

// A certificate past its NotAfter is reported as expired — by the list, by
// id and by the doctor, which said "expires <date>" and "valid" after it had
// (toolkit). The dates are the UTC day, named so.
func TestExpiredCertificateSaysSo(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "a.ttl.example.net", "user": "alex", "php_version": "8.4", "ssl": "auto"})
	past := time.Date(2026, 11, 28, 16, 47, 52, 0, time.UTC)
	soon := time.Now().Add(5 * 24 * time.Hour)
	later := time.Now().Add(90 * 24 * time.Hour)
	for _, c := range []*store.Certificate{
		{Name: "a.ttl.example.net", Names: []string{"a.ttl.example.net"}, Kind: store.CertKindCustom, Status: store.CertValid, NotAfter: &past, CertPath: "/x/fullchain.pem", KeyPath: "/x/privkey.pem"},
		{Name: "old.ttl.example.net", Names: []string{"old.ttl.example.net"}, Kind: store.CertKindCustom, Status: store.CertValid, NotAfter: &past, CertPath: "/y/fullchain.pem", KeyPath: "/y/privkey.pem"},
		{Name: "soon.ttl.example.net", Names: []string{"soon.ttl.example.net"}, Kind: store.CertKindCustom, Status: store.CertValid, NotAfter: &soon},
		{Name: "fine.ttl.example.net", Names: []string{"fine.ttl.example.net"}, Kind: store.CertKindCustom, Status: store.CertValid, NotAfter: &later},
	} {
		if err := f.db.UpsertCertificate(f.ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	var list []certUsage
	f.call(http.MethodGet, "/certificates", nil, http.StatusOK, &list)
	status := map[string]string{}
	for _, c := range list {
		status[c.Name] = c.Status
		var one certUsage
		f.call(http.MethodGet, "/certificates/"+itoa(c.ID), nil, http.StatusOK, &one)
		if one.Status != c.Status {
			t.Errorf("%s: %s by id, %s in the list", c.Name, one.Status, c.Status)
		}
	}
	if status["a.ttl.example.net"] != "expired" || status["old.ttl.example.net"] != "expired" || status["soon.ttl.example.net"] != "valid" {
		t.Errorf("statuses: %v", status)
	}
	old, _ := f.db.GetCertificateByName(f.ctx, "old.ttl.example.net")
	if old.Status != store.CertValid {
		t.Errorf("the stored status changed: %s", old.Status)
	}
	for name, want := range map[string]string{
		"a.ttl.example.net":    "fail: expired on 2026-11-28 UTC; meant for a.ttl.example.net: import a renewed one (mp ssl import a.ttl.example.net --cert … --key …)",
		"old.ttl.example.net":  "warn: expired on 2026-11-28 UTC; nothing uses it: delete it (mp ssl rm " + itoa(old.ID) + ") or import a renewed one",
		"soon.ttl.example.net": "warn: expires " + store.CertDay(soon),
		"fine.ttl.example.net": "ok: until " + store.CertDay(later),
	} {
		if got := f.doctorCheck("certificate " + name); got != want {
			t.Errorf("doctor %s: %q, want %q", name, got, want)
		}
	}
}

// An expired certificate of the mail server's name is the mail server's
// while no valid one covers the name: postfix and dovecot keep its files
// until mail is applied again, so it is not "nothing uses it".
func TestExpiredMailCertificateIsTheMailServers(t *testing.T) {
	f := newSiteFixture(t)
	if err := f.s.saveMailConfig(f.ctx, mailConfig{Installed: true, Hostname: "mail.ttl.example.net"}); err != nil {
		t.Fatal(err)
	}
	past := time.Date(2026, 11, 28, 16, 47, 52, 0, time.UTC)
	for _, c := range []*store.Certificate{
		{Name: "mail.ttl.example.net", Names: []string{"mail.ttl.example.net"}, Kind: store.CertKindACME, Status: store.CertValid, NotAfter: &past, CertPath: "/x/fullchain.pem", KeyPath: "/x/privkey.pem"},
		{Name: "old.ttl.example.net", Names: []string{"old.ttl.example.net"}, Kind: store.CertKindCustom, Status: store.CertValid, NotAfter: &past, CertPath: "/y/fullchain.pem", KeyPath: "/y/privkey.pem"},
	} {
		if err := f.db.UpsertCertificate(f.ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	mail, _ := f.db.GetCertificateByName(f.ctx, "mail.ttl.example.net")
	old, _ := f.db.GetCertificateByName(f.ctx, "old.ttl.example.net")
	for name, want := range map[string]string{
		"mail.ttl.example.net": "fail: expired on 2026-11-28 UTC; meant for the mail server: renew it (mp ssl renew " + itoa(mail.ID) + ")",
		"old.ttl.example.net":  "warn: expired on 2026-11-28 UTC; nothing uses it: delete it (mp ssl rm " + itoa(old.ID) + ") or import a renewed one",
	} {
		if got := f.doctorCheck("certificate " + name); got != want {
			t.Errorf("doctor %s: %q, want %q", name, got, want)
		}
	}
}

// mp site set --cert <name> means what mp ssl show <name> means: the record
// of that name, else the one certificate that carries the name; several
// carrying it is refused with their ids.
func TestSiteCertificateByName(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "kz.wild.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	apex := f.createSite(map[string]any{"domain": "wild.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	imp := func(name string, names ...string) int64 {
		cert, key := testCert(t, names...)
		var c certUsage
		f.call(http.MethodPost, "/certificates/import", map[string]any{"name": name, "certificate": cert, "private_key": key}, http.StatusCreated, &c)
		return c.ID
	}
	wild := imp("*.wild.example.com", "*.wild.example.com", "wild.example.com")
	exact := imp("wild.example.com", "wild.example.com")
	aa := imp("aa.wild.example.com", "aa.wild.example.com", "kz.wild.example.com")
	var out struct {
		JobID int64 `json:"job_id"`
	}
	pin := func(s *store.Site, ref string, want int64) {
		t.Helper()
		f.call(http.MethodPatch, "/sites/"+s.Domain, map[string]any{"certificate": ref}, http.StatusAccepted, &out)
		f.waitJob(out.JobID)
		if got, _ := f.db.GetSite(f.ctx, s.ID); got.CertificateID == nil || *got.CertificateID != want || !got.CertPinned {
			t.Errorf("--cert %s: %v, want %d", ref, got.CertificateID, want)
		}
	}
	pin(apex, "wild.example.com", exact) // the record, not the wildcard that sorts first
	pin(site, "*.wild.example.com", wild)
	pin(site, "kz.wild.example.com", aa) // no record of the name: the one that carries it
	bb := imp("bb.wild.example.com", "bb.wild.example.com", "kz.wild.example.com")
	status, raw := f.do(http.MethodPatch, "/sites/"+site.Domain, map[string]any{"certificate": "kz.wild.example.com"})
	if status != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "#"+itoa(aa)+" aa.wild.example.com") || !strings.Contains(string(raw), "#"+itoa(bb)+" bb.wild.example.com") {
		t.Errorf("two certificates carry the name: %d %s", status, raw)
	}
	f.call(http.MethodPatch, "/sites/"+site.Domain, map[string]any{"certificate": "nosuch.wild.example.com"}, http.StatusNotFound, nil)
}

// The panel's own self-signed certificate follows the host's names and
// addresses (new.qaj.kz: after mp site move-ip it named the address the host
// had given up, not the new one): made again when one of them is missing
// from it, not for one it carries that the host no longer has; a
// certificate somebody else put in its place stays.
func TestSelfSignedPanelCertificateFollowsTheHost(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Web.Hostname = "panel.example.com" })
	if err := f.s.tls.Reload(); err != nil {
		t.Fatal(err)
	}
	cfg := f.s.cfg
	first := f.s.tls.Info()
	if first.Source != "selfsigned" || !slices.Contains(first.Certificate.Names, "panel.example.com") {
		t.Fatalf("first: %+v", first)
	}
	// What the host had before: another name and another address.
	if err := acme.WriteSelfSigned(cfg.TLSCertPath(), cfg.TLSKeyPath(), []string{"old.example.com", "203.0.113.163"}); err != nil {
		t.Fatal(err)
	}
	var logged []string
	f.s.panelCertFollowsHost(func(format string, args ...any) { logged = append(logged, format) })
	now := f.s.tls.Info()
	if slices.Contains(now.Certificate.Names, "203.0.113.163") || !slices.Contains(now.Certificate.Names, "panel.example.com") {
		t.Errorf("names after the reload: %v", now.Certificate.Names)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "made again") {
		t.Errorf("job log: %v", logged)
	}
	// Nothing changed: nothing is made again.
	logged = nil
	f.s.panelCertFollowsHost(func(format string, args ...any) { logged = append(logged, format) })
	if f.s.tls.Info().Certificate.Fingerprint != now.Certificate.Fingerprint || len(logged) != 0 {
		t.Errorf("made again without a change: %v", logged)
	}
	// An address the certificate names and the host gave up (a VIP that
	// went to the other node, a tunnel that is down) is no reason: it is
	// served as it is, its fingerprint the one browsers accepted.
	extra := append(LocalNames(cfg.Web.Hostname), "203.0.113.164")
	if err := acme.WriteSelfSigned(cfg.TLSCertPath(), cfg.TLSKeyPath(), extra); err != nil {
		t.Fatal(err)
	}
	if err := f.s.tls.Reload(); err != nil {
		t.Fatal(err)
	}
	kept := f.s.tls.Info()
	logged = nil
	f.s.panelCertFollowsHost(func(format string, args ...any) { logged = append(logged, format) })
	if f.s.tls.Info().Certificate.Fingerprint != kept.Certificate.Fingerprint || !slices.Contains(kept.Certificate.Names, "203.0.113.164") || len(logged) != 0 {
		t.Errorf("made again for an address the host lost: %v %v", f.s.tls.Info().Certificate.Names, logged)
	}

	// An administrator's certificate under the name is served as it is.
	cert, key := testCertOrg(t, "Example Ops", "panel.example.com")
	if err := os.WriteFile(cfg.TLSCertPath(), []byte(cert), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.TLSKeyPath(), []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.s.tls.Reload(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(cfg.TLSCertPath()); string(b) != cert {
		t.Error("an administrator's certificate was replaced")
	}
}

// At its first start after the upgrade the API lists each name of a stored
// certificate once (OpenSSL 4 copies the CN into the SAN, and 0.9.13 kept
// both); once: the setting marks it done.
func TestCertNamesRepairedOnceAtStart(t *testing.T) {
	f := newSiteFixture(t)
	dup := &store.Certificate{Name: "dup.example.com", Names: []string{"dup.example.com", "dup.example.com", "www.dup.example.com"}, Kind: store.CertKindCustom, Status: store.CertValid}
	if err := f.db.UpsertCertificate(f.ctx, dup); err != nil {
		t.Fatal(err)
	}
	f.s.repairCertNames(f.ctx)
	if c, _ := f.db.GetCertificateByName(f.ctx, dup.Name); !slices.Equal(c.Names, []string{"dup.example.com", "www.dup.example.com"}) {
		t.Errorf("names after the repair: %v", c.Names)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingCertNamesOnce); v != "1" {
		t.Errorf("the setting: %q", v)
	}
	// Done once: a later start does not go through the records again.
	if err := f.db.UpsertCertificate(f.ctx, dup); err != nil {
		t.Fatal(err)
	}
	f.s.repairCertNames(f.ctx)
	if c, _ := f.db.GetCertificateByName(f.ctx, dup.Name); len(c.Names) != 3 {
		t.Errorf("repaired again: %v", c.Names)
	}
}

// The addresses of virtual interfaces — Docker's and Podman's bridges and
// veth pairs, libvirt's bridge, tunnels and WireGuard — are not the host's
// names: each one that came or went made the certificate again. A bridge of
// the host's own (br0) and an ordinary interface count.
func TestHostAddrsLeaveVirtualInterfacesOut(t *testing.T) {
	ipn := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	ifaces := []ifaceAddrs{
		{name: "lo", addrs: []net.Addr{ipn("127.0.0.1/8"), ipn("::1/128")}},
		{name: "eth0", addrs: []net.Addr{ipn("203.0.113.10/24"), ipn("fe80::1/64"), ipn("2001:db8::10/64"), ipn("2001:db8::99/64")}},
		{name: "br0", addrs: []net.Addr{ipn("198.51.100.7/24")}},
		{name: "docker0", addrs: []net.Addr{ipn("172.17.0.1/16")}},
		{name: "br-3f2a9c1d0e4b", addrs: []net.Addr{ipn("172.18.0.1/16")}},
		{name: "veth1a2b3c", addrs: []net.Addr{ipn("169.254.3.3/16")}},
		{name: "podman0", addrs: []net.Addr{ipn("10.88.0.1/16")}},
		{name: "virbr0", addrs: []net.Addr{ipn("192.168.122.1/24")}},
		{name: "wg0", addrs: []net.Addr{ipn("10.8.0.1/24")}},
		{name: "tun0", addrs: []net.Addr{ipn("10.9.0.1/24")}},
		{name: "tap0", addrs: []net.Addr{ipn("10.10.0.1/24")}},
		{name: "lxdbr0", addrs: []net.Addr{ipn("10.11.0.1/24")}},
		{name: "incusbr0", addrs: []net.Addr{ipn("10.12.0.1/24")}},
		{name: "lxcbr0", addrs: []net.Addr{ipn("10.0.3.1/24")}},
		{name: "cni0", addrs: []net.Addr{ipn("10.42.0.1/24")}},
		{name: "flannel.1", addrs: []net.Addr{ipn("10.42.0.0/32")}},
		{name: "cali1a2b3c4d5e6", addrs: []net.Addr{ipn("10.43.0.1/32")}},
		{name: "vxlan.calico", addrs: []net.Addr{ipn("10.44.0.1/32")}},
		{name: "tunl0", addrs: []net.Addr{ipn("10.45.0.1/32")}},
		{name: "cilium_host", addrs: []net.Addr{ipn("10.46.0.1/32")}},
		{name: "kube-ipvs0", addrs: []net.Addr{ipn("10.96.0.1/32"), ipn("10.96.0.10/32")}},
		{name: "tailscale0", addrs: []net.Addr{ipn("100.64.0.7/32")}},
		{name: "ztabcdef12", addrs: []net.Addr{ipn("10.147.17.5/24")}},
		// a VIP bound to lo (LVS-DR, a routed /32) is the host's
		{name: "lo", addrs: []net.Addr{ipn("192.0.2.80/32")}},
	}
	got := hostAddrs(ifaces, map[string]bool{"2001:db8::99": true})
	if want := []string{"203.0.113.10", "2001:db8::10", "198.51.100.7", "192.0.2.80"}; !slices.Equal(got, want) {
		t.Errorf("addresses %v, want %v", got, want)
	}
}

// mp setup says the self-signed certificate was made again only when the
// panel serves it: behind a valid certificate of the hostname's own name, or
// an administrator's wildcard in the database that covers it, it changes
// nothing anybody sees.
func TestPanelServesIssued(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Web.Hostname = "panel.wild.example.com" })
	if PanelServesIssued(f.ctx, f.s.cfg, f.db) {
		t.Fatal("no certificate at all")
	}
	// An account's wildcard does not serve the panel, nor does one whose
	// key is not there.
	uid, gid := 1501, 1501
	bob := &store.User{Login: "bob", Role: store.RoleUser, Status: store.UserActive, UnixUID: &uid, UnixGID: &gid, Home: "/var/www/bob"}
	if err := f.db.CreateUser(f.ctx, bob); err != nil {
		t.Fatal(err)
	}
	wdir := t.TempDir()
	wcert, wkey := testCert(t, "*.wild.example.com")
	wc, wk := filepath.Join(wdir, "w.pem"), filepath.Join(wdir, "wk.pem")
	_ = os.WriteFile(wc, []byte(wcert), 0o600)
	_ = os.WriteFile(wk, []byte(wkey), 0o600)
	until := time.Now().Add(30 * 24 * time.Hour)
	if err := f.db.UpsertCertificate(f.ctx, &store.Certificate{Name: "bob.wild.example.com", Names: []string{"*.wild.example.com"}, Kind: store.CertKindCustom, Status: store.CertValid,
		CertPath: wc, KeyPath: wk, NotAfter: &until, UserID: &bob.ID}); err != nil {
		t.Fatal(err)
	}
	if PanelServesIssued(f.ctx, f.s.cfg, f.db) {
		t.Error("an account's wildcard")
	}
	if err := f.db.UpsertCertificate(f.ctx, &store.Certificate{Name: "wild.example.com", Names: []string{"*.wild.example.com"}, Kind: store.CertKindCustom, Status: store.CertValid,
		CertPath: wc, KeyPath: wdir + "/none.pem", NotAfter: &until}); err != nil {
		t.Fatal(err)
	}
	if PanelServesIssued(f.ctx, f.s.cfg, f.db) {
		t.Error("a wildcard without its key")
	}
	if err := f.db.UpsertCertificate(f.ctx, &store.Certificate{Name: "wild.example.com", Names: []string{"*.wild.example.com"}, Kind: store.CertKindCustom, Status: store.CertValid,
		CertPath: wc, KeyPath: wk, NotAfter: &until}); err != nil {
		t.Fatal(err)
	}
	if !PanelServesIssued(f.ctx, f.s.cfg, f.db) {
		t.Error("the administrator's wildcard that covers the hostname is not seen")
	}
	if err := f.s.tls.Reload(); err != nil || f.s.tls.Info().Source != "acme" {
		t.Errorf("Reload serves %s (%v): it and PanelServesIssued disagree", f.s.tls.Info().Source, err)
	}
	if PanelServesIssued(f.ctx, f.s.cfg, nil) {
		t.Error("without the database the wildcard is seen")
	}

	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Web.Hostname = "Panel.Example.com."
	if PanelServesIssued(f.ctx, cfg, nil) {
		t.Fatal("no certificate at all")
	}
	dir := filepath.Join(cfg.DataDir, "certs", "panel.example.com")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key := testCert(t, "panel.example.com")
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), []byte(cert), 0o644); err != nil {
		t.Fatal(err)
	}
	if PanelServesIssued(f.ctx, cfg, nil) {
		t.Error("a certificate without its key")
	}
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if !PanelServesIssued(f.ctx, cfg, nil) {
		t.Error("the hostname's certificate is not seen")
	}
	cfg.Web.Hostname = ""
	if PanelServesIssued(f.ctx, cfg, nil) {
		t.Error("no hostname")
	}
}

// The address web.listen binds goes into the self-signed certificate
// whatever its interface: a panel bound to its WireGuard address is opened
// there and nowhere else, and LocalNames leaves wg0 out. Binding every
// address adds nothing.
func TestPanelNamesCarryTheListenAddress(t *testing.T) {
	cfg := config.Default()
	cfg.Web.Hostname = "panel.example.com"
	for listen, want := range map[string]string{
		"10.8.0.1:8443":      "10.8.0.1",
		"[fd00:8::1]:8443":   "fd00:8::1",
		":8443":              "",
		"0.0.0.0:8443":       "",
		"[::]:8443":          "",
		"panel.example:8443": "",
		"8443":               "",
	} {
		if got := listenAddr(listen); got != want {
			t.Errorf("listenAddr(%q) = %q, want %q", listen, got, want)
		}
		cfg.Web.Listen = listen
		names := PanelNames(cfg)
		if names[0] != "panel.example.com" || (want != "" && !slices.Contains(names, want)) {
			t.Errorf("listen %s: names %v", listen, names)
		}
	}
	// A remake keeps the listen address: one missing from the certificate
	// makes it stale, one there keeps it.
	cfg.Web.Listen = "10.8.0.1:8443"
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "panel.crt"), filepath.Join(dir, "panel.key")
	if err := acme.WriteSelfSigned(cp, kp, LocalNames(cfg.Web.Hostname)); err != nil {
		t.Fatal(err)
	}
	if !acme.SelfSignedFileStale(cp, kp, PanelNames(cfg)) {
		t.Error("a certificate without the listen address is not stale")
	}
	if err := acme.WriteSelfSigned(cp, kp, PanelNames(cfg)); err != nil {
		t.Fatal(err)
	}
	if acme.SelfSignedFileStale(cp, kp, PanelNames(cfg)) {
		t.Error("a certificate with the listen address is stale")
	}
}

// Reloads run one at a time: one may write the self-signed fallback, and
// two writing at once could leave the key of one next to the certificate of
// the other.
func TestCertHolderReloadsOneAtATime(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Web.Hostname = "panel.example.com" })
	h := f.s.tls
	h.mu.Lock()
	done := make(chan error, 1)
	go func() { done <- h.Reload() }()
	select {
	case err := <-done:
		h.mu.Unlock()
		t.Fatalf("a Reload ran while another held the holder: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	h.mu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Many at once with a stale fallback, which the first makes again: each
	// one succeeds, and the pair on disk goes together.
	if err := acme.WriteSelfSigned(f.s.cfg.TLSCertPath(), f.s.cfg.TLSKeyPath(), []string{"old.example.com"}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- h.Reload()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if _, err := tls.LoadX509KeyPair(f.s.cfg.TLSCertPath(), f.s.cfg.TLSKeyPath()); err != nil {
		t.Errorf("the pair on disk: %v", err)
	}
}

// Temporary IPv6 addresses (privacy extensions) are not the host's names:
// they would make the certificate again every day.
func TestTemporaryIPv6(t *testing.T) {
	p := filepath.Join(t.TempDir(), "if_inet6")
	lines := "00000000000000000000000000000001 01 80 10 80       lo\n" +
		"20010db8000000001c2d3e4f5a6b7c8d 02 40 00 01     eth0\n" +
		"20010db800000000be2411fffe9194c7 02 40 00 00     eth0\n" +
		"20010db8000000000000000000000099 02 40 00 21     eth0\n" +
		"garbage\n"
	if err := os.WriteFile(p, []byte(lines), 0o644); err != nil {
		t.Fatal(err)
	}
	got := temporaryIPv6(p)
	if len(got) != 2 || !got["2001:db8::1c2d:3e4f:5a6b:7c8d"] || !got["2001:db8::99"] {
		t.Errorf("temporary: %v", got)
	}
	if len(temporaryIPv6(filepath.Join(t.TempDir(), "none"))) != 0 {
		t.Error("no file")
	}
}
