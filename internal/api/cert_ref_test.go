package api

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
// had given up); a certificate somebody else put in its place stays.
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
	// What the host had before: another address.
	stale := append(LocalNames(cfg.Web.Hostname), "203.0.113.163")
	if err := acme.WriteSelfSigned(cfg.TLSCertPath(), cfg.TLSKeyPath(), stale); err != nil {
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
