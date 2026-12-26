package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// The panel's certificate is the stored certificate named after web.hostname:
// that is the directory the HTTPS port loads from (see certHolder.Reload).
// A site's certificate is the one it references, or the one named after its
// domain when the reference is not set yet. These endpoints give both their
// own place instead of one list of "names".

type panelTLSOutput struct {
	Body apitypes.PanelTLS
}

type panelTLSIssueInput struct {
	Body apitypes.PanelTLSIssueRequest
}

type panelTLSImportInput struct {
	Body apitypes.PanelTLSImportRequest
}

type siteTLSIssueInput struct {
	Domain string `path:"domain"`
	Body   apitypes.SiteTLSIssueRequest
}

// panelCertName is the name the panel's certificate record carries.
func (s *Server) panelCertName() string {
	return acme.NormalizeName(s.cfg.Web.Hostname)
}

// noPanelHostname says why there is no name to certify. A web.hostname saved
// without a restart is in config.yaml already, but the running panel (and the
// certificate it loads) still goes by the old one.
func (s *Server) noPanelHostname() error {
	if file, err := s.panelConfigFile(); err == nil {
		if h := acme.NormalizeName(file.Web.Hostname); h != "" && net.ParseIP(h) == nil && h != s.panelCertName() {
			return huma.Error422UnprocessableEntity(fmt.Sprintf("web.hostname %s is in config.yaml but takes effect when monopanel-api restarts: restart it first (PUT /system/config with restart, e.g. mp config set web.hostname %s --restart)", h, h))
		}
	}
	return huma.Error422UnprocessableEntity("the panel has no hostname to certify: set one first (mp config set web.hostname panel.example.com --restart)")
}

// certUsers reports which sites serve each certificate: by reference, and
// for auto-SSL sites that have not been re-applied since their certificate
// arrived, by name — or the certificate their apply takes (a wildcard). A
// site with SSL off serves none, whatever its record still references: it
// keeps the reference (mp site set --ssl none leaves it, so that turning
// SSL on again brings back the certificate it was given), but nothing it
// serves is lost when that certificate goes — the reference is cleared then
// (store.DeleteCertificate).
func (s *Server) certUsers(ctx context.Context) (byID map[int64][]string, byName map[string][]string) {
	byID, byName = map[int64][]string{}, map[string][]string{}
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return byID, byName
	}
	for _, site := range sites {
		if site.Status == store.SiteDeleting || site.SSL != "auto" {
			continue
		}
		switch {
		case site.CertificateID != nil:
			byID[*site.CertificateID] = append(byID[*site.CertificateID], site.Domain)
		default:
			// not a record left from another account's site of this name
			if c, err := s.db.GetCertificateByName(ctx, site.Domain); err != nil || s.certOwnerFits(ctx, c, site) {
				byName[site.Domain] = append(byName[site.Domain], site.Domain)
			}
			if c := s.certForSite(ctx, site); c != nil && c.Name != site.Domain {
				byID[c.ID] = append(byID[c.ID], site.Domain)
			}
		}
	}
	return byID, byName
}

// decorateCertUsage fills what the API computes for every certificate it
// returns, the list and a single one alike: UsedByPanel and UsedBySites,
// the status "expired" for a valid one whose NotAfter has passed —
// nothing changes the stored record when it runs out (an imported one is
// never renewed), and "valid" next to a date in the past says the opposite
// of what the doctor and the import say — and the key the certificate has
// against the minimum (decorateCertKeys).
func (s *Server) decorateCertUsage(ctx context.Context, certs []*store.Certificate) {
	s.decorateCertKeys(ctx, certs)
	byID, byName := s.certUsers(ctx)
	panel := s.panelCertName()
	served, _ := s.tls.Files()
	now := time.Now()
	for _, c := range certs {
		if c.Status == store.CertValid && store.CertExpiredAt(c.NotAfter, now) {
			c.Status = store.CertExpired
		}
		c.UsedByPanel = panel != "" && (c.Name == panel || (c.CertPath != "" && c.CertPath == served))
		c.UsedBySites = append(append([]string{}, byID[c.ID]...), byName[c.Name]...)
		if c.UsedBySites == nil {
			c.UsedBySites = []string{}
		}
	}
}

// certInUse refuses to delete a certificate somebody serves. Another
// certificate (--cert <id|name>) or none (--ssl none) frees a site; --cert
// auto would not free one whose record this is — the next apply picks the
// record of the site's own name again.
func (s *Server) certInUse(ctx context.Context, c *store.Certificate) error {
	s.decorateCertUsage(ctx, []*store.Certificate{c})
	named, serves, them, their := certSiteWords(c.UsedBySites)
	switch {
	case c.UsedByPanel && len(c.UsedBySites) > 0:
		return huma.Error409Conflict(fmt.Sprintf("the panel and %s serve this certificate; switch the panel to self-signed (mp ssl panel self-signed) and give %s another certificate (mp site set <site> --cert <id|name>) or turn %s SSL off (--ssl none) first",
			named, them, their))
	case c.UsedByPanel:
		return huma.Error409Conflict("the panel serves this certificate on its HTTPS port; switch it to self-signed first (mp ssl panel self-signed)")
	case len(c.UsedBySites) > 0:
		return huma.Error409Conflict(fmt.Sprintf("%s %s this certificate; give %s another certificate (mp site set <site> --cert <id|name>) or turn %s SSL off (--ssl none) first",
			named, serves, them, their))
	}
	return nil
}

// certSiteWords put the sites that serve a certificate in a message: one
// site or several (the site a.example.com serves it, the sites a, b serve
// them).
func certSiteWords(sites []string) (named, serves, them, their string) {
	if len(sites) == 1 {
		return "the site " + sites[0], "serves", "it", "its"
	}
	return "the sites " + strings.Join(sites, ", "), "serve", "them", "their"
}

func (s *Server) panelTLS(ctx context.Context) apitypes.PanelTLS {
	out := apitypes.PanelTLS{TLSInfo: s.tls.Info(), DNSProviders: []string{}}
	if name := s.panelCertName(); name != "" {
		c, err := s.db.GetCertificateByName(ctx, name)
		if err != nil {
			// None of its name: the one that covers it (a wildcard).
			c = s.systemCert(ctx, name)
		}
		if c != nil {
			s.decorateCertUsage(ctx, []*store.Certificate{c})
			out.Record = c
		}
	}
	if providers, err := s.db.ListDNSProviders(ctx); err == nil {
		for _, p := range providers {
			out.DNSProviders = append(out.DNSProviders, p.Name)
		}
	}
	return out
}

func (s *Server) registerPanelTLS() {
	huma.Register(s.api, huma.Operation{
		OperationID: "ssl-panel", Method: http.MethodGet, Path: "/ssl/panel", Summary: "The panel's own certificate: what is served and the record behind it", Tags: []string{"ssl"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, _ *struct{}) (*panelTLSOutput, error) {
		return &panelTLSOutput{Body: s.panelTLS(ctx)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "ssl-panel-issue", Method: http.MethodPost, Path: "/ssl/panel/issue", Summary: "Order a certificate for the panel hostname (async)", Tags: []string{"ssl"},
		Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *panelTLSIssueInput) (*certJobOutput, error) {
		host := s.panelCertName()
		if host == "" || net.ParseIP(host) != nil {
			return nil, s.noPanelHostname()
		}
		c, jobID, err := s.issueCertificate(ctx, principalFrom(ctx), apitypes.IssueCertificateRequest{
			Names: []string{host}, Email: in.Body.Email, Staging: in.Body.Staging, DNS: in.Body.DNS, KeyType: in.Body.KeyType, CA: in.Body.CA,
		})
		if err != nil {
			return nil, err
		}
		return &certJobOutput{Status: http.StatusAccepted, Body: apitypes.CertificateWithJob{Certificate: c, JobID: jobID}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "ssl-panel-import", Method: http.MethodPost, Path: "/ssl/panel/import", Summary: "Install an existing certificate for the panel hostname", Tags: []string{"ssl"},
		Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *panelTLSImportInput) (*certImportOutput, error) {
		host := s.panelCertName()
		if host == "" || net.ParseIP(host) != nil {
			return nil, s.noPanelHostname()
		}
		c, err := s.importCertificatePEM(ctx, principalFrom(ctx), apitypes.ImportCertificateRequest{Name: host, Certificate: in.Body.Certificate, PrivateKey: in.Body.PrivateKey})
		if err != nil {
			return nil, err
		}
		return &certImportOutput{Status: http.StatusCreated, Body: c}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "ssl-panel-reset", Method: http.MethodDelete, Path: "/ssl/panel", Summary: "Drop the panel's certificate and go back to the self-signed one", Tags: []string{"ssl"},
		Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, _ *struct{}) (*struct{}, error) {
		p := principalFrom(ctx)
		c, err := s.db.GetCertificateByName(ctx, s.panelCertName())
		if errors.Is(err, store.ErrNotFound) {
			if w := s.systemCert(ctx, s.panelCertName()); w != nil {
				return nil, huma.Error409Conflict(fmt.Sprintf("the panel serves %s, which covers its name and is not the panel's own (sites use it as well); delete it to go back to the self-signed certificate (mp ssl rm %s)", w.Name, w.Name))
			}
			return nil, huma.Error404NotFound("the panel serves the self-signed certificate already")
		}
		if err != nil {
			return nil, err
		}
		s.decorateCertUsage(ctx, []*store.Certificate{c})
		if len(c.UsedBySites) > 0 {
			has := "they have"
			if len(c.UsedBySites) == 1 {
				has = "it has"
			}
			named, serves, _, _ := certSiteWords(c.UsedBySites)
			return nil, huma.Error409Conflict(fmt.Sprintf("%s %s this certificate too; it stays until %s another one", named, serves, has))
		}
		if err := s.acme.Remove(c.Name); err != nil {
			return nil, err
		}
		if err := s.db.DeleteCertificate(ctx, c.ID); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "cert.delete", Target: c.Name, IP: requestInfo(ctx).IP, Details: map[string]any{"panel": true}})
		if err := s.tls.Reload(); err != nil {
			s.log.Warn("panel certificate reload", "err", err)
		}
		return nil, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "sites-tls-issue", Method: http.MethodPost, Path: "/sites/{domain}/tls/issue", Summary: "Order a certificate for a site's names and switch it to HTTPS (async)", Tags: []string{"sites"},
		Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *siteTLSIssueInput) (*certJobOutput, error) {
		p := principalFrom(ctx)
		site, err := s.db.GetSiteByDomain(ctx, in.Domain)
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("site not found")
		}
		if err != nil {
			return nil, err
		}
		if err := s.siteStays(ctx, site); err != nil {
			return nil, err
		}
		// A CA that is not there is refused before the site is switched.
		if _, _, err := s.orderCA(ctx, caChoice{CA: in.Body.CA, Staging: in.Body.Staging}, nil); err != nil {
			return nil, err
		}
		if site.SSL != "auto" {
			// The certificate job re-applies auto-SSL sites it covers; a
			// site with SSL off would stay on HTTP. The setting alone goes in
			// (UpdateSiteChanges says why).
			was := site.Clone()
			site.SSL = "auto"
			if err := s.writeSiteChange(ctx, was, site); err != nil {
				return nil, err
			}
		}
		names := append([]string{site.Domain}, site.Aliases...)
		c, jobID, err := s.issueCertificate(ctx, p, apitypes.IssueCertificateRequest{Names: names, Email: in.Body.Email, Staging: in.Body.Staging, DNS: in.Body.DNS, CA: in.Body.CA})
		if err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "site.tls", Target: site.Domain, IP: requestInfo(ctx).IP, Details: map[string]any{"names": names, "dns": in.Body.DNS}})
		return &certJobOutput{Status: http.StatusAccepted, Body: apitypes.CertificateWithJob{Certificate: c, JobID: jobID}}, nil
	})
}
