package api

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"monopanel/internal/acme"
	"monopanel/internal/store"
)

// A certificate's record is named after a site, and that site may be gone
// while the record stays: another account can hold the name by then. The
// certificate, whose key is in the first account's hands, is not for its site
// (certOwnerFits), yet the name of the record is what the new one needs.

// freeCertName lets a record of another account's go of its name, before the
// name's site gets a certificate of its own. The sites that are served by it —
// but for the one the new certificate is for, 0 for none — go on with it
// under the name of one of them, in files of its own: the new certificate is
// written where the old one is. With none the record is the caller's to take
// over: whatever else refers to it (a site with SSL off) does no more. c
// itself is not changed.
func (s *Server) freeCertName(ctx context.Context, logf func(string, ...any), c *store.Certificate, except int64) error {
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return err
	}
	var on, off []*store.Site
	name, panel := "", s.panelNames(ctx)
	for _, site := range sites {
		if site.ID == except || site.CertificateID == nil || *site.CertificateID != c.ID || site.Status == store.SiteDeleting {
			continue
		}
		if site.SSL != "auto" || !certUsable(c) || !acme.CertCovers(c.Names, site.Domain) {
			off = append(off, site)
			continue
		}
		on = append(on, site)
		// The panel's own certificate has files without a record.
		if name != "" || site.Domain == c.Name || panel[site.Domain] {
			continue
		}
		if _, err := s.db.GetCertificateByName(ctx, site.Domain); errors.Is(err, store.ErrNotFound) {
			name = site.Domain
		}
	}
	var to *int64
	if len(on) > 0 {
		if name == "" {
			return fmt.Errorf("the record %s belongs to another account and still serves %s: give that site another certificate first (mp site set %s --cert <id|name>)", c.Name, on[0].Domain, on[0].Domain)
		}
		moved, err := s.copyCert(ctx, c, name, on)
		if err != nil {
			return err
		}
		to = &moved.ID
	}
	for _, site := range append(on, off...) {
		was := site.Clone()
		site.CertificateID = nil
		if to != nil && acme.CertCovers(c.Names, site.Domain) {
			id := *to
			site.CertificateID = &id
		} else {
			site.CertPinned = false
		}
		if err := s.db.UpdateSiteChanges(ctx, was, site); err != nil {
			return err
		}
	}
	for _, site := range on {
		if _, err := s.enqueueSiteApply(ctx, site, "system"); err != nil {
			return err
		}
	}
	if len(on) > 0 {
		logf("certificate %s is another account's and serves %s: it stays there under the name %s", c.Name, on[0].Domain, name)
	}
	return nil
}

// copyCert is c once more under another name, files and record, for the
// sites on.
func (s *Server) copyCert(ctx context.Context, c *store.Certificate, name string, on []*store.Site) (*store.Certificate, error) {
	fullchain, err := os.ReadFile(c.CertPath)
	if err != nil {
		return nil, fmt.Errorf("the certificate that serves %s: %w", on[0].Domain, err)
	}
	key, err := os.ReadFile(c.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("the certificate that serves %s: %w", on[0].Domain, err)
	}
	chain, _ := os.ReadFile(c.ChainPath) // none: the chain is in the full one
	moved := *c
	moved.ID, moved.Name = 0, name
	if moved.CertPath, moved.KeyPath, moved.ChainPath, err = s.acme.WriteFiles(name, fullchain, key, chain); err != nil {
		return nil, err
	}
	if c.Kind == store.CertKindACME {
		// A renewal orders the names on the record: not the ones that are
		// somebody else's by now.
		moved.Names = nil
		for _, n := range c.Names {
			if s.nameStaysWithCert(ctx, c, n, on) {
				moved.Names = append(moved.Names, n)
			}
		}
	}
	if err := s.db.UpsertCertificate(ctx, &moved); err != nil {
		return nil, err
	}
	return &moved, nil
}

// nameStaysWithCert says whether c, once it has let go of the name of its
// record, still carries n: a site it serves needs it, or n is not known to be
// somebody else's than its owner's.
func (s *Server) nameStaysWithCert(ctx context.Context, c *store.Certificate, n string, on []*store.Site) bool {
	for _, site := range on {
		for _, d := range append([]string{site.Domain}, site.Aliases...) {
			if acme.CertCovers([]string{n}, d) {
				return true
			}
		}
	}
	host := strings.TrimPrefix(n, "*.")
	if host == c.Name || strings.HasSuffix(host, "."+c.Name) {
		return false
	}
	sites, err := s.db.FindSitesByName(ctx, host)
	return err == nil && (len(sites) == 0 || (c.UserID != nil && sites[0].UserID == *c.UserID))
}

// accountCerts are the certificates an account brought along or that were
// ordered for its sites. An administrator's are the panel's as well: they go
// on without the account.
func (s *Server) accountCerts(ctx context.Context, u *store.User) ([]*store.Certificate, error) {
	if u.Role == store.RoleAdmin {
		return nil, nil
	}
	all, err := s.db.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	var out []*store.Certificate
	for _, c := range all {
		if c.UserID != nil && *c.UserID == u.ID {
			out = append(out, c)
		}
	}
	return out, nil
}

// certLeftBehind says whether a record is what another account than userID (0
// for one that is yet to be made) left when it gave up the site of that name: an ordinary account's — not the
// panel's or an administrator's — whose own site of the name is gone.
func (s *Server) certLeftBehind(ctx context.Context, c *store.Certificate, userID int64) bool {
	if s.adminCert(ctx, c) || *c.UserID == userID {
		return false
	}
	sites, err := s.db.FindSitesByName(ctx, c.Name)
	return err == nil && (len(sites) == 0 || sites[0].UserID != *c.UserID)
}
