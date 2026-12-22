package api

import (
	"context"
	"errors"
	"fmt"
	"os"

	"monopanel/internal/store"
)

// A certificate's record is named after a site, and that site may be gone
// while the record stays: another account can hold the name by then. The
// certificate, whose key is in the first account's hands, is not for its site
// (certOwnerFits), yet the name of the record is what the new one needs.

// freeCertName lets a record of another account's go of its name, before the
// name's site gets a certificate of its own. The sites that are on it — but
// for the one the new certificate is for, 0 for none — go on with it under
// the name of one of them, in files of its own: the new certificate is
// written where the old one is. With none the record is the caller's to
// take over. c itself is not changed.
func (s *Server) freeCertName(ctx context.Context, logf func(string, ...any), c *store.Certificate, except int64) error {
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return err
	}
	var on []*store.Site
	name := ""
	for _, site := range sites {
		if site.ID == except || site.CertificateID == nil || *site.CertificateID != c.ID || site.Status == store.SiteDeleting {
			continue
		}
		on = append(on, site)
		if name != "" || site.Domain == c.Name {
			continue
		}
		if _, err := s.db.GetCertificateByName(ctx, site.Domain); errors.Is(err, store.ErrNotFound) {
			name = site.Domain
		}
	}
	if len(on) == 0 {
		return nil
	}
	if name == "" {
		return fmt.Errorf("the record %s belongs to another account and still serves %s: give that site another certificate first (mp site set %s --cert <id|name>)", c.Name, on[0].Domain, on[0].Domain)
	}
	fullchain, err := os.ReadFile(c.CertPath)
	if err != nil {
		return fmt.Errorf("the certificate that serves %s: %w", on[0].Domain, err)
	}
	key, err := os.ReadFile(c.KeyPath)
	if err != nil {
		return fmt.Errorf("the certificate that serves %s: %w", on[0].Domain, err)
	}
	chain, _ := os.ReadFile(c.ChainPath) // none: the chain is in the full one
	moved := *c
	moved.ID, moved.Name = 0, name
	if moved.CertPath, moved.KeyPath, moved.ChainPath, err = s.acme.WriteFiles(name, fullchain, key, chain); err != nil {
		return err
	}
	if c.Kind == store.CertKindACME {
		// A renewal orders the names on the record: not the ones that are
		// somebody else's by now.
		moved.Names = nil
		for _, n := range c.Names {
			if others, err := s.db.FindSitesByName(ctx, n); n != c.Name && (err != nil || len(others) == 0 || others[0].UserID == on[0].UserID) {
				moved.Names = append(moved.Names, n)
			}
		}
	}
	if err := s.db.UpsertCertificate(ctx, &moved); err != nil {
		return err
	}
	for _, site := range on {
		was := site.Clone()
		id := moved.ID
		site.CertificateID = &id
		if err := s.db.UpdateSiteChanges(ctx, was, site); err != nil {
			return err
		}
		if _, err := s.enqueueSiteApply(ctx, site, "system"); err != nil {
			return err
		}
	}
	logf("certificate %s is another account's and serves %s: it stays there under the name %s", c.Name, on[0].Domain, name)
	return nil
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
