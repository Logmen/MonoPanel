package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// A database belongs to its account; the link with one of the account's
// sites (databases.site_id) says which site uses it, for the site's size.
// The CMS installer links the database it makes, the upgrade to 0.9.16 the
// ones it made before; any other link is the owner's or an administrator's
// to make (mp db create --site, mp db set --site). The link changes nothing
// else: a backup of the site still takes every database of its account.

type dbUpdateInput struct {
	Name string `path:"name" pattern:"^[a-z0-9_][a-z0-9_-]{0,63}$"`
	Body apitypes.DatabaseUpdateRequest
}

// siteForDatabase is the site a database of owner is to be linked with. A
// site the caller may not see is not found, as everywhere; one of another
// account than the database's is refused, and so is one being removed.
func (s *Server) siteForDatabase(ctx context.Context, owner *store.User, domain string) (*store.Site, error) {
	site, err := s.db.GetSiteByDomain(ctx, acme.NormalizeName(domain))
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("site " + domain + " not found")
	}
	if err != nil {
		return nil, err
	}
	if p := principalFrom(ctx); p.Role != store.RoleAdmin && p.UserID != site.UserID {
		return nil, huma.Error404NotFound("site " + domain + " not found")
	}
	if site.UserID != owner.ID {
		return nil, huma.Error422UnprocessableEntity("site " + site.Domain + " belongs to " + site.Login + ", the database to " + owner.Login + ": a database goes with a site of its own account")
	}
	if site.Status == store.SiteDeleting {
		return nil, huma.Error409Conflict("site " + site.Domain + " is being removed")
	}
	return site, nil
}

// linkDatabase records the link (site nil: none) and shows it on db.
func (s *Server) linkDatabase(ctx context.Context, db *store.Database, site *store.Site) error {
	var id *int64
	if site != nil {
		id = &site.ID
	}
	switch err := s.db.SetDatabaseSite(ctx, db.ID, id); {
	case errors.Is(err, store.ErrNotFound):
		return huma.Error404NotFound("database not found")
	case errors.Is(err, store.ErrOtherAccount):
		// The site went, or changed hands, between the check and the write.
		return huma.Error409Conflict("site " + site.Domain + " is no longer a site of " + db.Login)
	case err != nil:
		return err
	}
	db.SiteID, db.Site = id, ""
	if site != nil {
		db.Site = site.Domain
	}
	return nil
}

func (s *Server) registerDBSite() {
	huma.Register(s.api, huma.Operation{
		OperationID: "databases-update", Method: http.MethodPatch, Path: "/databases/{name}",
		Summary: "Link the database with a site of its account, or unlink it (site: \"\"): the site's size counts it; nothing else changes", Tags: []string{"db"}, Security: secured,
	}, func(ctx context.Context, in *dbUpdateInput) (*databaseOutput, error) {
		p := principalFrom(ctx)
		db, err := s.loadDatabaseFor(ctx, in.Name)
		if err != nil {
			return nil, err
		}
		out := &databaseOutput{Status: http.StatusOK, Body: apitypes.DatabaseResponse{Database: db}}
		if in.Body.Site == nil {
			return out, nil
		}
		var site *store.Site
		if *in.Body.Site != "" {
			owner, err := s.db.GetUserByID(ctx, db.UserID)
			if err != nil {
				return nil, err
			}
			if site, err = s.siteForDatabase(ctx, owner, *in.Body.Site); err != nil {
				return nil, err
			}
		}
		was := db.Site
		if err := s.linkDatabase(ctx, db, site); err != nil {
			return nil, err
		}
		if was != db.Site {
			s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "db.site", Target: db.Name, IP: requestInfo(ctx).IP, Details: map[string]any{"site": db.Site, "was": was}})
		}
		return out, nil
	})
}
