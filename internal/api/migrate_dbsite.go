package api

import (
	"context"
	"errors"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

// A database that moves goes with its site here, as it did on the source:
// the site's size counts it (db_site.go). The link is the source's word for
// it, read by the adapter into the database's Site — a MonoPanel names the
// site the database is linked with, FASTPANEL keeps it in db.site_id,
// BitrixVM names the database in the site's settings — and a MonoPanel
// older than 0.9.16, which names none, gets the rule its own upgrade would
// apply: the database goes with the site whose CMS installer made it. A
// link is made only when the site and the database both arrived in the
// account; one that cannot be made leaves the database unlinked, with a
// line in the job log, and fails nothing — the link only counts a size.

// migrateDatabaseSites says which arriving site each arriving database goes
// with, by the site's domain. A database that names a site that does not
// arrive (refused, of another account on the source) is in lost, with that
// site's domain, and goes with none.
//
// A database goes with one site at most. The source's own link names one;
// where two sites of an old MonoPanel say their CMS installer made the same
// database (sites.cms_database), the older site takes it — the lower id of
// the source, as the migration 0029 picks on a server, and the first in the
// bundle where the ids are the same (a foreign source has none). BitrixVM
// names the database for the first site whose settings name it (the main
// site comes first), FASTPANEL links a database with one site of its own.
func migrateDatabaseSites(b *apitypes.MigrationBundle, sites []*store.Site, dbs []*store.Database) (links, lost map[*store.Database]string) {
	links, lost = map[*store.Database]string{}, map[*store.Database]string{}
	arriving := make(map[string]bool, len(sites))
	for _, site := range sites {
		arriving[site.Domain] = true
	}
	// The CMS installer's databases, for a source that names no links. A
	// source that names them (0.9.16 or later) has linked its CMS databases
	// itself, on its upgrade or by its installer, so a database it names
	// with no site was unlinked there on purpose, and stays so.
	made := map[string]*store.Site{}
	if !b.DatabaseSites {
		for _, site := range sites {
			if site.CMSDatabase == "" {
				continue
			}
			if older, ok := made[site.CMSDatabase]; !ok || site.ID < older.ID {
				made[site.CMSDatabase] = site
			}
		}
	}
	for _, d := range dbs {
		if d.Site != "" {
			domain := acme.NormalizeName(d.Site)
			if arriving[domain] {
				links[d] = domain
			} else {
				lost[d] = domain
			}
			continue
		}
		if site := made[d.Name]; site != nil {
			links[d] = site.Domain
		}
	}
	return links, lost
}

// linkMigratedDatabases links the databases that arrived with the sites that
// arrived, as migrateDatabaseSites says, under the rules a person meets
// (db_site.go): both of the account, the site not being removed.
func (s *Server) linkMigratedDatabases(ctx context.Context, jc *jobs.Context, u *store.User, b *apitypes.MigrationBundle, sites []*store.Site, dbs []*store.Database) {
	links, lost := migrateDatabaseSites(b, sites, dbs)
	for _, d := range dbs {
		if domain, ok := lost[d]; ok {
			jc.Logf("database %s: its site on the source, %s, did not arrive: the database has no site here (mp db set %s --site <domain>)", d.Name, shown(domain), d.Name)
			continue
		}
		domain := links[d]
		if domain == "" {
			continue
		}
		if err := s.linkMigratedDatabase(ctx, u, d.Name, domain); err != nil {
			jc.Logf("database %s: not linked with site %s: %v", d.Name, domain, err)
			continue
		}
		jc.Logf("database %s goes with site %s: the site's size counts it", d.Name, domain)
	}
}

// linkMigratedDatabase links the database with the site, both by name, when
// both are the account's. The import made both a moment ago, but another
// account may have a database or a site of that name by now, or someone may
// be removing the site. The database is checked here; SetDatabaseSite takes
// a site of the database's own account only (ErrOtherAccount), in its UPDATE.
func (s *Server) linkMigratedDatabase(ctx context.Context, u *store.User, name, domain string) error {
	site, err := s.db.GetSiteByDomain(ctx, domain)
	if err != nil {
		return err
	}
	if site.Status == store.SiteDeleting {
		return errors.New("the site is being removed")
	}
	db, err := s.db.GetDatabaseByName(ctx, name)
	if err != nil {
		return err
	}
	if db.UserID != u.ID {
		return errors.New("the database belongs to another account")
	}
	return s.db.SetDatabaseSite(ctx, db.ID, &site.ID)
}
