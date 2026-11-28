package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/buildinfo"
	"monopanel/internal/store"
)

// A site's server block and pool are what its last apply rendered, and
// nothing renders them again until its next one: a fix of a template in an
// update did not reach the sites made before it (0.9.8 made the pools'
// session.save_path a php_value, for 1C-Bitrix; three of four Bitrix pools
// on new.qaj.kz kept php_admin_value), and the doctor's drift check only
// looked whether the files were there. So the check renders each site as
// its apply would and compares (siteDrift), and the first start of a
// version applies again the sites whose files differ (refreshSiteConfigs).

// settingSitesRendered is the panel version whose start compared the
// sites' files with its templates.
const settingSitesRendered = "sites.rendered_version"

// driftMaxRead bounds a configuration file the check reads.
const driftMaxRead = 4 << 20

// siteDrift compares the configuration of a site on disk with what its apply
// would write now: the files that are not there and those that differ. A
// site the panel cannot render (no unix account yet, no PHP layout) has
// none to compare.
func (s *Server) siteDrift(ctx context.Context, site *store.Site, user *store.User) (missing, differ []string, err error) {
	if user.UnixUID == nil {
		return nil, nil, nil
	}
	site = site.Clone()
	l := s.layoutFor(site, user)
	proxy := site.Mode == store.ModeProxy
	suspended := site.Status == store.SiteSuspended
	if !proxy && l.php == nil {
		return nil, nil, nil
	}
	if site.IP == "" {
		if ips := s.hostIPs(); len(ips) > 0 {
			site.IP = ips[0]
		}
	}
	var cert *store.Certificate
	if site.SSL == "auto" {
		cert = s.certForSite(ctx, site)
	}
	var apache *apacheInstance
	if site.Mode == store.ModeApache && !suspended {
		if apache, err = s.apacheInstanceFor(user); err != nil {
			return nil, nil, err
		}
	}
	conf, err := s.renderSiteConfig(ctx, site, l, user, cert, apache)
	if err != nil {
		return nil, nil, err
	}
	want := map[string]string{l.nginxConf: conf.nginx}
	if !proxy && !suspended {
		want[l.poolConf] = conf.pool
	}
	paths := make([]string, 0, len(want))
	for p := range want {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		res, err := s.agent.ReadFile(ctx, p, driftMaxRead)
		var ae *agent.Error
		switch {
		case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
			missing = append(missing, p)
		case err != nil:
			return nil, nil, fmt.Errorf("%s: %w", p, err)
		case res.Missing:
			missing = append(missing, p)
		case res.Truncated || res.Content != want[p]:
			differ = append(differ, p)
		}
	}
	return missing, differ, nil
}

// driftCheck is the doctor's "drift" line: the generated files of the live
// sites (and those whose last apply failed) that are missing or differ from
// what the panel renders now.
func (s *Server) driftCheck(ctx context.Context) *apitypes.Check {
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return nil
	}
	var missing, differ, unread []string
	var fix []string
	n := 0
	for _, site := range sites {
		// A site whose apply failed is "error" — after a move-ip, without
		// any server block (jobSitesMoveIP).
		if site.Status != store.SiteActive && site.Status != store.SiteError && site.Status != store.SiteSuspended {
			continue
		}
		u, err := s.db.GetUserByID(ctx, site.UserID)
		if err != nil {
			continue
		}
		m, d, err := s.siteDrift(ctx, site, u)
		if err != nil {
			unread = append(unread, site.Domain+" ("+err.Error()+")")
			continue
		}
		n += siteConfFiles(site)
		missing, differ = append(missing, m...), append(differ, d...)
		if len(m)+len(d) > 0 {
			fix = append(fix, site.Domain)
		}
	}
	switch {
	case len(missing) > 0 || len(differ) > 0:
		var parts []string
		if len(missing) > 0 {
			parts = append(parts, "missing generated files: "+strings.Join(missing, ", "))
		}
		if len(differ) > 0 {
			parts = append(parts, "differ from what the panel renders now (a template changed, or the file was edited by hand): "+strings.Join(differ, ", "))
		}
		c := check("drift", "warn", strings.Join(parts, "; ")+" (mp site apply "+strings.Join(fix, " ")+")")
		return &c
	case len(unread) > 0:
		c := check("drift", "warn", "not compared: "+strings.Join(unread, "; "))
		return &c
	case n > 0:
		c := check("drift", "ok", fmt.Sprintf("%d generated files match the panel's templates", n))
		return &c
	}
	return nil
}

// siteConfFiles is how many generated files a site has that the drift
// check compares: the server block, and the pool of a live PHP site.
func siteConfFiles(site *store.Site) int {
	if site.Mode == store.ModeProxy || site.Status == store.SiteSuspended {
		return 1
	}
	return 2
}

// refreshSiteConfigs applies again, at the first start of a version, the
// sites whose server block or pool differ from what this version renders —
// a template of the update changed — or are missing. Each gets a site.apply
// of its own, as mp site apply would queue; a site whose apply failed before
// (status error) is left to its owner, and so is one being removed.
func (s *Server) refreshSiteConfigs(ctx context.Context) {
	version := buildinfo.Version
	if v, _ := s.db.GetSetting(ctx, settingSitesRendered); v == version {
		return
	}
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		s.log.Warn("sites against the templates: the sites cannot be listed", "err", err)
		return
	}
	var queued []string
	for _, site := range sites {
		if site.Status != store.SiteActive && site.Status != store.SiteSuspended {
			continue
		}
		u, err := s.db.GetUserByID(ctx, site.UserID)
		if err != nil || u.Status != store.UserActive {
			continue
		}
		// A site whose logs move gets its apply from the move (moveSiteLogs).
		if s.siteLogsPending(ctx, site.ID) {
			continue
		}
		missing, differ, err := s.siteDrift(ctx, site, u)
		if err != nil {
			s.log.Warn("sites against the templates: not compared", "site", site.Domain, "err", err)
			continue
		}
		if len(missing)+len(differ) == 0 {
			continue
		}
		if _, err := s.enqueueSiteApply(ctx, site, "system"); err != nil {
			s.log.Warn("sites against the templates: the apply is not queued; the next start tries again", "site", site.Domain, "err", err)
			return
		}
		queued = append(queued, site.Domain)
	}
	if len(queued) > 0 {
		s.log.Info("sites applied again: their configuration differs from what this version renders", "version", version, "sites", strings.Join(queued, ", "))
	}
	if err := s.db.SetSetting(ctx, settingSitesRendered, version); err != nil {
		s.log.Warn("sites against the templates: not remembered; the next start compares again", "err", err)
	}
}
