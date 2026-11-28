package api

import (
	"context"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/store"
)

// Up to 0.9.7 mp site rm --purge removed the site's files and left its logs
// in <log_dir>/sites/<login>/, where the account's rotation kept rotating
// them (t3a.qaj.kz, purged 26.11.2026 under 0.9.6). 0.9.8 takes them along
// with the site, but nothing removed those of the sites purged before: the
// files look the same as the logs a plain mp site rm keeps on purpose. The
// audit log tells them apart — site.delete with purge=true, and site.create
// before it names the account — so the start of the panel removes them once.

// settingPurgedLogsSwept marks the sweep done.
const settingPurgedLogsSwept = "sitelogs.purged_swept"

// purgedSite is a site whose last removal purged it, and its account.
type purgedSite struct{ domain, login string }

// purgedSites reads the audit log, newest first, for the sites whose last
// removal was a purge, with the account the site was made for before it.
// A domain with a site now is none of them.
func purgedSites(entries []store.AuditEntry) []purgedSite {
	type seen struct {
		purge   bool
		login   string
		decided bool
	}
	by := map[string]*seen{}
	var order []string
	for _, e := range entries {
		domain := strings.ToLower(e.Target)
		if domain == "" || e.Result != "ok" {
			continue
		}
		cur := by[domain]
		switch e.Action {
		case "site.delete":
			if cur == nil {
				purge, _ := e.Details["purge"].(bool)
				by[domain] = &seen{purge: purge}
				order = append(order, domain)
			}
		case "site.create":
			if cur != nil && !cur.decided {
				cur.login, _ = e.Details["user"].(string)
				cur.decided = true
			}
		}
	}
	var out []purgedSite
	for _, d := range order {
		if c := by[d]; c.purge && c.login != "" {
			out = append(out, purgedSite{domain: d, login: c.login})
		}
	}
	return out
}

// sweepPurgedSiteLogs removes, once, the logs of the sites purged before
// 0.9.8 (see above): only where no site of the name is there now and the
// account it was made for still is. A sweep the agent did not finish runs
// again at the next start.
func (s *Server) sweepPurgedSiteLogs(ctx context.Context) {
	if v, _ := s.db.GetSetting(ctx, settingPurgedLogsSwept); v != "" {
		return
	}
	entries, err := s.db.ListAudit(ctx, store.AuditFilter{Action: "site.", Limit: 1 << 20})
	if err != nil {
		s.log.Warn("logs of purged sites: the audit log cannot be read", "err", err)
		return
	}
	done := true
	for _, p := range purgedSites(entries) {
		if others, err := s.db.FindSitesByName(ctx, p.domain); err != nil || len(others) > 0 {
			done = done && err == nil
			continue
		}
		u, err := s.db.GetUserByLogin(ctx, p.login)
		if err != nil || u.Role != store.RoleUser || u.Status == store.UserDeleting {
			continue
		}
		res, err := s.agent.RemoveSiteLogs(ctx, &agent.RemoveSiteLogsRequest{Login: p.login, Domain: p.domain})
		if err != nil {
			s.log.Warn("logs of a purged site not removed; the next start tries again", "site", p.domain, "dir", s.siteLogDir(p.login), "err", err)
			done = false
			continue
		}
		if len(res.Files) > 0 {
			s.log.Info("removed the logs a site purged before 0.9.8 left behind", "site", p.domain, "dir", s.siteLogDir(p.login), "files", strings.Join(res.Files, ", "))
		}
	}
	if done {
		if err := s.db.SetSetting(ctx, settingPurgedLogsSwept, "1"); err != nil {
			s.log.Warn("logs of purged sites: the sweep is not remembered; the next start runs it again", "err", err)
		}
	}
}
