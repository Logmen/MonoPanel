package api

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// A suspended site is an administrator's decision about what the server
// shows the world, and holds until an administrator takes it back. It is a
// fact of the site's row beside the status (store.Site.Suspended), so an
// apply that fails leaves the site suspended, with its error, and the owner's
// next apply writes the page of a suspended site again, not the site. That
// page needs nothing of the site — no directory, no PHP branch, no log of its
// own —, since all of it is the account's to arrange. What would bring the
// site's names back on the air without an administrator is refused to the
// account: removing the site, which it could make again right after, and
// taking a name off it, for another of its sites. The suspension of an
// account is a different thing (store.UserSuspended): it closes the panel to
// the account, and its sites stay as they are.

// heldByAdmin is the answer to the account of a suspended site that removes
// the site or takes a name off it.
func heldByAdmin(site *store.Site) error {
	return huma.Error403Forbidden(fmt.Sprintf("site %s is suspended by an administrator: it stays, with all its names, until an administrator enables it (mp site unsuspend %s) or removes it", site.Domain, site.Domain))
}

// namesHeld refuses an account, not an administrator, a change of its
// suspended site that takes one of the names off it (heldByAdmin). Names may
// be added: they answer with the page of a suspended site.
func namesHeld(p *principal, was *store.Site, aliases []string) error {
	if p.Role == store.RoleAdmin || !was.Suspended {
		return nil
	}
	for _, a := range was.Aliases {
		if !slices.Contains(aliases, a) {
			return heldByAdmin(was)
		}
	}
	return nil
}

// suspendedStubMissing is what is left to do for a suspended site whose page
// nginx did not take (err) — what it refuses may well be another site's —,
// and the error that says so: nginx serves the site from the block before,
// so the site's PHP stops, which that block passes the dynamic pages to: the
// branches the site's pool went from (branches), whose reload would have
// come after nginx's, its account's Apache and its account's own php-fpm.
func (s *Server) suspendedStubMissing(ctx context.Context, logf func(string, ...any), user *store.User, site *store.Site, branches []string, err error) error {
	for _, unit := range branches {
		if _, rerr := s.guardedService(ctx, logf, unit, "reload-or-restart"); rerr != nil {
			logf("warning: %s still runs the pool of %s: %v", unit, site.Domain, rerr)
			continue
		}
		logf("%s reloaded without the pool of %s", unit, site.Domain)
	}
	if aerr := s.settleApacheInstance(ctx, logf, user, site, false); aerr != nil {
		logf("warning: %v", aerr)
	}
	if perr := s.dropAccountPools(ctx, logf, user, site.Domain, nil); perr != nil {
		logf("warning: %v", perr)
	}
	if site.Mode == store.ModeProxy {
		return fmt.Errorf("the page of a suspended site is not in place: nginx sends the site's visitors to its backend until it is (mp site apply %s once the cause is gone): %w", site.Domain, err)
	}
	return fmt.Errorf("the page of a suspended site is not in place: nginx serves the site's static files until it is (mp site apply %s once the cause is gone), its PHP is stopped: %w", site.Domain, err)
}

// suspensionsCheck is the doctor's "suspensions" line, nil when there is
// nothing to say: the suspended sites whose last job failed, so that the page
// of a suspended site may not be what visitors get; and the live ones an
// administrator suspended and none enabled since — up to 0.9.17 a suspension
// was the status alone, which a failed apply overwrote (migration 0035 left
// them as they are: they have visitors).
func (s *Server) suspensionsCheck(ctx context.Context) *apitypes.Check {
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return nil
	}
	forgotten, err := s.db.ForgottenSuspensions(ctx)
	if err != nil {
		return nil
	}
	var failed, live []string
	for _, site := range sites {
		switch {
		case site.Status == store.SiteSuspended && site.LastError != "":
			failed = append(failed, fmt.Sprintf("%s (%s)", site.Domain, oneLine(site.LastError, 200)))
		case forgotten[site.ID]:
			live = append(live, site.Domain)
		}
	}
	var parts []string
	if len(failed) > 0 {
		parts = append(parts, "suspended, but the last job of the site failed, so visitors may not get the page of a suspended site: "+strings.Join(shortList(failed, 10), ", ")+" (mp site apply <domain> once the cause is gone)")
	}
	if len(live) > 0 {
		parts = append(parts, "suspended by an administrator and served all the same — up to 0.9.17 a failed apply lifted a suspension: "+strings.Join(shortList(live, 10), ", ")+" (mp site suspend <domain> suspends it again, mp site unsuspend <domain> says that it stays)")
	}
	if len(parts) == 0 {
		return nil
	}
	c := check("suspensions", "warn", strings.Join(parts, "; "))
	return &c
}
