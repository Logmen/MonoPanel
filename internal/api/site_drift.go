package api

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/buildinfo"
	"monopanel/internal/jobs"
	"monopanel/internal/osprofile"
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

// driftReport is what siteDrift finds of a site's configuration.
type driftReport struct {
	// missing and differ are the generated files that are not there and
	// those that differ from what the site's apply would write now.
	missing, differ []string
	// stalePool is the socket of a pool the site has no more and a php-fpm
	// master still runs, its workers as the account: a site suspended or
	// switched to proxy under 0.9.13, which reloaded nginx alone — its stub
	// or proxy block is no different, so without this the first start of a
	// later version would leave the pool running until someone applies the
	// site (poolHolders) —, or one that went between the branch's php-fpm and
	// its account's own (php_accounts.go) and left the pool of before.
	stalePool string
}

// any tells whether the site's apply has something to put right.
func (d driftReport) any() bool { return len(d.missing)+len(d.differ) > 0 || d.stalePool != "" }

// siteDrift compares the configuration of a site on disk with what its apply
// would write now: the files that are not there and those that differ, and
// the pool a suspended or proxy site has left running. A site the panel
// cannot render (no unix account yet, no PHP layout) has none to compare.
func (s *Server) siteDrift(ctx context.Context, site *store.Site, user *store.User) (d driftReport, err error) {
	l, conf, ok, err := s.renderSite(ctx, site, user)
	if err != nil || !ok {
		return d, err
	}
	proxy := site.Mode == store.ModeProxy
	suspended := site.Status == store.SiteSuspended
	want := map[string]string{l.nginxConf: conf.nginx}
	live := !proxy && !suspended
	if live {
		want[l.poolConf] = conf.pool
		if l.own() {
			main, err := s.accountFPMConf(l.fpm)
			if err != nil {
				return d, err
			}
			want[main.Path] = main.Content
		}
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
			d.missing = append(d.missing, p)
		case err != nil:
			return driftReport{}, fmt.Errorf("%s: %w", p, err)
		case res.Missing:
			d.missing = append(d.missing, p)
		case res.Truncated || res.Content != want[p]:
			d.differ = append(d.differ, p)
		}
	}
	own := live && l.own()
	if sock := s.sharedPoolSocket(site.Domain); l.sharedConf != "" && (own || !live) && s.poolListens(sock) {
		d.stalePool = sock
	} else {
		except := ""
		if own {
			except = site.PHPVersion
		}
		d.stalePool = s.ownPoolListens(ctx, site.Domain, except)
	}
	return d, nil
}

// renderSite renders a site's configuration as its apply would now, with
// its layout; ok is false for a site the panel cannot render (no unix
// account yet, no PHP layout).
func (s *Server) renderSite(ctx context.Context, site *store.Site, user *store.User) (*siteLayout, *siteConfig, bool, error) {
	if user.UnixUID == nil {
		return nil, nil, false, nil
	}
	site = site.Clone()
	l := s.layoutFor(site, user)
	if site.Mode != store.ModeProxy && l.php == nil {
		return nil, nil, false, nil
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
	if site.Mode == store.ModeApache && site.Status != store.SiteSuspended {
		var err error
		if apache, err = s.apacheInstanceFor(user); err != nil {
			return nil, nil, false, err
		}
	}
	conf, err := s.renderSiteConfig(ctx, site, l, user, cert, apache)
	if err != nil {
		return nil, nil, false, err
	}
	return l, conf, true, nil
}

// driftCheck is the doctor's "drift" line: the generated files of the live
// sites (and those whose last apply failed) that are missing or differ from
// what the panel renders now, the pools suspended and proxy sites left
// running, and the sites it could not compare.
func (s *Server) driftCheck(ctx context.Context) *apitypes.Check {
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return nil
	}
	var missing, differ, stale, unread []string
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
		d, err := s.siteDrift(ctx, site, u)
		if err != nil {
			unread = append(unread, site.Domain+" ("+err.Error()+")")
			continue
		}
		n += siteConfFiles(site)
		// An account's own php-fpm.conf is the same file for each of its sites.
		for _, p := range d.missing {
			if !slices.Contains(missing, p) {
				missing = append(missing, p)
			}
		}
		for _, p := range d.differ {
			if !slices.Contains(differ, p) {
				differ = append(differ, p)
			}
		}
		if d.stalePool != "" {
			stale = append(stale, site.Domain+" ("+d.stalePool+")")
		}
		if d.any() {
			fix = append(fix, site.Domain)
		}
	}
	var parts []string
	if len(missing) > 0 {
		parts = append(parts, "missing generated files: "+strings.Join(missing, ", "))
	}
	if len(differ) > 0 {
		parts = append(parts, "differ from what the panel renders now (a template changed, or the file was edited by hand): "+strings.Join(differ, ", "))
	}
	if len(stale) > 0 {
		parts = append(parts, "a pool the site no longer has (it is suspended, a proxy, or its pool moved to another php-fpm) still runs, as its account: "+strings.Join(stale, ", "))
	}
	if len(fix) > 0 {
		parts[len(parts)-1] += " (mp site apply " + strings.Join(fix, " ") + ")"
	}
	if len(unread) > 0 {
		parts = append(parts, "not compared: "+strings.Join(unread, "; "))
	}
	switch {
	case len(parts) > 0:
		c := check("drift", "warn", strings.Join(parts, "; "))
		return &c
	case n > 0:
		c := check("drift", "ok", fmt.Sprintf("%d generated files match the panel's templates", n))
		return &c
	}
	return nil
}

// siteConfFiles is how many generated files a site has that the drift
// check compares: the server block, and the pool of a live PHP site. The
// php-fpm.conf of an account's own php-fpm, compared with each of its sites'
// pools, is none of the site's and is not counted.
func siteConfFiles(site *store.Site) int {
	if site.Mode == store.ModeProxy || site.Status == store.SiteSuspended {
		return 1
	}
	return 2
}

// refreshSiteConfigs applies again, at the first start of a version, the
// sites whose server block or pool differ from what this version renders —
// a template of the update changed — or are missing, and the suspended and
// proxy sites whose pool still runs. One job, sites.refresh, applies them
// all and reloads each server once (jobSitesRefresh); a site whose apply
// failed before (status error) is left to its owner, and so is one being
// removed. A suspended or proxy site of a suspended account is not applied
// (refreshable), but the pool it left running is stopped all the same
// (poolStoppable), and the server block of any site not applied has its
// guards brought up to date (guardedBlock), as has the webmail's, at every
// start. The version is remembered once the job is queued. A site
// that could not be compared — the agent slow or restarting while the API
// starts — is compared again, alone, at the next starts, sitesCompareTries
// in all: one that never can be (the doctor's drift line names it) does not
// have every start compare all the sites again and apply over what was
// edited by hand since.
func (s *Server) refreshSiteConfigs(ctx context.Context) {
	// Blocks rendered for another IPv6 state than the host's are no change
	// of a template, and their applies, each checking nginx with the other
	// blocks as they are, would fail one after another where the kernel has
	// no IPv6: they wait until the change is followed (followIPv6).
	if !s.ipv6SitesFollowed(ctx) {
		s.log.Warn("sites against the templates: not compared while the sites' nginx files are rendered for another IPv6 state than the host has; the next start compares them")
		return
	}
	s.refreshWebmailGuards(ctx)
	version := buildinfo.Version
	var retry *uncomparedSites
	if v, _ := s.db.GetSetting(ctx, settingSitesRendered); v == version {
		if retry = s.uncomparedSites(ctx); retry == nil {
			return
		}
	}
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		s.log.Warn("sites against the templates: the sites cannot be listed", "err", err)
		return
	}
	if retry == nil {
		links, _ := s.blockedRoots(ctx)
		for _, l := range links {
			s.log.Warn("a site's root lies behind a symlink nginx does not follow: the site answers 404", "link", l)
		}
	}
	var p sitesRefreshPayload
	var names []string
	var failed []int64
	for _, site := range sites {
		// The API stops: what is left is compared at the next start.
		if ctx.Err() != nil {
			return
		}
		if retry != nil && !slices.Contains(retry.Sites, site.ID) {
			continue
		}
		u, ok := s.refreshable(ctx, site)
		if !ok {
			if _, ok = s.poolStoppable(ctx, site); ok && s.poolListens(s.sharedPoolSocket(site.Domain)) {
				p.StalePools, names = append(p.StalePools, site.ID), append(names, site.Domain+" (its pool)")
			}
			old, err := s.unguarded(ctx, site)
			switch {
			case err != nil:
				s.log.Warn("sites against the templates: the server block of a site that is not applied cannot be read; the next start reads it again", "site", site.Domain, "err", err)
				failed = append(failed, site.ID)
			case old:
				p.Guards, names = append(p.Guards, site.ID), append(names, site.Domain+" (its guards)")
			}
			continue
		}
		d, err := s.siteDrift(ctx, site, u)
		if err != nil {
			s.log.Warn("sites against the templates: not compared; the next start compares it again", "site", site.Domain, "err", err)
			failed = append(failed, site.ID)
			continue
		}
		if !d.any() {
			continue
		}
		p.SiteIDs, names = append(p.SiteIDs, site.ID), append(names, site.Domain)
	}
	if len(names) > 0 {
		job, err := s.jobs.Enqueue(ctx, "sites.refresh", p, jobs.WithLockKey("sites.refresh"), jobs.WithRequestedBy("system"))
		if err != nil {
			s.log.Warn("sites against the templates: the applies are not queued; the next start tries again", "sites", strings.Join(names, ", "), "err", err)
			return
		}
		s.log.Info("sites applied again: their configuration differs from what this version renders; each server reloads once", "version", version, "job", job.ID, "sites", strings.Join(names, ", "))
	}
	next := uncomparedSites{Tries: 1, Sites: failed}
	if retry != nil {
		next.Tries = retry.Tries + 1
	}
	if len(failed) > 0 && next.Tries >= sitesCompareTries {
		s.log.Warn("sites against the templates: not compared at "+strconv.Itoa(next.Tries)+" starts; left as they are (mp doctor names them, mp site apply puts them right)", "sites", len(failed))
		next = uncomparedSites{}
	}
	if err := s.setUncomparedSites(ctx, next); err != nil {
		s.log.Warn("sites against the templates: not remembered; the next start compares again", "err", err)
		return
	}
	if retry != nil {
		return
	}
	if err := s.db.SetSetting(ctx, settingSitesRendered, version); err != nil {
		s.log.Warn("sites against the templates: not remembered; the next start compares again", "err", err)
	}
}

// settingSitesUncompared holds the sites the start that compared them with
// this version's templates (settingSitesRendered) could not compare, and at
// how many starts that was tried (uncomparedSites, JSON).
const settingSitesUncompared = "sites.uncompared"

// sitesCompareTries is at how many starts the refresh tries to compare a
// site before it leaves it to the doctor.
const sitesCompareTries = 3

type uncomparedSites struct {
	Tries int     `json:"tries"`
	Sites []int64 `json:"sites"`
}

// uncomparedSites are the sites still to compare, nil when there are none.
func (s *Server) uncomparedSites(ctx context.Context) *uncomparedSites {
	v, _ := s.db.GetSetting(ctx, settingSitesUncompared)
	var u uncomparedSites
	if v == "" || json.Unmarshal([]byte(v), &u) != nil || len(u.Sites) == 0 {
		return nil
	}
	return &u
}

func (s *Server) setUncomparedSites(ctx context.Context, u uncomparedSites) error {
	if len(u.Sites) == 0 {
		return s.db.SetSetting(ctx, settingSitesUncompared, "")
	}
	b, err := json.Marshal(u)
	if err != nil {
		return err
	}
	return s.db.SetSetting(ctx, settingSitesUncompared, string(b))
}

// refreshable tells whether the start-up refresh may apply a site again,
// with its owner: a live or suspended site of an active account whose logs
// do not move (the move applies the site itself, moveSiteLogs).
func (s *Server) refreshable(ctx context.Context, site *store.Site) (*store.User, bool) {
	if site.Status != store.SiteActive && site.Status != store.SiteSuspended {
		return nil, false
	}
	u, err := s.db.GetUserByID(ctx, site.UserID)
	if err != nil || u.Status != store.UserActive {
		return nil, false
	}
	if s.siteLogsPending(ctx, site.ID) {
		return nil, false
	}
	return u, true
}

// poolStoppable tells whether the start-up refresh may stop the pool a
// suspended or proxy site has left running, though it does not apply the
// site (refreshable): its account is suspended — by an administrator, who
// suspended the site under 0.9.13 too, or by a removal that failed, whose
// home an apply would partly make again (siteTree). The branches that may
// hold the pool are reloaded, nothing of the site is written.
func (s *Server) poolStoppable(ctx context.Context, site *store.Site) (*store.User, bool) {
	if site.Status != store.SiteSuspended && (site.Status != store.SiteActive || site.Mode != store.ModeProxy) {
		return nil, false
	}
	u, err := s.db.GetUserByID(ctx, site.UserID)
	if err != nil || u.Status != store.UserSuspended || u.UnixUID == nil {
		return nil, false
	}
	return u, s.layoutFor(site, u).poolConf != ""
}

// sitesRefreshPayload lists the sites the start-up refresh applies again,
// those whose pool it only stops (poolStoppable), and those whose server
// block it only brings the guards of up to date (guardSiteBlock).
type sitesRefreshPayload struct {
	SiteIDs    []int64 `json:"site_ids"`
	StalePools []int64 `json:"stale_pools,omitempty"`
	Guards     []int64 `json:"guards,omitempty"`
}

// siteReloads gathers the checks and reloads of the sites a sites.refresh
// applies: each site's set is written and checked as its own apply does
// (nginx -t, php-fpm -t), and the servers reload once at the end — nginx,
// each php-fpm branch whose pools changed, and each php-fpm of an account's
// own whose pools did. A reload of php-fpm stops every worker of the branch,
// after the requests they run (the branch's process_control_timeout,
// php_pools.go): one per site would do that as many times in a row for every
// site of the branch.
type siteReloads struct {
	validate [][]string
	reload   []string
	// own are the php-fpm of accounts' own that wait for their reload
	// (reloadOwnFPMs).
	own []*ownFPMReload
	// blocks are the server blocks the applies wrote over others: what goes
	// back when nginx does not take the reload (blocksNotTaken).
	blocks []refreshedBlock
	// after is what each apply does once the servers reloaded: wait for its
	// pool's socket, and for nginx to answer the site.
	after []settleStep
}

// settleStep is a site's wait after the reload of a sites.refresh; an error
// is the site's failure (it has status error then).
type settleStep struct {
	domain string
	run    func() error
}

// add takes the checks and reloads of one site's set, each once, in the
// order they come: nginx first, then the branches.
func (r *siteReloads) add(validate [][]string, reload []string) {
	for _, v := range validate {
		if !slices.ContainsFunc(r.validate, func(w []string) bool { return slices.Equal(v, w) }) {
			r.validate = append(r.validate, v)
		}
	}
	for _, u := range reload {
		if !slices.Contains(r.reload, u) {
			r.reload = append(r.reload, u)
		}
	}
}

// ownFPMReload is a php-fpm of an account's own whose pools a sites.refresh
// wrote; err is why it did not take them.
type ownFPMReload struct {
	fpm *osprofile.PHPLayout
	err error
}

// addOwn takes the php-fpm of an account's own, once for all of its sites.
func (r *siteReloads) addOwn(fpm *osprofile.PHPLayout) {
	if r.ownOf(fpm) == nil {
		r.own = append(r.own, &ownFPMReload{fpm: fpm})
	}
}

// ownOf is the reload a php-fpm of an account's own waits for, nil for one
// that waits for none.
func (r *siteReloads) ownOf(fpm *osprofile.PHPLayout) *ownFPMReload {
	i := slices.IndexFunc(r.own, func(o *ownFPMReload) bool { return o.fpm.FPMService == fpm.FPMService })
	if i < 0 {
		return nil
	}
	return r.own[i]
}

// refreshedBlock is a site's server block as a sites.refresh wrote it, and
// the one before it ("" none), its guards brought up to date.
type refreshedBlock struct {
	siteID     int64
	domain     string
	file       string
	prev, next string
}

// jobSitesRefresh applies the sites the start-up refresh found different
// (refreshSiteConfigs), each as site.apply would, with the reloads of all
// of them at the end, once per server. Every site listed is applied, also
// one whose files match by now: a run that a restart of the API broke off
// after the files and before the reload runs again, and the servers still
// have the old configuration loaded. A site that may not be refreshed any
// more (removed, being removed, its account suspended) is left as it is; a
// site whose apply fails gets status error, as with its own apply, and the
// others go on; the server block it is left with has its guards brought up
// to date, as have those of the sites that are not applied (Guards). The job
// fails then, naming them.
func (s *Server) jobSitesRefresh(ctx context.Context, jc *jobs.Context) error {
	var p sitesRefreshPayload
	if err := jc.Unmarshal(&p); err != nil {
		return err
	}
	reloads := &siteReloads{}
	var applied, failed, stopped []string
	guards := slices.Clone(p.Guards)
	for i, id := range p.SiteIDs {
		lo := i * 90 / len(p.SiteIDs)
		step := jc.Step(lo, max((i+1)*90/len(p.SiteIDs), lo+1))
		site, err := s.db.GetSite(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			jc.Logf("site #%d: %v", id, err)
			failed = append(failed, fmt.Sprintf("#%d", id))
			continue
		}
		if _, ok := s.refreshable(ctx, site); !ok {
			continue
		}
		jc.Logf("%s: applied again", site.Domain)
		err = s.applySite(ctx, step, sitePayload{SiteID: id, reloads: reloads})
		switch {
		case errors.Is(err, errSiteGone):
		case err != nil:
			jc.Logf("%s: %v", site.Domain, err)
			failed = append(failed, site.Domain)
			guards = append(guards, id)
		default:
			applied = append(applied, site.Domain)
		}
	}
	for _, id := range guards {
		name := fmt.Sprintf("site #%d", id)
		if site, err := s.db.GetSite(ctx, id); err == nil {
			name = site.Domain
		}
		switch wrote, err := s.guardSiteBlock(ctx, id, reloads); {
		case err != nil:
			jc.Logf("%s: its server block stays as an older version wrote it: %v", name, err)
			if !slices.Contains(failed, name) {
				failed = append(failed, name)
			}
			s.sharesNotApplied(ctx, id, err)
			continue
		case wrote:
			jc.Logf("%s: not applied; the lines of its server block that guard the other accounts are this version's now (symlinks, folders without PHP, the backend)", name)
		}
		// Its shared folders that waited for the rule against PHP, once nginx
		// has it.
		reloads.after = append(reloads.after, settleStep{domain: name, run: func() error {
			s.mountSiteShares(ctx, jc.Logf, id)
			return nil
		}})
	}
	links, _ := s.blockedRoots(ctx)
	for _, l := range links {
		jc.Logf("warning: nginx answers 403: %s", l)
	}
	for _, id := range p.StalePools {
		site, err := s.db.GetSite(ctx, id)
		if err != nil {
			continue
		}
		u, ok := s.poolStoppable(ctx, site)
		if !ok {
			continue
		}
		l := s.layoutFor(site, u)
		holders := s.poolHolders(ctx, site, l, false)
		if len(holders) == 0 {
			continue
		}
		var units []string
		for _, h := range holders {
			reloads.add([][]string{h.FPMCheckArgv}, []string{h.FPMService})
			units = append(units, h.FPMService)
		}
		jc.Logf("%s: its account %s is suspended, so the site is not applied; the pool it left running stops with the reload of %s", site.Domain, u.Login, strings.Join(units, ", "))
		stopped = append(stopped, site.Domain)
		reloads.after = append(reloads.after, settleStep{domain: site.Domain, run: func() error {
			if sock := s.sharedPoolSocket(site.Domain); !s.waitPoolListens(ctx, sock, false) {
				jc.Logf("warning: pool socket %s still listens after %s", sock, s.poolSocketWait)
				return nil
			}
			jc.Logf("%s: the pool of %s is stopped", strings.Join(units, ", "), site.Domain)
			return nil
		}})
	}
	s.reloadOwnFPMs(ctx, jc.Logf, reloads)
	if len(reloads.reload) > 0 {
		jc.Progress(90, "reloading "+strings.Join(reloads.reload, ", "))
		// The first start of an upgrade: a branch whose master runs without
		// process_control_timeout yet waits for the requests (guardFPMReload).
		res, err := s.guardedApply(ctx, jc.Logf, &agent.ApplyConfigSetRequest{Validate: reloads.validate, Reload: reloads.reload, Force: true, Origin: "sites.refresh"})
		if err != nil && nginxKeptIts(err) {
			refused, rerr := s.blocksNotTaken(ctx, jc, reloads, err)
			if rerr != nil {
				return rerr
			}
			applied = slices.DeleteFunc(applied, func(d string) bool { return slices.Contains(refused, d) })
			for _, d := range refused {
				if !slices.Contains(failed, d) {
					failed = append(failed, d)
				}
			}
			// The set ended at nginx: the branches have not read the sites'
			// pools yet.
			nginx := s.profile.Web().NginxService
			rest := slices.DeleteFunc(slices.Clone(reloads.reload), func(u string) bool { return u == nginx })
			res, err = &agent.ApplyConfigSetResponse{Reloaded: []string{nginx}}, nil
			if len(rest) > 0 {
				res, err = s.guardedApply(ctx, jc.Logf, &agent.ApplyConfigSetRequest{Validate: reloads.validate, Reload: rest, Force: true, Origin: "sites.refresh"})
			}
		}
		if err != nil {
			for _, id := range slices.Concat(p.SiteIDs, p.Guards) {
				s.sharesNotApplied(ctx, id, err)
			}
			return fmt.Errorf("the sites' configuration is in place, but the reload failed: %w (mp site apply %s)", err, strings.Join(append(applied, failed...), " "))
		}
		jc.Logf("reloaded once for %d sites: %s", len(applied), strings.Join(res.Reloaded, ", "))
	}
	for _, settle := range reloads.after {
		if err := settle.run(); err != nil {
			jc.Logf("%s: %v", settle.domain, err)
			applied = slices.DeleteFunc(applied, func(d string) bool { return d == settle.domain })
			failed = append(failed, settle.domain)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("applied again: %d sites; failed: %s (status error, mp site apply <domain> after the cause is fixed)", len(applied), strings.Join(failed, ", "))
	}
	msg := fmt.Sprintf("%d sites applied again with this version's configuration", len(applied))
	if len(stopped) > 0 {
		msg += fmt.Sprintf("; the pools left running of %d sites of suspended accounts stopped", len(stopped))
	}
	jc.Progress(100, msg)
	return nil
}

// blocksNotTaken is a sites.refresh whose configuration passed nginx -t and
// was refused by the running nginx on the reload (err). While the block it
// refuses stays, it refuses every later reload, of every site: so the blocks
// before go back in one set, and where nginx takes those, the new ones
// follow one by one, each with a reload of its own — the one nginx refuses
// goes back again, its site failed, and the others are in. Where it refuses
// the blocks before as well, what it refuses is elsewhere: the new ones stay
// for the first reload it takes, and the error says so. It names the sites
// that failed.
func (s *Server) blocksNotTaken(ctx context.Context, jc *jobs.Context, r *siteReloads, err error) ([]string, error) {
	const what = "nginx did not take the sites' configuration on reload, although nginx -t passed"
	if len(r.blocks) == 0 {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	back, rerr := s.putBlocksBack(ctx, r.blocks)
	if rerr != nil {
		return nil, fmt.Errorf("%s%w; %w", what, rerr, err)
	}
	jc.Logf("warning: %s: %v", what, err)
	jc.Logf("the previous server blocks are back; the new ones follow one by one")
	var failed []string
	for _, b := range back {
		if err := s.applyRefreshedBlock(ctx, b); err != nil {
			jc.Logf("%s: %v", b.domain, err)
			failed = append(failed, b.domain)
		}
	}
	return failed, nil
}

// putBlocksBack writes the server blocks before over those a sites.refresh
// wrote, in one set with a reload, and returns those it wrote. The sites are
// locked meanwhile, each in turn, as their applies lock them: an apply or a
// removal of a site's own since then has its say, and what it left stays.
// Where nginx does not take the blocks before either, the new ones are
// written again; the error goes on after what was refused.
func (s *Server) putBlocksBack(ctx context.Context, blocks []refreshedBlock) ([]refreshedBlock, error) {
	blocks = slices.Clone(blocks)
	slices.SortFunc(blocks, func(a, b refreshedBlock) int { return cmp.Compare(a.siteID, b.siteID) })
	for _, b := range blocks {
		defer s.lockSite(b.siteID)()
	}
	// A job that is cancelled now would leave the block nginx refuses.
	ctx, cancel := nginxRequestContext(ctx)
	defer cancel()
	var ours []refreshedBlock
	for _, b := range blocks {
		cur, err := s.siteBlock(ctx, b.file)
		if err != nil {
			return nil, fmt.Errorf("; the previous server blocks could not go back: %w", err)
		}
		if cur == b.next {
			ours = append(ours, b)
		}
	}
	web := s.profile.Web()
	put := func(content func(refreshedBlock) string, reload []string) error {
		set := &agent.ApplyConfigSetRequest{Validate: [][]string{web.NginxCheckArgv}, Reload: reload, Force: true, Origin: "sites.refresh:restore"}
		var gone []string
		for _, b := range ours {
			if c := content(b); c != "" {
				set.Files = append(set.Files, agent.FileSpec{Path: b.file, Content: c, Mode: 0o644})
			} else {
				gone = append(gone, b.file)
			}
		}
		if len(gone) > 0 {
			if _, err := s.agent.RemovePaths(ctx, &agent.RemovePathsRequest{Paths: gone}); err != nil {
				return err
			}
		}
		_, err := s.agent.ApplyConfigSet(ctx, set)
		return err
	}
	if err := put(func(b refreshedBlock) string { return b.prev }, []string{web.NginxService}); err != nil {
		if perr := put(func(b refreshedBlock) string { return b.next }, nil); perr != nil {
			return nil, fmt.Errorf(", nor with the sites' previous server blocks, and the new ones could not be written again: %w; %w", err, perr)
		}
		return nil, fmt.Errorf(", nor with the sites' previous server blocks: what it refuses is elsewhere in its configuration (nginx's error log says what); the new blocks are in place for the first reload it takes: %w", err)
	}
	return ours, nil
}

// applyRefreshedBlock writes one new server block of blocksNotTaken with a
// reload of its own, and marks its site failed when nginx does not take it.
func (s *Server) applyRefreshedBlock(ctx context.Context, b refreshedBlock) error {
	defer s.lockSite(b.siteID)()
	site, err := s.db.GetSite(ctx, b.siteID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	// An apply or a removal of the site's own came in between: the block is
	// that one's.
	if cur, err := s.siteBlock(ctx, b.file); err != nil || cur != b.prev {
		return err
	}
	if _, err := s.writeNginxFile(ctx, b.file, b.next, "site:"+b.domain, false); err != nil {
		if nginxKeptIts(err) {
			err = s.siteBlockNotTaken(ctx, b.domain, b.file, b.prev, b.next, nil, err)
		}
		return s.siteFail(ctx, site, err)
	}
	return nil
}

// waitPoolsIdle waits, for at most limit, until no pool runs a request: the
// reload of units that follows is their first since the panel gave them
// process_control_timeout, and their masters, which started without it,
// would cut them (guardFPMReload). Every pool's requests are counted, the
// other branches' too: a wait for them is no longer than limit, and never
// one too short. Under a load that never lets up the reload cuts what runs
// after limit, and the log says how many. The reloads after it wait for
// the requests themselves.
func (s *Server) waitPoolsIdle(ctx context.Context, logf func(string, ...any), units []string, limit time.Duration) {
	dir := path.Join(s.cfg.RunDir, "php")
	who := strings.Join(units, ", ")
	start := time.Now()
	n := s.countPoolRequests(dir)
	if n == 0 {
		logf("php-fpm: no request runs; the first reload of %s since process_control_timeout was written cuts nothing", who)
		return
	}
	logf("php-fpm: %d requests run in the pools; the first reload of %s since process_control_timeout was written waits for them, %s at most", n, who, limit)
	for n > 0 && time.Since(start) < limit && ctx.Err() == nil {
		time.Sleep(200 * time.Millisecond)
		n = s.countPoolRequests(dir)
	}
	switch {
	case ctx.Err() != nil:
		// The call after it fails on the same context: nothing reloads.
		return
	case n > 0:
		logf("php-fpm: %d requests still run in the pools after %s; the reload of %s cuts those its own pools run", n, time.Since(start).Round(time.Second), who)
	default:
		logf("php-fpm: the requests finished after %s; %s reloads", time.Since(start).Round(time.Second), who)
	}
}

// poolRequests counts the requests the pools in dir run now: the
// connections their workers accepted, which /proc/net/unix lists with the
// listening socket's path, connected (nginx and the accounts' Apaches keep
// no connection to a pool between requests). 0 without /proc/net/unix.
func poolRequests(dir string) int {
	f, err := os.Open("/proc/net/unix")
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// Num RefCount Protocol Flags Type St Inode Path
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 || fields[5] != unixConnected || path.Dir(strings.Join(fields[7:], " ")) != dir {
			continue
		}
		n++
	}
	return n
}

// unixConnected is SS_CONNECTED, the state of a connected socket in
// /proc/net/unix.
const unixConnected = "03"

// unixListening tells whether a process listens on the unix socket at p:
// /proc/net/unix lists the bound sockets of the host's network namespace,
// with __SO_ACCEPTCON among the flags of a listening one. The file alone
// says nothing — php-fpm leaves its socket file behind when it dies —, and
// the API, which is not root, may not connect to a pool's socket to see.
// Without /proc/net/unix the file being there is all there is to go by.
func unixListening(p string) bool {
	f, err := os.Open("/proc/net/unix")
	if err != nil {
		_, err := os.Stat(p)
		return err == nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// Num RefCount Protocol Flags Type St Inode Path
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 || strings.Join(fields[7:], " ") != p {
			continue
		}
		if flags, err := strconv.ParseUint(fields[3], 16, 32); err == nil && flags&unixAcceptCon != 0 {
			return true
		}
	}
	return false
}

// unixAcceptCon is __SO_ACCEPTCON, the flag of a listening socket in
// /proc/net/unix.
const unixAcceptCon = 0x10000

// poolHolders are the PHP branches whose masters may still run the pool of
// a suspended or proxy site (one in its account's own php-fpm is
// dropAccountPools'), to be reloaded so that they stop it: the
// site's own branch when this apply removed its pool file (removed), and,
// while a master still listens on the site's socket with the file gone
// before, every installed branch that runs as well — the pool may be
// another's: a branch whose file went without a reload (a suspension under
// 0.9.13) after which the site changed its PHP version. A socket file no
// master listens on (one php-fpm left behind when it died) needs no reload,
// nor does a site whose pool is gone; a branch that does not run holds no
// pool, and reload-or-restart would start it.
func (s *Server) poolHolders(ctx context.Context, site *store.Site, l *siteLayout, removed bool) []*osprofile.PHPLayout {
	listens := s.poolListens(s.sharedPoolSocket(site.Domain))
	if !removed && !listens {
		return nil
	}
	var out []*osprofile.PHPLayout
	if pv, err := s.db.GetPHPVersion(ctx, site.PHPVersion); err == nil && pv.Status == store.PHPInstalled && l.php != nil {
		out = append(out, l.php)
	}
	if removed {
		return out
	}
	return append(out, s.runningBranches(ctx, site.PHPVersion)...)
}

// runningBranches are the installed PHP branches but except whose php-fpm
// runs: one that does not holds no pool, and reload-or-restart would start
// it.
func (s *Server) runningBranches(ctx context.Context, except string) []*osprofile.PHPLayout {
	versions, err := s.db.ListPHPVersions(ctx)
	if err != nil {
		return nil
	}
	var out []*osprofile.PHPLayout
	for _, v := range versions {
		other := phpLayout(s, v.Version)
		if v.Version == except || v.Status != store.PHPInstalled || other == nil {
			continue
		}
		if st, err := s.agent.Service(ctx, other.FPMService, "status"); err != nil || st.Status.ActiveState != "active" {
			continue
		}
		out = append(out, other)
	}
	return out
}

// poolFileState is what the pool file p of a site's branch is before its
// apply writes want there: not there (gone), or the same (same). An answer
// the agent does not give is neither: the apply reloads, as it always did.
func (s *Server) poolFileState(ctx context.Context, p, want string) (gone, same bool) {
	res, err := s.agent.ReadFile(ctx, p, driftMaxRead)
	var ae *agent.Error
	switch {
	case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
		return true, false
	case err != nil:
		return false, false
	case res.Missing:
		return true, false
	}
	return false, !res.Truncated && res.Content == want
}

// poolReleaseWaitDefault is how long an apply waits for another php-fpm
// master to let go of a site's pool socket (freePoolSocket): a reload lets
// the requests that run finish first (process_control_timeout, 30 s), and
// only then does the master drop the pools it no longer has.
const poolReleaseWaitDefault = fpmControlWait + 5*time.Second

// freePoolSocket sees that no other php-fpm master holds the socket a live
// site's branch is about to listen on. Two masters cannot listen on one
// path: one that finds it taken stops — on a reload too, which executes
// the master anew —, every site of its branch with it, and systemd gives
// up after a few tries. A master keeps listening on the socket of a pool it
// no longer has until its reload is through, and the reload lets the
// requests that run finish first (process_control_timeout, php_pools.go):
// after a switch of the site's PHP version (released, the branches this
// apply took the pool from and reloaded), and after a removal of the site
// just before it is made again. 0.9.13 also removed a suspended site's pool
// file with nginx's reload alone, so a master may hold a pool that has no
// file at all. The site's own branch holding the socket is no matter, its
// reload takes the socket over: what is waited for is a socket that listens
// while the branch has no pool file of the site yet (gone), or after a
// release — up to poolReleaseWait, and once more after the other branches
// that run are reloaded, should one of them hold it. taken tells that the
// socket listened: the caller looks at the branch after its reload.
func (s *Server) freePoolSocket(ctx context.Context, jc *jobs.Context, site *store.Site, l *siteLayout, released []string, gone bool) (taken bool, err error) {
	if !s.poolListens(l.socket) || (len(released) == 0 && !gone) {
		return false, nil
	}
	if s.waitPoolSocketFree(ctx, jc, l.socket, released) {
		return true, nil
	}
	if more := s.reloadPoolHolders(ctx, jc, site, released); len(more) > 0 && s.waitPoolSocketFree(ctx, jc, l.socket, more) {
		return true, nil
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	jc.Logf("warning: %s still listens: %s itself is taken to hold it, and its reload takes it over", l.socket, l.php.FPMService)
	return true, nil
}

// waitPoolSocketFree waits up to poolReleaseWait until no master listens on
// sock any more, the units having been reloaded (none: whichever holds it),
// and tells whether it came to that.
func (s *Server) waitPoolSocketFree(ctx context.Context, jc *jobs.Context, sock string, units []string) bool {
	who := "the php-fpm master that holds it"
	if len(units) > 0 {
		who = strings.Join(units, ", ")
	}
	jc.Logf("php-fpm: waiting for %s to let go of %s: a reload lets the requests that run finish first (%s at most)", who, sock, s.poolReleaseWait)
	start := time.Now()
	for s.poolListens(sock) {
		if time.Since(start) >= s.poolReleaseWait || ctx.Err() != nil {
			jc.Logf("php-fpm: %s still listens after %s", sock, time.Since(start).Round(time.Second))
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
	jc.Logf("%s released the pool socket after %s", who, time.Since(start).Round(time.Second))
	return true
}

// reloadPoolHolders reloads the branches that run, but the site's own and
// those reloaded already (except), as one of them may hold the site's pool
// without its file (poolHolders), and names them.
func (s *Server) reloadPoolHolders(ctx context.Context, jc *jobs.Context, site *store.Site, except []string) []string {
	var out []string
	for _, b := range s.runningBranches(ctx, site.PHPVersion) {
		if slices.Contains(except, b.FPMService) {
			continue
		}
		if _, err := s.guardedService(ctx, jc.Logf, b.FPMService, "reload-or-restart"); err != nil {
			jc.Logf("warning: %s: %v", b.FPMService, err)
			continue
		}
		out = append(out, b.FPMService)
	}
	if len(out) > 0 {
		jc.Logf("reloaded %s: a master that runs may hold the pool of %s without its file", strings.Join(out, ", "), site.Domain)
	}
	return out
}
