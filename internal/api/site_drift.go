package api

import (
	"bufio"
	"context"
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
	// stalePool is the socket of a pool a suspended or proxy site has no
	// more and a php-fpm master still runs, its workers as the account: a
	// site suspended or switched to proxy under 0.9.13, which reloaded nginx
	// alone. Its stub or proxy block is no different, so without this the
	// first start of a later version would leave the pool running until
	// someone applies the site (poolHolders).
	stalePool string
}

// any tells whether the site's apply has something to put right.
func (d driftReport) any() bool { return len(d.missing)+len(d.differ) > 0 || d.stalePool != "" }

// siteDrift compares the configuration of a site on disk with what its apply
// would write now: the files that are not there and those that differ, and
// the pool a suspended or proxy site has left running. A site the panel
// cannot render (no unix account yet, no PHP layout) has none to compare.
func (s *Server) siteDrift(ctx context.Context, site *store.Site, user *store.User) (d driftReport, err error) {
	if user.UnixUID == nil {
		return d, nil
	}
	site = site.Clone()
	l := s.layoutFor(site, user)
	proxy := site.Mode == store.ModeProxy
	suspended := site.Status == store.SiteSuspended
	if !proxy && l.php == nil {
		return d, nil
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
			return d, err
		}
	}
	conf, err := s.renderSiteConfig(ctx, site, l, user, cert, apache)
	if err != nil {
		return d, err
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
			d.missing = append(d.missing, p)
		case err != nil:
			return driftReport{}, fmt.Errorf("%s: %w", p, err)
		case res.Missing:
			d.missing = append(d.missing, p)
		case res.Truncated || res.Content != want[p]:
			d.differ = append(d.differ, p)
		}
	}
	if (proxy || suspended) && l.poolConf != "" && s.poolListens(l.socket) {
		d.stalePool = l.socket
	}
	return d, nil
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
		missing, differ = append(missing, d.missing...), append(differ, d.differ...)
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
		parts = append(parts, "the pool of a suspended or proxy site still runs, as its account: "+strings.Join(stale, ", "))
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
// check compares: the server block, and the pool of a live PHP site.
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
// removed. The version is remembered once every site was compared and the
// job is queued: a site that could not be compared — the agent slow or
// restarting while the API starts — is compared again at the next start.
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
	var ids []int64
	var names []string
	compared := true
	for _, site := range sites {
		u, ok := s.refreshable(ctx, site)
		if !ok {
			continue
		}
		d, err := s.siteDrift(ctx, site, u)
		if err != nil {
			s.log.Warn("sites against the templates: not compared; the next start compares again", "site", site.Domain, "err", err)
			compared = false
			continue
		}
		if !d.any() {
			continue
		}
		ids, names = append(ids, site.ID), append(names, site.Domain)
	}
	if len(ids) > 0 {
		job, err := s.jobs.Enqueue(ctx, "sites.refresh", sitesRefreshPayload{SiteIDs: ids}, jobs.WithLockKey("sites.refresh"), jobs.WithRequestedBy("system"))
		if err != nil {
			s.log.Warn("sites against the templates: the applies are not queued; the next start tries again", "sites", strings.Join(names, ", "), "err", err)
			return
		}
		s.log.Info("sites applied again: their configuration differs from what this version renders; each server reloads once", "version", version, "job", job.ID, "sites", strings.Join(names, ", "))
	}
	if !compared {
		return
	}
	if err := s.db.SetSetting(ctx, settingSitesRendered, version); err != nil {
		s.log.Warn("sites against the templates: not remembered; the next start compares again", "err", err)
	}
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

// sitesRefreshPayload lists the sites the start-up refresh applies again.
type sitesRefreshPayload struct {
	SiteIDs []int64 `json:"site_ids"`
}

// siteReloads gathers the checks and reloads of the sites a sites.refresh
// applies: each site's set is written and checked as its own apply does
// (nginx -t, php-fpm -t), and the servers reload once at the end — nginx,
// and each php-fpm branch whose pools changed. A reload of php-fpm stops
// every worker of the branch, after the requests they run (the branch's
// process_control_timeout, php_pools.go): one per site would do that as
// many times in a row for every site of the branch.
type siteReloads struct {
	validate [][]string
	reload   []string
	// after is what each apply does once the servers reloaded: wait for its
	// pool's socket, and for nginx to answer the site.
	after []func()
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

// jobSitesRefresh applies the sites the start-up refresh found different
// (refreshSiteConfigs), each as site.apply would, with the reloads of all
// of them at the end, once per server. Every site listed is applied, also
// one whose files match by now: a run that a restart of the API broke off
// after the files and before the reload runs again, and the servers still
// have the old configuration loaded. A site that may not be refreshed any
// more (removed, being removed, its account suspended) is left as it is; a
// site whose apply fails gets status error, as with its own apply, and the
// others go on. The job fails then, naming them.
func (s *Server) jobSitesRefresh(ctx context.Context, jc *jobs.Context) error {
	var p sitesRefreshPayload
	if err := jc.Unmarshal(&p); err != nil {
		return err
	}
	reloads := &siteReloads{}
	var applied, failed []string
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
		default:
			applied = append(applied, site.Domain)
		}
	}
	if len(reloads.reload) > 0 {
		jc.Progress(90, "reloading "+strings.Join(reloads.reload, ", "))
		pending := s.fpmReloadsPending(reloads.reload)
		if len(pending) > 0 {
			s.waitPoolsIdle(ctx, jc, fpmControlWait)
		}
		res, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Validate: reloads.validate, Reload: reloads.reload, Force: true, Origin: "sites.refresh"})
		if err != nil {
			return fmt.Errorf("the sites' configuration is in place, but the reload failed: %w (mp site apply %s)", err, strings.Join(append(applied, failed...), " "))
		}
		for _, v := range pending {
			s.fpmPending.Delete(v)
		}
		jc.Logf("reloaded once for %d sites: %s", len(applied), strings.Join(res.Reloaded, ", "))
	}
	for _, settle := range reloads.after {
		settle()
	}
	if len(failed) > 0 {
		return fmt.Errorf("applied again: %d sites; failed: %s (status error, mp site apply <domain> after the cause is fixed)", len(applied), strings.Join(failed, ", "))
	}
	jc.Progress(100, fmt.Sprintf("%d sites applied again with this version's configuration", len(applied)))
	return nil
}

// fpmControlWait is how long the first reload of a branch after its
// process_control_timeout was written waits for the requests that run: as
// long as the reloads after it let them (fpmControlTimeout).
const fpmControlWait = 30 * time.Second

// fpmReloadsPending are the branches among the units to reload whose master
// still runs without the panel's process_control_timeout (fpmPending).
func (s *Server) fpmReloadsPending(units []string) []string {
	var out []string
	s.fpmPending.Range(func(k, _ any) bool {
		if l := phpLayout(s, k.(string)); l != nil && slices.Contains(units, l.FPMService) {
			out = append(out, k.(string))
		}
		return true
	})
	return out
}

// waitPoolsIdle waits, for at most limit, until no pool runs a request: the
// reload that follows is a branch's first since the panel gave it
// process_control_timeout, and its master, which started without it, would
// cut them — the first start of an upgrade, which re-applies every site.
// The reloads after it wait for the requests themselves.
func (s *Server) waitPoolsIdle(ctx context.Context, jc *jobs.Context, limit time.Duration) {
	dir := path.Join(s.cfg.RunDir, "php")
	start := time.Now()
	n := poolRequests(dir)
	if n == 0 {
		return
	}
	jc.Logf("php-fpm: %d requests run; the branches' first reload with process_control_timeout waits for them, %s at most", n, limit)
	for n > 0 && time.Since(start) < limit && ctx.Err() == nil {
		time.Sleep(200 * time.Millisecond)
		n = poolRequests(dir)
	}
	if n > 0 {
		jc.Logf("php-fpm: %d requests still run after %s; the reload cuts them", n, limit)
		return
	}
	jc.Logf("php-fpm: the requests finished after %s", time.Since(start).Round(time.Second))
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
// a suspended or proxy site, to be reloaded so that they stop it: the
// site's own branch when this apply removed its pool file (removed), and,
// while a master still listens on the site's socket with the file gone
// before, every installed branch that runs as well — the pool may be
// another's: a branch whose file went without a reload (a suspension under
// 0.9.13) after which the site changed its PHP version. A socket file no
// master listens on (one php-fpm left behind when it died) needs no reload,
// nor does a site whose pool is gone; a branch that does not run holds no
// pool, and reload-or-restart would start it.
func (s *Server) poolHolders(ctx context.Context, site *store.Site, l *siteLayout, removed bool) []*osprofile.PHPLayout {
	listens := s.poolListens(l.socket)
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
	versions, err := s.db.ListPHPVersions(ctx)
	if err != nil {
		return out
	}
	for _, v := range versions {
		other := phpLayout(s, v.Version)
		if v.Version == site.PHPVersion || v.Status != store.PHPInstalled || other == nil {
			continue
		}
		if st, err := s.agent.Service(ctx, other.FPMService, "status"); err != nil || st.Status.ActiveState != "active" {
			continue
		}
		out = append(out, other)
	}
	return out
}
