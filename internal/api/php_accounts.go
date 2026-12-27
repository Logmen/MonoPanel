package api

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/osprofile"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

// A php-fpm of an account's own.
//
// The pools of a PHP branch run in one php-fpm, its accounts parted by the
// users the pools run as, and by php-fpm's settings where the master's shared
// memory is concerned: the OPcache serves a script only to a site that may
// read it because the branch's ini says so (php_opcache.go). A request that
// reaches the pool's socket from elsewhere than nginx may carry ini settings
// of its own, that one included. In fpm mode the socket is nginx's and the
// account cannot open it. In Apache mode the account's Apache opens it, and
// runs as the account.
//
// So a site in Apache mode has its pool in a php-fpm of the account's own:
// monopanel-php<branch>-fpm@<login>.service, one for each branch such sites
// of the account use (osprofile.OfAccount has the files). It has an OPcache
// of its own, with nobody else's scripts in it, whatever settings a request
// brings. It costs a master process, 15 MB, and an OPcache segment that fills
// with what the account runs. ownsFPM decides which sites have one, and
// accountFPMs on which servers there are any.
//
// The unit follows the branch's: what restarts, stops, starts or reloads
// php<branch>-fpm.service does it to the accounts' too (internal/setup,
// accountFPMUnitText), so a changed php.ini, an extension switched on and an
// upgrade of the packages reach them without a word from the panel. What the
// panel does is give them their pools and take them away: applyAccountPool
// before the account's Apache is sent there, dropAccountPools once it no
// longer is, the last pool taking the php-fpm with it.
//
// The pool of such a site listens on <domain>_<branch>.sock, beside the
// <domain>.sock of a pool in the branch's php-fpm: a site that changes its
// mode or its PHP branch has both pools for the moment of the change, and
// the servers in front of it go from one that listens to another.

// ownsFPM says whether a site's pool belongs in a php-fpm of its account's
// own.
func ownsFPM(site *store.Site) bool { return site.Mode == store.ModeApache }

// sharedPoolSocket is where a site's pool listens in the branch's php-fpm.
func (s *Server) sharedPoolSocket(domain string) string {
	return path.Join(s.cfg.RunDir, "php", domain+".sock")
}

// ownPoolSocket is where a site's pool listens in the php-fpm of its
// account's own on a branch. A domain has no underscore, so no other site's
// socket has the name.
func (s *Server) ownPoolSocket(domain, version string) string {
	return path.Join(s.cfg.RunDir, "php", domain+"_"+version+".sock")
}

// maxSocketPath is how long the path of a unix socket can be: 108 bytes with
// the zero after it.
const maxSocketPath = 107

// socketFits refuses a site whose name is too long for its php-fpm socket,
// which is named after it. nginx refuses such a path, while php-fpm cuts it
// short and listens on what is left: the site is not served, and the rest can
// be the socket of another account's site, whose name the long one begins
// with.
func (s *Server) socketFits(domain, mode, version string) error {
	if mode == store.ModeProxy || version == "" {
		return nil
	}
	if mode == "" {
		mode = store.ModeFPM
	}
	p := s.sharedPoolSocket(domain)
	if mode == store.ModeApache {
		p = s.ownPoolSocket(domain, version)
	}
	if over := len(p) - maxSocketPath; over > 0 {
		return fmt.Errorf("%s is too long a name for a site with PHP in %s mode: its php-fpm socket is named after it, which leaves %d characters for the name; an alias may be longer", domain, mode, len(domain)-over)
	}
	return nil
}

// accountFPMs says whether an account may have a php-fpm of its own on this
// server: its Apache is what needs one.
func (s *Server) accountFPMs(ctx context.Context) bool {
	return s.profile.Family() == osprofile.FamilyDebian && s.apacheInstalled(ctx)
}

// lockFPM takes the account's php-fpm for one change and returns the
// release: the jobs of two sites of one account run side by side, and the
// one whose pool goes as the last must not stop the php-fpm the other is
// giving a pool to (lockApache does the same for the Apache).
func (s *Server) lockFPM(login string) func() {
	m, _ := s.fpmLocks.LoadOrStore(login, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// accountFPMConf is the php-fpm.conf of an account's own php-fpm.
func (s *Server) accountFPMConf(own *osprofile.PHPLayout) (agent.FileSpec, error) {
	main, err := s.render.Render("php-fpm/account.conf.tmpl", render.FPMAccount{Login: own.Account, Version: own.Version, PoolDir: own.PoolDir})
	return agent.FileSpec{Path: own.FPMConf, Content: main, Mode: 0o644}, err
}

// ownFPMsOf are the php-fpm the accounts have of their own on a branch, as
// they are on disk; login "" for all of them, by login.
func (s *Server) ownFPMsOf(ctx context.Context, branch *osprofile.PHPLayout, login string) ([]*osprofile.PHPLayout, error) {
	if branch == nil || branch.Source != osprofile.PHPSourceSury {
		return nil, nil
	}
	dir, err := s.agent.ListDir(ctx, branch.FPMAccountsDir())
	if err != nil {
		return nil, err
	}
	var out []*osprofile.PHPLayout
	for _, e := range dir.Entries {
		if own := branch.OfAccount(e.Name); own != nil && (login == "" || e.Name == login) {
			out = append(out, own)
		}
	}
	slices.SortFunc(out, func(a, b *osprofile.PHPLayout) int { return strings.Compare(a.Account, b.Account) })
	return out, nil
}

// ownFPMs are those of every branch the panel knows here, by branch and
// login.
func (s *Server) ownFPMs(ctx context.Context, login string) ([]*osprofile.PHPLayout, error) {
	if !s.accountFPMs(ctx) {
		return nil, nil
	}
	versions, err := s.db.ListPHPVersions(ctx)
	if err != nil {
		return nil, err
	}
	var out []*osprofile.PHPLayout
	for _, v := range versions {
		own, err := s.ownFPMsOf(ctx, phpLayout(s, v.Version), login)
		if err != nil {
			return nil, fmt.Errorf("the accounts' php-fpm of PHP %s: %w", v.Version, err)
		}
		out = append(out, own...)
	}
	return out, nil
}

// ownPoolListens is the socket of a pool a site has in a php-fpm of its
// account's own, of a branch but except, that listens; "" when none does.
func (s *Server) ownPoolListens(ctx context.Context, domain, except string) string {
	if !s.accountFPMs(ctx) {
		return ""
	}
	versions, err := s.db.ListPHPVersions(ctx)
	if err != nil {
		return ""
	}
	for _, v := range versions {
		if sock := s.ownPoolSocket(domain, v.Version); v.Version != except && s.poolListens(sock) {
			return sock
		}
	}
	return ""
}

// waitPoolListens waits up to poolSocketWait until a master listens on sock
// (listens), or no more (not listens), and tells whether it came to that. No
// wait is set in tests, which have no php-fpm.
func (s *Server) waitPoolListens(ctx context.Context, sock string, listens bool) bool {
	if s.poolSocketWait <= 0 {
		return true
	}
	deadline := time.Now().Add(s.poolSocketWait)
	for s.poolListens(sock) != listens {
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
	return true
}

// applyAccountPool gives a site its pool in the php-fpm of its account's
// own: the php-fpm's configuration and the pool, checked with php-fpm -t, the
// php-fpm reloaded or started and enabled. The account's Apache is sent there
// next, so the pool has to listen: a site whose pool does not is not moved,
// and is served where it was.
//
// Two php-fpm cannot listen on one socket: the second stops when it finds it
// taken, with every site it has. So a pool new to this php-fpm needs its
// socket free, and what a failure leaves of it goes again: a php-fpm that
// cannot start would be started over and over.
//
// In a sites.refresh (batch) a php-fpm that runs and serves the site already
// is reloaded once for all sites of its account, after them (reloadOwnFPMs):
// until then it goes on with the pools it has, on the same sockets.
func (s *Server) applyAccountPool(ctx context.Context, logf func(string, ...any), l *siteLayout, pool string, batch *siteReloads) error {
	if err := s.freeOwnSocket(ctx, logf, l); err != nil {
		return err
	}
	defer s.lockFPM(l.user.Login)()
	unit := l.fpm.FPMService
	st, err := s.agent.Service(ctx, unit, "status")
	if err != nil {
		return err
	}
	if st.Status.LoadState != "loaded" {
		return fmt.Errorf("%s is not a unit of this host (%s): the template %s comes with the panel's package (or run mp setup)", unit, st.Status.LoadState, osprofile.FPMAccountTemplate(l.fpm.Version))
	}
	main, err := s.accountFPMConf(l.fpm)
	if err != nil {
		return err
	}
	running := st.Status.ActiveState == "active" || st.Status.ActiveState == "reloading"
	isNew, _ := s.poolFileState(ctx, l.poolConf, pool)
	if isNew && !running && s.poolListens(l.socket) {
		return fmt.Errorf("another php-fpm listens on %s already, so %s would not start (ss -xlp names the process)", l.socket, unit)
	}
	fail := func(err error) error {
		if isNew {
			if derr := s.dropAccountPool(ctx, logf, l.fpm, l.site.Domain); derr != nil {
				logf("warning: what is left of the pool in %s: %v", unit, derr)
			}
		}
		return err
	}
	listens := s.poolListens(l.socket)
	later := batch != nil && running && !isNew && listens
	set := &agent.ApplyConfigSetRequest{
		Files:    []agent.FileSpec{main, {Path: l.poolConf, Content: pool, Mode: 0o640}},
		Validate: [][]string{l.fpm.FPMCheckArgv}, Reload: []string{unit}, Force: !running || !listens, Origin: "site:" + l.site.Domain,
	}
	if later {
		set.Reload, set.Force = nil, false
	}
	apply, err := s.agent.ApplyConfigSet(ctx, set)
	if err != nil {
		return fail(fmt.Errorf("the php-fpm of %s: %w", l.user.Login, err))
	}
	if st.Status.UnitFileState != "enabled" {
		if _, err := s.agent.Service(ctx, unit, "enable"); err != nil {
			return fail(err)
		}
	}
	if later {
		// Also for a pool that is unchanged: a run cut off between the files
		// and the reload left the master with the old one.
		batch.addOwn(l.fpm)
		return nil
	}
	if err := s.ownPoolServed(ctx, l); err != nil {
		return fail(err)
	}
	switch {
	case !running:
		logf("PHP %s of %s: %s started, a php-fpm of the account's own", l.fpm.Version, l.user.Login, unit)
	case len(apply.Reloaded) > 0:
		logf("PHP %s of %s: %s reloaded", l.fpm.Version, l.user.Login, unit)
	}
	return nil
}

// ownPoolServed waits until the php-fpm of the account's own listens for the
// site after a start or a reload, and says what is wrong where it does not.
func (s *Server) ownPoolServed(ctx context.Context, l *siteLayout) error {
	unit := l.fpm.FPMService
	listens := s.waitPoolListens(ctx, l.socket, true)
	state := "its state is not known"
	if st, err := s.agent.Service(ctx, unit, "status"); err == nil {
		state = "it is " + st.Status.ActiveState
		listens = listens && !fpmDown(st.Status.ActiveState)
	}
	if !listens {
		return fmt.Errorf("%s does not listen on %s, %s (journalctl -u %s)", unit, l.socket, state, unit)
	}
	return nil
}

// reloadOwnFPMs reloads the php-fpm of accounts' own whose pools a
// sites.refresh wrote, each once and by itself: where one does not take its
// pools, the sites of its account fail (ownPoolRefreshed) and nobody else's.
// One whose branch is about to reload does so with it (its unit,
// ReloadPropagatedFrom), and is not reloaded a second time.
func (s *Server) reloadOwnFPMs(ctx context.Context, logf func(string, ...any), r *siteReloads) {
	for _, own := range r.own {
		if branch := phpLayout(s, own.fpm.Version); branch != nil && slices.Contains(r.reload, branch.FPMService) {
			continue
		}
		if own.err = s.reloadOwnFPM(ctx, own.fpm); own.err == nil {
			logf("PHP %s of %s: %s reloaded once for its sites", own.fpm.Version, own.fpm.Account, own.fpm.FPMService)
		}
	}
}

func (s *Server) reloadOwnFPM(ctx context.Context, fpm *osprofile.PHPLayout) error {
	defer s.lockFPM(fpm.Account)()
	st, err := s.agent.Service(ctx, fpm.FPMService, "status")
	if err == nil && fpmDown(st.Status.ActiveState) {
		// Its last site left it meanwhile, and a reload would start it.
		return nil
	}
	if err == nil {
		_, err = s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Validate: [][]string{fpm.FPMCheckArgv}, Reload: []string{fpm.FPMService}, Force: true, Origin: "sites.refresh"})
	}
	if err != nil {
		return fmt.Errorf("the php-fpm of %s: %w", fpm.Account, err)
	}
	return nil
}

// ownPoolRefreshed tells whether the php-fpm of the account's own serves the
// site's pool a sites.refresh wrote, once it reloaded with the others'. A
// pool that is another by now, or gone, is the business of the job that
// changed it: the site was applied by itself meanwhile, or removed.
func (s *Server) ownPoolRefreshed(ctx context.Context, r *siteReloads, l *siteLayout, pool string) error {
	own := r.ownOf(l.fpm)
	if own == nil {
		return nil // its apply reloaded it, and saw it listen
	}
	err := own.err
	if err == nil {
		err = s.ownPoolServed(ctx, l)
	}
	if err != nil {
		if gone, same := s.poolFileState(ctx, l.poolConf, pool); gone || !same {
			return nil
		}
	}
	return err
}

// freeOwnSocket takes a site's pool from the php-fpm of another account that
// still has it, the domain's before: its removal failed half-way.
func (s *Server) freeOwnSocket(ctx context.Context, logf func(string, ...any), l *siteLayout) error {
	if !s.poolListens(l.socket) {
		return nil
	}
	owns, err := s.ownFPMsOf(ctx, l.php, "")
	if err != nil {
		return err
	}
	for _, own := range owns {
		if own.Account == l.user.Login {
			continue
		}
		unlock := s.lockFPM(own.Account)
		has, _, err := s.poolsOf(ctx, own, l.site.Domain)
		if err == nil && has {
			logf("%s still runs a pool of %s, which is not that account's any more", own.FPMService, l.site.Domain)
			err = s.dropAccountPool(ctx, logf, own, l.site.Domain)
		}
		unlock()
		if err != nil {
			return fmt.Errorf("the php-fpm of %s without %s: %w", own.Account, l.site.Domain, err)
		}
		if has {
			s.waitPoolListens(ctx, l.socket, false)
		}
	}
	return nil
}

// raiseSharedPool gives a site that leaves the php-fpm of its account's own
// its pool in the branch's before nginx is sent there: written with nginx's
// server block, the pool would listen only once php-fpm's reload is through,
// and nginx answer 502 until then. Without a pool that listens the site is
// not moved.
func (s *Server) raiseSharedPool(ctx context.Context, logf func(string, ...any), l *siteLayout, pool string) error {
	if _, err := s.guardedApply(ctx, logf, &agent.ApplyConfigSetRequest{
		Files:    []agent.FileSpec{{Path: l.poolConf, Content: pool, Mode: 0o640}},
		Validate: [][]string{l.php.FPMCheckArgv}, Reload: []string{l.php.FPMService}, Force: true, Origin: "site:" + l.site.Domain,
	}); err != nil {
		return err
	}
	if !s.waitPoolListens(ctx, l.socket, true) {
		return fmt.Errorf("%s does not listen on %s after %s, so the site stays in the php-fpm of %s (journalctl -u %s)", l.php.FPMService, l.socket, s.poolSocketWait, l.user.Login, l.php.FPMService)
	}
	return nil
}

// dropSharedPools takes the pools a site has in the branches' php-fpm away,
// once its account's Apache is sent to the one of the account's own: the
// branches that had one are reloaded without it, with the other sites' in a
// sites.refresh (batch). A pool whose file went before while a master still
// runs it is looked for as poolHolders does.
func (s *Server) dropSharedPools(ctx context.Context, logf func(string, ...any), site *store.Site, batch *siteReloads) error {
	byFile := map[string]*osprofile.PHPLayout{}
	var paths []string
	for _, v := range osprofileVersions() {
		if l := phpLayout(s, v); l != nil {
			p := path.Join(l.PoolDir, site.Domain+".conf")
			paths, byFile[p] = append(paths, p), l
		}
	}
	rr, err := s.agent.RemovePaths(ctx, &agent.RemovePathsRequest{Paths: paths})
	if err != nil {
		return fmt.Errorf("the pool of %s in the branch's php-fpm: %w", site.Domain, err)
	}
	var had []*osprofile.PHPLayout
	for _, p := range rr.Removed {
		l := byFile[p]
		if l == nil {
			continue
		}
		if pv, err := s.db.GetPHPVersion(ctx, l.Version); err == nil && pv.Status == store.PHPInstalled {
			had = append(had, l)
		}
	}
	sock := s.sharedPoolSocket(site.Domain)
	if len(had) == 0 && s.poolListens(sock) {
		had = s.runningBranches(ctx, "")
	}
	if len(had) == 0 {
		return nil
	}
	var units []string
	for _, l := range had {
		units = append(units, l.FPMService)
		if batch != nil {
			batch.add([][]string{l.FPMCheckArgv}, []string{l.FPMService})
		} else if _, err := s.guardedService(ctx, logf, l.FPMService, "reload-or-restart"); err != nil {
			return fmt.Errorf("%s without the pool of %s: %w", l.FPMService, site.Domain, err)
		}
	}
	if batch != nil {
		logf("%s: its pool goes from %s with the reload of the sites", site.Domain, strings.Join(units, ", "))
		return nil
	}
	if !s.waitPoolListens(ctx, sock, false) {
		logf("warning: pool socket %s still listens after %s", sock, s.poolSocketWait)
	}
	logf("%s reloaded without the pool of %s", strings.Join(units, ", "), site.Domain)
	return nil
}

// dropAccountPools takes the pools a site has in the php-fpm of its
// account's own away, on every branch but the one of keep (nil: on all),
// once nothing is sent there. A php-fpm left with other pools is reloaded;
// one left with none cannot run, and goes (retireAccountFPM). What is left of
// a change that broke off half-way goes too.
func (s *Server) dropAccountPools(ctx context.Context, logf func(string, ...any), u *store.User, domain string, keep *osprofile.PHPLayout) error {
	if !s.accountFPMs(ctx) {
		return nil
	}
	defer s.lockFPM(u.Login)()
	owns, err := s.ownFPMs(ctx, u.Login)
	if err != nil {
		return err
	}
	var errs []error
	for _, own := range owns {
		if keep != nil && own.Version == keep.Version {
			continue
		}
		if err := s.dropAccountPool(ctx, logf, own, domain); err != nil {
			errs = append(errs, fmt.Errorf("the php-fpm of %s without %s: %w", u.Login, domain, err))
		}
	}
	return errors.Join(errs...)
}

// poolsOf tells whether an account's own php-fpm has a pool of the domain,
// and how many others.
func (s *Server) poolsOf(ctx context.Context, own *osprofile.PHPLayout, domain string) (has bool, others int, err error) {
	dir, err := s.agent.ListDir(ctx, own.PoolDir)
	if err != nil {
		return false, 0, err
	}
	for _, e := range dir.Entries {
		switch {
		case e.Name == domain+".conf":
			has = true
		case strings.HasSuffix(e.Name, ".conf"):
			others++
		}
	}
	return has, others, nil
}

// dropAccountPool is dropAccountPools for one of them, under lockFPM.
func (s *Server) dropAccountPool(ctx context.Context, logf func(string, ...any), own *osprofile.PHPLayout, domain string) error {
	has, others, err := s.poolsOf(ctx, own, domain)
	if err != nil {
		return err
	}
	sock := s.ownPoolSocket(domain, own.Version)
	if others == 0 {
		s.waitSocketIdle(ctx, logf, own.FPMService, sock)
		return s.retireAccountFPM(ctx, logf, own)
	}
	if !has && !s.poolListens(sock) {
		return nil
	}
	if _, err := s.agent.RemovePaths(ctx, &agent.RemovePathsRequest{Paths: []string{path.Join(own.PoolDir, domain+".conf")}}); err != nil {
		return err
	}
	if _, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Validate: [][]string{own.FPMCheckArgv}, Reload: []string{own.FPMService}, Force: true, Origin: "site:" + domain}); err != nil {
		return err
	}
	logf("%s reloaded without the pool of %s", own.FPMService, domain)
	return nil
}

// waitSocketIdle lets the requests a pool still runs finish before its
// php-fpm stops, which would cut them: nothing new comes, and a request that
// takes longer than a reload would give it (fpmControlWait) is cut.
func (s *Server) waitSocketIdle(ctx context.Context, logf func(string, ...any), unit, sock string) {
	start := time.Now()
	for n := s.countSocketRequests(sock); n > 0; n = s.countSocketRequests(sock) {
		if ctx.Err() != nil || time.Since(start) >= s.poolReleaseWait {
			logf("%s: %d requests still run after %s; they are cut", unit, n, time.Since(start).Round(time.Second))
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// socketRequests counts the requests the pool that listens on sock runs now
// (poolRequests tells how).
func socketRequests(sock string) int {
	f, err := os.Open("/proc/net/unix")
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 8 && fields[5] == unixConnected && strings.Join(fields[7:], " ") == sock {
			n++
		}
	}
	return n
}

// retireAccountFPM disables and stops an account's own php-fpm, which has no
// pool any more, and removes its configuration, without which it cannot
// start. Disabled first: a start of the branch meanwhile would start it
// again. The caller holds lockFPM.
func (s *Server) retireAccountFPM(ctx context.Context, logf func(string, ...any), own *osprofile.PHPLayout) error {
	st, err := s.agent.Service(ctx, own.FPMService, "status")
	if err != nil {
		return err
	}
	if st.Status.LoadState == "loaded" {
		if st.Status.UnitFileState == "enabled" {
			if _, err := s.agent.Service(ctx, own.FPMService, "disable"); err != nil {
				return err
			}
		}
		if !fpmDown(st.Status.ActiveState) {
			if _, err := s.agent.Service(ctx, own.FPMService, "stop"); err != nil {
				return err
			}
		}
	}
	if _, err := s.agent.RemovePaths(ctx, &agent.RemovePathsRequest{Paths: []string{path.Dir(own.FPMConf)}, Recursive: true}); err != nil {
		return err
	}
	logf("PHP %s of %s: %s stopped and removed, no site of the account needs it any more", own.Version, own.Account, own.FPMService)
	return nil
}

// retireAccountFPMs stops every php-fpm an account has of its own: the
// account goes, and no process of its pools may stay behind under its uid.
func (s *Server) retireAccountFPMs(ctx context.Context, logf func(string, ...any), login string) error {
	defer s.lockFPM(login)()
	owns, err := s.ownFPMs(ctx, login)
	if err != nil {
		return err
	}
	for _, own := range owns {
		if err := s.retireAccountFPM(ctx, logf, own); err != nil {
			return fmt.Errorf("the php-fpm of %s: %w", login, err)
		}
	}
	return nil
}

// settleAccountFPMs brings the php-fpm the accounts have of their own on a
// branch onto an upgrade of its packages, after the branch's own was: that
// one's reload or restart went on to them, so most are there already. One
// whose master still runs the replaced binary is settled as the branch's is
// (settleFPM), and one that is down while the branch runs is started; one
// stopped with the branch starts with it.
func (s *Server) settleAccountFPMs(ctx context.Context, logf func(string, ...any), branch *osprofile.PHPLayout) error {
	if !s.accountFPMs(ctx) {
		return nil
	}
	owns, err := s.ownFPMsOf(ctx, branch, "")
	if err != nil || len(owns) == 0 {
		return err
	}
	st, err := s.agent.Service(ctx, branch.FPMService, "status")
	if err != nil {
		return err
	}
	var errs []error
	for _, own := range owns {
		if err := s.settleAccountFPM(ctx, logf, branch, own, !fpmDown(st.Status.ActiveState)); err != nil {
			errs = append(errs, fmt.Errorf("the php-fpm of %s: %w", own.Account, err))
		}
	}
	return errors.Join(errs...)
}

// settleAccountFPM is settleAccountFPMs for one of them; branchRuns tells
// whether the branch's php-fpm does.
func (s *Server) settleAccountFPM(ctx context.Context, logf func(string, ...any), branch, own *osprofile.PHPLayout, branchRuns bool) error {
	defer s.lockFPM(own.Account)()
	if still, err := s.ownFPMsOf(ctx, branch, own.Account); err != nil || len(still) == 0 {
		return err // gone with its last site meanwhile
	}
	st, err := s.agent.Service(ctx, own.FPMService, "status")
	if err != nil {
		return err
	}
	down := fpmDown(st.Status.ActiveState)
	if (down && branchRuns) || (!down && st.Status.BinaryReplaced) {
		return s.settleFPM(ctx, logf, own.Version, own, st.Status)
	}
	return nil
}
