package api

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/store"
)

// An account changes the pools of its sites as it likes, but not as often as
// it likes. A changed pool reloads its PHP branch, and from then until the
// longest request that runs is over — process_control_timeout at most — the
// branch takes no new one: the sites of every account on it wait
// (php_pools.go). One reload is hardly felt; one after another would keep the
// whole branch waiting, for changes of a single site.
//
// So an account has an allowance: poolChangesInRow changes in a row and one
// for each of its sites, which leaves room for a script that goes through all
// of them, and for twenty new sites at once with a CMS in each; a change it
// made comes back every poolChangeBack, however many sites it has. A change
// above it is refused before anything is stored, with the time to wait. What
// counts is a change of the pool in the php-fpm the accounts share
// (sharedPoolOf), whatever setting made it: another upload size of nginx's,
// an apply of an unchanged site and the pools of an account's own php-fpm
// (Apache mode) reload nobody else's PHP. An administrator is not held to it,
// and neither are the panel's own jobs, which change what an administrator or
// an update asked for. It is kept in memory: a restart of the panel, which no
// account can cause, starts it over.
const (
	poolChangesInRow = 40
	poolChangeBack   = 3 * time.Minute
	// poolChangesOver is how far a removal, which is never refused, goes
	// above the allowance: an account that clears out its sites makes a new
	// one minutes later, and one that makes and removes the same site over
	// and over pays for both.
	poolChangesOver = 2
)

// poolChangeLimit counts the changes by account.
type poolChangeLimit struct {
	mu   sync.Mutex
	now  func() time.Time
	used map[int64]poolChangesUsed
}

// poolChangesUsed is how much of its allowance an account had used at a time.
type poolChangesUsed struct {
	n  float64
	at time.Time
}

func newPoolChangeLimit() *poolChangeLimit {
	return &poolChangeLimit{now: time.Now, used: map[int64]poolChangesUsed{}}
}

// count adds changes to what the account used of its allowance. With refuse
// a change the allowance has no room for is not counted, and the answer is
// how long until it has; 0 otherwise.
func (l *poolChangeLimit) count(account int64, changes, allowance int, refuse bool) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, u, most := l.now(), l.used[account], float64(allowance)
	n := max(0, u.n-float64(now.Sub(u.at))/float64(poolChangeBack)) + float64(changes)
	switch {
	case !refuse:
		n = min(n, most+poolChangesOver)
	case n > most:
		return max(time.Second, time.Duration((n-most)*float64(poolChangeBack)).Round(time.Second))
	}
	l.used[account] = poolChangesUsed{n: n, at: now}
	return 0
}

// poolChange counts what a request of an account does to the php-fpm the
// accounts share by turning the site was into site (was is nil for a new
// one), and refuses it above the account's allowance (429). Called before
// anything is stored.
func (s *Server) poolChange(ctx context.Context, p *principal, owner *store.User, was, site *store.Site) error {
	if p.Role == store.RoleAdmin {
		return nil
	}
	before, after := s.sharedPoolOf(ctx, was, owner), s.sharedPoolOf(ctx, site, owner)
	if before == after {
		return nil
	}
	changes := 1
	if before == "" {
		// A site that comes to the shared php-fpm adds one to the allowance,
		// and pays for it.
		changes++
	}
	wait, err := s.countPoolChanges(ctx, owner, changes, true)
	if err != nil || wait == 0 {
		return err
	}
	return huma.ErrorWithHeaders(
		huma.Error429TooManyRequests(fmt.Sprintf("too many PHP changes of the sites of %s in a row: each reloads php-fpm, and the sites of every account on that PHP version wait for it; nothing changed, try again in %s (an administrator is not limited)", owner.Login, wait)),
		http.Header{"Retry-After": {strconv.Itoa(int(wait.Seconds()))}})
}

// poolRemoved counts the removal of an account's site, which nothing refuses.
func (s *Server) poolRemoved(ctx context.Context, p *principal, owner *store.User, site *store.Site) error {
	if p.Role == store.RoleAdmin || s.sharedPoolOf(ctx, site, owner) == "" {
		return nil
	}
	_, err := s.countPoolChanges(ctx, owner, 1, false)
	return err
}

// poolPutBack counts the change that gives a site the pool it had before a
// request of its account, by the job that the request asked for: an install
// of a CMS that failed changes the pool a second time. Nothing refuses it.
func (s *Server) poolPutBack(ctx context.Context, actor string, owner *store.User, site *store.Site) error {
	if actor != owner.Login || s.sharedPoolOf(ctx, site, owner) == "" {
		return nil
	}
	_, err := s.countPoolChanges(ctx, owner, 1, false)
	return err
}

// countPoolChanges is poolChangeLimit.count with the account's allowance.
func (s *Server) countPoolChanges(ctx context.Context, owner *store.User, changes int, refuse bool) (time.Duration, error) {
	sites, err := s.db.ListSites(ctx, owner.ID)
	if err != nil {
		return 0, err
	}
	allowance := poolChangesInRow
	for _, site := range sites {
		if site.Mode != store.ModeProxy && !ownsFPM(site) {
			allowance++
		}
	}
	return s.poolChanges.count(owner.ID, changes, allowance, refuse), nil
}

// sharedPoolOf is the pool a site has in its branch's php-fpm — the file and
// its text, as the site's apply renders them —, "" for a site without one:
// a proxy, a suspended site, one in its account's own php-fpm.
func (s *Server) sharedPoolOf(ctx context.Context, site *store.Site, owner *store.User) string {
	if site == nil || site.Mode == store.ModeProxy || site.Status == store.SiteSuspended || ownsFPM(site) {
		return ""
	}
	l, conf, ok, err := s.renderSite(ctx, site, owner)
	if err != nil || !ok {
		return ""
	}
	return l.poolConf + "\n" + conf.pool
}
