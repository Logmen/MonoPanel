package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/store"
)

// How much each site takes: its tree, <home>/data/www/<domain>, as du -sb
// measures it, and the databases linked with it (databases.site_id), as
// MySQL counts them.
//
// A du of a big tree — a 1C-Bitrix site has hundreds of thousands of files
// — runs for minutes and reads the disk all the while, so the trees are
// measured in the background, two at a time across the panel, at the idle
// priority (agent.ToolRequest.Idle), and each one once an hour at most. A
// listing starts the measurings of the trees that are due and waits
// siteSizeWait for them; one not done by then goes on by itself and saves
// its result, and until then the site shows the size measured last, with
// its time. The site's page can ask for a measuring now (POST
// /sites/{domain}/size).
const (
	siteSizeFresh   = time.Hour
	siteSizeWait    = 2 * time.Second
	siteSizeTimeout = 30 * time.Minute
	siteSizeSlots   = 2
	// siteDBSizeFresh: the sizes of the linked databases are asked of
	// MySQL once a minute at most for the lists of sites, which every page
	// that picks a site loads (files, certificates, backups).
	siteDBSizeFresh = time.Minute
)

// siteSizes keeps track of the measurings of the sites' trees: which ones
// run now, which ones failed and when, and the slots they share.
type siteSizes struct {
	mu      sync.Mutex
	fresh   time.Duration // siteSizeFresh; tests shorten them
	wait    time.Duration // siteSizeWait
	running map[int64]bool
	// failed is when the last measuring of a site failed, and errs why: a
	// failed one is tried again after fresh as well, not at every listing
	// (a tree too big for siteSizeTimeout would be walked over and over).
	failed map[int64]time.Time
	errs   map[int64]string
	slots  chan struct{}
	// dbAt is when the lists of sites last asked MySQL for the sizes of
	// the linked databases, by the account whose sites they listed (0:
	// all): an account that lists its own sites often must not keep the
	// administrator's list on the sizes saved long ago.
	dbAt map[int64]time.Time
}

func (m *siteSizes) init() {
	if m.slots == nil {
		m.running, m.failed, m.errs, m.dbAt = map[int64]bool{}, map[int64]time.Time{}, map[int64]string{}, map[int64]time.Time{}
		m.slots = make(chan struct{}, siteSizeSlots)
	}
}

// claim reports whether the site's tree is due a measuring — not measured
// within fresh, nor failed within it, nor being measured now; with now, any
// that is not being measured — and marks it as being measured if it is.
func (m *siteSizes) claim(site *store.Site, force bool, at time.Time) (chan struct{}, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	if m.running[site.ID] {
		return nil, false
	}
	if !force {
		if site.FilesMeasuredAt != nil && at.Sub(*site.FilesMeasuredAt) < m.fresh {
			return nil, false
		}
		if f, ok := m.failed[site.ID]; ok && at.Sub(f) < m.fresh {
			return nil, false
		}
	}
	m.running[site.ID] = true
	return m.slots, true
}

// done ends a measuring: a failed one says why, a measured one clears that.
func (m *siteSizes) done(id int64, err error, at time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.running, id)
	if err != nil {
		m.failed[id], m.errs[id] = at, err.Error()
		return
	}
	delete(m.failed, id)
	delete(m.errs, id)
}

// state is whether the site is being measured now and why its last
// measuring failed.
func (m *siteSizes) state(id int64) (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	return m.running[id], m.errs[id]
}

func (m *siteSizes) waiting() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.wait <= 0 {
		return siteSizeWait
	}
	return m.wait
}

// dbDue reports whether the lists of the sites of uid (0: all) should ask
// MySQL for the sizes of the databases again, and takes the turn if so.
func (m *siteSizes) dbDue(uid int64, at time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	if last, ok := m.dbAt[uid]; ok && at.Sub(last) < siteDBSizeFresh {
		return false
	}
	m.dbAt[uid] = at
	return true
}

// measurable: a site whose tree is there to measure. A site being made has
// none yet (its first apply makes it), one being removed is losing it.
func measurable(site *store.Site) bool {
	return site.Status != store.SitePending && site.Status != store.SiteDeleting
}

// withSiteSizes fills in the sizes of the sites listed — of one account
// (uid), or of all (0): the trees as measured last, after starting the
// measurings that are due (with force, of every site listed) and waiting
// siteSizeWait for them, and the databases linked with each site, with
// their sizes.
func (s *Server) withSiteSizes(ctx context.Context, list []*store.Site, uid int64, force bool) {
	type size struct {
		i  int
		n  int64
		at time.Time
	}
	got := make(chan size, len(list))
	var wg sync.WaitGroup
	for i, site := range list {
		if !measurable(site) {
			continue
		}
		slots, due := s.siteSizes.claim(site, force, time.Now())
		if !due {
			continue
		}
		wg.Add(1)
		// The measuring outlives the request: it saves its result for the
		// next listing. It waits for its slot as long as it takes — each
		// one before it is bounded by siteSizeTimeout.
		go func(i int, site *store.Site) {
			defer wg.Done()
			bg := context.WithoutCancel(ctx)
			slots <- struct{}{}
			// The agent stops du at siteSizeTimeout; the API's own bound,
			// a minute later, frees the slot should the agent's answer
			// never come.
			mctx, cancel := context.WithTimeout(bg, siteSizeTimeout+time.Minute)
			n, err := s.siteTreeBytes(mctx, site)
			cancel()
			<-slots
			at := time.Now()
			if err == nil {
				if err = s.db.SetSiteFilesSize(bg, site.ID, n, at); err == nil {
					got <- size{i, n, at}
				}
			}
			if err != nil {
				s.log.Warn("site size: the site's directory was not measured", "site", site.Domain, "err", err)
			}
			s.siteSizes.done(site.ID, err, at)
		}(i, site)
	}
	all := make(chan struct{})
	go func() {
		wg.Wait()
		close(all)
	}()
	// The databases meanwhile: their sizes come from MySQL in one query,
	// within the same wait.
	dbs := s.siteDatabases(ctx, uid, force)
	select {
	case <-all:
	case <-time.After(s.siteSizes.waiting()):
	case <-ctx.Done():
	}
	// The states first, then the results: a measuring sends its result
	// before it ends, so one that a state shows as ended has its result
	// waiting here, and the listing never shows the old size of a site it
	// says is no longer being measured.
	for _, site := range list {
		site.FilesMeasuring, site.FilesError = s.siteSizes.state(site.ID)
	}
	for done := false; !done; {
		select {
		case r := <-got:
			at := r.at
			n := r.n
			list[r.i].FilesBytes, list[r.i].FilesMeasuredAt = &n, &at
		default:
			done = true
		}
	}
	bySite := map[int64][]*store.Database{}
	for _, db := range dbs {
		if db.SiteID != nil {
			bySite[*db.SiteID] = append(bySite[*db.SiteID], db)
		}
	}
	for _, site := range list {
		site.Databases, site.DatabasesBytes = nil, 0
		for _, db := range bySite[site.ID] {
			site.Databases = append(site.Databases, &store.SiteDatabase{Name: db.Name, SizeBytes: db.SizeBytes, Missing: db.Missing})
			site.DatabasesBytes += db.SizeBytes
		}
		site.TotalBytes = nil
		if site.FilesBytes != nil {
			total := *site.FilesBytes + site.DatabasesBytes
			site.TotalBytes = &total
		}
	}
}

// siteDatabases are the databases linked with the sites of one account (or
// of all: 0), with their sizes: asked of MySQL when the last ask is older
// than siteDBSizeFresh or a measuring is asked for now, within
// siteSizeWait; as saved otherwise.
func (s *Server) siteDatabases(ctx context.Context, uid int64, now bool) []*store.Database {
	dbs, err := s.db.ListSiteDatabases(ctx, uid)
	if err != nil || len(dbs) == 0 {
		return dbs
	}
	if due := s.siteSizes.dbDue(uid, time.Now()); due || now {
		dctx, cancel := context.WithTimeout(ctx, s.siteSizes.waiting())
		defer cancel()
		s.refreshDBSizes(dctx, dbs, false)
	}
	return dbs
}

// siteTreeBytes measures the site's tree with du -sb at the idle priority.
// Files that go away while du walks the tree (a cache, sessions) make it
// complain and exit 1, with the total still printed: that total counts.
func (s *Server) siteTreeBytes(ctx context.Context, site *store.Site) (int64, error) {
	root := s.layoutFor(site, &store.User{Login: site.Login, Home: site.Home}).siteRoot
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "du", Args: []string{"-sb", root}, TimeoutSeconds: int(siteSizeTimeout / time.Second), Idle: true})
	var ae *agent.Error
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return 0, fmt.Errorf("the site's directory %s is not there", root)
	}
	if err != nil {
		return 0, err
	}
	m := duTotalRe.FindAllStringSubmatch(res.Output, -1)
	if len(m) == 0 {
		return 0, fmt.Errorf("du of %s: %s", root, firstLine(res.Output))
	}
	return strconv.ParseInt(m[len(m)-1][1], 10, 64)
}

// siteLogSuffix names the site's log files: <domain><suffix> in the
// account's directory of the log tree.
var siteLogSuffix = map[string]string{"access": ".access.log", "error": ".error.log", "php": ".php.error.log", "slow": ".php.slow.log", "apache-access": ".apache.access.log", "apache-error": ".apache.error.log"}

// siteLogRotations is how many rotated copies of a site log logrotate keeps
// (rotate 8 in templates/logrotate/sites.tmpl): <log>.1, then <log>.2.gz on.
const siteLogRotations = 8

// siteLogsBytes is what the site's logs take in the log tree, the rotated
// ones too: a look at each file (one call of the agent), nothing read.
func (s *Server) siteLogsBytes(ctx context.Context, site *store.Site) (int64, error) {
	dir := s.siteLogDir(site.Login)
	suffixes := make([]string, 0, len(siteLogSuffix))
	for _, suffix := range siteLogSuffix {
		suffixes = append(suffixes, suffix)
	}
	sort.Strings(suffixes)
	var paths []string
	for _, suffix := range suffixes {
		base := path.Join(dir, site.Domain+suffix)
		paths = append(paths, base)
		// Both forms of each copy: compress and delaycompress may change.
		for i := 1; i <= siteLogRotations; i++ {
			paths = append(paths, fmt.Sprintf("%s.%d", base, i), fmt.Sprintf("%s.%d.gz", base, i))
		}
	}
	st, err := s.agent.Stat(ctx, paths...)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, e := range st.Entries {
		// A link counts as nothing: the tree is root's, the logs are files.
		if e.Exists && !e.IsDir && e.Link == "" {
			total += e.Size
		}
	}
	return total, nil
}

type siteSizeOutput struct {
	Body *store.Site
}

// registerSiteSizes: POST /sites/{domain}/size measures the site's tree now
// (mp site size, "measure now" on the site's page).
func (s *Server) registerSiteSizes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "sites-size", Method: http.MethodPost, Path: "/sites/{domain}/size",
		Summary: "Measure the site's directory now (in the background, at the idle priority): the answer waits 2 s at most, files_measuring says that the measuring goes on, GET /sites/{domain} shows its result",
		Tags:    []string{"sites"}, Security: secured,
	}, func(ctx context.Context, in *siteDomainInput) (*siteSizeOutput, error) {
		site, err := s.loadSiteFor(ctx, in.Domain)
		if err != nil {
			return nil, err
		}
		if !measurable(site) {
			return nil, huma.Error409Conflict("site " + site.Domain + " is " + site.Status + ": its directory is measured once it is there")
		}
		s.withSiteSizes(ctx, []*store.Site{site}, site.UserID, true)
		s.withSiteLogs(ctx, site)
		return &siteSizeOutput{Body: site}, nil
	})
}

// withSiteLogs fills in what the site's logs take, if the agent can say.
func (s *Server) withSiteLogs(ctx context.Context, site *store.Site) {
	if n, err := s.siteLogsBytes(ctx, site); err == nil {
		site.LogsBytes = &n
	}
}
