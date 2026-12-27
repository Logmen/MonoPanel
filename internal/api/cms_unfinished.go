package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

// An install of a CMS lays the CMS's files into the docroot first, and the
// CMS's own installer sets them up afterwards. In between — and for good,
// when that installer fails — the site would show it to whoever comes, and
// the first to finish it is the CMS's administrator, who runs PHP as the
// site's account. So the site is closed to visitors from before the files
// come until the installer has finished: Site.CMSInstall says so, whatever
// applies the site meanwhile (renderSiteConfig). An install that fails takes
// back what it made — the files, the database, the preset — and the site is
// as it was, with the placeholder page. What it cannot take back keeps the
// site closed: an apply that finds the files gone opens it (cmsSettle).

const (
	// cmsRetryEvery is the pause before a docroot whose files did not go is
	// emptied again (Server.cmsRetry), cmsForceTries how often an install
	// with force tries, cmsBackTries one that takes its own files back: the
	// site is closed until they go, so it has the patience of a minute.
	cmsRetryEvery = 2 * time.Second
	cmsForceTries = 3
	cmsBackTries  = 30
	// cmsBackLimit bounds the whole of that.
	cmsBackLimit = 10 * time.Minute

	// cmsDownloads is how far an install is, in percent, when the CMS's
	// files begin to come.
	cmsDownloads = 25
)

// cmsVisitors are the addresses a site with an unfinished install answers
// all the same. The installers of WordPress, Joomla and OpenCart run on the
// command line and need none; that of 1C-Bitrix is its web wizard, which the
// panel goes through over the site's own address, and a connection to an
// address of the host comes from that address.
func (s *Server) cmsVisitors(ctx context.Context, site *store.Site) []string {
	in := site.CMSInstall
	if in == nil || in.CMS != "bitrix" || !s.cmsUnderWay(ctx, in) {
		return nil
	}
	var out []string
	for _, ip := range []string{site.IP, s.siteIPv6(site)} {
		if ip != "" {
			out = append(out, ip)
		}
	}
	return out
}

// cmsUnderWay tells whether the job of an unfinished install is still to
// finish it: running, or queued again after a restart of the panel.
func (s *Server) cmsUnderWay(ctx context.Context, in *store.CMSInstall) bool {
	if in.JobID == 0 {
		return false
	}
	job, err := s.db.GetJob(ctx, in.JobID)
	return err == nil && (job.Status == store.JobQueued || job.Status == store.JobRunning)
}

// cmsJobOf is the install of a CMS into the site that is queued or running,
// 0 for none.
func (s *Server) cmsJobOf(ctx context.Context, siteID int64) (int64, error) {
	for _, status := range []string{store.JobRunning, store.JobQueued} {
		list, err := s.db.ListJobsFiltered(ctx, store.JobFilter{Type: "site.cms", Status: status, Limit: 10000})
		if err != nil {
			return 0, err
		}
		for _, job := range list {
			if p, err := cmsPayloadOf(job); err == nil && p.SiteID == siteID {
				return job.ID, nil
			}
		}
	}
	return 0, nil
}

// cmsPayloadOf is the brief of a site.cms job.
func cmsPayloadOf(job *store.Job) (p cmsPayload, err error) {
	return p, json.Unmarshal(job.Payload, &p)
}

// cmsFiles lists a directory of a site, given from its account's home; one
// that is not there holds nothing.
func (s *Server) cmsFiles(ctx context.Context, owner *store.User, rel string) ([]apitypes.FileEntry, error) {
	out, err := s.fsop(ctx, owner, nil, "list", rel)
	if err != nil {
		if strings.Contains(err.Error(), "no such file or directory") {
			return nil, nil
		}
		return nil, err
	}
	var entries []apitypes.FileEntry
	return entries, json.Unmarshal(out, &entries)
}

// cmsEmpty removes what a docroot holds, as its account. A site that still
// serves requests keeps writing cache and session files under the tree that
// is being removed, and so does an installer cut off in the middle: it tries
// again rather than fail on the race.
func (s *Server) cmsEmpty(ctx context.Context, jc *jobs.Context, owner *store.User, home, rel string, entries []apitypes.FileEntry, tries int) error {
	args := []string{"rm"}
	for _, e := range entries {
		args = append(args, path.Join(rel, e.Name))
	}
	for attempt := 1; ; attempt++ {
		_, err := s.fsop(ctx, owner, nil, args...)
		if err == nil || attempt >= tries || ctx.Err() != nil {
			return err
		}
		if attempt == 1 {
			// An unpack that broke off before 0.9.0 left root's files
			// behind, which the account cannot remove: everything in its
			// docroot is its own anyway.
			s.handOverTree(ctx, jc, path.Join(home, rel), owner.Login, owner.Login)
		}
		time.Sleep(s.cmsRetry)
	}
}

// cmsTakeBack removes what an unfinished install made: its database and the
// files in the docroot it went into. The database goes first, and so also
// where the files do not: nothing would name it later. The mark goes with the
// files; while they stay it stays too, and the site is closed. The caller
// holds the site's lock and has seen that the install is its own: nobody
// else's files go this way.
func (s *Server) cmsTakeBack(ctx context.Context, jc *jobs.Context, site *store.Site, owner *store.User, home string) error {
	in := site.CMSInstall
	if in.Database != "" {
		db, err := s.db.GetDatabaseByName(ctx, in.Database)
		if err == nil && db.UserID == owner.ID {
			err = s.dropDatabase(ctx, db, jc.Logf)
		}
		switch {
		case errors.Is(err, store.ErrNotFound):
		case err != nil:
			jc.Logf("warning: the database %s, made for the install, stays: %v (mp db rm %s)", in.Database, err, in.Database)
		default:
			jc.Logf("the database %s, made for the install, is dropped", in.Database)
		}
	}
	entries, err := s.cmsFiles(ctx, owner, in.Docroot)
	if err == nil && len(entries) > 0 {
		if err = s.cmsEmpty(ctx, jc, owner, home, in.Docroot, entries, cmsBackTries); err == nil {
			jc.Logf("the files of the unfinished install are removed from %s", path.Join(home, in.Docroot))
		}
	}
	if err != nil {
		return fmt.Errorf("empty the docroot: %w", err)
	}
	was := site.Clone()
	site.CMSInstall = nil
	if err := s.db.UpdateSiteChanges(ctx, was, site); err != nil {
		site.CMSInstall = in
		return err
	}
	return nil
}

// cmsNoteRunBefore marks a site whose install a version up to 0.9.17 began:
// it kept no mark, and its own update may have broken the job off. Once such
// a job was at the download it had emptied the docroot and made its database
// (linked with the site by then), so both are its own, and this run starts
// over like any other. A CMS recorded since the job was made is there.
func (s *Server) cmsNoteRunBefore(ctx context.Context, id int64, p cmsPayload, site *store.Site, rel string) error {
	job, err := s.db.GetJob(ctx, id)
	if err != nil || job.Progress < cmsDownloads {
		return err
	}
	was := site.Clone()
	site.CMSInstall = &store.CMSInstall{JobID: id, CMS: p.CMS, Docroot: rel, Installed: cmsRecorded(job, site)}
	if db, err := s.db.GetDatabaseByName(ctx, p.Database); err == nil && !p.ReuseDatabase && db.SiteID != nil && *db.SiteID == site.ID {
		site.CMSInstall.Database = p.Database
	}
	return s.db.UpdateSiteChanges(ctx, was, site)
}

// cmsRecorded tells whether a CMS was recorded on the site since the job was
// made.
func cmsRecorded(job *store.Job, site *store.Site) bool {
	at, err := time.Parse(time.RFC3339, site.CMSAt)
	return err == nil && !at.Before(time.Time(job.CreatedAt).Truncate(time.Second))
}

// cmsUndo ends an install that failed, whatever ended it but a shutdown of
// the panel: what it made goes (cmsTakeBack), the site gets the preset it had
// back, and a site.apply, queued behind this job under the site's key, serves
// it as before the install. A site that is gone, or goes with its account, is
// left to its removal; one that is being removed by itself may leave its
// files behind, and this install's are not to be among them.
func (s *Server) cmsUndo(ctx context.Context, jc *jobs.Context, p cmsPayload) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cmsBackLimit)
	defer cancel()
	defer s.lockSite(p.SiteID)()
	site, err := s.db.GetSite(ctx, p.SiteID)
	if siteGone(site, err, p.Domain) {
		return
	}
	var owner *store.User
	if err == nil {
		owner, err = s.db.GetUserByID(ctx, site.UserID)
	}
	if err != nil {
		jc.Logf("warning: what the install left behind is not looked at: %v", err)
		return
	}
	if owner.Status == store.UserDeleting {
		return
	}
	apply := false
	if in := site.CMSInstall; in != nil && in.JobID == jc.ID {
		apply = true
		home := s.layoutFor(site, owner).home
		if err := s.cmsTakeBack(ctx, jc, site, owner, home); err != nil && !errors.Is(err, store.ErrBeingRemoved) {
			jc.Logf("warning: files of the failed install are still in %s, so the site stays closed to visitors: %v (remove them, then mp site apply %s; or install again with force)", path.Join(home, in.Docroot), err, site.Domain)
		}
	}
	if site.Status == store.SiteDeleting {
		return
	}
	if s.cmsPresetBack(ctx, jc, p, site) {
		apply = true
		if err := s.poolPutBack(ctx, jc.RequestedBy, owner, site); err != nil {
			s.log.Warn("the preset a failed install gave back is not counted with its account's PHP changes", "site", site.Domain, "err", err)
		}
	}
	if !apply {
		return
	}
	if id, err := s.enqueueSiteApply(ctx, site, jc.RequestedBy); err != nil {
		jc.Logf("warning: the site is not applied after the failed install: %v (mp site apply %s)", err, site.Domain)
	} else {
		jc.Logf("job #%d applies the site", id)
	}
}

// cmsSettle has an apply of the site look at its unfinished install: once
// nothing of its files is served any more — its docroot is empty but for the
// placeholder page, or is no part of the site now — the mark goes, and the
// apply opens the site. So does the mark of an install that is done, whose
// job could not open the site itself. While the install's own job is still
// to run, the docroot is that job's.
func (s *Server) cmsSettle(ctx context.Context, jc *jobs.Context, site *store.Site, owner *store.User, l *siteLayout) {
	in := site.CMSInstall
	if s.cmsUnderWay(ctx, in) {
		return
	}
	serves := strings.TrimPrefix(l.docroot, l.home+"/")
	dir := cmp.Or(in.Docroot, serves)
	if in.Closed() && strings.HasPrefix(dir+"/", serves+"/") {
		look, cancel := context.WithTimeout(ctx, s.homeLook)
		defer cancel()
		entries, err := s.cmsFiles(look, owner, dir)
		if err != nil {
			jc.Logf("the site stays closed to visitors: whether the files of an install of %s that did not finish are gone from %s is not known: %v", cmsName(in.CMS), path.Join(l.home, dir), err)
			return
		}
		if len(entries) > 0 && !s.onlyPlaceholder(look, owner, dir, site.Domain, entries) {
			jc.Logf("the site stays closed to visitors: %s holds files of an install of %s that did not finish (remove them and apply the site again, or install with force)", path.Join(l.home, dir), cmsName(in.CMS))
			return
		}
	}
	was := site.Clone()
	site.CMSInstall = nil
	if err := s.db.UpdateSiteChanges(ctx, was, site); err != nil {
		site.CMSInstall = in
		jc.Logf("warning: the install of %s stays noted on the site: %v", cmsName(in.CMS), err)
		return
	}
	if in.Closed() {
		jc.Logf("nothing is left of the install of %s that did not finish: the site is open to visitors again", cmsName(in.CMS))
	}
}

// cmsName is a CMS by its name in the catalog.
func cmsName(id string) string {
	if def := cmsByID(id); def != nil {
		return def.Name
	}
	return "a CMS"
}

// cmsCheck is the doctor's "cms installs" line, nil when there is nothing to
// say: the sites closed to visitors by an install that ended without
// finishing, and the ones an install up to 0.9.17 failed in, which left its
// files there with the site open. Those are told by the failed job of the
// last month (cmsLeft) and the CMS's installer in the docroot.
func (s *Server) cmsCheck(ctx context.Context) *apitypes.Check {
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return nil
	}
	byID := map[int64]*store.Site{}
	var closed, open []string
	for _, site := range sites {
		byID[site.ID] = site
		if in := site.CMSInstall; in.Closed() && servesFiles(site) && !s.cmsUnderWay(ctx, in) {
			closed = append(closed, fmt.Sprintf("%s (%s)", site.Domain, cmsName(in.CMS)))
		}
	}
	jobs, err := s.db.ListJobsFiltered(ctx, store.JobFilter{Type: "site.cms", Limit: 1000})
	if err != nil {
		jobs = nil
	}
	seen := map[int64]bool{}
	for _, job := range jobs {
		p, err := cmsPayloadOf(job)
		if err != nil || seen[p.SiteID] {
			continue
		}
		seen[p.SiteID] = true // the newest install of the site is the one that counts
		site, def := byID[p.SiteID], cmsByID(p.CMS)
		if p.Noted || site == nil || def == nil || site.Domain != p.Domain || site.CMSInstall.Closed() || !servesFiles(site) || !cmsLeft(job, site) {
			continue
		}
		owner, err := s.db.GetUserByID(ctx, site.UserID)
		if err != nil {
			continue
		}
		l := s.layoutFor(site, owner)
		dir, file := path.Split(path.Join(strings.TrimPrefix(l.docroot, l.home+"/"), def.Installer))
		files, err := s.cmsFiles(ctx, owner, path.Clean(dir))
		if err == nil && slices.ContainsFunc(files, func(e apitypes.FileEntry) bool { return e.Name == file }) {
			open = append(open, fmt.Sprintf("%s (%s, job #%d)", site.Domain, def.Name, job.ID))
		}
	}
	var parts []string
	if len(closed) > 0 {
		parts = append(parts, "closed to visitors, as an install of a CMS did not finish and its files are still in the docroot: "+strings.Join(shortList(closed, 10), ", ")+" (mp cms install <domain> <cms> --force starts it again; or remove the files, then mp site apply <domain>)")
	}
	if len(open) > 0 {
		parts = append(parts, "an install of a CMS failed and its files are in the docroot with the installer among them: unless somebody has set the CMS up by hand since, whoever comes first may, as its administrator: "+strings.Join(shortList(open, 10), ", ")+" (mp cms install <domain> <cms> --force starts it again; or remove the files)")
	}
	if len(parts) == 0 {
		return nil
	}
	c := check("cms installs", "warn", strings.Join(parts, "; "))
	return &c
}

// servesFiles tells whether a site serves what is in its docroot: it is no
// proxy, not suspended and not being removed.
func servesFiles(site *store.Site) bool {
	return site.Mode != store.ModeProxy && site.Status != store.SiteSuspended && site.Status != store.SiteDeleting
}

// cmsLeft tells whether an install that ended may have left files of its
// own: it failed within the last month, had come as far as the download, and
// no CMS was recorded on the site since.
func cmsLeft(job *store.Job, site *store.Site) bool {
	return job.Status == store.JobFailed && job.Progress >= cmsDownloads && !cmsRecorded(job, site) &&
		job.FinishedAt != nil && time.Since(*job.FinishedAt) <= 30*24*time.Hour
}
