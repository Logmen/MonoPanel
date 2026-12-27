package api

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

// A shared folder given without PHP is one the guest may write to and the
// site's PHP must not run from, and only nginx's rule in the site's server
// block keeps it so. The guest gets the folder after nginx got the rule,
// then, not before: bindShare, which every way to a mount goes through —
// a new folder, the panel's start, mp site fix, a restore, a guest switched
// between shell and SFTP-only — looks for the rule in the block on the host
// first. Whoever applies a site mounts what waited for it, once nginx has
// the block (mountSiteShares).

// errPHPNotDenied is why a folder given without PHP is not mounted.
var errPHPNotDenied = errors.New("nginx does not keep PHP in the folder from running yet")

// siteSharedFolders are the folders of a site another account writes or
// wrote to and PHP must not run from: its shared folders given without PHP,
// and those that were the same shares' before the docroot changed — what the
// guest left there is still the guest's, and the new docroot may serve it.
func (s *Server) siteSharedFolders(ctx context.Context, l *siteLayout) ([]string, error) {
	shares, err := s.db.ListSiteShares(ctx, l.site.ID)
	if err != nil {
		return nil, fmt.Errorf("the site's shared folders: %w", err)
	}
	var out []string
	add := func(folder string) {
		if f := path.Join(l.siteRoot, folder); !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	for _, sh := range shares {
		if sh.NoPHP {
			add(path.Join(l.site.Docroot, sh.Path))
		}
	}
	for _, sh := range shares {
		if sh.NoPHP {
			for _, f := range sh.Former {
				add(f)
			}
		}
	}
	return out, nil
}

// foldersBelow are the folders that lie below the docroot, relative to it.
func foldersBelow(docroot string, folders []string) []string {
	var out []string
	for _, f := range folders {
		if rel, ok := strings.CutPrefix(f, docroot+"/"); ok {
			out = append(out, rel)
		}
	}
	return out
}

// phpDenied tells whether nginx keeps PHP from running in a share's folder
// now, by the server blocks on the host that serve it: an error says what is
// in the way. A block that is not there, or the page of a suspended site,
// serves nothing of it, and the next one the panel writes has the rule.
func (s *Server) phpDenied(ctx context.Context, sh *store.Share, pl *sharePlace) error {
	if !sh.NoPHP {
		return nil
	}
	file := pl.site.nginxConf
	block, err := s.siteBlock(ctx, file)
	if err == nil && render.PHPDenied(block, pl.target) && s.loadMailConfig(ctx).Webmail == sh.Domain {
		// The webmail's port serves the site's root as well (webmailShares).
		file = s.webmailConfPath()
		block, err = s.readNginxFile(file)
	}
	if err != nil {
		return fmt.Errorf("%w: %s cannot be read: %w", errPHPNotDenied, file, err)
	}
	if !render.PHPDenied(block, pl.target) {
		return fmt.Errorf("%w: %s has no rule for it", errPHPNotDenied, file)
	}
	return nil
}

// sharesNotApplied fails the shared folders of a site that wait for nginx's
// rule against PHP, when the job that was to bring it failed (cause): their
// status says why the guests do not have them.
func (s *Server) sharesNotApplied(ctx context.Context, siteID int64, cause error) {
	why := fmt.Sprintf("%v: the site's configuration was not applied: %v", errPHPNotDenied, cause)
	if err := s.db.FailWaitingShares(context.WithoutCancel(ctx), siteID, why); err != nil {
		s.log.Warn("the shared folders of a site that failed are not marked", "site", siteID, "err", err)
	}
}

// mountSiteShares mounts the shared folders of a site that are not mounted
// yet — those that waited for the rule nginx has now among them — and moves
// those the docroot moved away from. What is in the way of one fails the
// share, not the site, which is served as it should be.
func (s *Server) mountSiteShares(ctx context.Context, logf func(string, ...any), siteID int64) {
	shares, err := s.db.ListSiteShares(ctx, siteID)
	if err != nil {
		logf("warning: the site's shared folders: %v", err)
		return
	}
	if len(shares) == 0 {
		return
	}
	if site, err := s.db.GetSite(ctx, siteID); err != nil || site.Status == store.SiteDeleting {
		return // its removal takes the folders away
	}
	var kept map[string]string
	if recs, err := s.agent.ShareRecords(ctx); err == nil {
		kept = keptFolders(recs.Records)
	}
	for _, sh := range shares {
		pl, err := s.sharePlace(ctx, sh)
		if err != nil || pl.guest.UnixUID == nil {
			continue
		}
		_, another := keptOther(kept, s.shareBindFor(pl.guest, sh.Name, pl.guest.Shell).mount, pl.target)
		if sh.Status == store.ShareActive && !another {
			continue
		}
		st, err := s.applyShare(ctx, sh)
		if err != nil {
			logf("warning: shared folder %s for %s is not mounted: %v", sh.Path, sh.Login, err)
			continue
		}
		// Taken away while it was being mounted: nothing would unmount it.
		if _, err := s.db.GetShare(ctx, sh.UserID, sh.Name); errors.Is(err, store.ErrNotFound) {
			if err := s.dropShareMount(ctx, sh, true); err != nil {
				logf("warning: shared folder %s for %s was taken away meanwhile and is still mounted: %v", sh.Path, sh.Login, err)
			}
			continue
		}
		logf("shared folder %s for %s mounted at %s", sh.Path, sh.Login, st.MountPoint)
	}
}

// denySharedPHP has a job write the rules against PHP into the server blocks
// of the sites whose shared folders wait for them, and nothing else of the
// sites (guardSiteBlock), and mount the folders then.
func (s *Server) denySharedPHP(ctx context.Context, sites []int64) error {
	if len(sites) == 0 {
		return nil
	}
	_, err := s.jobs.Enqueue(ctx, "sites.refresh", sitesRefreshPayload{Guards: sites}, jobs.WithLockKey("sites.refresh"), jobs.WithRequestedBy("system"))
	return err
}

// rememberSharedFolders notes, before the sites are rendered at the start,
// the folders the agent has mounted for a share that is another one by now:
// the docroot changed under a version that did not remember them.
func (s *Server) rememberSharedFolders(ctx context.Context) {
	recs, err := s.agent.ShareRecords(ctx)
	if err != nil {
		return
	}
	shares, err := s.db.ListShares(ctx, 0)
	if err != nil {
		return
	}
	kept := keptFolders(recs.Records)
	for _, sh := range shares {
		if !sh.NoPHP {
			continue
		}
		pl, err := s.sharePlace(ctx, sh)
		if err != nil {
			continue
		}
		for _, shell := range []bool{false, true} {
			other, another := keptOther(kept, s.shareBindFor(pl.guest, sh.Name, shell).mount, pl.target)
			if !another {
				continue
			}
			if rel, ok := strings.CutPrefix(other, pl.site.siteRoot+"/"); ok {
				if err := s.db.AddShareFormer(ctx, sh.ID, rel); err != nil {
					s.log.Warn("a shared folder's place before a change of the docroot is not remembered", "guest", sh.Login, "name", sh.Name, "folder", other, "err", err)
				}
			}
		}
	}
}

// docrootInShare is the shared folder without PHP a docroot would lie in, ""
// for none: the guest would write the site's own scripts.
func (s *Server) docrootInShare(ctx context.Context, site *store.Site, docroot string) (string, error) {
	shares, err := s.db.ListSiteShares(ctx, site.ID)
	if err != nil {
		return "", err
	}
	docroot = path.Join("/", docroot) + "/"
	for _, sh := range shares {
		if !sh.NoPHP {
			continue
		}
		for _, f := range append([]string{path.Join(site.Docroot, sh.Path)}, sh.Former...) {
			if strings.HasPrefix(docroot, path.Join("/", f)+"/") {
				return fmt.Sprintf("%s, shared with %s as %s", f, sh.Login, sh.Name), nil
			}
		}
	}
	return "", nil
}

// shareRefused is why a new shared folder is not given: nothing of it stays.
type shareRefused struct{ err error }

func (e *shareRefused) Error() string { return e.err.Error() }
func (e *shareRefused) Unwrap() error { return e.err }

// giveShare mounts a new shared folder. One given without PHP is mounted by
// the apply of its site, once nginx has the rule, and the caller waits for
// it. A folder that cannot be mounted is refused (shareRefused); one whose
// site could not be applied stays, failed, and the next apply of the site
// that goes through mounts it, as does one whose apply is not over yet
// (Mounted is false then).
func (s *Server) giveShare(ctx context.Context, by string, sh *store.Share) (*apitypes.ShareStatus, error) {
	if !sh.NoPHP {
		st, err := s.applyShare(ctx, sh)
		if err != nil {
			return nil, &shareRefused{err}
		}
		return st, nil
	}
	job, err := s.jobs.Enqueue(ctx, "site.apply", sitePayload{SiteID: sh.SiteID}, jobs.WithLockKey("site:"+sh.Domain), jobs.WithRequestedBy(by))
	if err != nil {
		return nil, &shareRefused{err}
	}
	job, over, err := s.awaitJob(ctx, job.ID, s.shareWait)
	if err != nil {
		return nil, err
	}
	now, err := s.db.GetShare(ctx, sh.UserID, sh.Name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error409Conflict("the shared folder was taken away before it was mounted: its site, or the account it was for, is being removed")
	} else if err != nil {
		return nil, err
	}
	switch {
	case over && job.Status != store.JobDone:
		s.sharesNotApplied(ctx, sh.SiteID, errors.New(job.Error))
		return nil, huma.Error502BadGateway(fmt.Sprintf("the folder is not mounted: nginx did not get the rule that keeps PHP in it from running, as the site was not applied (job #%d: %s); the shared folder is kept, and the next apply of the site that goes through mounts it: mp site apply %s", job.ID, job.Error, sh.Domain))
	case over && now.Status != store.ShareActive:
		// The site is applied, so what is in the way is the folder's own, or
		// the guest's: the same again says it with the agent's status.
		if _, err := s.applyShare(ctx, now); err != nil {
			return nil, &shareRefused{err}
		}
	}
	st := s.shareStatus(ctx, now)
	st.JobID = job.ID
	return st, nil
}

// shareApplyWait is how long the request for a shared folder without PHP
// waits for the site's apply, which mounts it: the applies before it in the
// site's queue among them. The folder is mounted all the same when it takes
// longer, and the answer says so.
const shareApplyWait = 60 * time.Second

// awaitJob waits until a job is over, for at most limit; false when it still
// waits or runs then.
func (s *Server) awaitJob(ctx context.Context, id int64, limit time.Duration) (*store.Job, bool, error) {
	timeout := time.NewTimer(limit)
	defer timeout.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		job, err := s.db.GetJob(ctx, id)
		if err != nil {
			return nil, false, err
		}
		switch job.Status {
		case store.JobQueued, store.JobRunning:
		default:
			return job, true, nil
		}
		select {
		case <-ctx.Done():
			return job, false, ctx.Err()
		case <-timeout.C:
			return job, false, nil
		case <-tick.C:
		}
	}
}
