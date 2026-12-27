package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/store"
)

// accountQueueLimit is how many jobs of one account may wait in the queue.
// Its sites' applies and fixes come one at a time and are over in seconds:
// this many wait only for a script that asks in a loop.
const accountQueueLimit = 100

// neverLimited are the operations that queue a job and are not refused for
// a full queue, though accounts may call them.
var neverLimited = map[string]bool{
	// A removal leaves less to do, and asked for again it is the same job.
	"sites-delete": true,
	// Of what this one changes only the shell queues a job, and only an
	// administrator changes that.
	"users-update": true,
}

// queueLimit is a middleware: it refuses an account's request for one more
// job while accountQueueLimit of its jobs wait in the queue. The request is
// refused before it changes anything — a site saved with a change that no job
// applies would be worse than a request to make again. The administrators'
// requests, an account's removal among them, and what the panel queues by
// itself are not counted here at all.
func (s *Server) queueLimit(ctx huma.Context, next func(huma.Context)) {
	op, p := ctx.Operation(), principalFrom(ctx.Context())
	if p == nil || p.Role == store.RoleAdmin || op.DefaultStatus != http.StatusAccepted || neverLimited[op.OperationID] {
		next(ctx)
		return
	}
	// The requests that are still at it count as well: they queue their job
	// after this look at the queue.
	s.queueMu.Lock()
	n, err := s.db.CountQueuedJobs(ctx.Context(), p.Login)
	full := n+s.queueing[p.Login] >= accountQueueLimit
	if err == nil && !full {
		s.queueing[p.Login]++
	}
	s.queueMu.Unlock()
	switch {
	case err != nil:
		huma.WriteErr(s.api, ctx, http.StatusInternalServerError, "cannot read the job queue", err) //nolint:errcheck // the error response itself is best effort
		return
	case full:
		huma.WriteErr(s.api, ctx, http.StatusTooManyRequests, fmt.Sprintf("%d jobs of the account wait in the queue, the most it may have: ask again once some of them have run, or cancel those no longer needed (mp job cancel <id>)", accountQueueLimit)) //nolint:errcheck // as above
		return
	}
	defer func() {
		s.queueMu.Lock()
		defer s.queueMu.Unlock()
		if s.queueing[p.Login]--; s.queueing[p.Login] <= 0 {
			delete(s.queueing, p.Login)
		}
	}()
	next(ctx)
}

// cancelJob takes a job out of the queue for the caller, who asked for it or
// is an administrator, and puts back what its request had saved where that
// would mislead without the job (undoCancelled).
func (s *Server) cancelJob(ctx context.Context, id int64) (*store.Job, error) {
	p := principalFrom(ctx)
	// Whoever looks whether something is being removed — an in-place
	// restore, a second removal — looks under this lock (markRemoval): the
	// mark of a cancelled removal goes under it too.
	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()
	j, err := s.db.GetJob(ctx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !s.canSeeJob(ctx, j)) {
		return nil, huma.Error404NotFound("job not found")
	}
	if err != nil {
		return nil, err
	}
	if j.Status == store.JobQueued && (j.Type == "site.delete" || j.Type == "user.delete") && removalWas(j) == "" {
		// Queued by an older panel, or after a mark nobody knows more
		// about: a guess might give back to an account what an
		// administrator had suspended.
		return nil, huma.Error409Conflict(fmt.Sprintf("job #%d cannot be cancelled: it does not say which status to give back to what it removes", id))
	}
	j, err = s.jobs.Cancel(ctx, id, "cancelled by "+p.Login)
	if errors.Is(err, store.ErrJobNotQueued) {
		if j.Status == store.JobRunning {
			return nil, huma.Error409Conflict(fmt.Sprintf("job #%d runs already: only a job that waits in the queue can be cancelled", id))
		}
		return nil, huma.Error409Conflict(fmt.Sprintf("job #%d is over already (%s)", id, j.Status))
	}
	if err != nil {
		return nil, err
	}
	// The job is cancelled whatever happens to the request from here on.
	ctx = context.WithoutCancel(ctx)
	if err := s.undoCancelled(ctx, j); err != nil {
		s.log.Error("a job was cancelled, but what its request had saved is not put back", "id", j.ID, "type", j.Type, "err", err)
	}
	s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "job.cancel", Target: strconv.FormatInt(id, 10), IP: requestInfo(ctx).IP, Details: map[string]any{"type": j.Type, "requested_by": j.RequestedBy}})
	return s.db.GetJob(ctx, id)
}

// removalWas is the status a removal's job found on the site or the account
// it removes.
func removalWas(j *store.Job) string {
	var p struct {
		Was string `json:"was"`
	}
	_ = json.Unmarshal(j.Payload, &p) // a payload that does not read says nothing
	return p.Was
}

// statusBefore is the status a removal gives back when it is cancelled: the
// one its request found, or, asked for again while an earlier one of the lock
// key waits, the one that knows. Empty when neither does.
func (s *Server) statusBefore(ctx context.Context, found, typ, lockKey string) string {
	if found != store.SiteDeleting && found != store.UserDeleting {
		return found
	}
	open, _ := s.db.OpenJobs(ctx, lockKey) // unread: not known, and not cancelled then
	for _, j := range open {
		if was := removalWas(j); j.Type == typ && was != "" {
			return was
		}
	}
	return ""
}

// undoCancelled puts back what the request of a cancelled job had saved, as
// far as leaving it would mislead: a site or an account would stay "being
// removed" for good, a certificate "pending". A setting stays as it was
// saved, and a site whose apply was cancelled says that it is not applied.
// Another job that waits for the same work does it, and nothing changes then.
func (s *Server) undoCancelled(ctx context.Context, j *store.Job) error {
	open, err := s.db.OpenJobs(ctx, j.LockKey)
	if err != nil {
		return err
	}
	// left tells whether another job of the type still comes; one that runs
	// counts where it finishes the work whatever it had read before.
	left := func(running bool, same func(o *store.Job) bool) bool {
		return slices.ContainsFunc(open, func(o *store.Job) bool {
			return o.Type == j.Type && (running || o.Status == store.JobQueued) && (same == nil || same(o))
		})
	}
	switch j.Type {
	case "site.delete":
		var p sitePayload
		if err := json.Unmarshal(j.Payload, &p); err != nil || left(true, nil) {
			return err
		}
		return s.db.UndoSiteRemoval(ctx, p.SiteID, p.Was)
	case "user.delete":
		var p userDeletePayload
		if err := json.Unmarshal(j.Payload, &p); err != nil || left(true, nil) {
			return err
		}
		return s.db.UndoUserRemoval(ctx, p.UserID, p.Was)
	case "site.apply":
		var p sitePayload
		if err := json.Unmarshal(j.Payload, &p); err != nil || left(false, nil) {
			return err
		}
		site, err := s.db.GetSite(ctx, p.SiteID)
		if err != nil || "site:"+site.Domain != j.LockKey {
			return ignoreGone(err)
		}
		// A suspended site stays so, and one being removed as well.
		if site.Status != store.SitePending && site.Status != store.SiteActive && site.Status != store.SiteError {
			return nil
		}
		return s.db.SetSiteStatusFrom(ctx, site.ID, site.Status, store.SiteError, fmt.Sprintf("its settings are saved and not applied: job #%d was %s (mp site apply %s)", j.ID, j.Error, site.Domain))
	case "site.cms":
		var p cmsPayload
		if err := json.Unmarshal(j.Payload, &p); err != nil || left(true, nil) {
			return err
		}
		site, err := s.db.GetSite(ctx, p.SiteID)
		if siteGone(site, err, p.Domain) || err != nil {
			return ignoreGone(err)
		}
		// The site is still served with the preset it had: nothing has
		// applied the one of the CMS (cmsPresetBack is for an install that
		// ran).
		def := cmsByID(p.CMS)
		if !p.ApplyPreset || def == nil || site.Preset != def.Preset {
			return nil
		}
		was := site.Clone()
		site.Preset = p.PresetWas
		return s.db.UpdateSiteChanges(ctx, was, site)
	case "cert.issue":
		var p certIssuePayload
		if err := json.Unmarshal(j.Payload, &p); err != nil || left(true, nil) {
			return err
		}
		c, err := s.db.GetCertificate(ctx, p.CertID)
		if err != nil || c.Status != store.CertPending {
			return ignoreGone(err)
		}
		_ = s.certFail(ctx, c, fmt.Errorf("job #%d was %s", j.ID, j.Error))
	case "php.install", "php.remove":
		var p phpPayload
		if err := json.Unmarshal(j.Payload, &p); err != nil {
			return err
		}
		if slices.ContainsFunc(open, func(o *store.Job) bool {
			var op phpPayload
			return json.Unmarshal(o.Payload, &op) == nil && op.Version == p.Version
		}) {
			return nil
		}
		switch {
		case p.Was != "":
			return s.db.SetPHPStatus(ctx, p.Version, p.Was, fmt.Sprintf("job #%d was %s", j.ID, j.Error))
		case j.Type == "php.install":
			return s.db.DeletePHPVersion(ctx, p.Version)
		default:
			return s.db.SetPHPStatus(ctx, p.Version, store.PHPInstalled, "")
		}
	}
	return nil
}

// ignoreGone is err unless it says that the row is gone.
func ignoreGone(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}
