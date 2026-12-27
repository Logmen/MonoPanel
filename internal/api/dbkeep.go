package api

import (
	"context"
	"errors"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"monopanel/internal/osprofile"
	"monopanel/internal/store"
)

// The panel looks after its own database here, beside everything else it does
// and in small portions: what has served its term goes (jobs.keep_days,
// log.audit_keep_days), and what versions before 0.9.18 left in the file is
// put in order once — the secrets of jobs that are over, secrets written in
// the clear, the free space nobody overwrote. A database of years is no
// reason for the panel to start later.

const (
	// settingJobsRedacted is the id up to which every job was over when they
	// were last looked through for secrets.
	settingJobsRedacted = "jobs.redacted_to"
	// settingDBRebuilt says what became of the free space older versions
	// left: "free" once it is overwritten, "1" once the file is written anew.
	settingDBRebuilt = "db.rebuilt"
	// settingCRBByPanel keeps whether a mail.install of panel 0.8.15 switched
	// CodeReady Builder on ("yes", "no"): the log that says so goes with its
	// job.
	settingCRBByPanel = "crb.enabled_by_panel"

	// dbPortion is how many rows a statement of the keeper takes at most,
	// dbStep how many bytes of free space it overwrites: others wait for it.
	dbPortion = 500
	dbStep    = 4 << 20
	// dbSoon is when the keeper looks again for what waits for its moment.
	dbSoon = time.Minute
)

// Everybody who writes waits while the file is written anew, and gives up
// after five seconds: a file with more than dbRebuildMax in it is not, and the
// first part of the work, the one that can be given up (store.Rebuild), gets
// dbRebuildWait. dbPause is the pause between two portions. Tests change them.
var (
	dbRebuildMax  int64 = 256 << 20
	dbRebuildWait       = time.Second
	dbPause             = 50 * time.Millisecond
)

// dbKeepLoop runs the keeper at the start and every hour.
func (s *Server) dbKeepLoop(ctx context.Context) {
	// This version is here, whatever was made ready for an older one.
	s.db.SealAgain(ctx) //nolint:errcheck // the secrets stay in the clear until the next start
	for {
		wait := time.Hour
		if !s.keepDB(ctx, time.Now()) {
			wait = dbSoon
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// keepDB does what there is to do; false means that something waits for a
// moment that comes soon. What failed is tried again at the next look.
func (s *Server) keepDB(ctx context.Context, now time.Time) bool {
	s.rememberCRB(ctx)
	s.redactOldJobs(ctx)
	// The version before this one may come back (updateUnconfirmed): until
	// it is sure that it does not, nothing that version could not read is
	// written, and nothing is removed.
	if s.updateUnconfirmed() {
		return false
	}
	s.sealSecrets(ctx)
	s.dropOld(ctx, now)
	settled := s.rebuildDB(ctx)
	// The write-ahead log keeps what was written over until it is emptied.
	if err := s.db.Checkpoint(ctx); err != nil && ctx.Err() == nil {
		s.log.Debug("panel database: the write-ahead log is not emptied; the next hour tries again", "err", err)
	}
	return settled
}

// inPortions calls f until it takes less than a portion, with a pause in
// between, and returns how much it took in all.
func inPortions(ctx context.Context, f func() (int64, error)) (total int64, err error) {
	for {
		n, err := f()
		total += n
		if err != nil || n < dbPortion {
			return total, err
		}
		select {
		case <-ctx.Done():
			return total, ctx.Err()
		case <-time.After(dbPause):
		}
	}
}

// dropOld removes the jobs and the audit entries whose terms are over, and
// the refused requests past their number.
func (s *Server) dropOld(ctx context.Context, now time.Time) {
	var jobs, entries int64
	var err error
	if days := s.cfg.Jobs.KeepDays; days > 0 {
		before := now.AddDate(0, 0, -days)
		if jobs, err = inPortions(ctx, func() (int64, error) { return s.db.PruneJobs(ctx, before, dbPortion) }); err != nil && ctx.Err() == nil {
			s.log.Warn("panel database: old jobs are not removed; the next hour tries again", "err", err)
		}
	}
	if days := s.cfg.Log.AuditKeepDays; days > 0 && s.auditSwept(ctx) {
		before := now.AddDate(0, 0, -days)
		if entries, err = inPortions(ctx, func() (int64, error) { return s.db.PruneAudit(ctx, before, dbPortion) }); err != nil && ctx.Err() == nil {
			s.log.Warn("panel database: old audit entries are not removed; the next hour tries again", "err", err)
		}
	}
	denied, err := s.dropDenied(ctx)
	if err != nil && ctx.Err() == nil {
		s.log.Warn("panel database: refused requests past their number are not removed from the audit log; the next hour tries again", "err", err)
	}
	if jobs+entries+denied > 0 {
		s.log.Info("panel database: what served its term is removed", "jobs", jobs, "audit", entries, "audit_denied", denied, "jobs.keep_days", s.cfg.Jobs.KeepDays, "log.audit_keep_days", s.cfg.Log.AuditKeepDays)
	}
}

// dropDenied removes the refused requests past their number, action by action.
func (s *Server) dropDenied(ctx context.Context) (total int64, err error) {
	actions, err := s.db.DeniedActions(ctx)
	for _, action := range actions {
		n, perr := inPortions(ctx, func() (int64, error) { return s.db.PruneDenied(ctx, action, store.AuditDeniedKept, dbPortion) })
		total += n
		err = errors.Join(err, perr)
	}
	return total, err
}

// auditSwept tells whether the audit log has given what the start of the
// panel reads out of it, once: which sites were purged before 0.9.8
// (sweepPurgedSiteLogs, which an unsupported distribution never runs).
func (s *Server) auditSwept(ctx context.Context) bool {
	if s.profile.Family() == osprofile.FamilyUnknown {
		return true
	}
	v, _ := s.db.GetSetting(ctx, settingPurgedLogsSwept)
	return v != ""
}

// rememberCRB keeps the doctor's hint about CodeReady Builder
// (crbLeftoverCheck) when the log it comes from goes.
func (s *Server) rememberCRB(ctx context.Context) {
	if s.profile.Family() == osprofile.FamilyDebian {
		return
	}
	if v, _ := s.db.GetSetting(ctx, settingCRBByPanel); v != "" {
		return
	}
	found, err := s.db.FindInJobLogs(ctx, crbEnabledMark)
	if err != nil {
		return
	}
	v := "no"
	if found {
		v = "yes"
	}
	s.db.SetSetting(ctx, settingCRBByPanel, v) //nolint:errcheck // the next look tries again
}

// redactOldJobs takes the secrets out of the jobs that ended under a version
// that kept them there. This version leaves none behind: only jobs that came
// or ended since the last look are looked at again — a job still open then may
// have ended under the version before this one, put back by the updater.
func (s *Server) redactOldJobs(ctx context.Context) {
	v, _ := s.db.GetSetting(ctx, settingJobsRedacted)
	next, _ := strconv.ParseInt(v, 10, 64)
	last, err := s.db.JobsOverTo(ctx)
	if err != nil || last <= next {
		return
	}
	if err := s.db.RedactProviderKeys(ctx, next); err != nil {
		if ctx.Err() == nil {
			s.log.Warn("panel database: the errors of old certificate orders are not looked through; the next hour tries again", "err", err)
		}
		return
	}
	for {
		if next, err = s.db.RedactEndedJobs(ctx, next, dbPortion); err != nil {
			if ctx.Err() == nil {
				s.log.Warn("panel database: the secrets of jobs that are over are not removed; the next hour goes on", "err", err)
			}
			return
		}
		if next == 0 {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(dbPause):
		}
	}
	s.db.SetSetting(ctx, settingJobsRedacted, strconv.FormatInt(last, 10)) //nolint:errcheck // the next look tries again
}

// sealSecrets encrypts what is in the clear and has everything written after
// it encrypted: the variables of apps, repositories with a password, and the
// webhooks. After that the free space is worth another look.
func (s *Server) sealSecrets(ctx context.Context) {
	if s.secrets == nil {
		return // said at the start
	}
	n, err := s.db.SealSecrets(ctx)
	if err == nil {
		var hooks int
		hooks, err = sealWebhooks(ctx, s.db)
		n += hooks
	}
	if err != nil && ctx.Err() == nil {
		s.log.Warn("panel database: not every secret is encrypted; the next hour tries again", "err", err)
	}
	if n > 0 {
		s.log.Info("panel database: secrets kept in the clear are encrypted now", "count", n)
		s.db.DeleteSetting(ctx, settingDBRebuilt) //nolint:errcheck // at worst their old places wait for the next rebuild
	}
}

// rebuildDB writes the file anew, once, in a moment when no job runs: before
// 0.9.18 what was removed or replaced stayed in its free space. A file that
// those who write cannot wait for, or a disk without the room, has the free
// pages overwritten in steps instead, and the next start of the panel looks
// again: the terms of the jobs and the audit log make a large one smaller. It
// returns false while it waits for the jobs.
func (s *Server) rebuildDB(ctx context.Context) bool {
	state, _ := s.db.GetSetting(ctx, settingDBRebuilt)
	if state == "1" || state == "free" && s.dbRebuildTried {
		return true
	}
	if pending, err := s.db.JobsPending(ctx); err != nil || pending {
		return err != nil
	}
	used, _, err := s.db.Size(ctx)
	if err != nil {
		return true
	}
	s.dbRebuildTried = true
	if used <= dbRebuildMax && s.roomFor(used) {
		started := time.Now()
		err := s.db.Rebuild(ctx, dbRebuildWait)
		if err == nil {
			s.log.Info("panel database: written anew, without the free space of older versions", "bytes", used, "took", time.Since(started).Round(time.Millisecond))
			s.db.SetSetting(ctx, settingDBRebuilt, "1") //nolint:errcheck // written anew once more at the next start
			return true
		}
		if ctx.Err() != nil {
			return true
		}
		s.log.Info("panel database: not written anew, its free space is overwritten in steps", "bytes", used, "err", err)
	}
	if state == "free" {
		return true
	}
	if err := s.db.OverwriteFree(ctx, dbStep, dbPause); err != nil {
		if ctx.Err() == nil {
			s.log.Warn("panel database: the free space older versions left is not overwritten; the next start tries again", "err", err)
		}
		return true
	}
	s.db.SetSetting(ctx, settingDBRebuilt, "free") //nolint:errcheck // overwritten once more at the next start
	return true
}

// roomFor tells whether the disk takes a database of that size written anew:
// a copy in SQLite's temporary directory and one in the write-ahead log, with
// as much again left for everybody else.
func (s *Server) roomFor(size int64) bool {
	const spare = 64 << 20
	for _, dir := range []string{s.cfg.DataDir, "/var/tmp"} {
		var st unix.Statfs_t
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		if err := unix.Statfs(dir, &st); err != nil || int64(st.Bavail)*int64(st.Bsize) < 3*size+spare { //nolint:unconvert // Bsize is int32 on some platforms
			return false
		}
	}
	return true
}
