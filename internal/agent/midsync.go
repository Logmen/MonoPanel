package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"monopanel/internal/osprofile"
)

// midSyncPauses are the pauses before each run again of a change that
// failed only because a repository was caught in the middle of a sync of
// its mirror (PackageManager.IndexMidSync): a few minutes in all, about as
// long as a CDN takes to catch up with what a repository published, longer
// each time a try finds it unfinished. Tests shorten them.
var midSyncPauses = []time.Duration{20 * time.Second, time.Minute, 2 * time.Minute}

// retryMidSync runs the package manager again after a pause (again: a
// change in its same unit, unit; a read as the agent's child, unit ""),
// while it failed only because a repository's mirror was in the middle of
// a sync: apt-get update met an index file whose size
// or hashes are not what the Release file it had just fetched says ("File
// has unexpected size … Mirror sync in progress?", "Hash Sum mismatch"),
// dnf a file of repodata/ that repomd.xml names and the mirror does not
// serve yet, or serves another one of. apt's Acquire::Retries does not
// cover that, and librepo tries such a file again at once, which a mirror
// minutes from the end of its sync fails as well; a whole install failed on
// it, mp setup's stack and every PHP step after it. A failure of any other
// kind is the run's own, returned at once: a key, a repository that is
// gone, no network last. Each run again is logged; the end of the request
// stops the pauses (nobody waits for the run then), and so does the run's
// own limit (rctx). The last run's output and error are returned, the error
// a *midSyncFailure naming the repositories when they were mid-sync at
// every try. The caller of a change holds pkgMu.
func (s *Server) retryMidSync(ctx, rctx context.Context, pm osprofile.PackageManager, action, unit string, again func() (string, error), out string, err error) (string, error) {
	repos := midSyncOf(pm, out, err)
	if repos == nil {
		return out, err
	}
	var where []any
	if unit != "" {
		where = []any{"unit", unit}
	}
	start, tries := time.Now(), len(midSyncPauses)+1
	for i, pause := range midSyncPauses {
		s.log.Warn("the package manager met a repository in the middle of a sync of its mirror: it runs again after a pause",
			append([]any{"action", action, "repositories", repos, "try", i + 2, "of", tries, "pause", pause}, where...)...)
		select {
		case <-ctx.Done():
			return out, midSyncError(err, repos, i+1, time.Since(start), "the request ended before the next try")
		case <-rctx.Done():
			return out, midSyncError(err, repos, i+1, time.Since(start), "the run's time limit came before the next try")
		case <-time.After(pause):
		}
		out, err = again()
		next := midSyncOf(pm, out, err)
		if next == nil {
			if err == nil {
				s.log.Info("the package manager's run went through once the mirror had finished its sync", append([]any{"action", action, "try", i + 2}, where...)...)
			}
			return out, err
		}
		repos = next
	}
	return out, midSyncError(err, repos, tries, time.Since(start), "try again later")
}

// midSyncOf are the repositories a run's failure was in the middle of a
// sync of their mirrors, nil when it failed otherwise or did not: a run
// that did not start (*Error) printed nothing to read.
func midSyncOf(pm osprofile.PackageManager, out string, err error) []string {
	var ae *Error
	if err == nil || errors.As(err, &ae) {
		return nil
	}
	return pm.IndexMidSync(out)
}

// midSyncFailure is the error of a run that met repositories in the middle
// of a sync at every try: what `mp job show` says of it, beside the package
// manager's own words.
type midSyncFailure struct {
	err error
	msg string
}

func (e *midSyncFailure) Error() string { return e.err.Error() + "; " + e.msg }
func (e *midSyncFailure) Unwrap() error { return e.err }

// midSyncError is err of the last run, which tries runs met repos in the
// middle of a sync over took.
func midSyncError(err error, repos []string, tries int, took time.Duration, then string) error {
	runs := "1 try"
	if tries > 1 {
		runs = fmt.Sprintf("%d tries over %s", tries, took.Round(time.Second))
	}
	return &midSyncFailure{err: err, msg: fmt.Sprintf("the mirror of %s was in the middle of a sync (its index files did not match its Release file or repomd.xml) at %s: %s",
		strings.Join(repos, ", "), runs, then)}
}
