package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
)

// A file of nginx's configuration that the panel writes whole and alone —
// a site's custom directives, the webmail's server block on its port, the
// trusted proxies (real_ip), phpMyAdmin's server block on its port — goes
// in with nginx -t and a reload of nginx (writeNginxFile). nginx -t passes
// what the running master may still refuse on the reload: a listen on a
// port another program holds (nginx -t binds none), a file the master's
// SELinux domain may not read (on EL nginx -t runs in the agent's), group
// names an OpenSSL replaced under the master does not know. The agent then
// answers "files applied but reload failed" (agent.NginxKeptConfig): the
// file is in place and the master serves its previous configuration — and
// it would refuse every later reload, of every site and certificate, while
// the file stays, and nginx's next start would fail. So the previous
// version goes back, with nginx -t and a reload of its own
// (nginxNotTaken), and the answer says what came of that: never "restored"
// where it was not, never a version put back blindly where the agent gave
// no answer.

// nginxRequestTimeout bounds a change of nginx's configuration that a
// request of the API makes, the putting back of the previous version after
// it included: the reload's wait for a master that does not take it is
// 15 s and more (agent.NginxKeptConfig), and an agent that hangs must not
// hold the change's lock for ever. Atomic: a test shortens it while a
// change of an earlier request of the same test may still run to its end.
var nginxRequestTimeout = func() *atomic.Int64 {
	var d atomic.Int64
	d.Store(int64(5 * time.Minute))
	return &d
}()

// nginxRequestContext is the context a request's change of nginx's
// configuration runs on once its locks are held: its own, bounded by
// nginxRequestTimeout. A client that leaves inside the wait for the reload
// (a page reloaded, a tab closed, Ctrl-C) would cancel the agent's call;
// the previous version would not go back, and the master would refuse
// every later reload.
func nginxRequestContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), time.Duration(nginxRequestTimeout.Load()))
}

// readNginxFile is what a file of nginx's configuration holds now on the
// host, "" when it is not there: what nginxNotTaken puts back.
func (s *Server) readNginxFile(file string) (string, error) {
	b, err := os.ReadFile(s.hostPath(file))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return string(b), err
}

// writeNginxFile writes content to file ("" removes it) with nginx -t and a
// reload of nginx — force reloads it even when the file stays as it was (a
// renewed certificate under the same name). changed says whether the file
// changed.
func (s *Server) writeNginxFile(ctx context.Context, file, content, origin string, force bool) (bool, error) {
	web := s.profile.Web()
	if content == "" {
		res, err := s.agent.RemovePaths(ctx, &agent.RemovePathsRequest{Paths: []string{file}, Validate: [][]string{web.NginxCheckArgv}, Reload: []string{web.NginxService}})
		if err != nil {
			return false, err
		}
		return len(res.Removed) > 0, nil
	}
	res, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{
		Files: []agent.FileSpec{{Path: file, Content: content, Mode: 0o644}}, Validate: [][]string{web.NginxCheckArgv}, Reload: []string{web.NginxService}, Force: force, Origin: origin,
	})
	if err != nil {
		return false, err
	}
	return len(res.Written) > 0, nil
}

// nginxReread reloads nginx after a removal that found nothing to remove. An
// earlier one may have taken the files and ended there — nginx -t refused
// something else in the configuration, the reload failed —, and nginx serves
// what is no longer on the disk until it reads its configuration again. The
// removal has just passed nginx -t.
func (s *Server) nginxReread(ctx context.Context) error {
	unit := s.profile.Web().NginxService
	if _, err := s.agent.Service(ctx, unit, "reload-or-restart"); err != nil {
		return fmt.Errorf("%s: %w", unit, err)
	}
	return nil
}

// nginxChanged says whether a write of writeNginxFile that failed changed
// the file first: its reload failed after it (the master kept its previous
// configuration: a port another program holds passes nginx -t, which binds
// none), or nginx -t refused the configuration without a removed file.
// nginx -t's refusal of a written file comes before anything changed: the
// agent put the file back.
func nginxChanged(err error) bool {
	var ae *agent.Error
	return errors.As(err, &ae) && (strings.HasPrefix(ae.Message, "files applied but") || strings.HasPrefix(ae.Message, "paths removed but"))
}

// nginxKeptIts says whether err is nginx's master not taking a reload after
// the files changed: not another unit's reload of the same set, nor a call
// that ended before nginx showed what it made of it.
func nginxKeptIts(err error) bool {
	return nginxChanged(err) && !agentNoAnswer(err) && strings.Contains(err.Error(), agent.NginxKeptConfig)
}

// agentNoAnswer says whether err is the agent client's own — the call ran
// out of time or was cancelled, the agent could not be reached or went
// away in the middle — rather than an answer of the agent, or an answer
// that the call ended before nginx showed whether it took a reload
// (agent.NginxReloadUnknown): what the agent did with the call, or what
// nginx made of it, is not known then.
func agentNoAnswer(err error) bool {
	var ae *agent.Error
	if !errors.As(err, &ae) {
		return false
	}
	return ae.Status == 0 || strings.Contains(ae.Message, agent.NginxReloadUnknown) || strings.Contains(ae.Output, agent.NginxReloadUnknown)
}

// nginxWords are how the answers of nginxNotTaken name a file's change.
type nginxWords struct {
	// write is what the agent gave no answer to ("the write of the
	// directives"), where where shows what the file holds now ("the site's
	// nginx settings show"; "" says nothing of it).
	write, where string
	// rejected starts the answer to nginx -t's refusal of a write, which the
	// agent put back ("nginx rejected the configuration (previous version
	// restored)").
	rejected string
	// written and removed are what nginx did not take on the reload after a
	// write and after a removal ("nginx did not take the configuration on
	// reload, although nginx -t passed").
	written, removed string
	// stays and gone say what the file holds when the previous version
	// could not go back, after a write and after a removal ("the new
	// directives are still in place").
	stays, gone string
}

// nginxHolds is what the file holds after nginxNotTaken.
type nginxHolds int

const (
	// nginxUnknown: the agent gave no answer to the write or to the putting
	// back; which version the file holds is not known.
	nginxUnknown nginxHolds = iota
	// nginxPrevious: the previous version — nothing changed (nginx -t
	// refused, the agent refused), or it went back, whether nginx took
	// that reload or not.
	nginxPrevious
	// nginxAsked: the version asked for — it could not go back.
	nginxAsked
)

// nginxNotTaken is the answer to a write of writeNginxFile — asked, ""
// for a removal — that failed with err; prev is what the file held before
// ("" none). One that changed the file has the previous version put back
// with nginx -t and a reload, so that what the file holds is what nginx
// serves; the answer says what came of that, and holds what the file holds
// then. The master that refuses the previous version as well refuses
// something else in its configuration: a restart would read the same, and
// fail. A write the agent gave no answer to may have changed the file or
// not: the answer (502) says that, and nothing is put back blindly.
func (s *Server) nginxNotTaken(ctx context.Context, file, prev, asked, origin string, err error, w nginxWords) (holds nginxHolds, answer error) {
	if agentNoAnswer(err) {
		msg := "the agent gave no answer to " + w.write + " (" + err.Error() + "): whether the file changed and nginx took it is not known"
		if w.where != "" {
			msg += "; " + w.where + " what the file holds now"
		}
		return nginxUnknown, huma.Error502BadGateway(msg)
	}
	if !nginxChanged(err) {
		var ae *agent.Error
		switch {
		case errors.As(err, &ae) && ae.Status == http.StatusForbidden:
			return nginxPrevious, huma.Error422UnprocessableEntity("the agent refused the change (nothing was changed): " + err.Error())
		case asked == "":
			return nginxPrevious, huma.Error422UnprocessableEntity(err.Error()) // nothing was removed
		}
		return nginxPrevious, huma.Error422UnprocessableEntity(w.rejected + ": " + err.Error())
	}
	what, stays := w.written, w.stays
	if asked == "" {
		what, stays = w.removed, w.gone
	}
	if asked == prev {
		// A forced reload of a file that did not change: there is nothing
		// to put back, what the master refuses is elsewhere.
		return nginxPrevious, huma.Error422UnprocessableEntity(what + "; the file did not change, so what the master refuses is elsewhere in its configuration (nginx's error log says what; do not restart nginx before that is fixed: a restart reads the same configuration): " + err.Error())
	}
	_, rerr := s.writeNginxFile(ctx, file, prev, origin+":restore", false)
	switch {
	case rerr == nil:
		return nginxPrevious, huma.Error422UnprocessableEntity(what + " (previous version restored; nginx's error log says why): " + err.Error())
	case nginxChanged(rerr) && !agentNoAnswer(rerr):
		return nginxPrevious, huma.Error422UnprocessableEntity(what + "; the previous version is back in place, but nginx did not take that reload either: what the master refuses is elsewhere in its configuration (nginx's error log says what; do not restart nginx before that is fixed: a restart reads the same configuration): " + err.Error() + "; " + rerr.Error())
	case agentNoAnswer(rerr):
		msg := what + ", and the agent gave no answer to putting the previous version back: which version the file holds now is not known"
		if w.where != "" {
			msg += " (" + w.where + " it)"
		}
		return nginxUnknown, huma.Error422UnprocessableEntity(msg + ": " + err.Error() + "; " + rerr.Error())
	}
	return nginxAsked, huma.Error422UnprocessableEntity(what + ", and putting the previous version back failed: " + stays + ": " + err.Error() + "; " + rerr.Error())
}
