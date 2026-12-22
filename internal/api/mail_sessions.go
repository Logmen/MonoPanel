package api

import (
	"context"
	"fmt"
	"strings"
	"time"

	"monopanel/internal/agent"
)

// doveadmNoUser is doveadm's exit status (EX_NOUSER) for a mailbox without
// an open session: dovecot 2.3 answers it, 2.4 answers 0 either way.
const doveadmNoUser = 68

// endMailSessions ends the open IMAP, POP3 and ManageSieve sessions of the
// mailboxes whose sign-in a render has just ended (SignInsEnded): dovecot
// checks a password when a client signs in and never again, so whoever had
// the old one — or read a mailbox that is disabled or deleted, by itself or
// with its domain or its account — went on for as long as the connection
// lasted. The sessions of the other mailboxes go on.
//
// The users file is in place by now, but dovecot looks at it once a second at
// most: a client that came back within the second of its last look signed in
// with the old password again, and stayed. The sessions end once that second
// is over (signInsSettle), and with them the ones it let in.
//
// A session that does not end fails nothing: the change is made, and new
// sign-ins follow it. The log says what is left to do by hand. An SMTP
// session signed in before is postfix's, which cannot end one alone; it
// lasts until its client leaves (docs/06 §7).
func (s *Server) endMailSessions(ctx context.Context, logf func(string, ...any), boxes []string) {
	if len(boxes) == 0 {
		return
	}
	select {
	case <-time.After(s.signInsSettle(time.Now())):
	case <-ctx.Done():
	}
	for i, box := range boxes {
		res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "doveadm", Args: []string{"kick", box}, TimeoutSeconds: 15})
		switch {
		case err != nil && ctx.Err() != nil:
			// The change's time is over: none of the rest is reached.
			s.mailSessionsStay(logf, strings.Join(boxes[i:], ", "), err)
			return
		case err != nil:
			s.mailSessionsStay(logf, box, err)
		case res.ExitCode != 0 && res.ExitCode != doveadmNoUser:
			// dovecot itself does not answer: it will not for the next one
			// either. One that is stopped has no session open.
			s.mailSessionsStay(logf, strings.Join(boxes[i:], ", "), fmt.Errorf("doveadm kick: exit status %d: %s", res.ExitCode, strings.TrimSpace(res.Output)))
			return
		}
	}
}

// untilNextSecond is how long the second of now lasts, and a little more for
// dovecot's own clock tick.
func untilNextSecond(now time.Time) time.Duration {
	return time.Second - time.Duration(now.Nanosecond()) + 50*time.Millisecond
}

func (s *Server) mailSessionsStay(logf func(string, ...any), boxes string, err error) {
	// A mail change of the API itself has no job log to say it in.
	s.log.Warn("mail: the new state of the mailboxes is in place, but their open sessions were not ended; doveadm kick <address> ends them by hand", "mailboxes", boxes, "err", err)
	logf("warning: the open mail sessions of %s were not ended: %v; doveadm kick <address> ends them", boxes, err)
}
