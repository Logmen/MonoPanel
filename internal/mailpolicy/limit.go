package mailpolicy

import (
	"fmt"
	"hash/maphash"
	"strings"
	"sync"
	"time"

	milter "github.com/d--j/go-milter"
)

// limitWindow is the time the recipients of an account's mail are counted
// over: from its first message, then from the first after that hour.
const limitWindow = time.Hour

// maxWaiting is how many messages of a sender past its limit wait in
// postfix's maildrop. pickup tries every one of them again each minute and
// with each new message, one after another and, once they outnumber what
// passes, a second apart (in_flow_delay): the local mail of all accounts
// waits behind them, and nothing there ever expires. The rest are returned.
const maxWaiting = 10

// maxTries is how often a waiting message may be refused in the hour before
// it is returned too: three times what a try a minute makes. Messages alike
// in all but their Message-ID, a site's loop over one mail(), cannot be told
// from one message that comes again and share its place; the tries they use
// up together are what bounds them.
const maxTries = 180

// MaxHourlyRecipients is the largest limit a policy may set.
const MaxHourlyRecipients = 1000000

// sender is whose mail is counted together: an account over all its
// mailboxes and everything its sites send, whichever way it came in.
type sender struct {
	// login is the account's; "" for the senders that could not be told,
	// all of them together: an account must not get out of its count by
	// hiding who it is.
	login string
	// sieve is the mail an account's sieve scripts send, redirects and
	// vacation replies: a count of its own, with the same limit. Outsiders
	// set it off by writing to the mailbox, and would otherwise use up the
	// account's hour for its own mail; without a count at all, whoever has
	// a mailbox's password would send through a redirect without a limit.
	sieve bool
}

// counted is whose count a message of id goes to; not ok for mail that no
// limit holds back: root's and the system users', the panel's notifications
// among them, and what dovecot's mail user sends without a script owner,
// which are refusals and notifications. (Postfix's own bounces do not come
// to a milter.)
func (id Identity) counted() (_ sender, ok bool) {
	if id.Kind == KindFree || (id.Kind == KindNobody && id.Delivery) {
		return sender{}, false
	}
	return sender{login: id.Login, sieve: id.Sieve}, true
}

// counts are the recipients of each sender's mail in its current hour. They
// live in memory: a restart of the milter starts every hour anew. There are
// no more of them than the host has accounts and logins.
type counts struct {
	mu      sync.Mutex
	now     func() time.Time
	windows map[sender]*window
}

type window struct {
	since      time.Time
	recipients int
	// said: the log has named the sender in this hour.
	said bool
	// waiting are the messages in postfix's maildrop, by their mark, and how
	// often each was refused.
	waiting map[uint64]int
}

// verdict is what counts.take says of a message.
type verdict int

const (
	passes verdict = iota
	// waits: the sender is over its limit; the message may come again.
	waits
	// returned: over the limit, and as many messages as may wait do, or this
	// one was tried too often.
	returned
)

// take counts n more recipients of who's mail while they stay within limit.
// Past it nothing is counted: left is when the hour is over, and first
// tells the first refusal of the hour. mark is the message's in postfix's
// maildrop, 0 for one that came by SMTP, whose client is the one to wait.
func (c *counts) take(who sender, n, limit int, mark uint64) (v verdict, left time.Duration, first bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	w := c.windows[who]
	if w == nil || now.Sub(w.since) >= limitWindow {
		// The hours that are over go with the start of a new one.
		for k, old := range c.windows {
			if now.Sub(old.since) >= limitWindow {
				delete(c.windows, k)
			}
		}
		if c.windows == nil {
			c.windows = map[sender]*window{}
		}
		w = &window{since: now}
		c.windows[who] = w
	}
	if n <= limit-w.recipients {
		w.recipients += n
		delete(w.waiting, mark)
		return passes, 0, false
	}
	v, left = waits, w.since.Add(limitWindow).Sub(now)
	first, w.said = !w.said, true
	switch {
	case mark == 0:
	case n > limit, w.waiting[mark] >= maxTries, w.waiting[mark] == 0 && len(w.waiting) >= maxWaiting:
		v = returned
	default:
		if w.waiting == nil {
			w.waiting = map[uint64]int{}
		}
		w.waiting[mark]++
	}
	return v, left, first
}

// markSeed makes the marks of one process comparable.
var markSeed = maphash.MakeSeed()

// markHeader adds a header of a local submission to the message's mark, by
// which it is known when pickup brings it again: under a new queue id, which
// the Message-ID that postfix gives a message without one carries. The Date
// it gives is the time of the submission.
func (s *session) markHeader(name, value string) {
	if !strings.EqualFold(name, "Message-ID") {
		s.markText(name, value)
	}
}

// markText adds text to the mark; the zero bytes keep its parts apart.
func (s *session) markText(text ...string) {
	for _, t := range text {
		s.mark.WriteString(t) //nolint:errcheck // never fails
		s.mark.WriteByte(0)   //nolint:errcheck // never fails
	}
}

// overLimit answers a message that would take its sender past the limit of
// recipients an hour: 451, so that a mail client or program tries again, and
// what sendmail took stays in postfix's maildrop and is tried again by
// itself. nil lets the message go, and counts it. Refused for good, which
// returns what sendmail took to its sender, are the messages past the first
// maxWaiting of them, one tried more than maxTries times, and one to more
// recipients than an hour allows, which would wait for ever.
func (s *session) overLimit() (*milter.Response, error) {
	if s.ix == nil || s.id == nil {
		return nil, nil
	}
	limit := s.ix.HourlyRecipients()
	who, ok := s.id.counted()
	if limit <= 0 || !ok {
		return nil, nil
	}
	var mark uint64
	if s.pickup {
		mark = s.mark.Sum64() | 1 // never 0
	}
	v, left, first := s.srv.counts.take(who, s.recipients, limit, mark)
	if v == passes {
		return nil, nil
	}
	if first {
		// Once an hour: postfix logs every message it answers so.
		s.srv.Log.Warn("mail policy: a sender is over the limit of recipients per hour; its mail waits until the hour is over", "sender", s.id.String(), "limit", limit, "minutes_left", minutes(left), "queue", s.queue)
	}
	if s.recipients > limit {
		return milter.RejectWithCodeAndReason(550, fmt.Sprintf("5.7.1 the message has %d recipients, and an account may send to %d an hour on this server: send it in parts", s.recipients, limit))
	}
	if v == returned {
		return milter.RejectWithCodeAndReason(550, fmt.Sprintf("5.7.1 the account has reached the limit of this server, %d recipients an hour, and enough of its mail waits already: send it again in %d min", limit, minutes(left)))
	}
	return milter.RejectWithCodeAndReason(451, fmt.Sprintf("4.7.1 the account has reached the limit of this server, %d recipients an hour: try again in %d min", limit, minutes(left)))
}

// minutes is d in minutes, rounded up.
func minutes(d time.Duration) int { return int((d + time.Minute - 1) / time.Minute) }
