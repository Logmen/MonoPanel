package mailpolicy

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// clock is a time the tests move.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// limited is a milter whose policy lets an account write to limit
// recipients an hour, with a clock of its own and its log.
func limited(t *testing.T, limit int) (*testServer, *clock, *lockedBuffer) {
	t.Helper()
	c, log := &clock{t: time.Unix(1800000000, 0)}, &lockedBuffer{}
	ts := startServer(t, false, func(s *Server) {
		s.counts.now = c.now
		s.Log = slog.New(slog.NewTextHandler(log, nil))
	})
	ts.setLimit(t, limit)
	return ts, c, log
}

func (ts *testServer) setLimit(t *testing.T, limit int) {
	t.Helper()
	p := testPolicy()
	p.HourlyRecipients = limit
	writeFile(t, ts.policy, policyJSON(t, p))
}

func by(uid, rcpts int, sender string) message {
	return message{from: sender, headers: [][2]string{received(uid), from(sender)}, rcpts: rcpts}
}

const (
	held = "eom 451 4.7.1 the account has reached the limit of this server, "
	sent = "eom Accept"
)

// An account's recipients are counted over its mailboxes, its sites'
// sendmail and their SMTP to the host together; past the limit its mail
// held, another account's goes on, and an hour after the first message it
// may send again.
func TestLimitCountsAnAccountsRecipients(t *testing.T) {
	ts, c, log := limited(t, 5)
	box := func(rcpts int) message {
		return message{auth: "info@a-corp.test", from: "info@a-corp.test", headers: [][2]string{from("info@a-corp.test")}, rcpts: rcpts}
	}
	wantOutcomes(t, "a mailbox", ts.session(t, submission, box(2)), sent)
	wantOutcomes(t, "sendmail", ts.session(t, pickup, by(1000, 1, "noreply@site-a.test")), sent)
	wantOutcomes(t, "SMTP to the host", ts.session(t, loopback, message{from: "info@a-corp.test", headers: [][2]string{from("info@a-corp.test")}}), sent)
	c.add(10*time.Minute + time.Second)
	// Four so far: two more are one too many, one still fits, and what was
	// refused is not counted.
	wantOutcomes(t, "past the limit", ts.session(t, submission, box(2), box(1), box(1)),
		held+"5 recipients an hour: try again in 50 min", sent, held)
	wantOutcomes(t, "sendmail past the limit", ts.session(t, pickup, by(1000, 1, "noreply@site-a.test")), held)
	wantOutcomes(t, "SMTP past the limit", ts.session(t, loopback, message{from: "info@a-corp.test", headers: [][2]string{from("info@a-corp.test")}}), held)
	wantOutcomes(t, "another account", ts.session(t, pickup, by(1001, 5, "ceo@b-corp.test")), sent)
	if n := strings.Count(log.String(), "over the limit of recipients"); n != 1 || !strings.Contains(log.String(), "account tenanta") {
		t.Errorf("the log names the account %d times in its hour, want once:\n%s", n, log.String())
	}

	c.add(50 * time.Minute)
	wantOutcomes(t, "the next hour", ts.session(t, submission, box(5), box(1)), sent, held)
	if n := strings.Count(log.String(), "over the limit of recipients"); n != 2 {
		t.Errorf("the log names the account %d times in two hours, want twice:\n%s", n, log.String())
	}
}

// A message to more recipients than an hour allows can never go: it is
// refused for good instead of waiting for ever.
func TestLimitRefusesAMessageLargerThanAnHour(t *testing.T) {
	ts, _, _ := limited(t, 5)
	wantOutcomes(t, "six recipients", ts.session(t, pickup, by(1000, 6, "noreply@site-a.test"), by(1000, 5, "noreply@site-a.test")),
		"eom 550 5.7.1 the message has 6 recipients, and an account may send to 5 an hour", sent)
}

// Of what sendmail took past the limit, ten messages wait in postfix's
// maildrop: pickup brings them again and again, each under a new queue id,
// and they keep their places. The next are returned, or the mail of every
// account would wait behind them; a mail client is told to wait as before.
func TestLimitLetsFewMessagesWait(t *testing.T) {
	ts, c, _ := limited(t, 1)
	mail := func(id string, n int) message {
		return message{from: "noreply@site-a.test", headers: [][2]string{
			received(1000), from("noreply@site-a.test"), {"Subject", "an order"},
			{"Message-Id", "<20261222112700." + id + "@mail.host.test>"},
			{"Date", fmt.Sprintf("Tue, 22 Dec 2026 11:27:%02d +0000 (UTC)", n)},
		}}
	}
	batch := func(id string, from, to int) (out []message) {
		for n := from; n < to; n++ {
			out = append(out, mail(fmt.Sprintf("%s%02d", id, n), n))
		}
		return out
	}
	want := func(n int, what string) (out []string) {
		for range n {
			out = append(out, what)
		}
		return out
	}
	const returned = "eom 550 5.7.1 the account has reached the limit of this server, 1 recipients an hour, and enough of its mail waits already"
	wantOutcomes(t, "the first", ts.session(t, pickup, mail("A00", 0)), sent)
	wantOutcomes(t, "ten more", ts.session(t, pickup, batch("B", 1, 11)...), want(10, held)...)
	wantOutcomes(t, "the next", ts.session(t, pickup, batch("C", 11, 14)...), want(3, returned)...)
	for _, id := range []string{"D", "E", "F"} {
		c.add(time.Minute)
		wantOutcomes(t, "tried again", ts.session(t, pickup, batch(id, 1, 11)...), want(10, held)...)
	}
	wantOutcomes(t, "a mail client", ts.session(t, submission, message{auth: "info@a-corp.test", from: "info@a-corp.test", headers: [][2]string{from("info@a-corp.test")}}), held)
	wantOutcomes(t, "another account", ts.session(t, pickup, by(1001, 1, "ceo@b-corp.test"), by(1001, 1, "ceo@b-corp.test")), sent, held)

	// With the limit raised they go, and leave their places.
	ts.setLimit(t, 11)
	wantOutcomes(t, "the limit raised", ts.session(t, pickup, batch("G", 1, 11)...), want(10, sent)...)
	wantOutcomes(t, "past the new limit", ts.session(t, pickup, batch("H", 20, 31)...), append(want(10, held), "eom 550 5.7.1 the account has reached")...)
}

// Messages alike in all but their Message-ID share one place of the ten, and
// the tries of it: a site's loop over one mail() does not fill the maildrop
// for the hour. A single message is tried every minute until it goes.
func TestLimitReturnsCopiesThatKeepComing(t *testing.T) {
	const returned = "eom 550 5.7.1 the account has reached the limit of this server, 1 recipients an hour, and enough of its mail waits already"
	ts, c, _ := limited(t, 1)
	pass := func(subject string, copies int) (out []message) {
		for n := range copies {
			out = append(out, message{from: "noreply@site-a.test", headers: [][2]string{
				received(1000), from("noreply@site-a.test"), {"Subject", subject},
				{"Message-Id", fmt.Sprintf("<%d.%d@mail.host.test>", c.now().Unix(), n)},
				{"Date", "Tue, 22 Dec 2026 11:27:00 +0000 (UTC)"},
			}})
		}
		return out
	}
	want := func(n int, what string) (out []string) {
		for range n {
			out = append(out, what)
		}
		return out
	}
	wantOutcomes(t, "the first", ts.session(t, pickup, pass("an order", 1)...), sent)
	for range maxTries / 60 {
		c.add(time.Minute)
		wantOutcomes(t, "sixty copies", ts.session(t, pickup, pass("an order", 60)...), want(60, held)...)
	}
	c.add(time.Minute)
	wantOutcomes(t, "sixty copies too often", ts.session(t, pickup, pass("an order", 60)...), want(60, returned)...)
	wantOutcomes(t, "another message", ts.session(t, pickup, pass("an invoice", 1)...), held)

	ts, c, _ = limited(t, 1)
	wantOutcomes(t, "the first", ts.session(t, pickup, pass("an order", 1)...), sent)
	for range 59 {
		c.add(time.Minute)
		wantOutcomes(t, "one message, every minute", ts.session(t, pickup, pass("an order", 1)...), held)
	}
	c.add(time.Minute)
	wantOutcomes(t, "the next hour", ts.session(t, pickup, pass("an order", 1)...), sent)
}

// Each message takes a place of its own, though only its sender or its
// recipients set it apart; one that is refused for its size takes none.
func TestLimitTellsMessagesApart(t *testing.T) {
	const returned = "eom 550 5.7.1 the account has reached the limit of this server"
	mail := func(sender string, rcpts int) message {
		return message{from: sender, headers: [][2]string{received(1000), from("noreply@site-a.test"), {"Subject", "an order"}, {"Date", "Tue, 22 Dec 2026 11:27:00 +0000 (UTC)"}}, rcpts: rcpts}
	}
	for name, one := range map[string]func(n int) message{
		"senders":    func(n int) message { return mail(fmt.Sprintf("site%d@site-a.test", n), 1) },
		"recipients": func(n int) message { return mail("noreply@site-a.test", n+1) },
	} {
		ts, _, _ := limited(t, 20)
		wantOutcomes(t, name, ts.session(t, pickup, by(1000, 20, "noreply@site-a.test")), sent)
		for n := range maxWaiting {
			wantOutcomes(t, name, ts.session(t, pickup, one(n)), held)
		}
		wantOutcomes(t, name+", one more", ts.session(t, pickup, one(maxWaiting)), returned)
	}

	ts, _, _ := limited(t, 5)
	wantOutcomes(t, "the hour", ts.session(t, pickup, by(1000, 5, "noreply@site-a.test")), sent)
	for n := range maxWaiting {
		wantOutcomes(t, "too large", ts.session(t, pickup, mail("noreply@site-a.test", 6+n)), "eom 550 5.7.1 the message has")
	}
	wantOutcomes(t, "the places are free", ts.session(t, pickup, mail("noreply@site-a.test", 1)), held)
}

// The system's own mail is neither counted nor held back: root's, the
// system users' (the panel's notifications), what dovecot's mail user sends
// without a script owner, and inbound mail.
func TestLimitLeavesTheSystemsMailAlone(t *testing.T) {
	ts, _, _ := limited(t, 1)
	xsieve := [2]string{"X-Sieve", "Pigeonhole Sieve 0.5.16 (09c29328)"}
	reject := message{from: "", headers: [][2]string{received(995), xsieve, from("Mail Delivery Subsystem <postmaster@mail.host.test>"), {"Auto-Submitted", "auto-replied (rejected)"}}}
	for name, m := range map[string]message{"root": by(0, 3, "root@mail.host.test"), "a system user": by(33, 3, "www-data@mail.host.test"), "a sieve refusal": reject} {
		wantOutcomes(t, name, ts.session(t, pickup, m, m, m), sent, sent, sent)
	}
	in := message{from: "x@gmail.com", headers: [][2]string{from("x@gmail.com")}, rcpts: 3}
	wantOutcomes(t, "inbound", ts.session(t, inbound, in, in), "accept-mail", "accept-mail")
	// None of it was an account's.
	wantOutcomes(t, "an account", ts.session(t, pickup, by(1000, 1, "noreply@site-a.test")), sent)
}

// What an account's sieve scripts send on is counted apart: outsiders who
// write to a forwarding mailbox do not use up the account's own hour, and a
// redirect is no way around the limit.
func TestLimitCountsSieveMailApart(t *testing.T) {
	ts, _, _ := limited(t, 2)
	xsieve := [2]string{"X-Sieve", "Pigeonhole Sieve 0.5.16 (09c29328)"}
	redirect := message{from: "x@gmail.com", headers: [][2]string{received(995), xsieve, {"X-Sieve-Redirected-From", "info@a-corp.test"}, from("x@gmail.com")}}
	vacation := message{from: "info@a-corp.test", headers: [][2]string{received(995), xsieve, {"Message-ID", "<x@y>"}, from("info@a-corp.test"), {"Auto-Submitted", "auto-replied (vacation)"}}}
	wantOutcomes(t, "sieve", ts.session(t, pickup, redirect, vacation, redirect, vacation), sent, sent, held, held)
	wantOutcomes(t, "the account itself", ts.session(t, pickup, by(1000, 2, "noreply@site-a.test"), by(1000, 1, "noreply@site-a.test")), sent, held)
}

// Senders that cannot be told share one count: hiding who one is is no way
// around the limit.
func TestLimitCountsUnknownSendersTogether(t *testing.T) {
	ts, _, _ := limited(t, 2)
	gone := loopback
	gone.port = 40000 // no socket of it in /proc/net
	m := message{from: "x@gmail.com", headers: [][2]string{from("x@gmail.com")}}
	wantOutcomes(t, "SMTP without a socket", ts.session(t, gone, m), sent)
	wantOutcomes(t, "a uid without a login", ts.session(t, pickup, by(4242, 1, "x@gmail.com"), by(4243, 1, "x@gmail.com")), sent, held)
}

// Without a limit, the default, nothing is counted; one that is set, or
// changed, counts from the next message on, and a policy with a limit out
// of range is not taken.
func TestLimitFollowsThePolicy(t *testing.T) {
	ts, _, _ := limited(t, 0)
	m := by(1000, 50, "noreply@site-a.test")
	wantOutcomes(t, "no limit", ts.session(t, pickup, m, m), sent, sent)
	ts.setLimit(t, 60)
	wantOutcomes(t, "sixty", ts.session(t, pickup, m, m), sent, held)
	ts.setLimit(t, 100)
	wantOutcomes(t, "a hundred", ts.session(t, pickup, m, m), sent, held)
	for _, n := range []int{-1, MaxHourlyRecipients + 1} {
		p := testPolicy()
		p.HourlyRecipients = n
		if err := p.Validate(); err == nil {
			t.Errorf("a limit of %d recipients is taken", n)
		}
	}
}
