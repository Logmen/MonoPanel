package api

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/auth"
	"monopanel/internal/peercred"
	"monopanel/internal/store"
)

// How often a password may be tried.
const (
	// One client (auth.Network: an address, the /64 of an IPv6 one), whatever
	// accounts it names.
	clientTries  = 8
	clientWindow = time.Minute
	// One account from places it is not known from, however many of them
	// there are. Places its owner signed in from lately and addresses the
	// administrator trusts are outside of this count: wrong passwords from
	// all over the world must not keep the owner out.
	accountTries  = 20
	accountWindow = 15 * time.Minute
	// The current password given in one session, whatever addresses it comes
	// from, or by the account's API tokens together (againKey).
	againTries = 8
	// How long the place of a sign-in is known.
	placeKnownFor = 90 * 24 * time.Hour
)

// How many passwords are checked at once (auth.Checker), how many requests
// may wait for their turn and for how long.
const (
	passwordSlots = 3
	passwordCrowd = 64
	passwordWait  = 5 * time.Second
)

// strangerHash stands for the password hash of a login there is no account
// for, or none with a password: checking against it takes as long.
const strangerHash = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// loginLimiter counts what a key does in a fixed window: the sign-ins of a
// client, the wrong passwords of an account, an account's lookups of a mail
// domain's proof. It keeps a bounded number of keys: they come from
// strangers. Two maps take turns — once the current one is full it becomes
// the old one and what was old goes — so that making room costs nothing and
// takes only keys not used while as many others were.
type loginLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	keep   int
	now    func() time.Time
	hits   map[string]*hitWindow
	old    map[string]*hitWindow
}

type hitWindow struct {
	start time.Time
	n     int
	full  bool // a try was refused
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	return &loginLimiter{max: max, window: window, keep: 10000, now: time.Now, hits: map[string]*hitWindow{}}
}

// take counts a try of the key. It returns 0 when the try is within the
// limit, or for how long there is none; first is the first one refused in
// the window.
func (l *loginLimiter) take(key string) (wait time.Duration, first bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	w := l.hits[key]
	if w == nil {
		if w = l.old[key]; w == nil {
			w = &hitWindow{start: now}
		}
		if len(l.hits) >= l.keep {
			l.old, l.hits = l.hits, map[string]*hitWindow{}
		}
		l.hits[key] = w
	}
	if now.Sub(w.start) >= l.window {
		*w = hitWindow{start: now}
	}
	if w.n < l.max {
		w.n++
		return 0, false
	}
	first, w.full = !w.full, true
	return l.window - now.Sub(w.start), first
}

func (l *loginLimiter) allow(key string) bool {
	wait, _ := l.take(key)
	return wait == 0
}

// giveBack takes a counted try back: it was none of what is counted.
func (l *loginLimiter) giveBack(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, m := range []map[string]*hitWindow{l.hits, l.old} {
		if w := m[key]; w != nil {
			w.n = max(w.n-1, 0)
			return
		}
	}
}

// forget starts the key afresh.
func (l *loginLimiter) forget(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hits, key)
	delete(l.old, key)
}

// signInClient is who a request's tries are counted for.
type signInClient struct {
	key string
	// uid is the unix account behind the local socket, -1 for a client that
	// came over the network. Root on the server is not held back by
	// anything: there is no way in that is more its own.
	uid int
}

func clientOf(ctx context.Context) signInClient {
	if cred, ok := peercred.FromContext(ctx); ok {
		return signInClient{key: "uid " + strconv.Itoa(int(cred.UID)), uid: int(cred.UID)}
	}
	ip := requestInfo(ctx).IP
	if n := auth.Network(ip); n != "" {
		return signInClient{key: n, uid: -1}
	}
	return signInClient{key: ip, uid: -1}
}

func (c signInClient) root() bool { return c.uid == 0 }

// knows says whether the account signed in from where the client is lately,
// or is the client itself (its unix user on the local socket), or the
// administrator trusts the address: that is how an owner in a new place gets
// in while somebody keeps guessing. For a login there is no account for it
// asks the database all the same.
func (s *Server) knows(ctx context.Context, c signInClient, u *store.User) bool {
	if c.uid >= 0 {
		return c.root() || u != nil && u.UnixUID != nil && *u.UnixUID == c.uid
	}
	id := int64(0)
	if u != nil {
		id = u.ID
	}
	known, err := s.db.SignedInFrom(ctx, id, c.key, time.Now().Add(-placeKnownFor))
	if err != nil && ctx.Err() == nil {
		s.log.Warn("sign-ins: cannot look up the places an account signed in from", "err", err)
	}
	return s.trusts(ctx) || known
}

// trusts says whether the request comes from an address the administrator
// trusts (mp firewall trust), which nobody else's wrong passwords are to
// close.
func (s *Server) trusts(ctx context.Context) bool {
	ip := plainAddr(requestInfo(ctx).IP)
	return slices.ContainsFunc(s.fail2banTrusted(ctx), func(source string) bool { return sourceHas(source, ip) })
}

// tooMany is the answer to a try over a limit: 429 with the time to wait, in
// words and in Retry-After.
func tooMany(what string, wait time.Duration) error {
	sec := max(int(math.Ceil(wait.Seconds())), 1)
	return huma.ErrorWithHeaders(huma.Error429TooManyRequests(what+"; try again in "+waitText(sec)), http.Header{"Retry-After": {strconv.Itoa(sec)}})
}

func waitText(sec int) string {
	unit, n := "second", sec
	switch {
	case sec > 90*60:
		unit, n = "hour", (sec+3599)/3600
	case sec > 90:
		unit, n = "minute", (sec+59)/60
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// notChecked is the answer to a password that was not looked at: it did not
// get its turn, or whoever asked went away waiting. nil when it was looked
// at, right or wrong.
func notChecked(err error) error {
	switch {
	case errors.Is(err, auth.ErrBusy):
		return tooMany("the panel is checking too many passwords at once", passwordWait)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	}
	return nil
}

// hashPassword hashes a new password in its turn.
func (s *Server) hashPassword(ctx context.Context, password string) (string, error) {
	h, err := s.passwords.Hash(ctx, password)
	if busy := notChecked(err); busy != nil {
		return "", busy
	}
	return h, err
}

// againKey is who the tries at the current password are counted for: the
// session they are made in, or the account for its API tokens, which can make
// each other. Nobody gets one more session without the password, so a session
// bounds a guesser as well as the account would — and a stolen one that keeps
// guessing does not keep the owner, in another, from changing the password.
func againKey(p *principal, account int64) string {
	switch {
	case p != nil && p.SessionID != "":
		return "session " + p.SessionID
	case p != nil && p.ConsoleSession != "":
		return "session " + p.ConsoleSession
	}
	return "account " + strconv.FormatInt(account, 10)
}

// errWrongPassword: the current password given is not the account's.
var errWrongPassword = errors.New("the current password is wrong")

// confirmPassword checks the current password a signed-in caller gives for a
// change that a stolen session or token must not make. It is a place to try
// passwords like the sign-in form, and held back like it: by client and by
// session or account (againKey), with an audit entry (action, target) and the
// line fail2ban reads for a wrong one. errWrongPassword, for the handler to
// answer in its own words; any other error is the answer.
func (s *Server) confirmPassword(ctx context.Context, u *store.User, password, action, target string) error {
	info, c := requestInfo(ctx), clientOf(ctx)
	if password != "" {
		if wait, _ := s.limiter.take(c.key); wait > 0 {
			return tooMany("too many attempts", wait)
		}
		key := againKey(principalFrom(ctx), u.ID)
		if wait, _ := s.againLimit.take(key); wait > 0 {
			return tooMany("too many wrong passwords", wait)
		}
		ok, err := s.passwords.Verify(ctx, true, password, u.PasswordHash)
		if busy := notChecked(err); ok || busy != nil {
			s.againLimit.giveBack(key)
			return busy
		}
		// Nothing was tried without a password: no line for fail2ban.
		s.logDenied(u.Login, info.IP, "current password")
	} else if !s.refusalNotes.allow("no current password " + u.Login) {
		return errWrongPassword // refused as often as asked, noted a few times
	}
	// Whoever tries passwords and does not wait for the answers is noted too.
	s.db.Audit(context.WithoutCancel(ctx), store.AuditEntry{Actor: u.Login, Action: action, Target: target, IP: info.IP, Result: "denied", Details: map[string]any{"reason": "current password"}})
	return errWrongPassword
}
