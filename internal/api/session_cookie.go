package api

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"time"

	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/store"
)

// Over HTTPS the session's cookie has the __Host- prefix: a browser takes one
// only from this very host, over HTTPS, for the whole of it. A cookie of the
// plain name can be put into the browser by a site on a neighbouring name of
// the panel's domain, which would have the panel's visitor work in that
// site's session. The plain name remains where the prefix cannot be used —
// the panel answers plain HTTP to a proxy in front of it (the demo) — and,
// over HTTPS, for the sessions that began before the new name.
const (
	sessionCookieName       = "mp_session"
	sessionCookieSecureName = "__Host-mp_session"
)

// sessionValues are the different values a request brings under a cookie's
// name; four are more than a browser has reason to.
func sessionValues(cookies []*http.Cookie, name string) []string {
	var out []string
	for _, c := range cookies {
		if c.Name == name && c.Value != "" && !slices.Contains(out, c.Value) && len(out) < 4 {
			out = append(out, c.Value)
		}
	}
	return out
}

// sessionOf returns the session the cookies of a request name, nil when they
// name none for certain. Which of two cookies of a name is the browser's own
// the request does not say, so two are none. The way out is to sign in again:
// over HTTPS the new session has the name nobody else can set, and what comes
// under the plain name beside it is not looked at.
func (s *Server) sessionOf(ctx context.Context, cookies []*http.Cookie) *store.Session {
	find := func(value string) *store.Session {
		sess, err := s.db.GetSession(ctx, auth.HashToken(value))
		if err != nil {
			return nil
		}
		return sess
	}
	plain := sessionValues(cookies, sessionCookieName)
	if requestInfo(ctx).TLS {
		if own := sessionValues(cookies, sessionCookieSecureName); len(own) == 1 {
			return find(own[0])
		} else if len(own) > 1 || len(plain) != 1 {
			return nil
		}
		if sess := find(plain[0]); sess != nil && sess.OldCookie {
			return sess
		}
		return nil
	}
	// Over plain HTTP a new sign-in does not get rid of a cookie put beside
	// the browser's own. One that names no session does no harm; of two that
	// do, neither stays: the next sign-in is then the only one.
	var live []*store.Session
	for _, v := range plain {
		if sess := find(v); sess != nil {
			live = append(live, sess)
		}
	}
	if len(live) == 1 {
		return live[0]
	}
	for _, sess := range live {
		if err := s.db.DeleteSession(ctx, sess.ID); err != nil {
			s.log.Warn("sessions: cannot end one of two sessions of a request", "err", err)
		}
	}
	return nil
}

// sessionCookies are the cookies a sign-in and, with an empty value, a
// sign-out set. Over HTTPS the plain name goes with either: it is of a
// session from before the new name.
func sessionCookies(value string, expires time.Time, secure bool) []http.Cookie {
	c := http.Cookie{Name: sessionCookieName, Value: value, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, Expires: expires}
	if value == "" {
		c.MaxAge = -1
	}
	if !secure {
		return []http.Cookie{c}
	}
	old := c
	old.Value, old.Expires, old.MaxAge = "", time.Unix(0, 0), -1
	c.Name = sessionCookieSecureName
	return []http.Cookie{c, old}
}

// plainSessionRe is where the server blocks on other ports of the panel's
// host take the session's cookie out of what PHP gets, by the plain name
// alone.
var plainSessionRe = regexp.MustCompile(`(;\\s\*\)?)` + sessionCookieName + `=`)

// hidesSession has such a block take it out under its name over HTTPS too. A
// browser sends a host's cookies to every port of it, and phpMyAdmin and the
// webmail run as other users than the panel.
func hidesSession(block string) string {
	return plainSessionRe.ReplaceAllString(block, "${1}(?:__Host-)?"+sessionCookieName+"=")
}

// hideSessionOnPorts writes phpMyAdmin's and the webmail's server blocks of
// an older version again: until then a new session's cookie would reach their
// PHP. Every start looks at them, and every hour: nginx may not take them
// for a reason of its own.
func (s *Server) hideSessionOnPorts(ctx context.Context) {
	for _, b := range s.sessionOnPorts(ctx) {
		if err := b.write(); err != nil {
			s.log.Warn("the panel's session cookie would reach the PHP of "+b.what+": its server block is an older version's and could not be written; the panel tries again every hour", "file", b.file, "err", err)
			continue
		}
		s.log.Info("the server block of "+b.what+" keeps the panel's session cookie from PHP under its new name", "file", b.file)
	}
}

// openPortBlock is a server block that would hand PHP the session's cookie.
type openPortBlock struct {
	what, file, command string
	write               func() error
}

func (s *Server) sessionOnPorts(ctx context.Context) []openPortBlock {
	var out []openPortBlock
	if conf := s.pmaNginxConf(); s.pmaState(ctx).installed() {
		if cur, err := s.readNginxFile(conf); err == nil && hidesSession(cur) != cur {
			out = append(out, openPortBlock{"phpMyAdmin", conf, "mp db phpmyadmin install", func() error {
				return s.pmaApplyServer(ctx, func(string, ...any) {}, false)
			}})
		}
	}
	conf := s.webmailConfPath()
	if cur, err := s.readNginxFile(conf); err == nil && hidesSession(cur) != cur {
		out = append(out, openPortBlock{"the webmail", conf, "mp mail apply", func() error {
			s.webmailMu.Lock()
			defer s.webmailMu.Unlock()
			cur, err := s.readNginxFile(conf)
			if err != nil || cur == "" || hidesSession(cur) == cur {
				return err
			}
			return s.rewriteWebmailBlock(ctx, cur, hidesSession(cur))
		}})
	}
	return out
}

// sessionCookieChecks are the doctor's lines about such blocks, none while
// there is nothing to tell.
func (s *Server) sessionCookieChecks(ctx context.Context) []apitypes.Check {
	var out []apitypes.Check
	for _, b := range s.sessionOnPorts(ctx) {
		out = append(out, check("session cookie", "warn", fmt.Sprintf("the server block of %s (%s) hands PHP the session of whoever is signed in to the panel: %s writes it again", b.what, b.file, b.command)))
	}
	return out
}
