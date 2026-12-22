package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/peercred"
	"monopanel/internal/store"
)

const sessionCookieName = "mp_session"

type principalKey struct{}

// principal carries the authenticated caller plus session bookkeeping.
type principal struct {
	apitypes.Principal
	SessionID string
	// ConsoleSession is the browser session a console's token belongs to: the
	// command acts for whoever typed it there.
	ConsoleSession string
	// Expires is when the session or the token ends (nil: never).
	Expires *time.Time
}

func principalFrom(ctx context.Context) *principal {
	p, _ := ctx.Value(principalKey{}).(*principal)
	return p
}

func (s *Server) authMiddleware(ctx huma.Context, next func(huma.Context)) {
	p := s.authenticate(ctx)
	if p != nil {
		ctx = huma.WithValue(ctx, principalKey{}, p)
	}
	op := ctx.Operation()
	if len(op.Security) > 0 {
		if p == nil {
			if msg := s.socketRefusal(ctx.Context()); msg != "" {
				huma.WriteErr(s.api, ctx, http.StatusForbidden, msg) //nolint:errcheck // the error response itself is best effort
				return
			}
			huma.WriteErr(s.api, ctx, http.StatusUnauthorized, "authentication required") //nolint:errcheck // the error response itself is best effort
			return
		}
		if admin, _ := op.Metadata["admin"].(bool); admin && p.Role != store.RoleAdmin {
			huma.WriteErr(s.api, ctx, http.StatusForbidden, "administrator role required") //nolint:errcheck // the error response itself is best effort
			return
		}
		// Токен переезда не должен уметь ничего, кроме отдачи того аккаунта,
		// ради которого его выпустили. Прочие области панель по-прежнему
		// считает пометками: токены с ними выпускались как обычные.
		if !scopeAllowsOperation(p.Scopes, op) {
			huma.WriteErr(s.api, ctx, http.StatusForbidden, "token scope does not allow this operation") //nolint:errcheck // the error response itself is best effort
			return
		}
		if p.Via == "session" && !isSafeMethod(ctx.Method()) && !sameOrigin(ctx) {
			huma.WriteErr(s.api, ctx, http.StatusForbidden, "cross-site request rejected") //nolint:errcheck // the error response itself is best effort
			return
		}
	}
	next(ctx)
}

func isSafeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// sameOrigin rejects session-authenticated mutations from other origins.
// The cookie is SameSite=Strict already; this is defence in depth.
func sameOrigin(ctx huma.Context) bool {
	if o := ctx.Header("Origin"); o != "" {
		host := strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://")
		return strings.EqualFold(host, ctx.Host())
	}
	if site := ctx.Header("Sec-Fetch-Site"); site != "" {
		return site == "same-origin" || site == "none"
	}
	return true
}

func (s *Server) authenticate(ctx huma.Context) *principal {
	return s.authenticateWith(ctx.Context(), ctx.Header("Authorization"), func() string {
		if c, err := huma.ReadCookie(ctx, sessionCookieName); err == nil {
			return c.Value
		}
		return ""
	})
}

// authenticateRequest is authenticate for plain handlers outside huma (the
// API reference and the specification).
func (s *Server) authenticateRequest(r *http.Request) *principal {
	return s.authenticateWith(r.Context(), r.Header.Get("Authorization"), func() string {
		if c, err := r.Cookie(sessionCookieName); err == nil {
			return c.Value
		}
		return ""
	})
}

func (s *Server) authenticateWith(rctx context.Context, authorization string, sessionCookie func() string) *principal {
	if cred, ok := peercred.FromContext(rctx); ok {
		if cred.UID == 0 {
			return &principal{Principal: apitypes.Principal{Login: "root", Role: store.RoleAdmin, Via: "peercred"}}
		}
		if u, err := s.db.GetUserByUnixUID(rctx, int(cred.UID)); err == nil && u.Status == store.UserActive {
			// The socket is limited to the CLI group, but a shell account's
			// PHP runs with that account's groups too: a request that comes
			// out of a web worker is the site, not its owner.
			if fromWebWorker(int(cred.PID)) {
				s.log.Warn("local API request from a web worker refused", "login", u.Login, "pid", cred.PID)
				s.db.Audit(rctx, store.AuditEntry{Actor: u.Login, Action: "auth.peer", Result: "denied", Details: map[string]any{"reason": "web worker", "pid": cred.PID}})
				return nil
			}
			return &principal{Principal: apitypes.Principal{UserID: u.ID, Login: u.Login, Role: u.Role, Via: "peercred"}}
		}
		return nil
	}
	if h := authorization; strings.HasPrefix(h, "Bearer ") {
		tok, err := s.db.GetAPITokenByHash(rctx, auth.HashToken(strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))))
		if err != nil {
			return nil
		}
		u, err := s.db.GetUserByID(rctx, tok.UserID)
		if err != nil || u.Status != store.UserActive {
			return nil
		}
		go s.db.TouchAPIToken(context.Background(), tok.ID) //nolint:errcheck // last-used bookkeeping must not fail the request
		return &principal{Principal: apitypes.Principal{UserID: u.ID, Login: u.Login, Role: u.Role, Via: "token", Scopes: tok.Scopes, TokenID: tok.ID, TokenName: tok.Name}, ConsoleSession: tok.SessionID, Expires: tok.ExpiresAt}
	}
	if v := sessionCookie(); v != "" {
		sess, err := s.db.GetSession(rctx, v)
		if err != nil {
			return nil
		}
		u, err := s.db.GetUserByID(rctx, sess.UserID)
		if err != nil || u.Status != store.UserActive {
			return nil
		}
		return &principal{Principal: apitypes.Principal{UserID: u.ID, Login: u.Login, Role: u.Role, Via: "session"}, SessionID: sess.ID, Expires: &sess.ExpiresAt}
	}
	return nil
}

// stillSignedIn says whether what p came with holds now: its session or
// token is there and has not expired, its account is active. A request is
// checked once, as it comes in; one that goes on for long asks again. A
// database that does not answer is no revocation.
func (s *Server) stillSignedIn(ctx context.Context, p *principal) bool {
	var err error
	switch {
	case p.UserID == 0:
		return true // root over the local socket
	case p.Via == "session":
		_, err = s.db.GetSession(ctx, p.SessionID)
	case p.Via == "token":
		_, err = s.db.GetAPIToken(ctx, p.TokenID)
	}
	if err == nil {
		var u *store.User
		if u, err = s.db.GetUserByID(ctx, p.UserID); err == nil {
			return u.Status == store.UserActive
		}
	}
	return !errors.Is(err, store.ErrNotFound)
}

// socketRefusal says why the local socket, which knows the caller by the
// uid the kernel vouches for, does not let a panel account's unix user in:
// the account is suspended, not ready yet or being removed. Over the socket
// there are no credentials to get wrong, so "authentication required" sent
// the account looking for the wrong problem; and the caller is the account
// itself, so this tells it nothing about anybody else. A sign-in, a token
// and a session stay as vague as they are.
func (s *Server) socketRefusal(ctx context.Context) string {
	cred, ok := peercred.FromContext(ctx)
	if !ok || cred.UID == 0 {
		return ""
	}
	u, err := s.db.GetUserByUnixUID(ctx, int(cred.UID))
	if err != nil {
		return ""
	}
	switch u.Status {
	case store.UserSuspended:
		return fmt.Sprintf("the account %s is suspended: the panel is closed to it until an administrator lifts the suspension (mp user set %s --status active)", u.Login, u.Login)
	case store.UserDeleting:
		return fmt.Sprintf("the account %s is being removed", u.Login)
	case store.UserPending:
		return fmt.Sprintf("the account %s is not ready yet: its unix account is being made", u.Login)
	}
	return ""
}

// scopeAllowsOperation decides what a scoped token may reach. Only migration
// scopes are enforced: "migrate:user:alex" opens the read-only endpoints under
// /migrate and closes everything else. The match against the requested account
// happens in the handler, which sees the query. Scopes the panel does not know
// stay what they always were — a label on the token.
func hasMigrationScope(scopes []string) bool {
	for _, sc := range scopes {
		// Any spelling restricts: a token stored before scopes were
		// normalized must not pass for an unrestricted one.
		if isMigrationScope(sc) {
			return true
		}
	}
	return false
}

func scopeAllowsOperation(scopes []string, op *huma.Operation) bool {
	if !hasMigrationScope(scopes) {
		return true
	}
	return strings.HasPrefix(op.Path, "/migrate") && op.Method == http.MethodGet
}

// loginLimiter is a tiny fixed-window limiter: by address for the login
// endpoint, by account for the lookups of a mail domain's proof.
type loginLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string]*hitWindow
}

type hitWindow struct {
	start time.Time
	n     int
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	return &loginLimiter{max: max, window: window, hits: map[string]*hitWindow{}}
}

func (l *loginLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	w := l.hits[key]
	if w == nil || now.Sub(w.start) > l.window {
		w = &hitWindow{start: now}
		l.hits[key] = w
		if len(l.hits) > 10000 {
			for k, v := range l.hits {
				if now.Sub(v.start) > l.window {
					delete(l.hits, k)
				}
			}
		}
	}
	w.n++
	return w.n <= l.max
}
