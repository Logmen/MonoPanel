package api

import (
	"context"
	"errors"
	"monopanel/internal/termsafe"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/store"
)

const sessionTTL = 7 * 24 * time.Hour

type loginInput struct {
	Body apitypes.LoginRequest
}

type loginOutput struct {
	SetCookie []http.Cookie `header:"Set-Cookie"`
	Body      apitypes.LoginResponse
}

type logoutOutput struct {
	SetCookie []http.Cookie `header:"Set-Cookie"`
}

type meOutput struct {
	Body apitypes.Principal
}

func (s *Server) registerAuth() {
	huma.Register(s.api, huma.Operation{
		OperationID: "auth-login", Method: http.MethodPost, Path: "/auth/login", Summary: "Log in with login and password", Tags: []string{"auth"},
	}, func(ctx context.Context, in *loginInput) (*loginOutput, error) {
		info, c := requestInfo(ctx), clientOf(ctx)
		if !c.root() {
			if wait, _ := s.limiter.take(c.key); wait > 0 {
				return nil, tooMany("too many login attempts", wait)
			}
		}
		// A login there is no account for goes the whole way an account goes
		// — the look at the places it is known from, the count of wrong
		// passwords, argon2 — and gets the same answers after the same time.
		u, err := s.db.GetUserByLogin(ctx, in.Body.Login)
		if err != nil || u.PasswordHash == "" {
			u = nil
		}
		// What a stranger typed, kept printable: the audit log is read on
		// terminals too (mp audit, the TUI).
		login := termsafe.Line(in.Body.Login)
		stored, count, counted := strangerHash, s.strangerLimit, auth.HashToken(in.Body.Login)
		if u != nil {
			login, stored, count, counted = u.Login, u.PasswordHash, s.accountLimit, u.Login
		}
		known := s.knows(ctx, c, u)
		if !known {
			if wait, first := count.take(counted); wait > 0 {
				if first {
					// The one entry about it, whoever's try was the first.
					s.db.Audit(context.WithoutCancel(ctx), store.AuditEntry{Actor: login, Action: "auth.login", IP: info.IP, Result: "denied", Details: map[string]any{
						"reason": "too many wrong passwords: closed to places the account is not known from; mp firewall trust opens it to an address", "closed_for": wait.Round(time.Second).String()}})
				}
				return nil, tooMany("too many wrong passwords for this login", wait)
			}
		}
		ok, err := s.passwords.Verify(ctx, known, in.Body.Password, stored)
		busy := notChecked(err)
		// The right password of an account that signs nobody in, a suspended
		// one, is as wrong as any other: a count that stands still for it
		// would tell it from them.
		ok = ok && u != nil && u.Status == store.UserActive
		if !known && (ok || busy != nil) {
			count.giveBack(counted)
		}
		if busy != nil {
			return nil, busy
		}
		if err != nil || !ok {
			// Whoever does not wait for the answer is noted too.
			s.db.Audit(context.WithoutCancel(ctx), store.AuditEntry{Actor: login, Action: "auth.login", IP: info.IP, Result: "denied"})
			s.logDenied(login, info.IP, "")
			return nil, huma.Error401Unauthorized("invalid login or password")
		}
		verified := store.SignIn{PasswordHash: u.PasswordHash}
		secretEnc, totpOn, err := s.db.TOTP(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		if totpOn {
			verified.TOTPSecretEnc = secretEnc
			if in.Body.Code == "" {
				return nil, huma.Error401Unauthorized("totp_required")
			}
			if err := s.signInCode(ctx, c, known, u, secretEnc, in.Body.Code); err != nil {
				return nil, err
			}
		}
		id, err := auth.NewToken(32)
		if err != nil {
			return nil, err
		}
		sess := &store.Session{ID: auth.HashToken(id), UserID: u.ID, ExpiresAt: time.Now().Add(sessionTTL), IP: info.IP, UA: info.UA}
		if s.beforeSession != nil {
			s.beforeSession()
		}
		if err := s.db.CreateSignInSession(ctx, sess, verified); errors.Is(err, store.ErrNotFound) {
			// The password, two-factor sign-in or the account's status changed
			// since the checks above. A new password and a suspension ended the
			// sessions there were, which this one would have outlived; with 2FA
			// on, a password alone signs nobody in.
			s.db.Audit(ctx, store.AuditEntry{Actor: u.Login, Action: "auth.login", IP: info.IP, Result: "denied", Details: map[string]any{"reason": "the account changed during the sign-in"}})
			s.logDenied(u.Login, info.IP, "the account changed during the sign-in")
			return nil, huma.Error401Unauthorized("invalid login or password")
		} else if err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: u.Login, Action: "auth.login", IP: info.IP})
		s.log.Info("login", "login", u.Login, "ip", info.IP)
		if c.uid < 0 {
			if err := s.db.RememberSignIn(ctx, u.ID, c.key); err != nil {
				s.log.Warn("sign-ins: cannot note where an account signed in from", "login", u.Login, "err", err)
			}
		}
		out := &loginOutput{SetCookie: sessionCookies(id, sess.ExpiresAt, info.TLS)}
		out.Body.Principal = apitypes.Principal{UserID: u.ID, Login: u.Login, Role: u.Role, Via: "session"}
		out.Body.User = u
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "auth-logout", Method: http.MethodPost, Path: "/auth/logout", Summary: "Log out", Tags: []string{"auth"}, Security: secured,
	}, func(ctx context.Context, _ *struct{}) (*logoutOutput, error) {
		p := principalFrom(ctx)
		if p.SessionID != "" {
			s.db.DeleteSession(ctx, p.SessionID) //nolint:errcheck // logout proceeds even if the row is already gone
		}
		return &logoutOutput{SetCookie: sessionCookies("", time.Unix(0, 0), requestInfo(ctx).TLS)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "auth-me", Method: http.MethodGet, Path: "/auth/me", Summary: "Who am I", Tags: []string{"auth"}, Security: secured,
	}, func(ctx context.Context, _ *struct{}) (*meOutput, error) {
		return &meOutput{Body: principalFrom(ctx).Principal}, nil
	})
}

// signInCode checks the one-time code of a sign-in whose password was right.
// Every try is counted before the code is looked at (TryTOTP), and past a few
// wrong ones the step closes for a growing time, whatever addresses they come
// from. Places the account is known from (knows) close apart from the rest:
// somebody else who has the password is who the code is for, and must not
// keep the owner out with it. The error is the answer.
func (s *Server) signInCode(ctx context.Context, c signInClient, known bool, u *store.User, secretEnc, code string) error {
	info := requestInfo(ctx)
	var closes time.Duration
	if !c.root() {
		wait, next, err := s.db.TryTOTP(ctx, u.ID, known, time.Now())
		if err != nil {
			return err
		}
		if wait > 0 {
			return tooMany("too many wrong one-time codes", wait)
		}
		closes = next
	}
	err := s.verifyTOTP(ctx, u.ID, secretEnc, code)
	if err == nil {
		return s.db.PassTOTP(ctx, u.ID, known)
	}
	reason, detail := "totp", "invalid one-time code"
	if errors.Is(err, errTOTPReused) {
		reason, detail = "totp reused", err.Error()
	}
	details := map[string]any{"reason": reason}
	if closes > 0 {
		details["closed_for"] = closes.String()
	}
	s.db.Audit(ctx, store.AuditEntry{Actor: u.Login, Action: "auth.totp", IP: info.IP, Result: "denied", Details: details})
	s.logDenied(u.Login, info.IP, reason)
	return huma.Error401Unauthorized(detail)
}
