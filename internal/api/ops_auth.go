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
	SetCookie http.Cookie `header:"Set-Cookie"`
	Body      apitypes.LoginResponse
}

type logoutOutput struct {
	SetCookie http.Cookie `header:"Set-Cookie"`
}

type meOutput struct {
	Body apitypes.Principal
}

func (s *Server) registerAuth() {
	huma.Register(s.api, huma.Operation{
		OperationID: "auth-login", Method: http.MethodPost, Path: "/auth/login", Summary: "Log in with login and password", Tags: []string{"auth"},
	}, func(ctx context.Context, in *loginInput) (*loginOutput, error) {
		info := requestInfo(ctx)
		if !s.limiter.allow(info.IP) {
			return nil, huma.Error429TooManyRequests("too many login attempts; try again in a minute")
		}
		u, err := s.db.GetUserByLogin(ctx, in.Body.Login)
		if err != nil || u.PasswordHash == "" {
			auth.VerifyPassword(in.Body.Password, "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") //nolint:errcheck // dummy verification equalises the timing of a wrong login
			// What a stranger typed, kept printable: the audit log is read on
			// terminals too (mp audit, the TUI).
			typed := termsafe.Line(in.Body.Login)
			if r := []rune(typed); len(r) > 64 {
				typed = string(r[:64]) + "…"
			}
			s.db.Audit(ctx, store.AuditEntry{Actor: typed, Action: "auth.login", IP: info.IP, Result: "denied"})
			s.log.Warn("login denied", "login", typed, "ip", info.IP)
			return nil, huma.Error401Unauthorized("invalid login or password")
		}
		ok, err := auth.VerifyPassword(in.Body.Password, u.PasswordHash)
		if err != nil || !ok || u.Status != store.UserActive {
			s.db.Audit(ctx, store.AuditEntry{Actor: u.Login, Action: "auth.login", IP: info.IP, Result: "denied"})
			s.log.Warn("login denied", "login", u.Login, "ip", info.IP)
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
			if err := s.verifyTOTP(ctx, u.ID, secretEnc, in.Body.Code); err != nil {
				reason, detail := "totp", "invalid one-time code"
				if errors.Is(err, errTOTPReused) {
					reason, detail = "totp reused", err.Error()
				}
				s.db.Audit(ctx, store.AuditEntry{Actor: u.Login, Action: "auth.totp", IP: info.IP, Result: "denied", Details: map[string]any{"reason": reason}})
				s.log.Warn("login denied", "login", u.Login, "ip", info.IP, "reason", reason)
				return nil, huma.Error401Unauthorized(detail)
			}
		}
		id, err := auth.NewToken(32)
		if err != nil {
			return nil, err
		}
		sess := &store.Session{ID: id, UserID: u.ID, ExpiresAt: time.Now().Add(sessionTTL), IP: info.IP, UA: info.UA}
		if s.beforeSession != nil {
			s.beforeSession()
		}
		if err := s.db.CreateSignInSession(ctx, sess, verified); errors.Is(err, store.ErrNotFound) {
			// The password, two-factor sign-in or the account's status changed
			// since the checks above. A new password and a suspension ended the
			// sessions there were, which this one would have outlived; with 2FA
			// on, a password alone signs nobody in.
			s.db.Audit(ctx, store.AuditEntry{Actor: u.Login, Action: "auth.login", IP: info.IP, Result: "denied", Details: map[string]any{"reason": "the account changed during the sign-in"}})
			s.log.Warn("login denied", "login", u.Login, "ip", info.IP, "reason", "the account changed during the sign-in")
			return nil, huma.Error401Unauthorized("invalid login or password")
		} else if err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: u.Login, Action: "auth.login", IP: info.IP})
		s.log.Info("login", "login", u.Login, "ip", info.IP)
		out := &loginOutput{SetCookie: sessionCookie(id, sess.ExpiresAt, info.TLS)}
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
		return &logoutOutput{SetCookie: sessionCookie("", time.Unix(0, 0), requestInfo(ctx).TLS)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "auth-me", Method: http.MethodGet, Path: "/auth/me", Summary: "Who am I", Tags: []string{"auth"}, Security: secured,
	}, func(ctx context.Context, _ *struct{}) (*meOutput, error) {
		return &meOutput{Body: principalFrom(ctx).Principal}, nil
	})
}

func sessionCookie(value string, expires time.Time, secure bool) http.Cookie {
	c := http.Cookie{Name: sessionCookieName, Value: value, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, Expires: expires}
	if value == "" {
		c.MaxAge = -1
	}
	return c
}
