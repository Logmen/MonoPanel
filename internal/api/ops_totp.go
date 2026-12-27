package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
	"github.com/pquerna/otp/totp"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

type totpSetupOutput struct {
	Body apitypes.TOTPSetup
}

// totpSetupInput has a body that may be left out: over the local socket
// there is nothing to say in it.
type totpSetupInput struct {
	Body *apitypes.TOTPSetupRequest
}

type totpCodeInput struct {
	Body apitypes.TOTPCode
}

type totpDisableInput struct {
	Body apitypes.TOTPDisable
}

type totpStatusOutput struct {
	Body apitypes.TOTPStatus
}

func (s *Server) totpEnabled(ctx context.Context, userID int64) bool {
	_, enabled, err := s.db.TOTP(ctx, userID)
	return err == nil && enabled
}

// totpPeriod is the time step of the codes (RFC 6238; what authenticator
// apps use).
const totpPeriod = 30

// totpStep finds the time step a code belongs to: the current one or one
// either side, for a phone clock a little off — the window totp.Validate
// allows. The latest step the code matches wins.
func totpStep(code, secret string, now time.Time) (int64, bool) {
	code = strings.ReplaceAll(code, " ", "")
	cur := now.Unix() / totpPeriod
	for _, step := range []int64{cur + 1, cur, cur - 1} {
		ok, err := hotp.ValidateCustom(code, uint64(step), secret, hotp.ValidateOpts{Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if err == nil && ok {
			return step, true
		}
	}
	return 0, false
}

// errTOTPReused is a right code that was used already.
var errTOTPReused = errors.New("this one-time code was used already: wait for the next one")

// useTOTP checks a code against a secret and spends it: a code that signed
// in or confirmed 2FA once is refused afterwards (RFC 6238 §5.2) — without
// that, a code seen over a shoulder or phished worked again for some 90 s.
func (s *Server) useTOTP(ctx context.Context, userID int64, secret, code string) error {
	step, ok := totpStep(code, secret, time.Now())
	if !ok {
		return errors.New("invalid one-time code")
	}
	claimed, err := s.db.ClaimTOTPStep(ctx, userID, step)
	if err != nil {
		return err
	}
	if !claimed {
		return errTOTPReused
	}
	return nil
}

// verifyTOTP checks a sign-in code against the user's stored secret (enc,
// encrypted) and spends it (useTOTP).
func (s *Server) verifyTOTP(ctx context.Context, userID int64, enc, code string) error {
	if s.secrets == nil {
		return errors.New("secret key unavailable")
	}
	secret, err := s.secrets.Decrypt(enc)
	if err != nil {
		return err
	}
	return s.useTOTP(ctx, userID, secret, code)
}

func (s *Server) registerTOTP() {
	huma.Register(s.api, huma.Operation{
		OperationID: "totp-status", Method: http.MethodGet, Path: "/auth/totp", Summary: "Whether 2FA is enabled for the caller", Tags: []string{"auth"}, Security: secured,
	}, func(ctx context.Context, _ *struct{}) (*totpStatusOutput, error) {
		p := principalFrom(ctx)
		return &totpStatusOutput{Body: apitypes.TOTPStatus{Enabled: p.UserID != 0 && s.totpEnabled(ctx, p.UserID)}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "totp-setup", Method: http.MethodPost, Path: "/auth/totp/setup", Summary: "Generate a new TOTP secret (password required; not active until confirmed)", Tags: []string{"auth"}, Security: secured,
	}, func(ctx context.Context, in *totpSetupInput) (*totpSetupOutput, error) {
		p := principalFrom(ctx)
		if p.UserID == 0 {
			return nil, huma.Error422UnprocessableEntity("2FA belongs to panel accounts, not to root over the socket")
		}
		if s.secrets == nil {
			return nil, huma.Error422UnprocessableEntity("secret key unavailable")
		}
		// A new secret replaces the old one and is inactive until confirmed, so
		// on an account with 2FA on it would switch 2FA off — without the
		// password that /auth/totp/disable asks for. Turning 2FA off comes first.
		if s.totpEnabled(ctx, p.UserID) {
			return nil, huma.Error409Conflict("2FA is already on: turn it off first (that asks for the password), then set it up again")
		}
		// Whoever sets it up has the codes, and with them the sign-in: a
		// stolen session or token must not take the account from its owner.
		// Over the local socket the system has already authenticated it.
		if p.Via != "peercred" {
			u, err := s.db.GetUserByID(ctx, p.UserID)
			if err != nil {
				return nil, err
			}
			if u.PasswordHash == "" {
				return nil, huma.Error422UnprocessableEntity("the account has no password yet: 2FA guards the sign-in with one, so set it first")
			}
			password := ""
			if in.Body != nil {
				password = in.Body.Password
			}
			if err := s.confirmPassword(ctx, u, password, "totp.setup", ""); errors.Is(err, errWrongPassword) {
				return nil, huma.Error403Forbidden("setting 2FA up needs your current password (password)")
			} else if err != nil {
				return nil, err
			}
		}
		key, err := totp.Generate(totp.GenerateOpts{Issuer: "MonoPanel " + s.cfg.Web.Hostname, AccountName: p.Login})
		if err != nil {
			return nil, err
		}
		enc, err := s.secrets.Encrypt(key.Secret())
		if err != nil {
			return nil, err
		}
		if err := s.db.SetTOTP(ctx, p.UserID, enc, false); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "totp.setup", IP: requestInfo(ctx).IP})
		return &totpSetupOutput{Body: apitypes.TOTPSetup{Secret: key.Secret(), URL: key.URL()}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "totp-enable", Method: http.MethodPost, Path: "/auth/totp/enable", Summary: "Confirm the secret with a code and enable 2FA", Tags: []string{"auth"}, Security: secured,
	}, func(ctx context.Context, in *totpCodeInput) (*totpStatusOutput, error) {
		p := principalFrom(ctx)
		if p.UserID == 0 || s.secrets == nil {
			return nil, huma.Error422UnprocessableEntity("2FA unavailable for this principal")
		}
		enc, _, err := s.db.TOTP(ctx, p.UserID)
		if err != nil || enc == "" {
			return nil, huma.Error422UnprocessableEntity("run setup first")
		}
		if wait, _ := s.limiter.take(clientOf(ctx).key); wait > 0 {
			return nil, tooMany("too many attempts", wait)
		}
		secret, err := s.secrets.Decrypt(enc)
		if err != nil {
			return nil, err
		}
		if err := s.useTOTP(ctx, p.UserID, secret, in.Body.Code); errors.Is(err, errTOTPReused) {
			return nil, huma.Error401Unauthorized(err.Error())
		} else if err != nil {
			return nil, huma.Error401Unauthorized("invalid code")
		}
		if err := s.db.SetTOTP(ctx, p.UserID, enc, true); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "totp.enable", IP: requestInfo(ctx).IP})
		return &totpStatusOutput{Body: apitypes.TOTPStatus{Enabled: true}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "totp-disable", Method: http.MethodPost, Path: "/auth/totp/disable", Summary: "Disable 2FA (password required)", Tags: []string{"auth"}, Security: secured,
	}, func(ctx context.Context, in *totpDisableInput) (*totpStatusOutput, error) {
		p := principalFrom(ctx)
		if p.UserID == 0 {
			return nil, huma.Error422UnprocessableEntity("2FA unavailable for this principal")
		}
		u, err := s.db.GetUserByID(ctx, p.UserID)
		if err != nil {
			return nil, err
		}
		if err := s.confirmPassword(ctx, u, in.Body.Password, "totp.disable", ""); errors.Is(err, errWrongPassword) {
			return nil, huma.Error401Unauthorized("invalid password")
		} else if err != nil {
			return nil, err
		}
		if err := s.db.SetTOTP(ctx, p.UserID, "", false); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "totp.disable", IP: requestInfo(ctx).IP})
		return &totpStatusOutput{Body: apitypes.TOTPStatus{Enabled: false}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "users-totp-reset", Method: http.MethodPost, Path: "/users/{login}/totp/reset", Summary: "Admin: remove a user's 2FA (account recovery)", Tags: []string{"users"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *loginInputPath) (*totpStatusOutput, error) {
		p := principalFrom(ctx)
		u, err := s.db.GetUserByLogin(ctx, in.Login)
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("user not found")
		}
		if err != nil {
			return nil, err
		}
		// The secret of a setup nobody confirmed goes as well; it is no 2FA yet.
		_, on, err := s.db.TOTP(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		if err := s.db.SetTOTP(ctx, u.ID, "", false); err != nil {
			return nil, err
		}
		if on {
			s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "totp.reset", Target: u.Login, IP: requestInfo(ctx).IP})
		}
		return &totpStatusOutput{Body: apitypes.TOTPStatus{Enabled: false, WasOff: !on}}, nil
	})
}
