package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/store"
	"monopanel/internal/termsafe"
)

type tokensOutput struct {
	Body []*store.APIToken
}

type createTokenInput struct {
	Body apitypes.CreateTokenRequest
}

type createTokenOutput struct {
	Status int
	Body   apitypes.CreateTokenResponse
}

type tokenIDInput struct {
	ID int64 `path:"id" minimum:"1"`
}

type listTokensInput struct {
	User string `query:"user" doc:"Account whose tokens to list (administrators only)"`
}

// checkTokenScopes keeps migration scopes with administrators. Such a scope
// opens /migrate/state, /migrate/files and /migrate/dump of the named account —
// password hashes, private keys, the home directory and the databases — so an
// ordinary account must not be able to write one into its own token. Other
// scopes are labels and stay free-form.
func checkTokenScopes(scopes []string, owner *store.User) error {
	for _, sc := range scopes {
		if isMigrationScope(sc) && owner.Role != store.RoleAdmin {
			return huma.Error403Forbidden("migration scopes belong to administrators: issue them with mp migrate grant")
		}
	}
	return nil
}

// isMigrationScope tells a migration scope however it is spelled: with
// blanks around it or in capitals it must restrict the token just the same,
// not leave an unrestricted one behind a label that looks like it.
func isMigrationScope(sc string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(sc)), migrateScopePrefix)
}

// normalizeScopes stores scopes trimmed, and a migration scope in the one
// spelling the handlers compare with.
func normalizeScopes(scopes []string) []string {
	out := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		sc = strings.TrimSpace(sc)
		if isMigrationScope(sc) {
			sc = strings.ToLower(sc)
		}
		out = append(out, sc)
	}
	return out
}

// revokeForgedMigrationTokens removes migration-scoped tokens of accounts that
// are not administrators. Before 0.9.0 POST /tokens accepted any scope, so
// such a token may exist on an upgraded panel; it is useless now (the handlers
// require the administrator role) but should not linger.
func (s *Server) revokeForgedMigrationTokens(ctx context.Context) {
	users, err := s.db.ListUsers(ctx)
	if err != nil {
		s.log.Warn("tokens: cannot list accounts to check migration scopes", "err", err)
		return
	}
	for _, u := range users {
		if u.Role == store.RoleAdmin {
			continue
		}
		list, err := s.db.ListAPITokens(ctx, u.ID)
		if err != nil {
			s.log.Warn("tokens: cannot list tokens", "account", u.Login, "err", err)
			continue
		}
		for _, t := range list {
			if checkTokenScopes(t.Scopes, u) == nil {
				continue
			}
			if _, err := s.db.DeleteAPIToken(ctx, t.ID, u.ID); err != nil {
				s.log.Warn("tokens: cannot revoke a migration-scoped token", "account", u.Login, "token", t.ID, "err", err)
				continue
			}
			s.log.Warn("tokens: revoked a migration-scoped token of an account that is not an administrator", "account", u.Login, "token", t.ID, "name", t.Name)
			s.db.Audit(ctx, store.AuditEntry{Actor: "system", Action: "token.revoke", Target: t.Name, Details: map[string]any{"id": t.ID, "account": u.Login, "reason": "migration scope on a non-administrator account", "scopes": t.Scopes}})
		}
	}
}

// purgeTokens removes, at the API's start, the tokens of console commands —
// none runs yet, so these outlived a process that was killed during one —
// and the tokens whose term is over (hourly from then on).
func (s *Server) purgeTokens(ctx context.Context) {
	if n, err := s.db.DeleteConsoleTokens(ctx); err != nil {
		s.log.Warn("tokens: cannot remove the tokens of ended console commands", "err", err)
	} else if n > 0 {
		s.log.Info("tokens: removed the tokens of console commands that ended with the last process", "tokens", n)
	}
	if n, err := s.db.DeleteExpiredAPITokens(ctx); err != nil {
		s.log.Warn("tokens: cannot remove the expired tokens", "err", err)
	} else if n > 0 {
		s.log.Info("tokens: removed the expired tokens", "tokens", n)
	}
}

// migrationTokenDays is the longest term of a token with a migration scope,
// the 168 hours mp migrate grant has at most (MigrationGrantRequest).
const migrationTokenDays = 7

// checkMigrationTerm wants a term of a token that hands an account over:
// without one it would open the account's files, databases and password
// hashes long after the move.
func checkMigrationTerm(scopes []string, days int) error {
	if !hasMigrationScope(scopes) || days > 0 && days <= migrationTokenDays {
		return nil
	}
	return huma.Error422UnprocessableEntity(fmt.Sprintf("a token with a migration scope needs a term of %d days at most (expires_in_days): issue it with mp migrate grant user:<login>, which gives 24 hours unless --hours says otherwise", migrationTokenDays))
}

// tokenOwner resolves which account a token belongs to. A normal user always
// gets their own (naming it is as good as not naming it, naming another one
// is refused); an administrator may name another account. Root on the local
// socket has no account at all, so it must name one — unless the panel has a
// single administrator, which is the usual case and is then used implicitly.
func (s *Server) tokenOwner(ctx context.Context, p *principal, login string) (*store.User, error) {
	if namesOtherAccount(p, login) {
		return nil, errForOtherAccount()
	}
	if p.Role != store.RoleAdmin {
		login = ""
	}
	if login != "" {
		u, err := s.db.GetUserByLogin(ctx, login)
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error422UnprocessableEntity("no such account: " + login)
		}
		return u, err
	}
	if p.UserID != 0 {
		return s.db.GetUserByID(ctx, p.UserID)
	}
	// Local socket as root: pick the administrator when there is exactly one.
	users, err := s.db.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	admins := make([]*store.User, 0, 2)
	for _, u := range users {
		if u.Role == store.RoleAdmin {
			admins = append(admins, u)
		}
	}
	switch len(admins) {
	case 1:
		return admins[0], nil
	case 0:
		return nil, huma.Error422UnprocessableEntity("the panel has no administrator account yet")
	default:
		names := make([]string, 0, len(admins))
		for _, u := range admins {
			names = append(names, u.Login)
		}
		return nil, huma.Error422UnprocessableEntity("several administrators exist, name the account (user; mp token … --user <login>): " + strings.Join(names, ", "))
	}
}

// confirmForToken asks a browser session for the account's current password
// before it makes a token, which goes on when the session has ended: a stolen
// session must not turn into access that stays. A command in the web console
// comes with a token of its own and acts for the session it was typed in.
// Over the local socket nothing is asked: the system has authenticated the
// caller. An API token is not asked either, but bounds what it makes
// (callerTerm).
func (s *Server) confirmForToken(ctx context.Context, p *principal, password, action, target string) error {
	if p.Via != "session" && p.ConsoleSession == "" {
		return nil
	}
	u, err := s.db.GetUserByID(ctx, p.UserID)
	if err != nil {
		return err
	}
	if err := s.confirmPassword(ctx, u, password, action, target); errors.Is(err, errWrongPassword) {
		return huma.Error403Forbidden("making a token from a browser session needs your current password (current_password)")
	} else if err != nil {
		return err
	}
	return nil
}

// callerTerm is when the API token a caller came with ends (nil: never, or it
// was no token): none made with it goes on for longer. A console command that
// was started with an API token is as good as that one.
func (s *Server) callerTerm(ctx context.Context, p *principal) (*time.Time, error) {
	if p.Via != "token" || p.ConsoleSession != "" {
		return nil, nil
	}
	tok, err := s.db.GetAPIToken(ctx, p.TokenID)
	if err == nil && tok.Console && tok.ParentID != 0 {
		tok, err = s.db.GetAPIToken(ctx, tok.ParentID)
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error401Unauthorized("authentication required") // revoked meanwhile
	}
	if err != nil {
		return nil, err
	}
	return tok.ExpiresAt, nil
}

// notAfter is the earlier of two ends, nil being none.
func notAfter(t, end *time.Time) *time.Time {
	if t == nil || end != nil && end.Before(*t) {
		return end
	}
	return t
}

func (s *Server) registerTokens() {
	huma.Register(s.api, huma.Operation{
		OperationID: "tokens-list", Method: http.MethodGet, Path: "/tokens", Summary: "List API tokens (administrators may pass ?user=)", Tags: []string{"tokens"}, Security: secured,
	}, func(ctx context.Context, in *listTokensInput) (*tokensOutput, error) {
		p := principalFrom(ctx)
		owner, err := s.tokenOwner(ctx, p, in.User)
		if err != nil {
			return nil, err
		}
		list, err := s.db.ListAPITokens(ctx, owner.ID)
		if err != nil {
			return nil, err
		}
		if list == nil {
			list = []*store.APIToken{}
		}
		return &tokensOutput{Body: list}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "tokens-create", Method: http.MethodPost, Path: "/tokens", Summary: "Create an API token (shown once); administrators may issue one for another account with \"user\"", Tags: []string{"tokens"}, Security: secured, DefaultStatus: http.StatusCreated,
		Description: "A browser session gives its account's current password (current_password). A token made with another token ends no later than that one: see expires_at in the answer.",
	}, func(ctx context.Context, in *createTokenInput) (*createTokenOutput, error) {
		p := principalFrom(ctx)
		owner, err := s.tokenOwner(ctx, p, in.Body.User)
		if err != nil {
			return nil, err
		}
		// The lists show the name, to administrators too.
		if termsafe.Line(in.Body.Name) != in.Body.Name {
			return nil, huma.Error422UnprocessableEntity("the token's name has a line break or characters that do not show")
		}
		scopes := normalizeScopes(in.Body.Scopes)
		if err := checkTokenScopes(scopes, owner); err != nil {
			return nil, err
		}
		if err := checkMigrationTerm(scopes, in.Body.ExpiresInDays); err != nil {
			return nil, err
		}
		term, err := s.callerTerm(ctx, p)
		if err != nil {
			return nil, err
		}
		if err := s.confirmForToken(ctx, p, in.Body.CurrentPassword, "token.create", in.Body.Name); err != nil {
			return nil, err
		}
		plain, err := auth.NewToken(32)
		if err != nil {
			return nil, err
		}
		rec := &store.APIToken{UserID: owner.ID, Name: in.Body.Name, Hash: auth.HashToken(plain), Scopes: scopes}
		if in.Body.ExpiresInDays > 0 {
			t := time.Now().Add(time.Duration(in.Body.ExpiresInDays) * 24 * time.Hour)
			rec.ExpiresAt = &t
		}
		rec.ExpiresAt = notAfter(rec.ExpiresAt, term)
		if err := s.db.CreateAPIToken(ctx, rec); err != nil {
			return nil, err
		}
		// What the token opens and for how long: no expires_at is no term.
		details := map[string]any{"id": rec.ID, "account": owner.Login}
		if len(scopes) > 0 {
			details["scopes"] = scopes
		}
		if rec.ExpiresAt != nil {
			details["expires_at"] = rec.ExpiresAt.UTC().Format(time.RFC3339)
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "token.create", Target: in.Body.Name, IP: requestInfo(ctx).IP, Details: details})
		return &createTokenOutput{Status: http.StatusCreated, Body: apitypes.CreateTokenResponse{Token: plain, Record: rec}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "tokens-delete", Method: http.MethodDelete, Path: "/tokens/{id}", Summary: "Revoke a token", Tags: []string{"tokens"}, Security: secured, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, in *tokenIDInput) (*struct{}, error) {
		p := principalFrom(ctx)
		scope := p.UserID
		if p.Role == store.RoleAdmin {
			scope = 0 // any token
		}
		tok, err := s.db.DeleteAPIToken(ctx, in.ID, scope)
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("token not found")
		}
		if err != nil {
			return nil, err
		}
		// Which token and whose, as token.create says: an administrator
		// revokes any account's, and the id alone named whichever token got
		// it next before 0.9.14 (ids were reused).
		details := map[string]any{"id": tok.ID}
		if owner, err := s.db.GetUserByID(ctx, tok.UserID); err == nil {
			details["account"] = owner.Login
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "token.revoke", Target: tok.Name, IP: requestInfo(ctx).IP, Details: details})
		return nil, nil
	})
}
