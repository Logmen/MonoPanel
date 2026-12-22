package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"monopanel/internal/auth"
	"monopanel/internal/store"
)

// Tokens belong to a panel account. Administrators may mint one for another
// account, which is what root on the local socket relies on: it has no account
// of its own.
func TestTokenForAnotherAccount(t *testing.T) {
	f := newSiteFixture(t)

	var created struct {
		Token  string          `json:"token"`
		Record *store.APIToken `json:"record"`
	}
	f.call(http.MethodPost, "/tokens", map[string]any{"name": "for-alex", "user": "alex"}, http.StatusCreated, &created)
	owner, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if created.Record.UserID != owner.ID {
		t.Fatalf("token belongs to user %d, want alex (%d)", created.Record.UserID, owner.ID)
	}

	// The token authenticates as that account, not as the administrator.
	req, _ := http.NewRequestWithContext(f.ctx, http.MethodGet, f.ts.URL+"/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+created.Token)
	res, err := http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("me with token: %v %v", res, err)
	}
	defer res.Body.Close()

	// An administrator sees and revokes tokens of any account.
	var list []*store.APIToken
	f.call(http.MethodGet, "/tokens?user=alex", nil, http.StatusOK, &list)
	if len(list) != 1 || list[0].Name != "for-alex" {
		t.Fatalf("tokens of alex: %+v", list)
	}
	f.call(http.MethodDelete, "/tokens/"+itoa(created.Record.ID), nil, http.StatusNoContent, nil)
	f.call(http.MethodGet, "/tokens?user=alex", nil, http.StatusOK, &list)
	if len(list) != 0 {
		t.Fatalf("token survived revocation: %+v", list)
	}
	// The revoke says which token and whose, as the create does.
	entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "token.", Limit: 10})
	if len(entries) != 2 || entries[0].Action != "token.revoke" || entries[0].Target != "for-alex" || entries[0].Details["account"] != "alex" ||
		entries[0].Details["id"] != float64(created.Record.ID) || entries[1].Details["id"] != float64(created.Record.ID) {
		t.Fatalf("token audit: %+v", entries)
	}
	// The id is not given to the next token.
	var again struct {
		Record *store.APIToken `json:"record"`
	}
	f.call(http.MethodPost, "/tokens", map[string]any{"name": "for-alex-2", "user": "alex"}, http.StatusCreated, &again)
	if again.Record.ID <= created.Record.ID {
		t.Fatalf("token id %d given again", again.Record.ID)
	}

	f.call(http.MethodPost, "/tokens", map[string]any{"name": "ghost", "user": "nobody"}, http.StatusUnprocessableEntity, nil)
}

// A user may only ever mint tokens for themselves.
func TestTokenUserCannotActForOthers(t *testing.T) {
	f := newSiteFixture(t)
	h, _ := auth.HashPassword("alex-password")
	owner, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetUserPassword(f.ctx, owner.ID, h); err != nil {
		t.Fatal(err)
	}
	f.loginAs("alex", "alex-password")

	f.call(http.MethodPost, "/tokens", map[string]any{"name": "escalate", "user": "admin"}, http.StatusForbidden, nil)

	var created struct{ Record *store.APIToken }
	f.call(http.MethodPost, "/tokens", map[string]any{"name": "mine"}, http.StatusCreated, &created)
	if created.Record.UserID != owner.ID {
		t.Fatalf("own token stored for user %d, want %d", created.Record.UserID, owner.ID)
	}

	// Someone else's token stays out of reach.
	var admin *store.User
	if admin, err = f.db.GetUserByLogin(f.ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	other := &store.APIToken{UserID: admin.ID, Name: "admin-token", Hash: auth.HashToken("plain-value-for-test")}
	if err := f.db.CreateAPIToken(f.ctx, other); err != nil {
		t.Fatal(err)
	}
	f.call(http.MethodDelete, "/tokens/"+itoa(other.ID), nil, http.StatusNotFound, nil)
	f.call(http.MethodGet, "/tokens?user=admin", nil, http.StatusForbidden, nil)
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

// A token with a migration scope opens an account's files, databases and
// password hashes: it is made for a move, with the term mp migrate grant has
// at most. The audit log says what a token opens and for how long.
func TestMigrationTokenNeedsATerm(t *testing.T) {
	f := newSiteFixture(t)
	for _, days := range []int{0, 8, 3650} {
		status, body := f.do(http.MethodPost, "/tokens", map[string]any{"name": "move", "scopes": []string{"billing", " Migrate:user:alex"}, "expires_in_days": days})
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), "mp migrate grant") {
			t.Errorf("%d days: %d %s", days, status, body)
		}
	}
	admin, err := f.db.GetUserByLogin(f.ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if list, err := f.db.ListAPITokens(f.ctx, admin.ID); err != nil || len(list) != 0 {
		t.Fatalf("a refused token was stored: %+v %v", list, err)
	}
	var move, plain struct {
		Token  string          `json:"token"`
		Record *store.APIToken `json:"record"`
	}
	f.call(http.MethodPost, "/tokens", map[string]any{"name": "move", "scopes": []string{"migrate:user:alex"}, "expires_in_days": 7}, http.StatusCreated, &move)
	if got := f.bearerGet(move.Token, "/migrate/plan?scope=user:alex"); got != http.StatusOK {
		t.Errorf("a token with a term: %d", got)
	}
	// Any other token does without a term, as before.
	f.call(http.MethodPost, "/tokens", map[string]any{"name": "plain", "scopes": []string{"billing"}}, http.StatusCreated, &plain)
	entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "token.create", Limit: 10})
	if len(entries) != 2 {
		t.Fatalf("audit: %+v", entries)
	}
	if d := entries[1].Details; fmt.Sprint(d["scopes"]) != "[migrate:user:alex]" || d["expires_at"] != move.Record.ExpiresAt.UTC().Format(time.RFC3339) {
		t.Errorf("audit of the migration token: %+v", d)
	}
	if d := entries[0].Details; fmt.Sprint(d["scopes"]) != "[billing]" || d["expires_at"] != nil {
		t.Errorf("audit of the plain token: %+v", d)
	}
	// One an older panel made without a term keeps working.
	old := "made-up-old-migration-token"
	if err := f.db.CreateAPIToken(f.ctx, &store.APIToken{UserID: admin.ID, Name: "old", Hash: auth.HashToken(old), Scopes: []string{"migrate:user:alex"}}); err != nil {
		t.Fatal(err)
	}
	if got := f.bearerGet(old, "/migrate/plan?scope=user:alex"); got != http.StatusOK {
		t.Errorf("an old token without a term: %d", got)
	}
}

// The grant names the account by its login: it goes with the account, or it
// would open the next one made under that login. A grant for a login that
// only begins the same stays.
func TestAccountRemovalRevokesItsGrants(t *testing.T) {
	fakeUnixAccounts(t)
	f := newSiteFixture(t)
	grant := func(login string) string {
		t.Helper()
		var g struct {
			Token string `json:"token"`
		}
		f.call(http.MethodPost, "/migrate/grant", map[string]any{"scope": "user:" + login, "hours": 168}, http.StatusCreated, &g)
		if got := f.bearerGet(g.Token, "/migrate/plan?scope=user:"+login); got != http.StatusOK {
			t.Fatalf("grant for %s: %d", login, got)
		}
		return g.Token
	}
	create := func(login string) {
		t.Helper()
		var out struct {
			JobID int64 `json:"job_id"`
		}
		f.call(http.MethodPost, "/users", map[string]any{"login": login, "password": login + "-password-1"}, http.StatusAccepted, &out)
		if j := f.waitJob(out.JobID); j.Status != store.JobDone {
			t.Fatalf("user %s: %s %s", login, j.Status, j.Error)
		}
	}
	create("bob")
	create("bobby")
	bob, bobby := grant("bob"), grant("bobby")
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodDelete, "/users/bob?purge=true", nil, http.StatusAccepted, &ref)
	if j := f.waitJob(ref.JobID); j.Status != store.JobDone || !strings.Contains(j.Log, "migration bob revoked") {
		t.Fatalf("removal: %s %s\n%s", j.Status, j.Error, j.Log)
	}
	create("bob")
	if got := f.bearerGet(bob, "/migrate/plan?scope=user:bob"); got != http.StatusUnauthorized {
		t.Errorf("the old grant on a new account by the same login: %d, want 401", got)
	}
	if got := f.bearerGet(bobby, "/migrate/plan?scope=user:bobby"); got != http.StatusOK {
		t.Errorf("bobby's grant: %d", got)
	}
	entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "token.revoke", Limit: 10})
	if len(entries) != 1 || entries[0].Actor != "system" || entries[0].Target != "migration bob" || entries[0].Details["reason"] != "the account bob was deleted" {
		t.Errorf("audit: %+v", entries)
	}
}
