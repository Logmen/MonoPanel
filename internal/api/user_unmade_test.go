package api

import (
	"encoding/json"
	"net/http"
	"os/user"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// unixPassword is the password the host has last been given for an account.
func (f *siteFixture) unixPassword(login string) string {
	last := ""
	for _, c := range f.agent.Calls() {
		var req agent.SetUnixPasswordRequest
		if c.Path == "/v1/user/password" && json.Unmarshal(c.Body, &req) == nil && req.Login == login {
			last = req.Password
		}
	}
	return last
}

// halfMade is an account whose provision made the unix user and failed after
// that: pending, without a uid on record.
func (f *siteFixture) halfMade(login string) *store.User {
	f.t.Helper()
	f.agent.SetFail("/v1/dirs/ensure", "no space left on device")
	defer f.agent.SetFail("/v1/dirs/ensure", "")
	var created apitypes.UserWithJob
	f.call(http.MethodPost, "/users", map[string]any{"login": login, "password": login + "-password-1"}, http.StatusAccepted, &created)
	if j := f.waitJob(created.JobID); j.Status != store.JobFailed {
		f.t.Fatalf("%s: the provision that cannot make the home: %s", login, j.Status)
	}
	u, err := f.db.GetUserByLogin(f.ctx, login)
	if err != nil {
		f.t.Fatal(err)
	}
	if u.Status != store.UserPending || u.UnixUID != nil {
		f.t.Fatalf("%s after the failed provision: %s, uid %v", login, u.Status, u.UnixUID)
	}
	return u
}

// An account whose provision failed has no unix user as far as the panel
// knows. Whatever is changed in it then goes in with a provision, which
// finishes it: the change used to say "updated" with nothing done on the
// host, and an account set active was in service without a unix user.
func TestAChangeFinishesAHalfMadeAccount(t *testing.T) {
	f := newSiteFixture(t)
	change := func(login string, body map[string]any) (*store.User, *store.Job) {
		t.Helper()
		var out apitypes.UserWithJob
		f.call(http.MethodPatch, "/users/"+login, body, http.StatusAccepted, &out)
		// The provision may be over by the time of the answer.
		if body["status"] == store.UserActive && out.User.Status != store.UserPending && out.User.UnixUID == nil {
			t.Errorf("%s is %s before its unix user is there", login, out.User.Status)
		}
		j := f.waitJob(out.JobID)
		if j.Status != store.JobDone {
			t.Fatalf("%s %v: %s %s", login, body, j.Status, j.Error)
		}
		u, err := f.db.GetUserByLogin(f.ctx, login)
		if err != nil {
			t.Fatal(err)
		}
		if u.UnixUID == nil {
			t.Errorf("%s %v: no unix user yet", login, body)
		}
		return u, j
	}

	f.halfMade("carol")
	if u, _ := change("carol", map[string]any{"password": "carol-password-2"}); u.Status != store.UserActive || f.unixPassword("carol") != "carol-password-2" {
		t.Errorf("carol with a new password: %s, for SFTP %q", u.Status, f.unixPassword("carol"))
	}
	f.halfMade("dave")
	if u, j := change("dave", map[string]any{"status": store.UserActive}); u.Status != store.UserActive || !strings.Contains(j.Log, "dave has no SFTP/SSH password yet") {
		t.Errorf("dave set active: %s\n%s", u.Status, j.Log)
	}
	// Suspended in between, and set active by a panel that did not look.
	f.halfMade("erin")
	f.call(http.MethodPatch, "/users/erin", map[string]any{"status": store.UserSuspended}, http.StatusOK, nil)
	if u, _ := change("erin", map[string]any{"status": store.UserActive}); u.Status != store.UserActive {
		t.Errorf("erin after her suspension: %s", u.Status)
	}
	frank := f.halfMade("frank")
	if err := f.db.SetUserStatus(f.ctx, frank.ID, store.UserActive); err != nil {
		t.Fatal(err)
	}
	if u, _ := change("frank", map[string]any{"password": "frank-password-2"}); u.Status != store.UserActive || f.unixPassword("frank") != "frank-password-2" {
		t.Errorf("frank, active without a unix user, with a new password: %s, for SFTP %q", u.Status, f.unixPassword("frank"))
	}

	// The administrator mp setup made has no unix user, and gets none.
	f.call(http.MethodPatch, "/users/admin", map[string]any{"password": "another-password-1", "current_password": "secret-password"}, http.StatusOK, nil)
	if u, _ := f.db.GetUserByLogin(f.ctx, "admin"); u.UnixUID != nil || u.Status != store.UserActive {
		t.Errorf("the administrator: %s, uid %v", u.Status, u.UnixUID)
	}
}

// The removal of such an account takes the unix user the failed provision
// left, with its home; one of that name that is not the panel's stays.
func TestRemovalTakesTheUnixUserOfAFailedProvision(t *testing.T) {
	f := newSiteFixture(t)
	homes := map[string]string{"carol": "/var/www/carol", "dave": "/home/dave"}
	f.halfMade("carol")
	f.halfMade("dave")
	f.s.SetUnixAccounts(func(name string) (*user.User, bool) {
		if h, ok := homes[name]; ok {
			return &user.User{Uid: "1500", Gid: "1500", Username: name, HomeDir: h}, true
		}
		return nil, false
	})
	for login, want := range map[string]bool{"carol": true, "dave": false} {
		var ref apitypes.JobRef
		f.call(http.MethodDelete, "/users/"+login+"?purge=true", nil, http.StatusAccepted, &ref)
		if j := f.waitJob(ref.JobID); j.Status != store.JobDone {
			t.Fatalf("the removal of %s: %s %s", login, j.Status, j.Error)
		}
		removed := false
		for _, c := range f.agent.Calls() {
			var req agent.RemoveUnixUserRequest
			if c.Path == "/v1/user/remove" && json.Unmarshal(c.Body, &req) == nil && req.Login == login {
				removed = req.RemoveHome && req.Home == "/var/www/"+login
			}
		}
		if removed != want {
			t.Errorf("the unix user %s with its home in %s removed: %v", login, homes[login], removed)
		}
	}
}

// What SFTP and SSH refuse as a password is refused before anything is
// stored: an account made with one stayed half made, and a change left it
// with one password in the panel and another on the host.
func TestPasswordsTheHostRefuses(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	before, _ := f.db.GetUserByLogin(f.ctx, "alex")
	for name, pw := range map[string]string{"512 bytes": strings.Repeat("ab", 256), "a line break": "good-start\nroot:other", "a NUL": "good-start\x00rest", "511 characters in more bytes": strings.Repeat("пар", 170) + "x"} {
		if status, raw := f.do(http.MethodPost, "/users", map[string]any{"login": "carol", "password": pw}); status != http.StatusUnprocessableEntity {
			t.Errorf("%s: an account made with it: %d %s", name, status, raw)
		}
		if status, raw := f.do(http.MethodPatch, "/users/alex", map[string]any{"password": pw}); status != http.StatusUnprocessableEntity {
			t.Errorf("%s: a change to it: %d %s", name, status, raw)
		}
	}
	if u, err := f.db.GetUserByLogin(f.ctx, "carol"); err == nil {
		t.Errorf("carol was made all the same: %+v", u)
	}
	if after, _ := f.db.GetUserByLogin(f.ctx, "alex"); after.PasswordHash != before.PasswordHash {
		t.Error("a refused password was stored")
	}
	// The longest there is, and a colon.
	for _, pw := range []string{strings.Repeat("a1", 255) + "z", "Horse:Battery:9x"} {
		f.call(http.MethodPatch, "/users/alex", map[string]any{"password": pw}, http.StatusOK, nil)
		if got := f.unixPassword("alex"); got != pw {
			t.Errorf("for SFTP %q, asked for %q", got, pw)
		}
	}
	// No unix user, no limit of the host's.
	f.call(http.MethodPatch, "/users/admin", map[string]any{"password": strings.Repeat("ab", 300), "current_password": "secret-password"}, http.StatusOK, nil)
}

// A switch between a shell and SFTP alone that failed on the host is on
// record as asked for. Asking again repeats it — it used to answer "updated"
// and leave a shell to an account that was to have none —, and once it is
// through, asking again does nothing.
func TestAFailedShellSwitchCanBeRepeated(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	alex, _ := f.db.GetUserByLogin(f.ctx, "alex")
	want := !alex.Shell
	f.agent.SetFail("/v1/dirs/ensure", "it is in use")
	var out apitypes.UserWithJob
	f.call(http.MethodPatch, "/users/alex", map[string]any{"shell": want}, http.StatusAccepted, &out)
	if j := f.waitJob(out.JobID); j.Status != store.JobFailed {
		t.Fatalf("the switch: %s", j.Status)
	}
	f.agent.SetFail("/v1/dirs/ensure", "")
	f.call(http.MethodPatch, "/users/alex", map[string]any{"shell": want}, http.StatusAccepted, &out)
	if j := f.waitJob(out.JobID); j.Status != store.JobDone {
		t.Fatalf("the switch repeated: %s %s", j.Status, j.Error)
	}
	var again apitypes.UserWithJob
	f.call(http.MethodPatch, "/users/alex", map[string]any{"shell": want}, http.StatusOK, &again)
	if again.JobID != 0 {
		t.Errorf("a switch that is through was queued again: #%d", again.JobID)
	}
}
