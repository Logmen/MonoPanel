package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

var adminOnly = map[string]any{"admin": true}

type usersOutput struct {
	Body []*store.User
}

type userOutput struct {
	Body *store.User
}

type loginInputPath struct {
	Login string `path:"login" pattern:"^[a-z_][a-z0-9_-]{0,31}$"`
}

type createUserInput struct {
	Body apitypes.CreateUserRequest
}

type createUserOutput struct {
	Status int
	Body   apitypes.UserWithJob
}

func (s *Server) registerUsers() {
	huma.Register(s.api, huma.Operation{
		OperationID: "users-list", Method: http.MethodGet, Path: "/users", Summary: "List users", Tags: []string{"users"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, _ *struct{}) (*usersOutput, error) {
		users, err := s.db.ListUsers(ctx)
		if err != nil {
			return nil, err
		}
		if users == nil {
			users = []*store.User{}
		}
		return &usersOutput{Body: users}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "users-get", Method: http.MethodGet, Path: "/users/{login}", Summary: "Get a user", Tags: []string{"users"}, Security: secured,
	}, func(ctx context.Context, in *loginInputPath) (*userOutput, error) {
		p := principalFrom(ctx)
		if p.Role != store.RoleAdmin && p.Login != in.Login {
			return nil, errForOtherAccount()
		}
		u, err := s.db.GetUserByLogin(ctx, in.Login)
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("user not found")
		}
		if err != nil {
			return nil, err
		}
		return &userOutput{Body: u}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "users-create", Method: http.MethodPost, Path: "/users", Summary: "Create a user (async: unix user and home are provisioned by a job)", Tags: []string{"users"},
		Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *createUserInput) (*createUserOutput, error) {
		p := principalFrom(ctx)
		if _, err := s.db.GetUserByLogin(ctx, in.Body.Login); err == nil {
			return nil, huma.Error409Conflict("user already exists")
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if why := s.loginTaken(in.Body.Login, true); why != "" {
			return nil, huma.Error422UnprocessableEntity(in.Body.Login + ": " + why + "; choose another login")
		}
		u := &store.User{Login: in.Body.Login, Role: in.Body.Role, Email: in.Body.Email, Shell: in.Body.Shell, QuotaMB: in.Body.QuotaMB, Status: store.UserPending}
		if u.Role == "" {
			u.Role = store.RoleUser
		}
		if in.Body.Password != "" {
			if err := checkNewPassword(u.Login, in.Body.Password, true); err != nil {
				return nil, err
			}
			h, err := s.hashPassword(ctx, in.Body.Password)
			if err != nil {
				return nil, err
			}
			u.PasswordHash = h
		}
		if err := s.db.CreateUser(ctx, u); err != nil {
			if errors.Is(err, store.ErrExists) {
				return nil, huma.Error409Conflict("user already exists")
			}
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "user.create", Target: u.Login, IP: requestInfo(ctx).IP, Details: map[string]any{"role": u.Role}})
		payload := userProvisionPayload{UserID: u.ID, Login: u.Login, Shell: u.Shell}
		if in.Body.Password != "" && s.secrets != nil {
			payload.PasswordEnc, _ = s.secrets.Encrypt(in.Body.Password)
		}
		job, err := s.jobs.Enqueue(ctx, "user.provision", payload, jobs.WithLockKey("user:"+u.Login), jobs.WithRequestedBy(p.Login))
		if err != nil {
			return nil, err
		}
		return &createUserOutput{Status: http.StatusAccepted, Body: apitypes.UserWithJob{User: u, JobID: job.ID}}, nil
	})
}

// checkNewPassword refuses a new password of an account before anything is
// stored: by the panel's own rule and, for an account that has a unix user or
// gets one, by the rule of SFTP and SSH as well. Refused by the host only
// later, it would leave an account half made or with two passwords.
func checkNewPassword(login, password string, unix bool) error {
	err := auth.CheckPassword(login, password)
	if err == nil && unix {
		err = agent.CheckUnixPassword(password)
	}
	if err != nil {
		return huma.Error422UnprocessableEntity(err.Error() + "; choose another one")
	}
	return nil
}

type updateUserInput struct {
	Login string `path:"login" pattern:"^[a-z_][a-z0-9_-]{0,31}$"`
	Body  apitypes.UserUpdateRequest
}

func (s *Server) registerUserUpdate() {
	huma.Register(s.api, huma.Operation{
		OperationID: "users-update", Method: http.MethodPatch, Path: "/users/{login}", Summary: "Change email, password, shell/SFTP mode or status", Tags: []string{"users"}, Security: secured, DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *updateUserInput) (*createUserOutput, error) {
		p := principalFrom(ctx)
		u, err := s.loadUserFor(ctx, in.Login)
		if err != nil {
			return nil, err
		}
		b := in.Body
		if (b.Shell != nil || b.Status != "") && p.Role != store.RoleAdmin {
			return nil, huma.Error403Forbidden("administrator role required")
		}
		// An account being removed takes no more changes: a status put over
		// its mark would let a restore into the home the removal takes and
		// the applies of its sites back in (restoreRefused,
		// applySiteLocked), and a shell would queue a provision that makes
		// the unix user again once the removal is over. A removal asked for
		// after this read is caught by the write (UpdateUserChanges), which
		// comes before everything else the change does — the unix password,
		// the sessions, the provision: a refusal changed nothing.
		if u.Status == store.UserDeleting {
			return nil, accountBeingRemoved(u)
		}
		// Without its unix user yet: the provision of its creation waits,
		// runs or failed. A new password, a shell and its way into service
		// go in with a provision after it, which makes what is missing. An
		// administrator without one (mp setup makes it) has none to make.
		unmade := u.UnixUID == nil && (u.Status == store.UserPending || u.Role == store.RoleUser)
		// Only what the request changes goes in (UpdateUserChanges): a
		// suspension or the provision's activation made since this read
		// stays.
		var c store.UserChanges
		if b.Email != "" {
			u.Email = b.Email
			c.Email = &u.Email
		}
		if b.Password != "" {
			if err := checkNewPassword(u.Login, b.Password, unmade || u.UnixUID != nil); err != nil {
				return nil, err
			}
		}
		if b.Password != "" && p.UserID == u.ID {
			// Your own password needs the current one: whoever holds a stolen
			// session or token could otherwise set a new password and, with
			// it, turn two-factor sign-in off. Over the local socket the system
			// has already authenticated the account.
			if p.Via != "peercred" && u.PasswordHash != "" {
				if err := s.confirmPassword(ctx, u, b.CurrentPassword, "user.password", u.Login); errors.Is(err, errWrongPassword) {
					return nil, huma.Error403Forbidden("changing your own password needs your current password (current_password)")
				} else if err != nil {
					return nil, err
				}
			} else if wait, _ := s.limiter.take(clientOf(ctx).key); wait > 0 {
				// Nothing is asked here, but every new password takes a turn
				// at argon2 (auth.Checker), and one account that sets them
				// without end would leave none to the sign-ins of the others.
				return nil, tooMany("too many new passwords", wait)
			}
		}
		if b.Password != "" {
			h, err := s.hashPassword(ctx, b.Password)
			if err != nil {
				return nil, err
			}
			c.PasswordHash = &h
		}
		if b.Status != "" {
			// In service once its unix user is there, which the provision
			// queued below sees to (ActivateUser), and not before.
			u.Status = b.Status
			if unmade && b.Status == store.UserActive {
				u.Status = store.UserPending
			}
			c.Status = &u.Status
		}
		// The shell goes in with the provision that switches the host to it:
		// one equal to the shell read writes nothing, and queues nothing —
		// unless that provision failed. The record says what was asked for,
		// the host is as it was, and asking again is the way to repeat it.
		reprovision := false
		if b.Shell != nil && *b.Shell != u.Shell {
			u.Shell = *b.Shell
			c.Shell = &u.Shell
			reprovision = true
		} else if b.Shell != nil {
			if reprovision, err = s.provisionFailed(ctx, u.Login); err != nil {
				return nil, err
			}
		}
		if s.beforeChangeWrite != nil {
			s.beforeChangeWrite()
		}
		switch err := s.db.UpdateUserChanges(ctx, u.ID, c); {
		case errors.Is(err, store.ErrBeingRemoved):
			return nil, accountBeingRemoved(u)
		case errors.Is(err, store.ErrNotFound):
			return nil, huma.Error404NotFound("user not found")
		case err != nil:
			return nil, err
		}
		// The change is in: a removal asked for from here on came after it,
		// and takes the account with what it changed.
		if b.Password != "" {
			// The guesses so far were at the old one.
			s.accountLimit.forget(u.Login)
			s.againLimit.forget(againKey(nil, u.ID))
		}
		// A new password or a suspension ends the account's browser sessions;
		// whoever changes their own password keeps the session they did it from.
		// API tokens stay: they are separate credentials, revoked explicitly.
		// The token of a console command goes with its session.
		if b.Password != "" || b.Status == store.UserSuspended {
			keep := ""
			if p.UserID == u.ID && b.Status != store.UserSuspended {
				keep = p.SessionID
				if keep == "" {
					// mp user set in the web console: the session it was
					// typed in, and with it the running command's token.
					keep = p.ConsoleSession
				}
			}
			if n, err := s.db.DeleteUserSessions(ctx, u.ID, keep); err != nil {
				s.log.Warn("users: cannot end sessions", "account", u.Login, "err", err)
			} else if n > 0 {
				s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "user.sessions.end", Target: u.Login, IP: requestInfo(ctx).IP, Details: map[string]any{"sessions": n}})
			}
		}
		out := &createUserOutput{Status: http.StatusAccepted, Body: apitypes.UserWithJob{User: u}}
		// An administrator may have a unix user too, and its shell is as good
		// as anybody's; the one mp setup makes has none and gets none here.
		payload := userProvisionPayload{UserID: u.ID, Login: u.Login, Shell: u.Shell}
		if b.Password != "" && unmade && s.secrets != nil {
			payload.PasswordEnc, _ = s.secrets.Encrypt(b.Password)
		}
		if reprovision && (u.Role == store.RoleUser || u.UnixUID != nil || unmade) || unmade && (b.Password != "" || b.Shell != nil || b.Status == store.UserActive) {
			job, err := s.jobs.Enqueue(ctx, "user.provision", payload, jobs.WithLockKey("user:"+u.Login), jobs.WithRequestedBy(p.Login))
			if err != nil {
				return nil, err
			}
			out.Body.JobID = job.ID
		} else {
			out.Status = http.StatusOK
		}
		details := map[string]any{"password": b.Password != ""}
		if c.Shell != nil {
			details["shell"] = *c.Shell
		}
		if c.Status != nil {
			details["status"] = *c.Status
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "user.update", Target: u.Login, IP: requestInfo(ctx).IP, Details: details})
		// The unix password last: whatever fails here, the rest of the change
		// is in and is said to be.
		if b.Password != "" && u.UnixUID != nil {
			if err := s.agent.SetUnixPassword(ctx, u.Login, b.Password); err != nil {
				return nil, huma.Error502BadGateway("the change is saved and the panel password set, but the SFTP/SSH password is not: " + err.Error())
			}
		}
		// The account as stored: what went in together with what changed
		// beside it — a suspension, the provision's activation.
		if cur, err := s.db.GetUserByID(ctx, u.ID); err == nil {
			out.Body.User = cur
		}
		return out, nil
	})
}

// provisionFailed says whether the account's last provision did not go
// through: failed, was cancelled, or is no longer on record.
func (s *Server) provisionFailed(ctx context.Context, login string) (bool, error) {
	j, err := s.db.LastJob(ctx, "user.provision", "user:"+login)
	if errors.Is(err, store.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return j.Status == store.JobFailed || j.Status == store.JobCancelled, nil
}

type userProvisionPayload struct {
	UserID      int64  `json:"user_id"`
	Login       string `json:"login"`
	Shell       bool   `json:"shell"`
	PasswordEnc string `json:"password_enc,omitempty"`
}

const sftpGroup = "monopanel-sftp"

// refreshCLIGroup puts every account with shell access into the CLI group at
// startup: accounts made before the group existed would otherwise lose mp
// after the update, and the panel is the only thing that manages membership.
func (s *Server) refreshCLIGroup(ctx context.Context) {
	users, err := s.db.ListUsers(ctx)
	if err != nil {
		return
	}
	for _, u := range users {
		if !u.Shell || u.UnixUID == nil || u.Status != store.UserActive {
			continue
		}
		if _, err := s.agent.EnsureUnixUser(ctx, &agent.EnsureUnixUserRequest{Login: u.Login, Groups: []string{s.cfg.CLIGroup}}); err != nil {
			s.log.Warn("cli group membership", "login", u.Login, "err", err)
		}
	}
}

const sshdDropInHead = "# Generated by MonoPanel: SFTP-only clients are chrooted into their home.\n"

const sshdDropInGroup = `Match Group monopanel-sftp
    ChrootDirectory %h
    ForceCommand internal-sftp -u 0027
    PasswordAuthentication yes
    AllowTcpForwarding no
    X11Forwarding no
    PermitTunnel no
`

// sshdDropIn renders the drop-in: a block per guest whose SFTP session
// starts inside a shared folder (internal-sftp -d, a path inside the chroot),
// then the group block. sshd applies the first ForceCommand it meets in a
// matching block, so the per-user blocks come first and the group block
// still supplies the chroot and the rest. The Group criterion keeps the
// forced sftp away from an account that gets a shell later.
func (s *Server) sshdDropIn(ctx context.Context) (string, error) {
	entries, err := s.db.ListEntryShares(ctx)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(sshdDropInHead)
	for _, sh := range entries {
		fmt.Fprintf(&b, "# %s signs in straight into the shared folder %s (%s/%s).\nMatch User %s Group monopanel-sftp\n    ForceCommand internal-sftp -u 0027 -d /%s\n", sh.Login, sh.Name, sh.Domain, sh.Path, sh.Login, sh.Name)
	}
	b.WriteString(sshdDropInGroup)
	return b.String(), nil
}

// homeDirSpec is the account's home directory. An SFTP-only account is
// chrooted into it, and sshd refuses a ChrootDirectory that is not
// root-owned or is group-writable: root:<login> 0750 lets the client list
// the chroot root while data/ below stays theirs. A shell account owns its
// home. Every place that (re)creates the home goes through here — creating
// a site used to hand an SFTP-only home to the client, and sshd then turned
// the account away.
// sshDirSpec is the account's ~/.ssh, made by the panel: an SFTP-only home
// belongs to root and the client could not make it, and on EL one made by the
// client inherits the home's web-content label that sshd may not read.
func sshDirSpec(home, login string) agent.DirSpec {
	return agent.DirSpec{Path: filepath.Join(home, ".ssh"), Mode: 0o700, Owner: login, Group: login}
}

func homeDirSpec(home, login string, shell bool) agent.DirSpec {
	if !shell {
		return agent.DirSpec{Path: home, Mode: 0o750, Owner: "root", Group: login}
	}
	return agent.DirSpec{Path: home, Mode: 0o710, Owner: login, Group: login}
}

// sftpHomeGroupACL lets an SFTP-only client list the root of its chroot. A
// home that already carries ACLs keeps its old group entry through chmod
// (chmod only moves the mask): one that was 0710 would stay traversable but
// not listable, and SFTP clients greet the login with "permission denied".
const sftpHomeGroupACL = "g::r-x"

// refreshSFTPHomes gives SFTP-only accounts back a chroot sshd accepts: up to
// 0.8.11 creating a site handed the home over to the client, and the account
// could not log in until someone ran mp site fix. Idempotent; only the home
// directory itself is touched.
func (s *Server) refreshSFTPHomes(ctx context.Context) {
	users, err := s.db.ListUsers(ctx)
	if err != nil {
		return
	}
	var dirs []agent.DirSpec
	for _, u := range users {
		if u.Shell || u.UnixUID == nil || u.Home == "" || u.Status != store.UserActive {
			continue
		}
		dirs = append(dirs, homeDirSpec(u.Home, u.Login, false))
	}
	if len(dirs) == 0 {
		return
	}
	if _, err := s.agent.EnsureDirs(ctx, &agent.EnsureDirsRequest{Dirs: dirs}); err != nil {
		s.log.Warn("sftp homes", "err", err)
		return
	}
	for _, d := range dirs {
		if err := s.agent.SetACL(ctx, &agent.SetACLRequest{Path: d.Path, Entries: []string{sftpHomeGroupACL}}); err != nil {
			s.log.Warn("sftp home group entry", "home", d.Path, "err", err)
		}
	}
}

// ensureSSHConfig installs the sshd drop-in (validated with sshd -t). Only
// an sshd that runs is reloaded: one an administrator stopped (console or
// VPN access only) stays stopped, and reads the file at its next start.
func (s *Server) ensureSSHConfig(ctx context.Context) error {
	content, err := s.sshdDropIn(ctx)
	if err != nil {
		return err
	}
	_, err = s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{
		Files:     []agent.FileSpec{{Path: "/etc/ssh/sshd_config.d/monopanel.conf", Content: content, Mode: 0o644}},
		Validate:  [][]string{{"/usr/sbin/sshd", "-t"}},
		TryReload: []string{s.profile.SSHService()},
		Origin:    "ssh",
	})
	return err
}

// accountBeingRemoved is the answer to a change of an account whose removal
// is under way.
func accountBeingRemoved(u *store.User) error {
	return huma.Error409Conflict(fmt.Sprintf("the account %s is being removed", u.Login))
}

// jobUserProvision creates the unix user and the FASTPANEL-style home layout.
// Not for an account being removed or gone: one queued before the removal
// — the account's creation, a change of its shell — runs first, under the
// same key, and would make a home for the removal to purge (and an in-place
// restore to write into meanwhile); one queued after it would make the unix
// user and the home again, for nobody. An account by another login under
// the id is not the one the provision was queued for (jobUserDelete says
// why): the provision would record this account's unix user on it.
func (s *Server) jobUserProvision(ctx context.Context, jc *jobs.Context) error {
	var p userProvisionPayload
	if err := jc.Unmarshal(&p); err != nil {
		return err
	}
	u, err := s.db.GetUserByID(ctx, p.UserID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && p.Login != "" && u.Login != p.Login) {
		jc.Progress(100, "the account is gone: nothing to provision")
		return nil
	}
	if err != nil {
		return err
	}
	if u.Status == store.UserDeleting {
		jc.Progress(100, "the account "+u.Login+" is being removed: nothing to provision")
		return nil
	}
	if err := s.provisionUser(ctx, p, jc.Logf, jc.Progress); err != nil {
		return err
	}
	// Made by a provision that brought no password: one after a failure, the
	// password of the creation gone with it.
	if u.UnixUID == nil && p.PasswordEnc == "" && u.PasswordHash != "" {
		jc.Logf("warning: %s has no SFTP/SSH password yet: a new password (mp user set %s --password-stdin) sets both", u.Login, u.Login)
	}
	return nil
}

// provisionUser creates the unix side of an account: groups, user, home
// layout, SFTP chroot. Переезд между панелями делает ровно то же самое, только
// без своей задачи, поэтому тело живёт отдельно от обработчика.
func (s *Server) provisionUser(ctx context.Context, p userProvisionPayload, logf func(string, ...any), progress func(int, string)) error {
	progress(10, "groups")
	for _, g := range []string{s.cfg.WebGroup, sftpGroup, s.cfg.CLIGroup} {
		if _, err := s.agent.EnsureGroup(ctx, &agent.EnsureGroupRequest{Name: g, System: true}); err != nil {
			return err
		}
	}
	home := filepath.Join(s.cfg.WWWRoot, p.Login)
	shell := s.profile.NologinShell()
	// Shell access is also access to the local API socket (the CLI group);
	// an SFTP-only account has neither.
	groups, remove := []string{sftpGroup}, []string{s.cfg.CLIGroup}
	if p.Shell {
		shell = "/bin/bash"
		groups, remove = []string{s.cfg.CLIGroup}, []string{sftpGroup}
	}
	progress(30, "unix user")
	u, err := s.agent.EnsureUnixUser(ctx, &agent.EnsureUnixUserRequest{Login: p.Login, Home: home, Shell: shell, UpdateShell: true, CreateHome: true, Groups: groups, RemoveGroups: remove, Comment: "MonoPanel user"})
	if err != nil {
		return err
	}
	logf("unix user %s: uid=%d gid=%d created=%v shell=%s home=%s", p.Login, u.UID, u.GID, u.Created, shell, u.Home)
	if p.PasswordEnc != "" && s.secrets != nil {
		if pw, err := s.secrets.Decrypt(p.PasswordEnc); err == nil {
			if err := s.agent.SetUnixPassword(ctx, p.Login, pw); err != nil {
				return err
			}
			logf("SFTP/SSH password set")
		}
	}
	if err := s.ensureSSHConfig(ctx); err != nil {
		return fmt.Errorf("sshd configuration: %w", err)
	}
	progress(60, "home layout")
	// The shared folders of an account that gets a shell leave its home
	// before the home becomes the account's (moveUserShares); the agent
	// would refuse to hand over a home holding a mount point anyway.
	if p.Shell {
		if err := s.moveUserShares(ctx, p.UserID, true, logf); err != nil {
			return fmt.Errorf("shared folders: %w", err)
		}
	}
	// An account made over the home an earlier one by its login left —
	// root's since its removal without --purge (an older panel left it to
	// the old numeric owner) — gets the whole tree. The agent judges by the
	// home itself, not by whether this run made the user: a handover that
	// failed halfway (an immutable file, a step before it) leaves the home's
	// top as the removal left it (KeepTop), and the retry, or any later
	// provision, finds it so and does it again. The layout below then gives
	// the home itself its owner and mode.
	if u.HomeKept {
		ch, err := s.agent.Chown(ctx, &agent.ChownRequest{Path: home, Owner: p.Login, Group: p.Login, Recursive: true, KeepTop: true})
		if err != nil {
			return fmt.Errorf("the kept home %s: %w", home, err)
		}
		logf("the home %s kept from an earlier account %s is this account's again: %d objects handed over", home, p.Login, ch.Changed)
	}
	// Its site logs, if any were kept, come back the same way. The agent
	// changes only what is not in the account's group yet (an earlier
	// account's), so every provision may ask: one whose adoption failed is
	// adopted by the next.
	if res, err := s.agent.EnsureSiteLogs(ctx, &agent.SiteLogsRequest{Login: p.Login, Adopt: true}); err != nil {
		logf("warning: the site logs kept from an earlier account %s in %s: %v", p.Login, s.siteLogDir(p.Login), err)
	} else if res.Changed > 0 {
		logf("the site logs kept from an earlier account %s in %s are this account's again: %d set back", p.Login, res.Dir, res.Changed)
	}
	data := filepath.Join(home, "data")
	dirs := []agent.DirSpec{
		{Path: s.cfg.WWWRoot, Mode: 0o711, Owner: "root", Group: "root"},
		homeDirSpec(home, p.Login, p.Shell),
		sshDirSpec(home, p.Login),
		{Path: data, Mode: 0o750, Owner: p.Login, Group: p.Login},
		{Path: filepath.Join(data, "www"), Mode: 0o750, Owner: p.Login, Group: p.Login},
		{Path: filepath.Join(data, "tmp"), Mode: 0o700, Owner: p.Login, Group: p.Login},
		{Path: filepath.Join(data, "tmp", "sess"), Mode: 0o700, Owner: p.Login, Group: p.Login},
		{Path: filepath.Join(data, "bin"), Mode: 0o750, Owner: p.Login, Group: p.Login},
	}
	res, err := s.agent.EnsureDirs(ctx, &agent.EnsureDirsRequest{Dirs: dirs})
	if err != nil {
		return err
	}
	logf("directories created: %d; mode: %s", len(res.Created), map[bool]string{true: "SSH shell", false: "SFTP-only (chroot " + home + ")"}[p.Shell])
	// ...and those of an SFTP-only account come into the home once it is
	// root's again: a folder that does not move stays unmounted, and the
	// account is switched all the same.
	if !p.Shell {
		if err := s.moveUserShares(ctx, p.UserID, false, logf); err != nil {
			logf("warning: shared folders: %v", err)
		}
	}
	progress(90, "saving")
	// The unix identity goes in whatever the status: a removal asked for
	// meanwhile needs it to remove the unix user this made. Only an account
	// still pending becomes active (ActivateUser): one being removed stays
	// so, and a suspended one stays suspended — the provision of a change of
	// its shell, or of its creation, does not lift the suspension. Nor does
	// anything above: a suspension closes the panel to the account (its
	// sign-in, sessions, tokens and the local socket all want an active
	// account) and leaves its unix side — shell, password, sites, cron — as
	// it is, and the shell set here is the one asked for.
	was, err := s.db.GetUserByID(ctx, p.UserID)
	if err != nil {
		return err
	}
	if err := s.db.SetUserUnix(ctx, p.UserID, u.UID, u.GID, u.Home); err != nil {
		return err
	}
	switch status, err := s.db.ActivateUser(ctx, p.UserID); {
	case errors.Is(err, store.ErrBeingRemoved):
		logf("the account %s is being removed: it stays so, and its removal takes the unix user and the home", p.Login)
	case err != nil:
		return err
	case status == store.UserSuspended:
		logf("the account %s is suspended: it stays so (mp user set %s --status active lifts the suspension)", p.Login, p.Login)
	}
	if err := s.applySiteLogrotate(ctx); err != nil {
		logf("site log rotation not updated: %v", err)
	}
	s.guardFollowsAccount(ctx, p.Login, was.UnixUID == nil, logf)
	progress(100, "user ready")
	return nil
}

// panelActors are names the panel writes as the author of its own jobs and
// audit entries: an account by that name would see them as its own.
var panelActors = map[string]bool{"scheduler": true, "system": true}

// lookupSystemUser finds a unix account by name (a variable for tests).
var lookupSystemUser = user.Lookup

// loginTaken says what a login is that no new account may have, "" when it is
// free: for the accounts an administrator makes and for the imported ones
// alike. The account becomes a unix user, and one that is there — a system
// account of this server, somebody's own — would change its shell, home and
// groups and get the account's password; one that a service brings along
// later would be the account itself, the owner of everybody's mail for one.
//
// back: a unix user as the panel makes them (its home is the one the account
// gets) is the account of a panel that was here before, and an administrator
// may take it on again; an import may not, its login comes from the source.
func (s *Server) loginTaken(login string, back bool) string {
	switch {
	case panelActors[login]:
		return "a name the panel signs its own jobs and audit entries with"
	case s.serviceLogins()[login]:
		return "the name of a system account or group the panel's services use"
	}
	u, taken := s.lookUnixAccount(login)
	if u != nil {
		if uid, err := strconv.Atoi(u.Uid); err == nil && uid < systemUIDMax() {
			return fmt.Sprintf("a system account of this server (uid %d)", uid)
		}
	}
	if !taken || back && s.panelMade(u, login) {
		return ""
	}
	return "a unix user or group with this name already exists on this server and is not a panel account"
}

// lookUnixAccount finds the host's unix user of the name (Server.unixAccount).
func (s *Server) lookUnixAccount(name string) (*user.User, bool) {
	if s.unixAccount != nil {
		return s.unixAccount(name)
	}
	return hostUnixAccount(name)
}

// panelMade says whether a unix user is one as the panel makes them: its home
// is the one the account gets.
func (s *Server) panelMade(u *user.User, login string) bool {
	return u != nil && filepath.Clean(u.HomeDir) == filepath.Join(s.cfg.WWWRoot, login)
}

// unixUserLeft says whether the host has the unix user of an account without
// one on record: its provision made it and failed after that.
func (s *Server) unixUserLeft(login string) bool {
	u, _ := s.lookUnixAccount(login)
	return s.panelMade(u, login)
}

// serviceNamesCheck is the doctor's line about hosting accounts of a name
// that is a service's (serviceLogins), made before new ones were refused it;
// nil without any.
func (s *Server) serviceNamesCheck(ctx context.Context) *apitypes.Check {
	users, err := s.db.ListUsers(ctx)
	if err != nil {
		return nil
	}
	services := s.serviceLogins()
	var names []string
	for _, u := range users {
		if u.UnixUID != nil && services[u.Login] {
			names = append(names, u.Login)
		}
	}
	if len(names) == 0 {
		return nil
	}
	c := check("account names", "warn", fmt.Sprintf("%s: the name of a system account or group that the panel's services use. The service runs as the hosting account then, and the account's sites read what is the service's (vmail has everybody's mail), or it is not installed at all. Make an account of another name, move the sites and databases there and remove this one: mp user rm %s", strings.Join(names, ", "), names[0]))
	return &c
}

// hostUnixAccount finds the host's unix user of the name, nil without one,
// and says whether there is a user or a group of it.
func hostUnixAccount(name string) (*user.User, bool) {
	u, err := lookupSystemUser(name)
	if err != nil {
		u = nil
	}
	return u, unixAccountExists(name)
}

// systemUIDMax is the first uid of ordinary accounts (UID_MIN of
// /etc/login.defs, 1000 by default): below it live the system's own.
func systemUIDMax() int {
	b, err := os.ReadFile("/etc/login.defs")
	if err != nil {
		return 1000
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "UID_MIN" {
			if n, err := strconv.Atoi(f[1]); err == nil && n > 0 {
				return n
			}
		}
	}
	return 1000
}
