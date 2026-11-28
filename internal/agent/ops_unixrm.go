package agent

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// removeUnixUser deletes a client account created by the panel
// (internal/api/ops_users_delete.go). Only the panel's accounts — never
// root, a system account, the panel's service user or one in a privileged
// group — and the home only as a directory of the web root.
func (s *Server) removeUnixUser(ctx context.Context, req *RemoveUnixUserRequest) (*RemoveUnixUserResponse, error) {
	if !nameRe.MatchString(req.Login) || req.Login == "root" || req.Login == s.cfg.ServiceUser {
		return nil, &Error{Status: http.StatusBadRequest, Message: "invalid login"}
	}
	root := filepath.Clean(s.cfg.WWWRoot)
	if req.RemoveHome && (req.HomeUnder == "" || filepath.Clean(req.HomeUnder) != root) {
		return nil, notAllowed("removing a home under "+req.HomeUnder, "homes are directories of "+root)
	}
	resp := &RemoveUnixUserResponse{}
	home := filepath.Clean(req.Home)
	u, err := s.panelAccount(req.Login)
	switch {
	case errors.Is(err, errNoAccount):
		// already gone: only its home may be left, <www_root>/<login>
		if req.RemoveHome && req.Home != "" && home != filepath.Join(root, req.Login) {
			return nil, notAllowed("removing "+req.Home+" for "+req.Login, "the home of an account that is gone is "+filepath.Join(root, req.Login))
		}
	case err != nil:
		return nil, err
	default:
		if req.Home == "" {
			home = filepath.Clean(u.HomeDir)
		} else if req.RemoveHome && home != filepath.Clean(u.HomeDir) {
			return nil, notAllowed("removing "+req.Home+" for "+req.Login, "it is not the account's home ("+u.HomeDir+")")
		}
	}
	if req.RemoveHome && home != "" && home != "." {
		// os.RemoveAll would go into a shared folder mounted in the home and
		// take the site's files along: the folders go first, unit and mount
		// alike (sharemount.go).
		g, release, err := s.holdShareGuard()
		if err != nil {
			return nil, err
		}
		defer release()
		if m, ok := g.holding(home); ok {
			return nil, g.refuse("removing "+home, m)
		}
		if m, ok := mountedBelow(home); ok {
			return nil, &Error{Status: http.StatusConflict, Message: "removing " + home + " is not allowed: " + m + " is mounted there; remove the shared folders of " + req.Login + " first (or unmount it)"}
		}
	}
	// The ids the account had, for what its removal keeps (retireKept).
	oldUID, oldGID := -1, -1
	if u != nil {
		oldUID, _ = strconv.Atoi(u.Uid)
		oldGID, _ = strconv.Atoi(u.Gid)
	}
	if u != nil {
		uid, _ := strconv.Atoi(u.Uid)
		resp.Killed = killProcessesOf(uid)
		// userdel without -r: the home is removed below, because userdel
		// refuses directories not owned by the user (SFTP chroot homes are
		// root-owned) and exits non-zero for a missing mail spool too.
		if out, err := runArgv(ctx, nil, "userdel", req.Login); err != nil {
			if _, again := user.Lookup(req.Login); again == nil {
				return nil, &Error{Message: "userdel failed", Output: out}
			}
		}
		runArgv(ctx, nil, "groupdel", req.Login) //nolint:errcheck // usually gone with the user
		resp.Removed = true
		// Its ids go to no later account, wherever its files are (a home
		// moved elsewhere and symlinked back, files in /tmp): an account an
		// older panel made could be above every id the mark has.
		if id := max(oldUID, oldGID); id > 0 {
			unixIDMu.Lock()
			if err := writeUnixIDMark(s.unixIDMarkPath(), id); err != nil {
				s.log.Warn("the ids of a removed account are not kept", "login", req.Login, "id", id, "err", err)
			}
			unixIDMu.Unlock()
		}
	}
	if !req.RemoveHome {
		kept := filepath.Join(root, req.Login)
		if u != nil {
			kept = filepath.Clean(u.HomeDir)
		}
		s.retireKept(ctx, req.Login, kept, oldUID, oldGID, resp)
	}
	if req.RemoveHome && home != "" && home != "." {
		// A directory of the web root itself: its entry is in a root-owned
		// directory, so no account can swap it for a symlink meanwhile, and
		// os.RemoveAll follows none below it.
		if !filepath.IsAbs(home) || filepath.Dir(home) != root {
			return resp, &Error{Status: http.StatusForbidden, Message: "refusing to remove " + home + ": not a directory of " + root}
		}
		if s.inRestoreArea(home) {
			return resp, &Error{Status: http.StatusForbidden, Message: "refusing to remove " + home + ": " + s.restoreAreaErr(home).Error()}
		}
		if st, err := os.Lstat(home); err == nil {
			if st.Mode()&os.ModeSymlink != 0 {
				return resp, &Error{Status: http.StatusForbidden, Message: home + " is a symlink"}
			}
			if err := os.RemoveAll(home); err != nil {
				return resp, &Error{Message: "removing " + home, Output: err.Error()}
			}
			resp.HomeRemoved = true
		}
	}
	return resp, nil
}

// retireKept hands what a removal without --purge keeps to root: the home,
// root:root 0700 with the account's files in it root's, and the account's
// site logs. Its uid and gid are free now and go to no other account
// (unixids.go), but a numeric owner in a kept tree would still be the owner
// of whoever got the number some other way; and an account made again under
// the login gets the tree back (internal/api provisionUser). Only the
// account's own home, a directory of the web root, and not one in the
// restore area. When the account was gone already (a removal run again) its
// ids are those of the home's data directory, unless a user has that uid.
//
// It never fails the removal: the unix user is gone by now, and a removal
// stopped here would leave the account half-removed, with every retry
// stopping at the same place (a home moved elsewhere and symlinked back, an
// immutable file). What was left as it was is said in resp.Note, for the job
// log; the ids are the account's alone all the same.
func (s *Server) retireKept(ctx context.Context, login, home string, uid, gid int, resp *RemoveUnixUserResponse) {
	root := filepath.Clean(s.cfg.WWWRoot)
	if filepath.Dir(home) == root && !s.inRestoreArea(home) {
		s.retireKeptHome(ctx, root, home, uid, gid, resp)
	}
	logs := filepath.Join(filepath.Clean(s.cfg.LogDir), "sites", login)
	retired, err := retireSiteLogTree(ctx, filepath.Clean(s.cfg.LogDir), login, 0, 0, 0)
	resp.LogsRetired = retired
	switch {
	case err != nil && retired:
		resp.addNote("not every kept site log in " + logs + " is root's: " + err.Error())
	case err != nil:
		resp.addNote("the kept site logs in " + logs + " are left as they were: " + err.Error())
	}
}

// retireKeptHome is the home's part of retireKept.
func (s *Server) retireKeptHome(ctx context.Context, root, home string, uid, gid int, resp *RemoveUnixUserResponse) {
	if uid < 0 && gid < 0 {
		uid, gid = keptHomeIDs(home)
	}
	// Nothing of another account is walked into: a shared folder still
	// mounted below the home (its removal normally unmounts them first)
	// leaves the tree as it is, the home closed all the same.
	walk := true
	g, release, err := s.holdShareGuard()
	if err != nil {
		resp.addNote("the kept home " + home + " is left as it was: " + err.Error())
		return
	}
	if m, ok := g.holding(home); ok {
		walk = false
		resp.addNote("a shared folder's mount point is below " + home + " (" + m + "): only the home itself was closed")
	} else if m, ok := mountedBelow(home); ok {
		walk = false
		resp.addNote(m + " is mounted below " + home + ": only the home itself was closed")
	}
	retired, changed, err := retireHome(ctx, root, home, uid, gid, 0, 0, walk)
	release()
	resp.HomeRetired = retired
	switch {
	case errors.Is(err, errSymlinkInPath):
		resp.addNote(home + " is a symlink or not a directory: it is left as it is, and so is what it points to")
	case err != nil && retired:
		resp.addNote("the kept home " + home + " is closed (root:root, mode 0700), but some of the removed account's files in it keep its numeric owner: " + err.Error())
	case err != nil:
		resp.addNote("the kept home " + home + " is left as it was: " + err.Error())
	}
	if retired {
		s.log.Info("kept home handed to root", "home", home, "changed", changed, "err", err)
	}
}

// killProcessesOf sends SIGTERM to every process of uid, waits briefly and
// SIGKILLs what is left. Returns the number of processes signalled.
func killProcessesOf(uid int) int {
	pids := processesOf(uid)
	for _, pid := range pids {
		syscall.Kill(pid, syscall.SIGTERM) //nolint:errcheck
	}
	if len(pids) == 0 {
		return 0
	}
	for i := 0; i < 30; i++ {
		time.Sleep(100 * time.Millisecond)
		if len(processesOf(uid)) == 0 {
			return len(pids)
		}
	}
	for _, pid := range processesOf(uid) {
		syscall.Kill(pid, syscall.SIGKILL) //nolint:errcheck
	}
	time.Sleep(200 * time.Millisecond)
	return len(pids)
}

func processesOf(uid int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/status")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "Uid:") {
				f := strings.Fields(line)
				if len(f) > 1 && f[1] == strconv.Itoa(uid) {
					out = append(out, pid)
				}
				break
			}
		}
	}
	return out
}
