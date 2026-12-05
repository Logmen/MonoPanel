package agent

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The panel's own runs of apt-get that install or upgrade packages of a
// running PHP branch on Debian and Ubuntu keep the packages' scripts from
// stopping, restarting or reloading its php-fpm: every php8.x-fpm upgrade
// restarted it twice — its postinst, then the trigger on the branch's
// conf.d that php-maintscript-helper sets off for every module it enables,
// enabled before or not —, and every restart cuts the requests that run.
// The panel reloads the branch itself once the run is over, which lets them
// finish.
//
// The maintainer scripts drive services through invoke-rc.d and
// deb-systemd-invoke, which ask /usr/sbin/policy-rc.d first — that path
// alone: neither takes another from the environment on any release the
// panel supports. So for such a run the agent puts the panel's policy
// there, under pkgMu and after every other run of the package manager is
// over (waitPkgRuns), and names the units in the run's environment
// (KeepFPMEnv), so that the policy holds nothing for anybody else. An
// administrator's policy-rc.d is kept aside for the run
// (policyRCDSavedPath), with no moment without a policy in place, asked by
// the panel's for everything the panel's does not forbid, and put back
// after the run, the same file; without one the panel's
// answers as invoke-rc.d decides without a policy. Should the agent stop in
// the middle of the run, its next start (once no run is going) or its next
// run of the package manager puts things back (restorePolicyRCD): the
// panel's policy is told by its second line (policyRCDMark).

// KeepFPMEnv names, in the environment of the run, the units of php-fpm the
// policy keeps running ("php8.4-fpm php8.3-fpm").
const KeepFPMEnv = "MONOPANEL_KEEP_FPM"

// The policy's paths; tests replace them.
var (
	policyRCDPath      = "/usr/sbin/policy-rc.d"
	policyRCDSavedPath = "/usr/sbin/policy-rc.d.monopanel-saved"
)

// policyRCDStep is called as putPolicyRCD and restorePolicyRCD go, after
// each step ("looked", "put back", "kept aside"); an error fails the step.
// Tests have somebody else write a policy there meanwhile, or a step fail.
var policyRCDStep = func(step string) error { return nil }

// policyRCDMark is the second line of the panel's policy, by which the
// agent tells it from an administrator's — of this version or another.
const policyRCDMark = "# MonoPanel: the policy of the panel's own runs of apt-get"

// PolicyRCD is the policy. It answers 101 (forbidden) for a stop, restart,
// try-restart, reload or force-reload of a php-fpm KeepFPMEnv names while
// that php-fpm runs; a start, and anything asked of a php-fpm that does not
// run — a branch being installed, one an administrator stopped — goes on
// as without it. Every other answer is the administrator's policy's, kept
// as policyRCDSavedPath for the run, which decides for every other service
// as before, and whose 101 stands for php-fpm as well; without one, 0 — but
// 101 for an action invoke-rc.d puts in parentheses, which it does when its
// own check refuses the action (a unit neither enabled nor running), and a
// policy's 0 would override that. invoke-rc.d calls it with the init
// script's name ("php8.4-fpm"), --quiet before it at times, the action (the
// fallback actions after it in the same word) and the runlevel;
// deb-systemd-invoke with the unit's name ("php8.4-fpm.service") and the
// action.
const PolicyRCD = `#!/bin/sh
` + policyRCDMark + ` (Debian, Ubuntu).
#
# The panel's agent puts this file in place for the runs of apt-get that
# install or upgrade packages of its PHP branches, and names in
# MONOPANEL_KEEP_FPM the php-fpm units of those branches. While one of those
# php-fpm runs, the packages' scripts do not stop, restart or reload it: a
# restart cuts the requests that run, and the panel reloads the branch itself
# once the run is over, which lets them finish. Everything else goes to the
# policy-rc.d that was here before the run, which the agent keeps as
# /usr/sbin/policy-rc.d.monopanel-saved, or is decided as without one. After
# the run the agent puts that one back, or removes this file; should the
# agent stop in the middle, it does so at its next start or run of apt-get.
held() {
	while [ "${1:-}" = --quiet ]; do
		shift
	done
	unit=${1%.service}
	case $unit in
	php[0-9]*-fpm) ;;
	*) return 1 ;;
	esac
	case " ${MONOPANEL_KEEP_FPM:-} " in
	*" $unit "*) ;;
	*) return 1 ;;
	esac
	case ${2%% *} in
	stop | restart | try-restart | reload | force-reload) ;;
	*) return 1 ;;
	esac
	systemctl is-active --quiet "$unit.service"
}
if held "$@"; then
	exit 101
fi
if [ -x /usr/sbin/policy-rc.d.monopanel-saved ]; then
	exec /usr/sbin/policy-rc.d.monopanel-saved "$@"
fi
# As without a policy-rc.d: invoke-rc.d puts an action in parentheses when
# its own check refuses it.
while [ "${1:-}" = --quiet ]; do
	shift
done
case ${2:-} in
"("*) exit 101 ;;
esac
exit 0
`

// isPanelPolicyRCD tells the panel's policy (policyRCDMark) at path: a plain
// file, not a link.
func isPanelPolicyRCD(path string) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return false, err
	}
	head := []byte("#!/bin/sh\n" + policyRCDMark)
	b := make([]byte, len(head))
	n, err := io.ReadFull(f, b)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return false, err
	}
	return bytes.Equal(b[:n], head), nil
}

// exists tells whether there is anything at path, a link included.
func exists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// renameat2 is unix.Renameat2; tests take RENAME_NOREPLACE and
// RENAME_EXCHANGE away.
var renameat2 = unix.Renameat2

// renameNoReplace renames old to new unless new exists: an administrator's
// policy is never written over.
func renameNoReplace(oldPath, newPath string) error {
	err := renameat2(unix.AT_FDCWD, oldPath, unix.AT_FDCWD, newPath, unix.RENAME_NOREPLACE)
	if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOSYS) {
		return err
	}
	// a file system without RENAME_NOREPLACE: the agent alone renames here
	if there, err := exists(newPath); err != nil || there {
		return errors.Join(err, &os.LinkError{Op: "rename", Old: oldPath, New: newPath, Err: fs.ErrExist})
	}
	return os.Rename(oldPath, newPath)
}

// sameFile tells whether a and b are names of one file; a link is not
// followed.
func sameFile(a, b string) bool {
	sa, err := os.Lstat(a)
	if err != nil {
		return false
	}
	sb, err := os.Lstat(b)
	return err == nil && os.SameFile(sa, sb)
}

// errPolicyRCDReplaced is somebody else's policy-rc.d put in place while the
// agent put the panel's there.
var errPolicyRCDReplaced = errors.New("somebody else put a policy-rc.d in place meanwhile")

// writePanelPolicyRCD writes the panel's policy next to policyRCDPath under
// a name of its own, executable and on disk, for a rename to put it in
// place whole: no script reads half of it.
func writePanelPolicyRCD() (string, error) {
	f, err := os.CreateTemp(filepath.Dir(policyRCDPath), ".policy-rc.d.monopanel-*")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	_, err = f.WriteString(PolicyRCD)
	if err == nil {
		err = f.Chmod(0o755)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp) //nolint:errcheck // a half-written policy is no policy
		return "", err
	}
	return tmp, nil
}

// dropPolicyRCDCopy removes what is left under the name the panel's policy
// is written under (writePanelPolicyRCD): a copy of the panel's, or a second
// name of the administrator's policy kept aside — what putPolicyRCD's
// exchange leaves there, or an agent stopped before it removed it. Anything
// else stays.
func dropPolicyRCDCopy(tmp string) {
	if ours, _ := isPanelPolicyRCD(tmp); ours || sameFile(tmp, policyRCDSavedPath) {
		os.Remove(tmp) //nolint:errcheck // a copy nothing runs
	}
}

// putPolicyRCD puts the panel's policy in place for a run: what an earlier
// agent left is put back first, and the panel's is written next to the
// place. An administrator's policy gets a second name first — a hard link,
// of the link itself when it is one —, policyRCDSavedPath, and the panel's
// then takes the place of it in one step (RENAME_EXCHANGE): a script that
// asks meanwhile finds one policy or the other, never none, and an agent
// stopped in between leaves the administrator's in place. When it fails,
// what it did is undone; nothing of anybody's is written over.
func (s *Server) putPolicyRCD() error {
	if err := s.restorePolicyRCD(); err != nil {
		return err
	}
	if err := policyRCDStep("put back"); err != nil {
		return err
	}
	tmp, err := writePanelPolicyRCD()
	if err != nil {
		return err
	}
	defer dropPolicyRCDCopy(tmp)
	if there, err := exists(policyRCDPath); err != nil {
		return err
	} else if !there {
		return renameNoReplace(tmp, policyRCDPath)
	}
	if err := unix.Linkat(unix.AT_FDCWD, policyRCDPath, unix.AT_FDCWD, policyRCDSavedPath, 0); err != nil {
		return fmt.Errorf("keeping the administrator's policy-rc.d as %s: %w", policyRCDSavedPath, err)
	}
	// undo takes the second name away again while it is one: the
	// administrator's stays where it is. When somebody else's took its
	// place meanwhile, the administrator's stays aside for an administrator
	// to look at.
	undo := func(err error) error {
		if !sameFile(policyRCDPath, policyRCDSavedPath) {
			return errors.Join(err, fmt.Errorf("the administrator's policy-rc.d stays as %s", policyRCDSavedPath))
		}
		if rerr := os.Remove(policyRCDSavedPath); rerr != nil {
			return errors.Join(err, rerr)
		}
		return err
	}
	if err := policyRCDStep("kept aside"); err != nil {
		return undo(err)
	}
	err = renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, policyRCDPath, unix.RENAME_EXCHANGE)
	switch {
	case errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS):
		// A file system without RENAME_EXCHANGE: over the administrator's
		// at once, while it is the one kept aside.
		if !sameFile(policyRCDPath, policyRCDSavedPath) {
			return undo(errPolicyRCDReplaced)
		}
		if err := os.Rename(tmp, policyRCDPath); err != nil {
			return undo(err)
		}
		return nil
	case err != nil:
		return undo(err)
	}
	// tmp is the policy that was in place now: the administrator's, a second
	// name of the one kept aside, which the deferred drop removes — unless
	// somebody else's took its place between the two steps, which goes back.
	if sameFile(tmp, policyRCDSavedPath) {
		return nil
	}
	if err := renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, policyRCDPath, unix.RENAME_EXCHANGE); err != nil {
		return fmt.Errorf("%w, and it could not go back: it is %s now, the panel's is in place: %w", errPolicyRCDReplaced, tmp, err)
	}
	return undo(errPolicyRCDReplaced)
}

// restorePolicyRCD puts things back as they were before the panel's policy:
// the administrator's kept aside back in place (over the panel's), or the
// panel's removed when there was none; what an agent stopped in the middle
// of putPolicyRCD left — a copy of the panel's, a second name of the
// administrator's — is removed. A policy somebody else put in place
// meanwhile stays, and so does the administrator's kept aside then, for an
// administrator to look at: nothing of theirs is written over.
func (s *Server) restorePolicyRCD() error {
	dir := filepath.Dir(policyRCDPath)
	if tmps, _ := filepath.Glob(filepath.Join(dir, ".policy-rc.d.monopanel-*")); len(tmps) > 0 {
		for _, t := range tmps {
			dropPolicyRCDCopy(t)
		}
	}
	saved, err := exists(policyRCDSavedPath)
	if err != nil {
		return err
	}
	ours, err := isPanelPolicyRCD(policyRCDPath)
	if serr := policyRCDStep("looked"); serr != nil {
		return serr
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if !saved {
			return nil
		}
		if err := renameNoReplace(policyRCDSavedPath, policyRCDPath); err != nil {
			return fmt.Errorf("putting the administrator's policy-rc.d back: %w", err)
		}
	case err != nil:
		return err
	case saved && sameFile(policyRCDPath, policyRCDSavedPath):
		// An agent stopped between the two steps of putPolicyRCD: the
		// administrator's is in place — whatever it says, as the panel's
		// is never linked —, and its second name goes.
		if err := os.Remove(policyRCDSavedPath); err != nil {
			return err
		}
		s.log.Info("the second name the panel gave the administrator's policy-rc.d is removed", "path", policyRCDSavedPath)
		return nil
	case !ours && saved:
		return fmt.Errorf("%s is not the panel's, and the policy-rc.d the panel kept aside is still %s: both are left as they are", policyRCDPath, policyRCDSavedPath)
	case !ours:
		return nil
	case saved:
		// over the panel's at once: no script finds no policy in between
		if err := os.Rename(policyRCDSavedPath, policyRCDPath); err != nil {
			return fmt.Errorf("putting the administrator's policy-rc.d back: %w", err)
		}
	default:
		if err := os.Remove(policyRCDPath); err != nil {
			return err
		}
	}
	if saved {
		s.log.Info("the administrator's policy-rc.d is back in place of the panel's", "path", policyRCDPath)
	} else {
		s.log.Info("the panel's policy-rc.d is removed", "path", policyRCDPath)
	}
	return nil
}
