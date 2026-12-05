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
// administrator's policy-rc.d is moved aside for the run
// (policyRCDSavedPath), asked by the panel's for everything the panel's
// does not forbid, and put back after the run; without one the panel's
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
// each step ("looked", "put back", "moved aside"); an error fails the step.
// Tests have somebody else write a policy there meanwhile, or a step fail.
var policyRCDStep = func(step string) error { return nil }

// policyRCDMark is the second line of the panel's policy, by which the
// agent tells it from an administrator's — of this version or another.
const policyRCDMark = "# MonoPanel: the policy of the panel's own runs of apt-get"

// PolicyRCD is the policy. It answers 101 (forbidden) for a stop, restart,
// try-restart, reload or force-reload of a php-fpm KeepFPMEnv names while
// that php-fpm runs; a start, and anything asked of a php-fpm that does not
// run — a branch being installed, one an administrator stopped — goes on
// as without it. Every other answer is the administrator's policy's, moved
// to policyRCDSavedPath for the run, which decides for every other service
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
# policy-rc.d that was here before the run, which the agent moved to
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

// renameat2 is unix.Renameat2; tests take RENAME_NOREPLACE away.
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

// putPolicyRCD puts the panel's policy in place for a run: what an earlier
// agent left is put back first, an administrator's policy is moved aside,
// and the panel's is written next to it and renamed into place, so that no
// script reads half of it. When it fails, what it did is undone.
func (s *Server) putPolicyRCD() error {
	if err := s.restorePolicyRCD(); err != nil {
		return err
	}
	if err := policyRCDStep("put back"); err != nil {
		return err
	}
	dir := filepath.Dir(policyRCDPath)
	saved := false
	if there, err := exists(policyRCDPath); err != nil {
		return err
	} else if there {
		if err := renameNoReplace(policyRCDPath, policyRCDSavedPath); err != nil {
			return fmt.Errorf("moving the administrator's policy aside: %w", err)
		}
		saved = true
	}
	undo := func(err error) error {
		if saved {
			if rerr := renameNoReplace(policyRCDSavedPath, policyRCDPath); rerr != nil {
				return errors.Join(err, fmt.Errorf("the administrator's policy-rc.d stays as %s: %w", policyRCDSavedPath, rerr))
			}
		}
		return err
	}
	if err := policyRCDStep("moved aside"); err != nil {
		return undo(err)
	}
	f, err := os.CreateTemp(dir, ".policy-rc.d.monopanel-*")
	if err != nil {
		return undo(err)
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
	if err == nil {
		err = renameNoReplace(tmp, policyRCDPath)
	}
	if err != nil {
		os.Remove(tmp) //nolint:errcheck // a half-written policy is no policy
		return undo(err)
	}
	return nil
}

// restorePolicyRCD puts things back as they were before the panel's policy:
// the administrator's moved aside back in place (over the panel's), or the
// panel's removed when there was none, and a copy of the panel's an agent
// stopped in the middle of writing removed. A policy somebody else put in
// place meanwhile stays, and so does the administrator's moved aside then,
// for an administrator to look at: nothing of theirs is written over.
func (s *Server) restorePolicyRCD() error {
	dir := filepath.Dir(policyRCDPath)
	if tmps, _ := filepath.Glob(filepath.Join(dir, ".policy-rc.d.monopanel-*")); len(tmps) > 0 {
		for _, t := range tmps {
			if ours, _ := isPanelPolicyRCD(t); ours {
				os.Remove(t) //nolint:errcheck // a copy nothing runs
			}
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
	case !ours && saved:
		return fmt.Errorf("%s is not the panel's, and the policy-rc.d the panel moved aside is still %s: both are left as they are", policyRCDPath, policyRCDSavedPath)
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
