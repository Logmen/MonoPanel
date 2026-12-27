package api

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"monopanel/internal/peercred"
)

// webWorkerRe names the processes a compromised site runs as: PHP under
// php-fpm or php-cgi, Apache and nginx workers. A request that reaches the
// local socket from one of them — directly, or through exec() a few processes
// down — is a site talking to the panel with its owner's rights, not a person.
var webWorkerRe = regexp.MustCompile(`^(php-fpm|php-cgi|php[0-9.]*-fpm|apache2|httpd|nginx)`)

// webUnitRe names the services such processes belong to: every php-fpm —
// php8.4-fpm, php84-php-fpm, php-fpm — with Apache and nginx, instances of
// their templates among them, and all that is the panel's own: the accounts'
// Apaches, php-fpms, apps and Valkeys, and the agent, which runs the
// accounts' PHP for the panel (WP-CLI, Composer).
var webUnitRe = regexp.MustCompile(`^(.*php.*fpm.*|(apache2|httpd|nginx)([-@].*)?|monopanel-.*)\.service$`)

// userManagerRe is the service a user's own units run in; what they are
// called is up to the user.
var userManagerRe = regexp.MustCompile(`^user@[0-9]+\.service$`)

// procRoot is /proc; tests point it at a fake tree.
var procRoot = "/proc"

// peerKind is what a caller on the local socket is.
type peerKind int

const (
	// peerOwner is the account itself: somebody signed in over SSH, a cron
	// job, a service of the user's own or one the administrator made.
	peerOwner peerKind = iota
	// peerWeb is a site or an app of the account.
	peerWeb
	// peerUnseen is a process that cannot be looked at: gone already, or
	// hidden (/proc mounted with hidepid).
	peerUnseen
)

// peerOf looks at the process that called. The control group says what
// service a process belongs to and stays with it whatever happens to its
// parents: a program that a site's PHP started and that outlived PHP is
// still in php-fpm's. The ancestry is looked at beside it: on a host where
// the control groups say nothing (no systemd hierarchy among them) it is all
// there is, and a web server started by hand is in the session of whoever
// started it.
func peerOf(pid int) peerKind {
	web, ok := inWebUnit(pid)
	if !ok {
		return peerUnseen
	}
	if web || fromWebWorker(pid) {
		return peerWeb
	}
	return peerOwner
}

// inWebUnit reports whether the control group of a process is that of a web
// service (webUnitRe); ok is false when there is no such process to look at.
// A dead one that still has its entry is no caller either: its connection is
// in the hands of some other process.
func inWebUnit(pid int) (web, ok bool) {
	st, ok := procStatus(pid)
	if !ok || st.dead {
		return false, false
	}
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return false, false
	}
	for line := range strings.Lines(string(b)) {
		// hierarchy:controllers:path. systemd keeps its units in the unified
		// hierarchy (0::/…) or, with cgroup v1, in name=systemd, and in the
		// controllers' ones too: whichever names a web service counts.
		_, rest, _ := strings.Cut(strings.TrimSpace(line), ":")
		_, path, _ := strings.Cut(rest, ":")
		for seg := range strings.SplitSeq(path, "/") {
			if userManagerRe.MatchString(seg) {
				break
			}
			if webUnitRe.MatchString(seg) {
				return true, true
			}
		}
	}
	return false, true
}

// fromWebWorker reports whether pid or one of its ancestors is a web worker.
// The walk stops at init, after 64 steps, or at a process that has already
// gone (its status is unreadable): an ancestry cut short is not a reason to
// refuse, the control group has been looked at.
func fromWebWorker(pid int) bool {
	for step := 0; step < 64 && pid > 1; step++ {
		st, ok := procStatus(pid)
		if !ok {
			return false
		}
		if webWorkerRe.MatchString(st.name) {
			return true
		}
		pid = st.ppid
	}
	return false
}

type procState struct {
	name string
	ppid int
	dead bool
}

// procStatus reads the name, the parent and the state of a process from
// /proc/<pid>/status, which is readable whoever owns the process.
func procStatus(pid int) (st procState, ok bool) {
	f, err := os.Open(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
	if err != nil {
		return st, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		key, value, found := strings.Cut(sc.Text(), ":")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "Name":
			st.name = value
		case "PPid":
			st.ppid, _ = strconv.Atoi(value)
		case "State":
			st.dead = strings.HasPrefix(value, "Z") || strings.HasPrefix(value, "X")
		}
	}
	return st, st.name != ""
}

type peerKindKey struct{}

// peerConnContext puts the caller's credentials and what it is into the
// context of its connection. It is looked at once, as it calls: a process id
// is another program's some time after the caller has ended, and the
// connection may be in the hands of a third one by then.
func peerConnContext(ctx context.Context, c net.Conn) context.Context {
	ctx = peercred.ConnContext(ctx, c)
	if cred, ok := peercred.FromContext(ctx); ok && cred.UID != 0 {
		ctx = context.WithValue(ctx, peerKindKey{}, peerOf(int(cred.PID)))
	}
	return ctx
}

// peerKindOf is what the caller on the local socket is.
func peerKindOf(ctx context.Context, cred *peercred.Cred) peerKind {
	if k, ok := ctx.Value(peerKindKey{}).(peerKind); ok {
		return k
	}
	return peerOf(int(cred.PID))
}
