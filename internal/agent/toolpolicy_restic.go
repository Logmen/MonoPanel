package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/sys/unix"

	"monopanel/internal/config"
	"monopanel/internal/resticrepo"
	"monopanel/internal/secrets"
)

// RestoreDir is where a snapshot restored aside lands, as
// <RestoreDir>/<snapshot>: root's alone. Under the API's data directory the
// service user could swap the directory for a symlink while restic writes,
// and restic would write the snapshot — whose content the API chooses, it
// holds the repository's password — wherever the link points. An in-place
// restore of the trees outside the web root is staged here too; what goes
// into the web root is staged in the web root's restore area
// (restore_staging.go).
//
// It lies in the agent's default state directory (config.DefaultAgentStateDir):
// the API names it as the target of the restore and has no other way to know
// a state directory the agent's configuration moved.
const RestoreDir = config.DefaultAgentStateDir + "/restore"

// resticCacheDir is restic's cache, root's alone for the same reason: the
// API names one in its own data directory, and the agent ignores that.
const resticCacheDir = "/var/cache/monopanel-agent/restic"

// resticTmpDir is restic's temporary directory (TMPDIR) in its sandbox,
// root's alone: the packs on their way to the repository. The sandbox
// grants restic no /tmp.
const resticTmpDir = "/var/cache/monopanel-agent/restic-tmp"

var (
	resticSnapshotRe = regexp.MustCompile(`^([0-9a-f]{8,64}|latest)$`)
	resticScopeRe    = regexp.MustCompile(`^scope=(server|user:[a-z_][a-z0-9_-]{0,31}|site:[A-Za-z0-9][A-Za-z0-9.-]{0,252}|db:[A-Za-z0-9_][A-Za-z0-9_-]{0,63})$`)
	resticKeepRe     = regexp.MustCompile(`^[0-9]{1,4}$`)
	resticWithinRe   = regexp.MustCompile(`^[1-9][0-9]{0,2}d$`)
	envKeyRe         = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

// resticEnvPrefixes are the variables a repository's credentials come in.
var resticEnvPrefixes = []string{"RESTIC_", "AWS_", "B2_", "AZURE_", "GOOGLE_", "OS_", "SWIFT_"}

// planRestic: the repository's snapshots, its config (does it exist), init,
// unlock, a backup of what the panel backs up, retention by scope (a backup's tags:
// its paths change from run to run with the dumps' directory), the entries of one
// directory of a snapshot (ls, for picking what to restore), and a restore
// aside or in place (internal/api/ops_backup.go). -o/--option (sftp.command and
// rclone.program run a program), --password-command, --repository-file,
// --cache-dir, --files-from, --stdin-from-command and the rest are not
// among them.
func (s *Server) planRestic(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	env, err := s.resticEnv(c.env)
	if err != nil {
		return nil, err
	}
	plan := &toolPlan{args: c.args, env: env, prepare: s.ensureResticCache}
	a := c.args
	var sources []*os.File
	switch {
	case equalArgs(a, []string{"snapshots", "--json", "--tag", "monopanel"}):
		plan.list = true
	case equalArgs(a, []string{"cat", "config"}),
		equalArgs(a, []string{"init"}),
		// The locks of runs that are over: restic takes off those whose
		// process is gone or that nobody has renewed for half an hour, and
		// leaves the others. One that stays keeps the retention out for good.
		equalArgs(a, []string{"unlock"}):
	case len(a) >= 12 && a[0] == "forget" && a[1] == "--prune" && a[2] == "--tag" && a[3] == "monopanel" &&
		a[4] == "--group-by" && a[5] == "host,tags" &&
		a[6] == "--keep-daily" && resticKeepRe.MatchString(a[7]) && a[8] == "--keep-weekly" && resticKeepRe.MatchString(a[9]) &&
		a[10] == "--keep-monthly" && resticKeepRe.MatchString(a[11]) && resticForgetRest(a[12:]):
		// Retention runs after every backup, and the cache is the agent's:
		// restic drops the cache directories of repositories it has not
		// opened for 30 days — those of targets removed while their
		// repository was out of reach, or before the panel removed caches
		// along with their target (resticCacheEntry).
		plan.args = append(append([]string{}, a...), "--cleanup-cache")
	case len(a) >= 7 && a[0] == "backup" && a[1] == "--json" && a[2] == "--tag" && a[3] == "monopanel" && a[4] == "--tag" && resticScopeRe.MatchString(a[5]):
		for _, p := range a[6:] {
			if err := s.resticBackupPath(p); err != nil {
				return nil, err
			}
		}
		if s.landlock > 0 {
			if sources, err = s.pinBackupSources(a[6:]); err != nil {
				return nil, err
			}
		}
		// The restore area is the agent's, not the web root's: a backup of
		// the web root that saved an in-place restore staged there would
		// restore it in place later, too.
		if area := s.restoreArea(); slices.ContainsFunc(a[6:], func(p string) bool { return below(area, p) }) {
			plan.args = append(append([]string{}, a...), "--exclude="+resticPattern(area))
		}
		plan.wrap = s.excessRun(plan, a[6:])
	case len(a) == 4 && a[0] == "ls" && a[1] == "--json":
		// One directory's entries, its subdirectories not walked: names,
		// sizes and times of what the snapshot holds there, no content.
		if !resticSnapshotRe.MatchString(a[2]) || !cleanAbs(a[3]) {
			return nil, refuseArgs("restic", a, "restic ls --json <snapshot> <absolute directory>")
		}
	case len(a) >= 4 && a[0] == "restore":
		if _, err := s.planResticRestore(plan); err != nil {
			return nil, err
		}
	default:
		return nil, refuseArgs("restic", a, "not a form the panel uses")
	}
	s.sandboxRestic(plan, sources)
	return plan, nil
}

// resticBackupPath accepts what internal/api/ops_backup.go backupPaths
// backs up: the web root (or a home, or a site in it), the panel's
// configuration, its certificates and ACME account directories, and the
// dumps of the run. Anything else would hand the API a copy of /etc/shadow
// or /root.
//
// restic resolves the directories on the way to a path itself, and a symlink
// among them — one an account left in its home, or the API in its data
// directory — would have it back up the link's target instead: those
// directories are walked first without following one (restic keeps a path
// that is itself a symlink as the symlink). The walk checks, it does not pin:
// an account that swaps a directory of its own for a symlink between the
// walk and restic's open can still win that race — which the sandbox
// restic runs in closes (restic_sandbox.go): it reads below the paths as
// pinned here (pinBackupSources) and nowhere else, whatever its paths
// resolve through by then, and in the web root it follows no symlink.
func (s *Server) resticBackupPath(p string) error {
	refuse := func(why string) error { return notAllowed("a backup of "+p, why) }
	if !cleanAbs(p) {
		return refuse("a clean absolute path")
	}
	root := s.resticBackupRoot(p)
	if root == "" {
		return refuse("the panel backs up the web root, its configuration, certificates, the mail store and the run's dumps")
	}
	if s.inRestoreArea(p) {
		return refuse(s.restoreAreaErr(p).Error())
	}
	dir := filepath.Dir(p)
	if !atOrBelow(dir, root) {
		return nil // the tree itself: nothing of anybody else's on the way
	}
	fd, err := openDirBelow(root, dir, false, 0)
	if err != nil {
		return refuse(err.Error())
	}
	unix.Close(fd) //nolint:errcheck // a directory opened for reading
	return nil
}

// resticForgetRest says whether that may stand at the end of a forget: whose
// snapshots it is about, and how many days nothing goes of.
func resticForgetRest(a []string) bool {
	if len(a) >= 2 && a[0] == "--host" && ResticHost(a[1]) {
		a = a[2:]
	}
	return len(a) == 0 || len(a) == 2 && a[0] == "--keep-within" && resticWithinRe.MatchString(a[1])
}

// ResticHost says whether forget takes name as the host whose snapshots it is
// about: what a machine may be called, or a target's RESTIC_HOST.
func ResticHost(name string) bool {
	return name != "" && len(name) <= 255 && name[0] != '-' && !strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) })
}

// resticBackupRoot is the tree among those resticBackupPath accepts that p
// lies in, "" for none: the web root, the configuration directory, the mail
// store (the Maildirs; the DKIM keys, which sign as the domain, stay out of
// the repository), or the data directory for its certificates, ACME account
// and a run's dumps.
func (s *Server) resticBackupRoot(p string) string {
	dir, base := filepath.Dir(p), filepath.Base(p)
	switch {
	case atOrBelow(p, s.cfg.WWWRoot):
		return s.cfg.WWWRoot
	case atOrBelow(p, mailStore):
		return mailStore
	case atOrBelow(p, s.cfg.ConfigDir):
		return s.cfg.ConfigDir
	case p == filepath.Join(s.cfg.DataDir, "certs"), p == filepath.Join(s.cfg.DataDir, "acme"):
		return s.cfg.DataDir
	case filepath.Dir(dir) == s.backupTmpDir() && backupRunRe.MatchString(filepath.Base(dir)) &&
		(base == "panel.db" || strings.HasSuffix(base, ".sql") && dbNameRe.MatchString(strings.TrimSuffix(base, ".sql"))):
		return s.cfg.DataDir
	}
	return ""
}

// resticPattern is p as a pattern of restic's --exclude, which matches with
// filepath.Match: a path matches itself only once its wildcards are escaped.
func resticPattern(p string) string {
	var b strings.Builder
	for i := range len(p) { // bytes: a name need not be UTF-8
		if strings.IndexByte(`*?[\`, p[i]) >= 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(p[i])
	}
	return b.String()
}

// resticEnv vets the repository's environment: the repository, its password
// and the credentials of its backend. A *_COMMAND variable runs a program,
// a *_FILE one has root read a file of the caller's choosing (restic prints
// a repository read from one), the two that name certificates are held to
// files with certificates that an administrator put in their place
// (holdsCertificates), and the cache is the agent's own.
func (s *Server) resticEnv(env []string) ([]string, error) {
	out := make([]string, 0, len(env)+1)
	repo := ""
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		if !ok || !envKeyRe.MatchString(k) || strings.ContainsAny(v, "\n\x00") {
			return nil, notAllowed("the environment entry "+strconv.Quote(k), "a NAME=value pair without newlines")
		}
		prefixed := false
		for _, pre := range resticEnvPrefixes {
			prefixed = prefixed || strings.HasPrefix(k, pre)
		}
		switch {
		case !prefixed:
			return nil, notAllowed("the environment variable "+k+" for restic", "only RESTIC_* and the credentials of the backends")
		case strings.HasSuffix(k, "_COMMAND"):
			return nil, notAllowed("the environment variable "+k, "it runs a program as root")
		case strings.HasSuffix(k, "_FILE"), strings.HasPrefix(k, "RESTIC_FROM_"), k == "AWS_PROFILE", k == "GOOGLE_APPLICATION_CREDENTIALS":
			return nil, notAllowed("the environment variable "+k, "it has root read a file or a profile of its own")
		case k == "RESTIC_CACERT" && v != "":
			for _, p := range strings.Split(v, ",") { // as restic reads it
				if !s.holdsCertificates(p, false) {
					return nil, notAllowed(k+" "+strconv.Quote(p), "it has to be a file with CA certificates where only root can put one: copy it below /etc/ssl/certs, or /etc/pki/tls/certs on Enterprise Linux, and give the target the new path with mp backup target set <name> --env "+k+"=<file>")
				}
			}
		case k == "RESTIC_TLS_CLIENT_CERT" && v != "":
			if !s.holdsCertificates(v, true) {
				return nil, notAllowed(k+" "+strconv.Quote(v), "it has to be a file with a client certificate and its key where only root can put one: copy it below /etc/ssl/certs, or /etc/pki/tls/certs on Enterprise Linux, readable by root alone, and give the target the new path with mp backup target set <name> --env "+k+"=<file>")
			}
		case k == "RESTIC_CACHE_DIR":
			continue // the agent's own cache below
		case k == "RESTIC_REPOSITORY":
			repo = v
		}
		out = append(out, e)
	}
	if err := s.checkResticRepository(repo); err != nil {
		return nil, err
	}
	return append(out, "RESTIC_CACHE_DIR="+s.resticCacheDir()), nil
}

// certFileMax bounds what holdsCertificates reads: a system's whole bundle of
// CAs is some 500 KB.
const certFileMax = 8 << 20

// holdsCertificates tells a file root's restic may be told to read
// certificates from, with a private key among them for a client's: one that
// holds them, in a place where neither the API nor an account can put one or
// swap it — the directories on the way are held to the rules of root's own
// writes (dirTrust), and links are followed where root made them. That
// leaves out every other file of root's, whose first lines restic might
// quote in an error. Why a file is not one of these is not told: the API
// would learn what there is where it cannot look.
func (s *Server) holdsCertificates(p string, withKey bool) bool {
	f, err := s.openAdminFile(p)
	if err != nil {
		s.log.Warn("restic: a certificate file is refused", "path", p, "err", err)
		return false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, certFileMax))
	if err != nil {
		s.log.Warn("restic: a certificate file is refused", "path", p, "err", err)
		return false
	}
	certs, key := false, false
	for {
		var block *pem.Block
		if block, raw = pem.Decode(raw); block == nil {
			break
		}
		certs = certs || block.Type == "CERTIFICATE"
		key = key || strings.HasSuffix(block.Type, "PRIVATE KEY")
	}
	return certs && (key || !withKey)
}

// openAdminFile opens the regular file p for reading when it was root who put
// it there: no account and no process of the panel may rearrange a directory
// on the way, and the last one takes entries from root alone, or the file is
// root's (rootPut).
func (s *Server) openAdminFile(p string) (*os.File, error) {
	for range maxSymlinks {
		if !filepath.IsAbs(p) {
			return nil, errors.New("not an absolute path")
		}
		p = filepath.Clean(p)
		f, target, err := s.openAdminEntry(p)
		if err != nil || f != nil {
			return f, err
		}
		p = target
	}
	return nil, &os.PathError{Op: "open", Path: p, Err: unix.ELOOP}
}

// openAdminEntry is a step of openAdminFile: the file p, or what p, a symlink
// of root's, leads to.
func (s *Server) openAdminEntry(p string) (f *os.File, target string, err error) {
	trust := s.trust()
	w, err := walkDir("/", filepath.Dir(p), walkOpts{trust: trust, follow: followAll, uid: -1, gid: -1})
	if err != nil {
		return nil, "", err
	}
	defer w.close()
	target, link, err := w.trustedLink(trust, filepath.Base(p))
	if err != nil {
		return nil, "", err
	}
	if link {
		if !filepath.IsAbs(target) {
			target = filepath.Join(w.resolved, target)
		}
		return nil, target, nil
	}
	fd, err := unix.Openat(w.fd, filepath.Base(p), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", &os.PathError{Op: "open", Path: p, Err: err}
	}
	f = os.NewFile(uintptr(fd), p)
	var st, dir unix.Stat_t
	if err = unix.Fstat(fd, &st); err == nil {
		err = unix.Fstat(w.fd, &dir)
	}
	switch {
	case err != nil:
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		err = errNotPlainFile
	case !trust.rootPut(w.resolved, &dir, &st):
		err = fmt.Errorf("%w: %s (uid %d) lies where others than root can put files", errUntrusted, p, st.Uid)
	}
	if err != nil {
		f.Close()
		return nil, "", err
	}
	return f, "", nil
}

// rootPut tells that root put the file st into the directory dir, whose path
// is p and which root goes through (dirTrust.check). In root's sticky
// directories others have files of their own: everybody in /tmp, the API in
// the run and the log directory. A group the distribution lets write there
// (Debian's staff below /usr/local) is an administrator's, and its members'
// files are their own just the same.
func (t *dirTrust) rootPut(p string, dir, st *unix.Stat_t) bool {
	switch {
	case !t.rootOwned(dir.Uid):
		return false
	case dir.Mode&0o022 == 0:
		return true
	case !t.rootOwned(st.Uid):
		return false
	}
	return dir.Mode&unix.S_ISVTX != 0 || dir.Mode&0o002 == 0 && groupWriteAllowed(p, dir.Gid)
}

// checkResticRepository accepts the backends the panel offers, by the rules
// the API checks a target's repository with when it is registered
// (resticrepo.Check): a local directory, sftp, s3, b2 and rest.
func (s *Server) checkResticRepository(repo string) error {
	if err := resticrepo.Check(repo, s.cfg.WWWRoot, s.cfg.ConfigDir); err != nil {
		return notAllowed("the repository "+strconv.Quote(secrets.ShowURL(repo)), err.Error())
	}
	return nil
}

// sftpRemote is the server of an sftp repository as restic has ssh connect
// to it.
type sftpRemote = resticrepo.SFTPRemote

// parseSFTPRepository reads the server of an sftp repository the way restic
// reads it (resticrepo.ParseSFTP).
func parseSFTPRepository(repo string) (sftpRemote, error) {
	return resticrepo.ParseSFTP(repo)
}

// resticCacheDir is restic's cache directory: resticCacheDir, or a test's.
func (s *Server) resticCacheDir() string {
	if s.resticCache != "" {
		return s.resticCache
	}
	return resticCacheDir
}

// resticTmpDir is restic's temporary directory in its sandbox.
func (s *Server) resticTmpDir() string {
	if s.resticTmp != "" {
		return s.resticTmp
	}
	return resticTmpDir
}

// ResticCacheDir is where restic keeps the cache of a repository as
// <ResticCacheDir>/<the repository's id> (restic cat config): the API names
// that directory for removal when it forgets a target (RemovePaths).
const ResticCacheDir = resticCacheDir

// resticRepoIDRe is a repository's id, the name of its cache directory.
var resticRepoIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// resticCacheEntry tells the cache directory of one repository in restic's
// cache: what RemovePaths takes away, recursively, for the API once it forgot
// the repository's target. Nothing else of the cache is the API's to name.
func (s *Server) resticCacheEntry(p string) bool {
	return filepath.Dir(p) == s.resticCacheDir() && resticRepoIDRe.MatchString(filepath.Base(p))
}

// removeResticCache removes the cache directory p of one repository: a
// cache only, which restic makes again the next time it opens the
// repository. The cache directory is root's and 0700 (ensureRootDir), so
// nothing in it is anybody else's to swap for a symlink meanwhile, and
// os.RemoveAll follows none.
func (s *Server) removeResticCache(p string, recursive bool) (bool, error) {
	if !recursive {
		return false, &Error{Status: http.StatusBadRequest, Message: "a repository's cache is a tree: recursive removal only"}
	}
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	fd, err := ensureRootDirAs(s.resticCacheDir(), 0o700, s.rootUID)
	if err != nil {
		return false, &Error{Status: http.StatusForbidden, Message: "remove " + p, Output: err.Error()}
	}
	unix.Close(fd) //nolint:errcheck // a directory opened for its owner
	if err := os.RemoveAll(p); err != nil {
		return false, &Error{Message: "remove " + p, Output: err.Error()}
	}
	return true, nil
}

// ensureResticCache makes restic's cache directory, root's and 0700.
func (s *Server) ensureResticCache() error {
	fd, err := ensureRootDir(s.resticCacheDir(), 0o700)
	if err == nil {
		unix.Close(fd) //nolint:errcheck // a directory opened for reading
	}
	return err
}

// relabelTrees gives restored trees the labels the policy expects: what was
// staged in the agent's directory carries that directory's type unless
// restic put the snapshot's label back. Without SELinux nothing happens.
func (s *Server) relabelTrees(ctx context.Context, paths []string, out io.Writer) {
	if s.profile.MAC() != "selinux" {
		return
	}
	if err := s.relabel(&labelRun{ctx: ctx, recursive: true, force: true, missingOK: true}, paths...); err != nil {
		fmt.Fprintf(out, "in place: SELinux labels: %v\n", err)
	}
}

// planResticRestore: restic restore <snapshot> --target <dir> [--include
// <path>]…, aside into RestoreDir/<snapshot> or in place (target /).
func (s *Server) planResticRestore(plan *toolPlan) (*toolPlan, error) {
	a := plan.args
	if len(a) < 4 || a[2] != "--target" {
		return nil, refuseArgs("restic", a, "restic restore <snapshot> --target <dir> [--include <path>]…")
	}
	snap, target := a[1], a[3]
	if !resticSnapshotRe.MatchString(snap) {
		// <snapshot>:<subfolder> would restore any part of it anywhere
		return nil, notAllowed("the snapshot "+strconv.Quote(snap), "a snapshot id or latest")
	}
	var includes []string
	for i := 4; i < len(a); i += 2 {
		if a[i] != "--include" || i+1 >= len(a) || !filepath.IsAbs(a[i+1]) {
			return nil, refuseArgs("restic", a, "only --include <absolute path> may follow the target")
		}
		includes = append(includes, a[i+1])
	}
	if target != "/" {
		if target != filepath.Join(RestoreDir, snap) {
			return nil, notAllowed("restoring into "+target, "a snapshot is restored into "+filepath.Join(RestoreDir, "<snapshot>")+" or in place")
		}
		plan.prepare = func() error {
			if err := s.ensureResticCache(); err != nil {
				return err
			}
			fd, err := ensureRootDir(RestoreDir, 0o700)
			if err == nil {
				unix.Close(fd) //nolint:errcheck // a directory opened for reading
			}
			return err
		}
		plan.wrap = func(ctx context.Context, run toolRun, out io.Writer) (int, error) {
			return s.restoreAside(ctx, run, snap, target, includes, out)
		}
		return plan, nil
	}
	if len(includes) == 0 {
		return nil, notAllowed("an in-place restore without --include", "it would write the whole snapshot over the system")
	}
	for _, inc := range includes {
		if !cleanAbs(inc) || strings.ContainsAny(inc, "*?[\\") {
			return nil, notAllowed("restoring "+inc+" in place", "in place the paths are plain absolute paths")
		}
		if s.protected(inc) {
			return nil, notAllowed("restoring "+inc+" in place", "config.yaml and the secret key are root's")
		}
		if s.inRestoreArea(inc) {
			return nil, notAllowed("restoring "+inc+" in place", s.restoreAreaErr(inc).Error())
		}
		if _, ok := s.inPlaceRoot(inc); !ok {
			return nil, notAllowed("restoring "+inc+" in place", "in place only the web root, the panel's configuration, certificates, ACME account and dumps; restore it aside into "+filepath.Join(RestoreDir, snap)+" and copy what is needed")
		}
	}
	plan.wrap = func(ctx context.Context, run toolRun, out io.Writer) (int, error) {
		return s.restoreInPlace(ctx, run, snap, includes, out)
	}
	return plan, nil
}

// inPlaceKind tells how what a snapshot brings is owned in a tree restored
// in place.
type inPlaceKind int

const (
	// the accounts' homes: modes as the snapshot has them, owners by whose
	// home it is and by name (restore_owners.go)
	inPlaceHomes inPlaceKind = iota
	// the panel's configuration: root's, no symlinks, and every file passes
	// the content checks of config/apply (confcheck) — daemons that run as
	// root read files of this directory, and a restore must not be the way
	// around those checks
	inPlaceConfig
	// the panel's certificates, ACME account and the dumps of a backup run:
	// the service user's, as the API keeps them
	inPlaceData
)

// inPlaceRoot is a tree an in-place restore writes into: dir is where walks
// into it start (openDirBelow), the web root, the configuration directory or
// the data directory.
type inPlaceRoot struct {
	dir  string
	kind inPlaceKind
}

// inPlaceRoot names the tree p is restored into in place: the web root, the
// panel's configuration, and in the data directory the certificates, the
// ACME account and the dumps (internal/api/ops_backup.go backupPaths).
func (s *Server) inPlaceRoot(p string) (inPlaceRoot, bool) {
	switch {
	case !cleanAbs(p):
	case atOrBelow(p, s.cfg.WWWRoot):
		return inPlaceRoot{dir: filepath.Clean(s.cfg.WWWRoot), kind: inPlaceHomes}, true
	case atOrBelow(p, s.cfg.ConfigDir):
		return inPlaceRoot{dir: filepath.Clean(s.cfg.ConfigDir), kind: inPlaceConfig}, true
	case atOrBelow(p, filepath.Join(s.cfg.DataDir, "certs")), atOrBelow(p, filepath.Join(s.cfg.DataDir, "acme")), atOrBelow(p, s.backupTmpDir()):
		return inPlaceRoot{dir: filepath.Clean(s.cfg.DataDir), kind: inPlaceData}, true
	}
	return inPlaceRoot{}, false
}

// restoreAside restores the snapshot into target, RestoreDir/<snapshot>,
// after vetSnapshot. The target is made afresh: what an earlier restore left
// there — under "latest" or a short id that snapshot may have been another
// one — would hold symlinks of the API's choosing where this snapshot has
// directories, and restic before 0.17 makes a snapshot's directories with
// MkdirAll, which follows them.
//
// RestoreDir lies on the root file system, next to MySQL, the journal and
// the mail queue: what the snapshot's listing says the restore brings is
// checked for room before restic writes (checkRoom), as the staging of an
// in-place restore is — whose refusal points here. Includes that are
// patterns leave the selection to restic's matching, and the restore
// unchecked.
func (s *Server) restoreAside(ctx context.Context, run toolRun, snap, target string, includes []string, out io.Writer) (int, error) {
	var need stageNeed
	selected := func(p string) bool {
		return len(includes) == 0 || slices.ContainsFunc(includes, func(inc string) bool { return atOrBelow(p, inc) })
	}
	count := func(p, typ string, size uint64) {
		if selected(p) {
			need.add(typ, size)
		}
	}
	if slices.ContainsFunc(includes, func(inc string) bool { return strings.ContainsAny(inc, `*?[\`) }) {
		count, selected = nil, nil
	}
	id, code, err := s.vetSnapshot(run, snap, selected, count)
	if err != nil || code != 0 {
		return code, err
	}
	if _, err := os.Lstat(target); err == nil {
		// RestoreDir is root's and 0700: nobody swaps anything in it
		// meanwhile, and os.RemoveAll follows no symlink.
		fmt.Fprintf(out, "replacing the earlier restore in %s\n", target)
		if err := os.RemoveAll(target); err != nil {
			return 0, err
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if count != nil {
		// once the earlier restore is gone: it gives back its room
		base := filepath.Dir(target)
		fd, err := openDirTrusted(base)
		if err != nil {
			return 0, err
		}
		err = checkRoom(fd, base, need, "restoring "+snap+" aside", "free some space there, or restore only the paths needed (--include)")
		unix.Close(fd) //nolint:errcheck // a directory opened for its file system
		if err != nil {
			return 0, err
		}
	}
	names, err := s.ownerNamesOf(ctx, run, id, out)
	if err != nil {
		return 0, err
	}
	args := []string{"restore", id, "--target", target}
	for _, inc := range includes {
		args = append(args, "--include", inc)
	}
	code, err = run(args, nil)
	if err != nil {
		return code, err
	}
	// What is taken from there "by hand" must not be a set-user-ID root
	// binary or a device node of the API's making, nor belong to whoever has
	// a number of the snapshot's now: the same as in place.
	m := &restoreMerge{s: s, ctx: ctx, out: out, aside: true, names: names}
	if err := m.sanitize(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return code, err
	}
	if m.skipped > 0 {
		fmt.Fprintf(out, "aside: %d left out or made safe (%s)\n", m.skipped, m.skippedWhy())
	}
	return code, nil
}

// vetSnapshot lists the snapshot (restic ls --json) and returns its full id,
// which the restore then names: the id pins the snapshot and every tree in it
// (restic checks each blob against its hash), so what was vetted is what is
// restored, whatever the repository — the API's — holds by then.
//
// restic restores as root a snapshot the API composed (it holds the
// repository's password, and a local repository may be a directory of its
// own). A tree with two entries of one name — a directory and a symlink to
// /etc — has restic make the symlink and then write the directory's content,
// owners and modes through it: restic 0.14's restorer, for one, makes
// symlinks in a second pass, replacing an empty directory of that name, and
// restores the twin directory's empty files, hard links and modes by path
// in that same pass. In a tree without two entries of one name and without
// names such as ".." or "a/b", every path has one entry, symlinks are
// leaves, and nothing restic makes is ever walked through.
//
// Nor does a restore bring back a node a site never needs: a device node,
// a FIFO, a socket, a set-user-ID or set-group-ID file (refusedNode). restic
// would make it as root, with the snapshot's owner and mode, in a staging
// directory that is all that keeps others from it until sanitize — whoever
// reached it meanwhile could open /dev/sda's twin or run a set-user-ID root
// binary, and keep what it opened. selected, when set, says which paths the
// restore brings (its includes); nil is every node.
//
// count, when set, gets every node of the listing: what an in-place restore
// is going to stage.
func (s *Server) vetSnapshot(run toolRun, snap string, selected func(p string) bool, count func(p, typ string, size uint64)) (string, int, error) {
	pr, pw := io.Pipe()
	chk := &snapshotCheck{count: count, selected: selected}
	done := make(chan struct{})
	go func() {
		defer close(done)
		chk.read(pr)
		io.Copy(io.Discard, pr) //nolint:errcheck // what follows a refusal is not needed
	}()
	code, err := run([]string{"ls", "--json", snap}, pw)
	pw.Close() //nolint:errcheck // a pipe's writer
	<-done
	if err != nil || code != 0 {
		return "", code, err
	}
	if chk.err != nil {
		return "", 0, notAllowed("restoring the snapshot "+snap, chk.err.Error())
	}
	if chk.id == "" {
		return "", 0, fmt.Errorf("restic ls %s named no snapshot", snap)
	}
	return chk.id, 0, nil
}

var resticFullIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// snapshotCheck reads the JSON lines of restic ls --json: the snapshot, then
// its nodes depth first, each directory's entries right after it.
type snapshotCheck struct {
	id       string
	stack    []snapshotDir
	err      error
	count    func(p, typ string, size uint64)
	selected func(p string) bool
}

type snapshotDir struct {
	path  string
	names map[string]struct{}
}

func (c *snapshotCheck) read(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		if c.line(sc.Bytes()); c.err != nil {
			return
		}
	}
	if err := sc.Err(); err != nil {
		c.err = fmt.Errorf("restic ls: %v", err)
	}
}

func (c *snapshotCheck) line(b []byte) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '{' {
		// a notice of restic's own (repository opened …): every node comes
		// as one JSON object per line, its name escaped inside
		return
	}
	var n struct {
		StructType  string `json:"struct_type"`
		MessageType string `json:"message_type"`
		ID          string `json:"id"`
		Name        string `json:"name"`
		Type        string `json:"type"`
		Path        string `json:"path"`
		Size        uint64 `json:"size"`
		// Mode is the node's os.FileMode, as restic keeps and restores it
		Mode uint32 `json:"mode"`
	}
	if err := json.Unmarshal(b, &n); err != nil {
		c.err = fmt.Errorf("restic ls printed something else than JSON: %v", err)
		return
	}
	kind := n.MessageType
	if kind == "" {
		kind = n.StructType
	}
	switch kind {
	case "snapshot":
		if c.id != "" || !resticFullIDRe.MatchString(n.ID) {
			c.err = fmt.Errorf("restic ls named snapshot %q after %q", n.ID, c.id)
			return
		}
		c.id = n.ID
		c.stack = []snapshotDir{{path: "/", names: map[string]struct{}{}}}
	case "node":
		if c.node(n.Name, n.Type, n.Path); c.err == nil && (c.selected == nil || c.selected(n.Path)) {
			if what := refusedNode(n.Type, os.FileMode(n.Mode)); what != "" {
				c.err = fmt.Errorf("it holds %s, %s, and a restore brings back files, directories and symlinks only: nothing a site needs is a device node, a FIFO, a socket or a set-user-ID or set-group-ID file, and restic would make it as root where it waits to be made safe; restore the paths beside it (--include)", n.Path, what)
				return
			}
		}
		if c.err == nil && c.count != nil {
			c.count(n.Path, n.Type, n.Size)
		}
	}
}

// refusedNode says what of a node restic must not restore, "" for nothing:
// any type but a file, a directory and a symlink — restic makes device
// nodes and FIFOs with mknod, as the snapshot has them — and a file with the
// set-user-ID or set-group-ID bit. A directory may carry set-group-ID (new
// files take its group: the panel's own shared folders are 2770), and
// set-user-ID means nothing on a directory, which sanitize clears.
func refusedNode(typ string, mode os.FileMode) string {
	switch typ {
	case "dir", "symlink":
		return ""
	case "file":
		switch {
		case mode&os.ModeSetuid != 0:
			return "a set-user-ID file"
		case mode&os.ModeSetgid != 0:
			return "a set-group-ID file"
		}
		return ""
	case "dev":
		return "a block device node"
	case "chardev":
		return "a character device node"
	case "fifo":
		return "a FIFO"
	case "socket":
		return "a socket"
	}
	return fmt.Sprintf("a node of the type %q", typ)
}

func (c *snapshotCheck) node(name, typ, p string) {
	if c.id == "" {
		c.err = errors.New("restic ls listed a node before the snapshot")
		return
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") || !strings.HasPrefix(p, "/") || path.Base(p) != name {
		c.err = fmt.Errorf("it holds the entry %q (%s): not a name restic restores safely", name, p)
		return
	}
	parent := path.Dir(p)
	// The directories the walk has left are done with.
	for len(c.stack) > 0 && c.stack[len(c.stack)-1].path != parent {
		c.stack = c.stack[:len(c.stack)-1]
	}
	if len(c.stack) == 0 {
		c.err = fmt.Errorf("restic ls listed %s outside the directory it was in", p)
		return
	}
	dir := c.stack[len(c.stack)-1]
	if _, twin := dir.names[name]; twin {
		c.err = fmt.Errorf("it holds two entries named %s: restic would write the one through the other", p)
		return
	}
	dir.names[name] = struct{}{}
	if typ == "dir" {
		c.stack = append(c.stack, snapshotDir{path: p, names: map[string]struct{}{}})
	}
}

// restoreInPlace has restic restore into directories of the agent's, which
// nobody else can enter, and then moves what came out into place itself,
// without following a symlink (see restoreMerge). restic restores a
// snapshot's owners, modes, device nodes and file capabilities, and the API
// chooses the snapshot: written straight over /, a setuid root binary or
// /dev/sda would land in a home, and a symlink an account left in its home
// would carry the write anywhere.
//
// What goes into the web root is staged in its restore area, the rest in
// RestoreDir (restore_staging.go): each on the file system it goes to, so
// that the merge renames instead of copying, and each checked for room before
// restic writes anything — the listing that vets the snapshot says how much
// it brings.
func (s *Server) restoreInPlace(ctx context.Context, run toolRun, snap string, includes []string, out io.Writer) (int, error) {
	stages := s.inPlaceStages(includes)
	selected := func(p string) bool {
		return slices.ContainsFunc(stages, func(st *inPlaceStage) bool { return st.covers(p) })
	}
	id, code, err := s.vetSnapshot(run, snap, selected, func(p, typ string, size uint64) {
		for _, st := range stages {
			if st.covers(p) {
				st.need.add(typ, size)
				return
			}
		}
	})
	if err != nil || code != 0 {
		return code, err
	}
	names, err := s.ownerNamesOf(ctx, run, id, out)
	if err != nil {
		return 0, err
	}
	// No shared folder is bound while the snapshot lies staged, from the
	// first restic run to the end of the merge, nor unbound (shareMu): the
	// staging is the agent's alone, and a bind takes only a folder of an
	// account's home anyway (sharebind.go). Held until the stagings are gone.
	g, release, err := s.holdShareGuard()
	if err != nil {
		return 0, err
	}
	defer release()
	defer func() {
		for _, st := range stages {
			st.remove()
		}
	}()
	for _, st := range stages {
		if err := st.make(s); err != nil {
			return 0, err
		}
	}
	if err := checkStagesSpace(stages); err != nil {
		return 0, err
	}
	return s.stageAndMerge(ctx, run, stages, id, names, out, g)
}

// stageAndMerge has restic restore the vetted snapshot id into each stage's
// directory (root's alone) and, once all of them are there, makes what came
// out safe, gives it owners of this server by the snapshot's names, and moves
// it into place, under the share guard g the caller holds.
func (s *Server) stageAndMerge(ctx context.Context, run toolRun, stages []*inPlaceStage, id string, names *ownerNames, out io.Writer, g *shareGuard) (int, error) {
	var includes []string
	for _, st := range stages {
		args := []string{"restore", id, "--target", st.dir}
		for _, inc := range st.includes {
			args = append(args, "--include", inc)
		}
		code, err := run(args, nil)
		if err != nil || code != 0 {
			return code, err
		}
		includes = append(includes, st.includes...)
	}
	m := &restoreMerge{s: s, ctx: ctx, out: out, guard: g, names: names}
	for _, st := range stages {
		if err := m.sanitize(st.dir); err != nil {
			return 0, err
		}
	}
	for _, st := range stages {
		sfd, err := unix.Open(st.dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return 0, &os.PathError{Op: "open", Path: st.dir, Err: err}
		}
		m.merge(sfd, st.dir, st.includes)
		unix.Close(sfd) //nolint:errcheck // a directory opened for reading
	}
	fmt.Fprintf(out, "in place: %d moved into place, %d left out (%s), %d failed\n", m.moved, m.skipped, m.skippedWhy(), m.failed)
	s.relabelTrees(ctx, includes, out)
	if m.failed > 0 {
		return 1, nil
	}
	return 0, nil
}
