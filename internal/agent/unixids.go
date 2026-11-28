package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// The ids of the panel's accounts.
//
// useradd hands out the highest uid and gid in use plus one, so the ids of
// the newest account, once it is removed, went to the next one — and with
// them whatever the old account left on disk under its numeric owner: a home
// kept without --purge, its site logs, files in /tmp or in another account's
// shared folder. The agent gives a new client account an id no account had
// before instead: above the highest it ever handed out (unixIDMarkFile in its
// state directory), above every id of /etc/passwd and /etc/group, and above
// the owners of what lies in the web root and the site log tree, two levels
// deep — the homes older panels kept, whose owners are numbers no account
// answers to any more, keep them for good. The uid and the gid are the same
// number.
//
// A removal without --purge also hands what it keeps to root (retireKept):
// the home becomes root:root 0700 and the account's files in it root's, its
// site logs root's. An account made again under the same login gets both
// back (internal/api provisionUser: a chown of the home's tree and Adopt of
// the site logs).

// unixIDMarkFile keeps the highest id the agent gave an account, one decimal
// number.
const unixIDMarkFile = "unix-ids"

// unixIDMu makes the choice of an id and the useradd that takes it one step:
// two accounts made at once would get the same id otherwise.
var unixIDMu sync.Mutex

// unixIDRange is where the ids of ordinary accounts live: UID_MIN..UID_MAX
// and GID_MIN..GID_MAX of /etc/login.defs, both, since the uid and the gid
// are the same number.
type unixIDRange struct{ lo, hi int }

// clientIDRange reads the range from /etc/login.defs (1000..60000 by default,
// as shadow-utils has it).
func clientIDRange() unixIDRange {
	b, _ := os.ReadFile("/etc/login.defs")
	get := func(key string, def int) int {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && f[0] == key {
				if n, err := strconv.Atoi(f[1]); err == nil && n > 0 {
					return n
				}
			}
		}
		return def
	}
	return unixIDRange{lo: max(get("UID_MIN", 1000), get("GID_MIN", 1000)), hi: min(get("UID_MAX", 60000), get("GID_MAX", 60000))}
}

// nextClientID is the id for a new client account: above every id of seen
// inside the range, and one that neither a user nor a group has (taken). 0
// when the range is full: useradd chooses then, as before.
func nextClientID(r unixIDRange, seen []int, taken func(int) bool) int {
	n := r.lo
	for _, id := range seen {
		if id >= n && id <= r.hi {
			n = id + 1
		}
	}
	for ; n <= r.hi; n++ {
		if !taken(n) {
			return n
		}
	}
	return 0
}

// idTaken tells whether a user or a group has the id (through NSS, so an
// account of a directory service counts too).
func idTaken(n int) bool {
	id := strconv.Itoa(n)
	if _, err := user.LookupId(id); err == nil {
		return true
	}
	_, err := user.LookupGroupId(id)
	return err == nil
}

// dbIDs are the numbers in the given colon-separated fields of a passwd or
// group file.
func dbIDs(path string, fields ...int) []int {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []int
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), ":")
		for _, i := range fields {
			if i < len(parts) {
				if n, err := strconv.Atoi(parts[i]); err == nil {
					out = append(out, n)
				}
			}
		}
	}
	return out
}

// ownerIDs are the owners and groups of what lies below root, depth levels
// deep, symlinks taken as they are: a kept home's top and what is directly in
// it (data, .ssh, .bashrc) carry the ids of the account that had it.
func ownerIDs(root string, depth int) []int {
	if depth == 0 {
		return nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			out = append(out, int(st.Uid), int(st.Gid))
		}
		if e.IsDir() {
			out = append(out, ownerIDs(filepath.Join(root, e.Name()), depth-1)...)
		}
	}
	return out
}

func (s *Server) unixIDMarkPath() string {
	return filepath.Join(s.cfg.AgentStateDir(), unixIDMarkFile)
}

// readUnixIDMark is the highest id handed out so far, 0 when none was.
func readUnixIDMark(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// writeUnixIDMark keeps id as the highest handed out, unless a higher one is
// kept already.
func writeUnixIDMark(path string, id int) error {
	if readUnixIDMark(path) >= id {
		return nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(id)+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// newClientID chooses the id of a new client account (see the top of the
// file); 0 leaves the choice to useradd.
func (s *Server) newClientID() int {
	seen := []int{readUnixIDMark(s.unixIDMarkPath())}
	seen = append(seen, dbIDs("/etc/passwd", 2, 3)...)
	seen = append(seen, dbIDs("/etc/group", 2)...)
	seen = append(seen, ownerIDs(filepath.Clean(s.cfg.WWWRoot), 2)...)
	seen = append(seen, ownerIDs(filepath.Join(filepath.Clean(s.cfg.LogDir), "sites"), 2)...)
	return nextClientID(clientIDRange(), seen, idTaken)
}

// retireWalk hands entries of a tree from the removed account to root: an
// entry whose owner is fromUID gets toUID, one whose group is fromGID gets
// toGID (-1 for from: any owner, any group); others stay as they are. Every
// directory is opened without following a symlink, every change goes through
// a descriptor, and nothing below a mount point is reached (the caller checks
// that nothing is mounted there).
type retireWalk struct {
	ctx              context.Context
	fromUID, fromGID int
	toUID, toGID     int
	changed          int
}

func (w *retireWalk) ids(st *unix.Stat_t) (uid, gid int, change bool) {
	uid, gid = -1, -1
	if int(st.Uid) != w.toUID && (w.fromUID < 0 || int(st.Uid) == w.fromUID) {
		uid = w.toUID
	}
	if int(st.Gid) != w.toGID && (w.fromGID < 0 || int(st.Gid) == w.fromGID) {
		gid = w.toGID
	}
	return uid, gid, uid >= 0 || gid >= 0
}

// fd hands over an opened directory.
func (w *retireWalk) fd(fd int, p string) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return &os.PathError{Op: "stat", Path: p, Err: err}
	}
	if uid, gid, change := w.ids(&st); change {
		if err := unix.Fchown(fd, uid, gid); err != nil {
			return &os.PathError{Op: "chown", Path: p, Err: err}
		}
		w.changed++
	}
	return nil
}

// dir hands over everything below the opened directory.
func (w *retireWalk) dir(fd int, p string) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	names, err := readDirNames(fd)
	if err != nil {
		return &os.PathError{Op: "readdir", Path: p, Err: err}
	}
	for _, n := range names {
		child := filepath.Join(p, n)
		var st unix.Stat_t
		if err := unix.Fstatat(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return &os.PathError{Op: "stat", Path: child, Err: err}
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			cfd, err := unix.Openat(fd, n, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err == nil {
				err = w.fd(cfd, child)
				if err == nil {
					err = w.dir(cfd, child)
				}
				unix.Close(cfd) //nolint:errcheck // a directory opened for reading
				if err != nil {
					return err
				}
				continue
			}
			if !errors.Is(err, unix.ELOOP) && !errors.Is(err, unix.ENOTDIR) {
				return &os.PathError{Op: "open", Path: child, Err: err}
			}
			// swapped for something else since the stat: taken as it is now
		}
		if err := w.entry(fd, n, child); err != nil {
			return err
		}
	}
	return nil
}

// entry hands over a non-directory through a path descriptor (O_PATH opens
// no device and follows no symlink: a link changes owner itself).
func (w *retireWalk) entry(dir int, name, p string) error {
	fd, err := unix.Openat(dir, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return &os.PathError{Op: "open", Path: p, Err: err}
	}
	defer unix.Close(fd) //nolint:errcheck // a path descriptor
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return &os.PathError{Op: "stat", Path: p, Err: err}
	}
	uid, gid, change := w.ids(&st)
	if !change {
		return nil
	}
	if err := unix.Fchownat(fd, "", uid, gid, unix.AT_EMPTY_PATH); err != nil {
		return &os.PathError{Op: "chown", Path: p, Err: err}
	}
	w.changed++
	return nil
}

// keptHomeMode is the mode of a kept home: nobody but root enters it.
const keptHomeMode = 0o700

// homeLeftKept tells whether home, a directory (not a symlink), is still as
// a removal left it: root:root keptHomeMode, as retireKept leaves it, or
// owned by a uid or a gid no user or group has, as older panels left it to
// the removed account's numbers. A live account's home is root:<login> 0750
// (SFTP) or <login>:<login> 0710 (shell). The handover to an account made
// again (internal/api provisionUser) leaves the top as it is until the
// layout gives it its owner, so a handover that failed halfway is found
// here by the next provision.
func homeLeftKept(home string) bool {
	var st unix.Stat_t
	if home == "" || unix.Lstat(home, &st) != nil {
		return false
	}
	return keptHomeState(&st, 0, 0, func(uid int) bool {
		var unknown user.UnknownUserIdError
		_, err := user.LookupId(strconv.Itoa(uid))
		return errors.As(err, &unknown)
	}, func(gid int) bool {
		var unknown user.UnknownGroupIdError
		_, err := user.LookupGroupId(strconv.Itoa(gid))
		return errors.As(err, &unknown)
	})
}

// keptHomeState is homeLeftKept on a stat, root being rootUID:rootGID; a
// lookup that fails for another reason than an unknown id finds no orphan.
func keptHomeState(st *unix.Stat_t, rootUID, rootGID int, noUser, noGroup func(int) bool) bool {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return false
	}
	uid, gid := int(st.Uid), int(st.Gid)
	if uid == rootUID && gid == rootGID && st.Mode&0o7777 == keptHomeMode {
		return true
	}
	return (uid != rootUID && noUser(uid)) || (gid != rootGID && noGroup(gid))
}

// retireHome hands the kept home home, a directory of root, to the ids to:
// the directory itself to:to with keptHomeMode (whatever it was, the SFTP
// chroot's root:<login> 0750 or the shell's <login>:<login> 0710), the
// removed account's entries below it to them as well, unless walk is false
// (a mount point below: only the top is closed). Gone or no directory: false.
func retireHome(ctx context.Context, root, home string, fromUID, fromGID, toUID, toGID int, walk bool) (retired bool, changed int, err error) {
	if filepath.Dir(home) != filepath.Clean(root) {
		return false, 0, fmt.Errorf("%s is not a directory of %s", home, root)
	}
	top, err := unix.Open(filepath.Clean(root), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, 0, &os.PathError{Op: "open", Path: root, Err: err}
	}
	defer unix.Close(top) //nolint:errcheck // a directory opened for reading
	fd, err := unix.Openat(top, filepath.Base(home), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, unix.ENOENT):
		return false, 0, nil
	case errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR):
		return false, 0, fmt.Errorf("%w: refusing %s", errSymlinkInPath, home)
	case err != nil:
		return false, 0, &os.PathError{Op: "open", Path: home, Err: err}
	}
	defer unix.Close(fd) //nolint:errcheck // a directory opened for reading
	// Closed first: nobody walks in while the tree below changes hands.
	if err := unix.Fchown(fd, toUID, toGID); err != nil {
		return false, 0, &os.PathError{Op: "chown", Path: home, Err: err}
	}
	if err := unix.Fchmod(fd, keptHomeMode); err != nil {
		return false, 0, &os.PathError{Op: "chmod", Path: home, Err: err}
	}
	if !walk || (fromUID < 0 && fromGID < 0) {
		return true, 1, nil
	}
	w := &retireWalk{ctx: ctx, fromUID: fromUID, fromGID: fromGID, toUID: toUID, toGID: toGID}
	err = w.dir(fd, home)
	return true, w.changed + 1, err
}

// keptHomeIDs are the ids of the account a kept home was, when the account
// is gone already (a removal run again): those of its data directory, unless
// a user has that uid now — what is there could be that user's.
func keptHomeIDs(home string) (uid, gid int) {
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Join(home, "data"), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid == 0 {
		return -1, -1
	}
	if _, err := user.LookupId(strconv.Itoa(int(st.Uid))); err == nil {
		return -1, -1
	}
	return int(st.Uid), int(st.Gid)
}

// retireSiteLogTree hands <logDir>/sites/<login> and everything in it to
// to:to. Only root (nginx, Apache, php-fpm, logrotate, the agent) and PHP as
// the account write there, and only root makes entries: nothing in it is
// anybody else's. Gone: false.
func retireSiteLogTree(ctx context.Context, logDir, login string, rootUID, toUID, toGID int) (bool, error) {
	sites, sitesPath, err := openSiteLogsDir(logDir, rootUID)
	if err != nil || sites < 0 {
		return false, err
	}
	defer unix.Close(sites) //nolint:errcheck // a directory opened for reading
	p := filepath.Join(sitesPath, login)
	fd, err := unix.Openat(sites, login, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, unix.ENOENT):
		return false, nil
	case errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR):
		return false, fmt.Errorf("%w: refusing %s", errSymlinkInPath, p)
	case err != nil:
		return false, &os.PathError{Op: "open", Path: p, Err: err}
	}
	defer unix.Close(fd) //nolint:errcheck // a directory opened for reading
	w := &retireWalk{ctx: ctx, fromUID: -1, fromGID: -1, toUID: toUID, toGID: toGID}
	if err := w.fd(fd, p); err != nil {
		return false, err
	}
	return true, w.dir(fd, p)
}

// phpErrorLogRe is a PHP error log of a site, rotated or not: the account's
// own (accountWritesLog), the others are root's.
var phpErrorLogRe = regexp.MustCompile(`\.php\.error\.log(\.[0-9]{1,4})?(\.gz)?$`)

// adoptSiteLogs gives the logs an earlier account by the login left in the
// opened directory dir to this one: the PHP error logs, rotated copies too,
// to uid:gid, the servers' to rootUID:gid. Modes stay. Only a file not in
// the account's group is the earlier account's (root:root since its removal,
// or the removed group's number): one in it is this account's already and
// stays as it is — the nginx master gives its logs to its worker user when
// it reopens them — so every provision may ask (internal/api provisionUser),
// and one that failed halfway is done by the next. A file with several names
// is left as it is: only root makes entries here, but a second name would
// hand the file under the other one to the account as well.
func adoptSiteLogs(dir int, p string, ids siteLogIDs, resp *SiteLogsResponse) error {
	names, err := readDirNames(dir)
	if err != nil {
		return &os.PathError{Op: "readdir", Path: p, Err: err}
	}
	for _, n := range names {
		fp := filepath.Join(p, n)
		fd, err := unix.Openat(dir, n, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return &os.PathError{Op: "open", Path: fp, Err: err}
		}
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		if err == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Nlink == 1 && int(st.Gid) != ids.gid {
			uid := ids.rootUID
			if phpErrorLogRe.MatchString(n) {
				uid = ids.uid
			}
			if err = unix.Fchownat(fd, "", uid, ids.gid, unix.AT_EMPTY_PATH); err == nil {
				resp.Changed++
			}
		}
		unix.Close(fd) //nolint:errcheck // a path descriptor
		if err != nil {
			return &os.PathError{Op: "chown", Path: fp, Err: err}
		}
	}
	return nil
}
