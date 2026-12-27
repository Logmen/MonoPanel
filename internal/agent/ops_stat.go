package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"monopanel/internal/config"
)

// statTrees are the places /v1/stat tells the API about besides the web
// root, the mail store and the panel's log and run directories (statRoots):
// the configuration the panel writes or takes apart, and the software it
// looks for. An entry that ends in "/" is all that lies below it, any other
// one that path alone. The API asks nothing about the rest of the disk —
// root's home, /proc, the account databases, other services' data —, so
// their sizes, times and links are not told either.
var statTrees = []string{
	"/etc/aliases", "/etc/aliases.db", "/etc/aliases.lmdb",
	"/etc/alternatives/", // where /usr/sbin/sendmail leads on EL
	"/etc/apache2/", "/etc/httpd/",
	"/etc/apt/keyrings/", "/etc/apt/sources.list.d/",
	"/etc/my.cnf.d/", "/etc/mysql/",
	"/etc/nginx/monopanel/",
	"/etc/opendkim/",
	"/etc/opt/remi/", "/etc/php/",
	"/etc/postfix/monopanel/",
	"/opt/", "/usr/", // PHP and its modules, Sphinx, composer, wp-cli, sendmail
}

// statRoots are the trees of the panel's in which others than root make
// entries: the accounts in their homes, the mail server in its store, the
// API right in the log and the run directory.
func statRoots(cfg config.Config) []string {
	return []string{filepath.Clean(cfg.WWWRoot), mailStore, filepath.Clean(cfg.LogDir), filepath.Clean(cfg.RunDir)}
}

// StatAllowed tells whether /v1/stat answers for the path p with this
// configuration. The API asks it about a path it did not choose itself, the
// module an ini names or what a link leads to, before it puts one into a call.
func StatAllowed(cfg config.Config, p string) bool {
	if !filepath.IsAbs(p) {
		return false
	}
	p = filepath.Clean(p)
	for _, root := range statRoots(cfg) {
		if below(p, root) {
			return true
		}
	}
	for _, t := range statTrees {
		if p == t || strings.HasSuffix(t, "/") && below(p, t) {
			return true
		}
	}
	return false
}

// CheckStat refuses a call of /v1/stat that names a path StatAllowed does
// not; the agent's doubles hold their callers to it as well.
func CheckStat(cfg config.Config, paths ...string) error {
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			return &Error{Status: http.StatusBadRequest, Message: "absolute path required"}
		}
		if !StatAllowed(cfg, p) {
			return &Error{Status: http.StatusForbidden, Message: "path not allowed: " + filepath.Clean(p) + " is in none of the trees the panel looks at"}
		}
	}
	return nil
}

func (s *Server) stat(_ context.Context, req *StatRequest) (*StatResponse, error) {
	if err := CheckStat(s.cfg, req.Paths...); err != nil {
		return nil, err
	}
	resp := &StatResponse{Entries: make([]StatEntry, 0, len(req.Paths))}
	for _, p := range req.Paths {
		e, err := s.statEntry(filepath.Clean(p))
		if err != nil {
			return nil, err
		}
		resp.Entries = append(resp.Entries, e)
	}
	return resp, nil
}

// statEntry looks at one path: its directory is opened name by name, and
// what is there is not followed. Where others than root make entries
// (statRoots) no symlink is followed on the way at all, and what stands in
// the way is the answer for this path alone (StatEntry.Blocked): a call asks
// about all accounts at once, and one of them must not leave the panel
// without the others. Elsewhere root's own symlinks are followed
// (openDirTrusted), and what cannot be looked at fails the call.
func (s *Server) statEntry(p string) (StatEntry, error) {
	e := StatEntry{Path: p}
	var dir int
	var err error
	shared := false
	for _, root := range statRoots(s.cfg) {
		if shared = below(p, root); shared {
			dir, err = openDirBelow(root, filepath.Dir(p), false, 0)
			break
		}
	}
	if !shared {
		dir, err = openDirTrusted(filepath.Dir(p))
	}
	if err == nil {
		err = e.look(dir)
		unix.Close(dir) //nolint:errcheck // a directory opened for reading
	}
	switch {
	case err == nil, errors.Is(err, os.ErrNotExist):
		return e, nil
	case shared:
		e.Blocked = err.Error()
		return e, nil
	case errors.Is(err, errSymlinkComponent):
		return e, &Error{Status: http.StatusForbidden, Message: "look at " + p + ": " + err.Error()}
	}
	return e, &Error{Message: "look at " + p, Output: err.Error()}
}

// look fills in what the entry's name is in its directory, opened as dir.
func (e *StatEntry) look(dir int) error {
	fd, err := unix.Openat(dir, filepath.Base(e.Path), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "stat", Path: e.Path, Err: err}
	}
	f := os.NewFile(uintptr(fd), e.Path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	e.Exists, e.IsDir, e.Size, e.Mode = true, st.IsDir(), st.Size(), st.Mode().String()
	e.ModTime = st.ModTime().UTC().Format(time.RFC3339)
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		e.UID, e.GID = int(sys.Uid), int(sys.Gid)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		e.Link, _ = readlinkat(fd, "") // the link opened, not a name in dir
	}
	return nil
}

// nginxSiteConfRe is a site's generated server block.
var nginxSiteConfRe = regexp.MustCompile(`^/etc/nginx/monopanel/sites/[a-z0-9][a-z0-9.-]*\.conf$`)

// readTrees are the places /v1/file/read serves besides the panel's log
// directory: the well-known service logs and the PHP configuration.
// /var/log/mysqld.log is the EL server log, where the package leaves the
// temporary root password; the PHP configuration directories hold the
// extension ini files the panel switches on and off.
var readTrees = []string{"/var/log/nginx/", "/var/log/apache2/", "/var/log/httpd/", "/var/log/mysql/", "/var/log/mysqld.log", "/var/log/php", "/etc/php/", "/etc/opt/remi/"}

// CheckRead refuses a call of /v1/file/read for a path whose content the API
// is not given; the agent's doubles hold their callers to it as well.
func CheckRead(cfg config.Config, p string) error {
	p = filepath.Clean(p)
	if strings.HasPrefix(p, filepath.Clean(cfg.LogDir)+"/") {
		return nil
	}
	for _, pre := range readTrees {
		if strings.HasPrefix(p, pre) {
			return nil
		}
	}
	// The server blocks the panel renders for its sites (0644, the API
	// shows them as they are: mp site nginx --generated), which the doctor
	// compares with what it would render now. Not the rest of
	// /etc/nginx/monopanel: apache/<login>.conf holds an account's secret.
	if nginxSiteConfRe.MatchString(p) {
		return nil
	}
	return &Error{Status: http.StatusForbidden, Message: "not a readable log path: " + p}
}

// readFile serves log tails: only regular files in the panel's log directory
// (the site logs in <log_dir>/sites/<login>/ among them) and in the other
// places CheckRead lets through. Nothing in the accounts' homes: the site
// logs left them because root must not open files there.
func (s *Server) readFile(_ context.Context, req *ReadFileRequest) (*ReadFileResponse, error) {
	p := filepath.Clean(req.Path)
	if err := CheckRead(s.cfg, p); err != nil {
		return nil, err
	}
	logDir := filepath.Clean(s.cfg.LogDir)
	inLogDir := strings.HasPrefix(p, logDir+"/")
	var f *os.File
	var err error
	if inLogDir {
		// The log directory is root:<service group> 1771 (ops_sitelogs.go):
		// the API's service user still makes entries of its own in it — a
		// symlink, or a second name of another file, for root to read —,
		// though it can rename or remove none of root's, sites/ above all,
		// which is root's alone. So the directories are opened one by one
		// without following a symlink, the file so too, and it must have
		// one name.
		f, err = openBelow(logDir, p)
		if errors.Is(err, errSymlinkInPath) {
			return nil, &Error{Status: http.StatusForbidden, Message: err.Error()}
		}
	} else {
		f, err = os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &ReadFileResponse{Missing: true}, nil
		}
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, &Error{Status: http.StatusBadRequest, Message: "not a regular file"}
	}
	if inLogDir && hasOtherNames(st) {
		return nil, &Error{Status: http.StatusForbidden, Message: p + " has other names: refusing to read it"}
	}
	tail := req.TailBytes
	if tail <= 0 || tail > 4<<20 {
		tail = 256 << 10
	}
	resp := &ReadFileResponse{Size: st.Size()}
	if st.Size() > tail {
		if _, err := f.Seek(st.Size()-tail, io.SeekStart); err != nil {
			return nil, err
		}
		resp.Truncated = true
	}
	b, err := io.ReadAll(io.LimitReader(f, tail))
	if err != nil {
		return nil, err
	}
	if resp.Truncated {
		if i := strings.IndexByte(string(b), '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	resp.Content = string(b)
	return resp, nil
}

// maxUnixPassword is the longest password PAM takes (PAM_MAX_RESP_SIZE less
// the closing NUL): chpasswd refuses a longer one.
const maxUnixPassword = 511

// CheckUnixPassword is the rule for a password of a unix user. The API asks
// it before it stores one: what is refused here only after that would leave
// an account half made, or with another password in the panel than for SFTP.
func CheckUnixPassword(password string) error {
	switch {
	case len(password) < 8:
		return errors.New("the password has fewer than 8 characters")
	case len(password) > maxUnixPassword:
		return fmt.Errorf("the password takes %d bytes: SFTP and SSH take no more than %d", len(password), maxUnixPassword)
	case strings.ContainsAny(password, "\n\r\x00"):
		return errors.New("the password has a line break or a NUL in it")
	}
	return nil
}

// setUnixPassword sets the SFTP/SSH password of one of the panel's clients
// (internal/api/ops_users.go) or carries its hash over in a migration
// (ops_migrate_import.go). Only the panel's accounts: chpasswd for root, an
// administrator's account or a system user would be a way in for the API.
func (s *Server) setUnixPassword(ctx context.Context, req *SetUnixPasswordRequest) (*struct{}, error) {
	if !nameRe.MatchString(req.Login) || req.Login == "root" {
		return nil, &Error{Status: http.StatusBadRequest, Message: "invalid login"}
	}
	// chpasswd reads "login:password", and the password from the first colon
	// to the end of the line: one of its own is no separator. A hash has none.
	if err := CheckUnixPassword(req.Password); err != nil {
		return nil, &Error{Status: http.StatusBadRequest, Message: err.Error()}
	}
	if req.Encrypted && strings.Contains(req.Password, ":") {
		return nil, &Error{Status: http.StatusBadRequest, Message: "not a password hash"}
	}
	if _, err := s.panelAccount(req.Login); err != nil {
		if errors.Is(err, errNoAccount) {
			return nil, &Error{Status: http.StatusNotFound, Message: "no such user"}
		}
		return nil, err
	}
	bin := ""
	for _, c := range []string{"/usr/sbin/chpasswd", "/sbin/chpasswd"} {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			bin = c
			break
		}
	}
	if bin == "" {
		return nil, &Error{Message: "chpasswd is not installed"}
	}
	args := []string{}
	if req.Encrypted {
		args = append(args, "-e")
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(rctx, bin, args...)
	cmd.Stdin = strings.NewReader(fmt.Sprintf("%s:%s\n", req.Login, req.Password))
	out := &tailBuffer{max: 64 * 1024}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = 5 * time.Second
	code, err := exitCode(cmd.Run())
	if err != nil || code != 0 {
		return nil, &Error{Message: "chpasswd failed", Output: out.String()}
	}
	return &struct{}{}, nil
}

// unixShadow returns the password hash of a client account so a migration can
// carry it to another server. Only accounts the panel itself creates qualify:
// system users, root and the server's own users are never readable this way.
func (s *Server) unixShadow(_ context.Context, req *UnixShadowRequest) (*UnixShadowResponse, error) {
	if !nameRe.MatchString(req.Login) || req.Login == "root" {
		return nil, &Error{Status: http.StatusBadRequest, Message: "invalid login"}
	}
	if _, err := s.panelAccount(req.Login); err != nil {
		if errors.Is(err, errNoAccount) {
			return nil, &Error{Status: http.StatusNotFound, Message: "no such user"}
		}
		return nil, err
	}
	f, err := os.Open("/etc/shadow")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) > 1 && fields[0] == req.Login {
			hash := fields[1]
			// "!" и "*" — это «пароля нет», переносить нечего.
			if hash == "" || strings.HasPrefix(hash, "!") || hash == "*" {
				return &UnixShadowResponse{}, nil
			}
			return &UnixShadowResponse{Hash: hash}, nil
		}
	}
	return &UnixShadowResponse{}, sc.Err()
}

// listDirAllowed limits directory listing to configuration the panel manages.
// A general listing operation would hand the API process a file browser over
// the whole disk; this stays inside what the panel needs to know.
var listDirAllowed = []*regexp.Regexp{
	regexp.MustCompile(`^/etc/php/[0-9]+\.[0-9]+/mods-available$`),
	regexp.MustCompile(`^/etc/php/[0-9]+\.[0-9]+/(fpm|cli)/conf\.d$`),
	regexp.MustCompile(`^/etc/opt/remi/php[0-9]+/php\.d$`),
	// a branch's pools, which the doctor reads for catch_workers_output (the
	// way of CVE-2026-129291 from a pool's worker to the root master)
	regexp.MustCompile(`^/etc/php/[0-9]+\.[0-9]+/fpm/pool\.d$`),
	// the php-fpm the accounts have of their own on a branch, and the pools
	// of one: whether it has any left tells whether it stops
	regexp.MustCompile(`^/etc/php/[0-9]+\.[0-9]+/fpm/monopanel(/[a-z_][a-z0-9_-]{0,31}/pool\.d)?$`),
	regexp.MustCompile(`^/etc/opt/remi/php[0-9]+/php-fpm\.d$`),
	// the default servers, one per local address: those of addresses the
	// host lost are removed, nginx cannot bind them
	regexp.MustCompile(`^/etc/nginx/monopanel/http\.d$`),
	// the search index files of the Sphinx extension (recreated on a schema change)
	regexp.MustCompile(`^/var/lib/sphinx$`),
	regexp.MustCompile(`^/var/lib/sphinxsearch/data$`),
	// a mail domain's DKIM keys: a rotation removes those of the selectors
	// the domain no longer has, a rotation that failed half-way included
	regexp.MustCompile(`^/etc/opendkim/keys/[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`),
}

// CheckListDir refuses a call of /v1/dir/list for a directory whose names the
// API is not told; the agent's doubles hold their callers to it as well.
func CheckListDir(p string) error {
	p = filepath.Clean(p)
	for _, re := range listDirAllowed {
		if re.MatchString(p) {
			return nil
		}
	}
	return &Error{Status: http.StatusForbidden, Message: "directory not allowed: " + p}
}

func (s *Server) listDir(_ context.Context, req *ListDirRequest) (*ListDirResponse, error) {
	p := filepath.Clean(req.Path)
	if err := CheckListDir(p); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &ListDirResponse{Entries: []ListDirEntry{}}, nil
		}
		return nil, err
	}
	out := &ListDirResponse{Entries: make([]ListDirEntry, 0, len(entries))}
	for _, e := range entries {
		out.Entries = append(out.Entries, ListDirEntry{Name: e.Name(), IsDir: e.IsDir()})
	}
	return out, nil
}
