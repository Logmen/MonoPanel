package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"monopanel/internal/osprofile"
	"monopanel/internal/phpmyadmin"
)

// SELinux labels. What root makes, moves into a tree or restores there keeps
// the label of the place it was made in, which a confined nginx or php-fpm
// may not open: it gets the one the policy has for the place it is in.
//
// restorecon(8) does that by names, and in an account's tree the names are
// the account's: a directory swapped for a symbolic link while restorecon is
// under way had root relabel what the link leads to. So the agent walks the
// tree itself, each directory opened relative to the one before it and no
// link followed, asks the policy for the label of the path it walked
// (matchpathcon, which goes by the rules alone and resolves nothing) and sets
// it on what it has open.

// Variables for the tests, which run without SELinux.
var (
	// matchpathconBin comes with restorecon: policycoreutils needs the
	// package it is in, libselinux-utils.
	matchpathconBin = "/usr/sbin/matchpathcon"
	// labelXattr is the attribute a file keeps its label in.
	labelXattr = "security.selinux"
	// selinuxFS is there when the kernel runs SELinux.
	selinuxFS = "/sys/fs/selinux/enforce"
	// selinuxEtc has the policies, and in config the name of the one in use.
	selinuxEtc = "/etc/selinux"
)

const (
	// labelBatch and labelBatchBytes bound the entries one run of
	// matchpathcon looks up: they are open meanwhile, and their paths have to
	// fit a command line.
	labelBatch      = 1024
	labelBatchBytes = 256 << 10
	// labelErrors is how many failures of a run are told one by one.
	labelErrors = 10
	// noLabel is what matchpathcon prints for a path the policy has no rule
	// for: the label that is there stays.
	noLabel = "<<none>>"
)

// labelKinds are the kinds of files as matchpathcon names them: a rule may be
// for one of them only.
var labelKinds = map[uint32]string{
	unix.S_IFREG: "file", unix.S_IFDIR: "dir", unix.S_IFLNK: "lnk_file", unix.S_IFSOCK: "sock_file",
	unix.S_IFIFO: "pipe", unix.S_IFCHR: "chr_file", unix.S_IFBLK: "blk_file",
}

// restorecon gives paths the SELinux label the policy expects. Files the
// agent creates inherit the parent's label or the agent's own, which is not
// what a confined nginx or php-fpm may open; on hosts without SELinux nothing
// happens. Failures are logged, never fatal: the operation itself succeeded.
// A missing path is no failure: Restore may name a pid file the validator did
// not create this time.
func (s *Server) restorecon(ctx context.Context, paths ...string) {
	if len(paths) == 0 || s.profile.MAC() != "selinux" {
		return
	}
	if err := s.relabel(&labelRun{ctx: ctx, force: true, missingOK: true}, paths...); err != nil {
		s.log.Warn("SELinux labels", "paths", strings.Join(paths, " "), "err", err)
	}
}

// labelRun is one run over files that get the label of their place.
type labelRun struct {
	ctx context.Context
	// recursive takes in what lies below a directory, across mounts as well
	// (restorecon -R).
	recursive bool
	// force sets the whole label (-F); without it only the type of a label
	// changes, and its user, role and level stay, and so does a type that is
	// an administrator's to give (customTypes).
	force bool
	// missingOK leaves out a path that is not there (-i).
	missingOK bool

	custom  []string // customTypes, unless forced
	queue   []labelled
	queued  int // bytes of the paths in queue
	failed  int
	errs    []error // the first of them
	skipped int     // somebody else's files with a second name, left alone
}

// labelled is an entry on its way to its label.
type labelled struct {
	fd    int // the entry itself, a symbolic link too (O_PATH)
	path  string
	kind  uint32
	alien bool // a second name of a file of somebody else's
}

// relabel gives paths — and in a recursive run all below them — the labels
// the policy has for them. Without SELinux there is nothing to do.
func (s *Server) relabel(r *labelRun, paths ...string) error {
	if _, err := os.Stat(selinuxFS); err != nil {
		return nil //nolint:nilerr // no SELinux in this kernel, or it is off
	}
	if !r.force {
		r.custom = customTypes()
	}
	for _, p := range paths {
		dir, at, err := s.openLabelDir(p)
		if err == nil {
			var in unix.Stat_t
			if err = unix.Fstat(dir, &in); err == nil {
				in.Dev = 0 // the first one is looked at whatever it is on
				err = r.entry(dir, &in, filepath.Base(p), filepath.Join(at, filepath.Base(p)))
			}
			unix.Close(dir) //nolint:errcheck // a directory opened for reading
		}
		if err != nil && (!r.missingOK || !errors.Is(err, os.ErrNotExist)) {
			r.fail(p, err)
		}
	}
	r.flush()
	if err := r.ctx.Err(); err != nil {
		r.fail("the rest", err)
	}
	if r.skipped > 0 {
		s.log.Warn("SELinux labels: files with a second name in a directory of another owner keep theirs", "files", r.skipped, "paths", strings.Join(paths, " "))
	}
	if n := r.failed - len(r.errs); n > 0 {
		return fmt.Errorf("%w\nand %d more", errors.Join(r.errs...), n)
	}
	return errors.Join(r.errs...)
}

// openLabelDir opens the directory p stands in and tells its path without
// symbolic links, which is what the policy's rules go by. The system's own
// links on the way are followed; below the top of a tree that others than
// root write into none is, whoever made it.
func (s *Server) openLabelDir(p string) (fd int, at string, err error) {
	if !cleanAbs(p) || p == "/" {
		return -1, "", errors.New("not a path of a file")
	}
	dir, top := filepath.Dir(p), ""
	sphinx := osprofile.Sphinx(s.profile)
	for _, t := range []string{s.cfg.WWWRoot, s.cfg.RunDir, s.cfg.LogDir, s.cfg.DataDir, mailStore, "/var/log/nginx",
		sphinx.InstallDir, sphinx.DataDir, phpmyadmin.StateDir, phpmyadmin.RunDir} {
		if t != "" && atOrBelow(dir, t) && len(t) > len(top) {
			top = filepath.Clean(t)
		}
	}
	if top == "" {
		top = dir
	}
	if fd, err = openDirBelow(top, dir, false, 0); err != nil {
		return -1, "", err
	}
	// Every link on the way to top is one only root could have made.
	if at, err = filepath.EvalSymlinks(top); err != nil {
		unix.Close(fd) //nolint:errcheck // a directory opened for reading
		return -1, "", err
	}
	return fd, filepath.Join(at, strings.TrimPrefix(dir, top)), nil
}

// entry queues the entry name of the directory dir, whose stat is in, and what
// lies below it. path is where that is. Its error is only that the entry is
// not there; the others are the run's.
func (r *labelRun) entry(dir int, in *unix.Stat_t, name, path string) error {
	fd, err := unix.Openat(dir, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return os.ErrNotExist
	}
	var st unix.Stat_t
	if err == nil {
		if err = unix.Fstat(fd, &st); err != nil {
			unix.Close(fd) //nolint:errcheck // an O_PATH descriptor
		}
	}
	if err != nil {
		r.fail(path, err)
		return nil
	}
	kind, sub := st.Mode&unix.S_IFMT, -1
	switch {
	case kind != unix.S_IFDIR || !r.recursive:
	case len(path) > unix.PathMax:
		// What lies deeper has no path the policy could have a rule for, and
		// each level is one more directory held open.
		r.fail(path[:64]+"…", unix.ENAMETOOLONG)
	case st.Dev != in.Dev && !takesLabels(fd):
		// A network or a FUSE mount: nothing to do in it, and it may hang.
	default:
		if sub, err = unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); err != nil {
			r.fail(path, err)
			sub = -1
		}
	}
	// Where the kernel lets one link a file one does not own, a second name
	// in an account's tree may be one of root's files; its own files an
	// account links as it likes, and so do dovecot and a restore for it.
	r.queue = append(r.queue, labelled{fd: fd, path: path, kind: kind, alien: kind == unix.S_IFREG && st.Nlink > 1 && st.Uid != in.Uid})
	if r.queued += len(path); len(r.queue) >= labelBatch || r.queued >= labelBatchBytes {
		r.flush()
	}
	if sub < 0 {
		return nil
	}
	f := os.NewFile(uintptr(sub), path)
	defer f.Close() //nolint:errcheck // a directory opened for reading
	for r.ctx.Err() == nil {
		names, err := f.Readdirnames(labelBatch)
		for _, n := range names {
			r.entry(sub, &st, n, path+"/"+n) //nolint:errcheck // gone meanwhile
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			r.fail(path, err)
			break
		}
	}
	return nil
}

// flush labels what is queued.
func (r *labelRun) flush() {
	kinds := map[uint32][]labelled{}
	for _, e := range r.queue {
		kinds[e.kind] = append(kinds[e.kind], e)
	}
	for kind, es := range kinds {
		r.label(labelKinds[kind], es)
	}
	for _, e := range r.queue {
		unix.Close(e.fd) //nolint:errcheck // an O_PATH descriptor
	}
	r.queue, r.queued = r.queue[:0], 0
}

// label sets the labels of entries of one kind.
func (r *labelRun) label(kind string, es []labelled) {
	if r.ctx.Err() != nil {
		return
	}
	labels, err := policyLabels(r.ctx, kind, es)
	if err != nil {
		if len(es) == 1 || errors.Is(err, os.ErrNotExist) {
			r.fail(es[0].path, err)
			return
		}
		// One path the policy chokes on does not keep the rest from theirs.
		r.label(kind, es[:len(es)/2])
		r.label(kind, es[len(es)/2:])
		return
	}
	for i, e := range es {
		want := labels[i]
		if want == noLabel {
			continue
		}
		have, err := getLabel(e.fd)
		if !r.force {
			if slices.Contains(r.custom, labelType(have)) {
				continue
			}
			want = withType(have, want)
		}
		switch {
		case errors.Is(err, unix.ENOTSUP), have == want:
			continue
		case e.alien:
			r.skipped++
			continue
		}
		if err := setLabel(e.fd, want); err != nil && !errors.Is(err, unix.ENOTSUP) {
			r.fail(e.path, fmt.Errorf("label %s: %w", want, err))
		}
	}
}

func (r *labelRun) fail(path string, err error) {
	if r.failed++; len(r.errs) < labelErrors {
		r.errs = append(r.errs, fmt.Errorf("%s: %w", path, err))
	}
}

// policyLabels asks the policy for the labels of entries of one kind. -n
// prints the labels alone, one a line, as a path may hold a line break too;
// -N has them as the kernel keeps them, not as mcstransd words them.
func policyLabels(ctx context.Context, kind string, es []labelled) ([]string, error) {
	args := []string{"-N", "-n", "-m", kind, "--"}
	for _, e := range es {
		args = append(args, e.path)
	}
	cmd := exec.CommandContext(ctx, matchpathconBin, args...)
	stderr := &tailBuffer{max: 1024}
	cmd.Stderr = stderr
	out, err := cmd.Output()
	labels := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if err == nil && len(labels) != len(es) {
		err = fmt.Errorf("%d labels for %d paths", len(labels), len(es))
	}
	if err != nil {
		return nil, fmt.Errorf("matchpathcon: %w %s", err, strings.TrimSpace(stderr.String()))
	}
	return labels, nil
}

// customTypes are the types the policy leaves to the administrator, who gives
// them to files by hand (chcon): container_file_t for a directory that a
// container works in, say.
func customTypes() []string {
	policy := "targeted"
	conf, _ := os.ReadFile(filepath.Join(selinuxEtc, "config"))
	for line := range strings.Lines(string(conf)) {
		if name, ok := strings.CutPrefix(line, "SELINUXTYPE="); ok {
			policy = strings.TrimSpace(name)
		}
	}
	types, _ := os.ReadFile(filepath.Join(selinuxEtc, policy, "contexts/customizable_types"))
	return strings.Fields(string(types))
}

// labelType is the type of a label, user:role:type:level.
func labelType(l string) string {
	if f := strings.SplitN(l, ":", 4); len(f) > 2 {
		return f[2]
	}
	return ""
}

// withType is the label have with the type of want; want where there is none
// yet.
func withType(have, want string) string {
	h, w := strings.SplitN(have, ":", 4), strings.SplitN(want, ":", 4)
	if len(h) < 3 || len(w) < 3 {
		return want
	}
	h[2] = w[2]
	return strings.Join(h, ":")
}

// fdName is the name that reaches the entry open as fd for the calls that
// take only a path: the entry itself, also where that is a symbolic link.
func fdName(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

func getLabel(fd int) (string, error) {
	b := make([]byte, 4096)
	n, err := unix.Getxattr(fdName(fd), labelXattr, b)
	if err != nil {
		return "", err
	}
	return string(bytes.TrimRight(b[:n], "\x00")), nil
}

func setLabel(fd int, label string) error {
	return unix.Setxattr(fdName(fd), labelXattr, append([]byte(label), 0), 0)
}

// takesLabels tells whether the file system of fd keeps labels, by giving the
// entry the one it has.
func takesLabels(fd int) bool {
	have, err := getLabel(fd)
	if errors.Is(err, unix.ENODATA) {
		return true // it could have one
	}
	return err == nil && !errors.Is(setLabel(fd, have), unix.ENOTSUP)
}
