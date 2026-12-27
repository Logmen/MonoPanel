package cli

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http/httputil"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"monopanel/internal/apitypes"
)

// fsopCmd is executed by the agent through `monopanel helper` after the
// privileges were dropped to the client's uid: every operation runs with the
// client's own permissions, so symlink tricks cannot escalate.
func fsopCmd() *cobra.Command {
	c := &cobra.Command{Use: "fsop", Hidden: true, Short: T("файловые операции от имени клиента (вызывается агентом)", "file operations as the client (called by the agent)")}
	root := func() string {
		if h := os.Getenv("HOME"); h != "" {
			return filepath.Clean(h)
		}
		return "/"
	}
	// Paths are relative to the home directory (like the SFTP chroot view):
	// "/data/www" and "data/www" both mean <home>/data/www.
	inside := func(p string) (string, error) {
		clean := filepath.Clean("/" + p)
		if strings.HasPrefix(clean, root()+"/") || clean == root() {
			return clean, nil
		}
		full := filepath.Join(root(), clean)
		if full != root() && !strings.HasPrefix(full, root()+"/") {
			return "", fmt.Errorf("path %s is outside the home directory", p)
		}
		return full, nil
	}
	c.AddCommand(fsopHtaccess(inside))
	type entry struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		Size    int64  `json:"size"`
		Mode    string `json:"mode"`
		ModTime string `json:"mtime"`
		Target  string `json:"target,omitempty"`
	}
	list := &cobra.Command{Use: "list <path>", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		p, err := inside(args[0])
		if err != nil {
			return err
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			return err
		}
		out := make([]entry, 0, len(entries))
		for _, e := range entries {
			info, err := e.Info()
			if err != nil {
				continue
			}
			it := entry{Name: e.Name(), Size: info.Size(), Mode: fmt.Sprintf("%04o", unixMode(info)), ModTime: info.ModTime().UTC().Format(time.RFC3339), Type: "file"}
			switch {
			case info.Mode()&os.ModeSymlink != 0:
				it.Type = "symlink"
				it.Target, _ = os.Readlink(filepath.Join(p, e.Name()))
			case info.IsDir():
				it.Type = "dir"
			}
			out = append(out, it)
		}
		return json.NewEncoder(os.Stdout).Encode(out)
	}}
	mkdir := &cobra.Command{Use: "mkdir <path>", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		p, err := inside(args[0])
		if err != nil {
			return err
		}
		newFileUmask()
		return os.MkdirAll(p, 0o777)
	}}
	rm := &cobra.Command{Use: "rm <path>...", Args: cobra.MinimumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		for _, a := range args {
			p, err := inside(a)
			if err != nil {
				return err
			}
			if p == root() || p == filepath.Join(root(), "data") {
				return errors.New("refusing to remove " + p)
			}
			if err := os.RemoveAll(p); err != nil {
				return err
			}
		}
		return nil
	}}
	mv := &cobra.Command{Use: "mv <src> <dst>", Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
		src, err := inside(args[0])
		if err != nil {
			return err
		}
		dst, err := inside(args[1])
		if err != nil {
			return err
		}
		if st, err := os.Stat(dst); err == nil && st.IsDir() {
			dst = filepath.Join(dst, filepath.Base(src))
		}
		return os.Rename(src, dst)
	}}
	chmod := &cobra.Command{Use: "chmod <mode> <path>", Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
		mode, err := strconv.ParseUint(args[0], 8, 32)
		if err != nil || mode > 0o7777 {
			return errors.New("mode must be octal like 644")
		}
		p, err := inside(args[1])
		if err != nil {
			return err
		}
		return chmodPath(p, uint32(mode))
	}}
	// Absolute paths, as they stand in the unit: the program is the system's
	// more often than not.
	appPaths := &cobra.Command{Use: "app-paths <program> <workdir> [<env file>]", Args: cobra.RangeArgs(2, 3), RunE: func(cmd *cobra.Command, args []string) error {
		return checkAppPaths(args[0], args[1], append(args, "")[2])
	}}
	links := &cobra.Command{Use: "links <path>", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		p, err := inside(args[0])
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(linksOnWay(root(), p))
	}}
	read := &cobra.Command{Use: "read <path>", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		p, err := inside(args[0])
		if err != nil {
			return err
		}
		return readFile(p, fsopReadMax, os.Stdout)
	}}
	send := &cobra.Command{Use: "send <path>", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		p, err := inside(args[0])
		if err != nil {
			return err
		}
		return sendFile(p, os.Stdout)
	}}
	tail := &cobra.Command{Use: "tail <path> <bytes>", Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
		p, err := inside(args[0])
		if err != nil {
			return err
		}
		n, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil || n < 1 || n > fsopTailMax {
			return fmt.Errorf("bytes must be 1 to %d", fsopTailMax)
		}
		return fsopTail(p, n, os.Stdout)
	}}
	write := &cobra.Command{Use: "write <path>", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		p, err := inside(args[0])
		if err != nil {
			return err
		}
		newFileUmask()
		_, err = saveFile(p, untilDone(cmd.Context(), os.Stdin), save{perm: 0o666})
		return err
	}}
	// receive takes the content in HTTP's chunked coding: a sender that went
	// away closes the pipe like one that is done, and only the end mark says
	// that all of it came.
	var expected int64
	receive := &cobra.Command{Use: "receive <path>", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		p, err := inside(args[0])
		if err != nil {
			return err
		}
		newFileUmask()
		// An agent that went away is an error of the write below, not the end
		// of this process with its temporary file left.
		signal.Ignore(syscall.SIGPIPE)
		_, err = saveFile(p, httputil.NewChunkedReader(untilDone(cmd.Context(), os.Stdin)), save{perm: 0o666, size: expected, begin: func() error {
			_, err := fmt.Println("ready")
			return err
		}})
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return errors.New(T("загрузка оборвалась, ничего не сохранено", "the upload broke off, nothing was saved"))
		}
		return err
	}}
	receive.Flags().Int64Var(&expected, "size", 0, "how many bytes are going to come, when known")
	var strip int
	extract := &cobra.Command{Use: "extract <archive> <dest>", Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
		arc, err := inside(args[0])
		if err != nil {
			return err
		}
		dest, err := inside(args[1])
		if err != nil {
			return err
		}
		res, err := extractArchive(arc, dest, strip)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(res)
	}}
	extract.Flags().IntVar(&strip, "strip", 0, "drop this many leading path components (a distribution's top-level folder)")
	// run executes a CMS's own command-line installer as the client: only a
	// PHP interpreter, inside the home directory, with the client's environment.
	var cwd string
	run := &cobra.Command{Use: "run --cwd <dir> -- <php> [args...]", Args: cobra.MinimumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		dir, err := inside(cwd)
		if err != nil {
			return err
		}
		if !phpBinaryAllowed(root(), args[0]) {
			return fmt.Errorf("run: only a PHP interpreter may be run here, not %s", args[0])
		}
		c := exec.CommandContext(cmd.Context(), args[0], args[1:]...)
		c.Dir, c.Env, c.Stdin, c.Stdout, c.Stderr = dir, os.Environ(), os.Stdin, os.Stdout, os.Stderr
		if err := c.Run(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				os.Exit(ee.ExitCode())
			}
			return err
		}
		return nil
	}}
	run.Flags().StringVar(&cwd, "cwd", ".", "working directory, relative to the home")
	touch := &cobra.Command{Use: "touch <path>", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		p, err := inside(args[0])
		if err != nil {
			return err
		}
		newFileUmask()
		// O_EXCL: создание пустого файла не должно затирать существующий.
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o666)
		if err != nil {
			if os.IsExist(err) {
				return fmt.Errorf(T("%s уже существует", "%s already exists"), filepath.Base(p))
			}
			return err
		}
		return f.Close()
	}}

	size := &cobra.Command{Use: "size <path>", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		p, err := inside(args[0])
		if err != nil {
			return err
		}
		total, err := treeSize(p)
		if err != nil {
			return err
		}
		fmt.Println(total)
		return nil
	}}
	c.AddCommand(list, mkdir, touch, rm, mv, chmod, appPaths, links, read, send, tail, write, receive, extract, run, size)
	return c
}

// newFileUmask has the files and directories the file manager makes come out
// as 0644 and 0755, whatever umask the agent runs with. Where a directory has
// a default access list — a shared folder —, the kernel takes that instead:
// what one side makes there, the other can write.
func newFileUmask() { syscall.Umask(0o022) }

// unixMode is the mode of an entry as chmod takes it, special bits included:
// os.FileMode keeps setuid, setgid and sticky in bits of their own, and
// Perm() drops them (the web UI's permissions dialog starts from this).
func unixMode(info os.FileInfo) uint32 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Mode & 0o7777
	}
	return uint32(info.Mode().Perm())
}

// checkAppPaths looks at what an app service names, as the account the
// service runs as. One answer for what is not there, what the account may not
// reach and what is of the wrong kind: whoever sets up an app learns nothing
// the account could not find out itself.
func checkAppPaths(program, workdir, envFile string) error {
	for _, f := range []struct {
		field, path, kind string
		dir               bool
	}{{"command", program, "program", false}, {"workdir", workdir, "directory", true}, {"env_file", envFile, "file", false}} {
		if f.path == "" {
			continue
		}
		if st, err := os.Stat(f.path); err != nil || st.IsDir() != f.dir {
			return fmt.Errorf("%s: %s: no such %s, or the account cannot reach it", f.field, f.path, f.kind)
		}
	}
	return nil
}

// linksOnWay are the symlinks on the way from home to p, below it, and where
// each of them leads. The way ends where nothing is there, or where the
// account does not get any further.
func linksOnWay(home, p string) []apitypes.WayLink {
	out := []apitypes.WayLink{}
	at := home
	for _, name := range strings.FieldsFunc(strings.TrimPrefix(p, home), func(r rune) bool { return r == '/' }) {
		here := filepath.Join(at, name)
		st, err := os.Lstat(here)
		if err != nil {
			break
		}
		if st.Mode()&os.ModeSymlink == 0 {
			at = here
			continue
		}
		link := apitypes.WayLink{Path: here, Owner: ownerOf(st), TargetOwner: -1}
		link.Target, err = filepath.EvalSymlinks(here)
		if err == nil {
			st, err = os.Lstat(link.Target)
		}
		if err == nil {
			link.TargetOwner = ownerOf(st)
			out = append(out, link)
			at = link.Target
			continue
		}
		if errors.Is(err, os.ErrPermission) {
			// Its text is all the account knows.
			if link.Target, err = os.Readlink(here); err == nil && !filepath.IsAbs(link.Target) {
				link.Target = filepath.Join(at, link.Target)
			}
			out = append(out, link)
		}
		break
	}
	return out
}

func ownerOf(st os.FileInfo) int {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(sys.Uid)
	}
	return -1
}

// chmodPath gives p the raw unix mode, special bits included: os.Chmod takes
// an os.FileMode and dropped 0o7000 without a word.
func chmodPath(p string, mode uint32) error {
	if err := syscall.Chmod(p, mode); err != nil {
		return &os.PathError{Op: "chmod", Path: p, Err: err}
	}
	return nil
}

// treeSize adds up the sizes of the files at and below p. A p that is not
// there, or cannot be read, is an error like any other operation's on it;
// what cannot be read below it is left out.
func treeSize(p string) (int64, error) {
	if _, err := os.Lstat(p); err != nil {
		return 0, err
	}
	var total int64
	err := filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if path == p {
				return err
			}
			return nil
		}
		if !d.IsDir() {
			if info, err := d.Info(); err == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total, err
}

// fsopTailMax caps fsop tail: the tail of a log, not the log.
const fsopTailMax = 16 << 20

// fsopTailOut is what fsop tail prints: the file's size, when it was last
// written (RFC 3339, UTC, as fsop list and the agent's stat give it) and its
// last bytes (Missing when there is no such file); the API reads it
// (metrics.go), the time to tell whether the tree's file is the live one.
type fsopTailOut struct {
	Size    int64  `json:"size"`
	ModTime string `json:"mtime,omitempty"`
	Content string `json:"content"`
	Missing bool   `json:"missing,omitempty"`
}

// fsopTail writes the last n bytes of the regular file at p, read as the
// account (the logs a site of an older panel still writes into its data/logs,
// which root does not read for it).
func fsopTail(p string, n int64, w io.Writer) error {
	f, st, err := openRegular(p)
	if errors.Is(err, os.ErrNotExist) {
		return json.NewEncoder(w).Encode(fsopTailOut{Missing: true})
	}
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // read-only
	b := make([]byte, min(n, st.Size()))
	k, err := f.ReadAt(b, st.Size()-int64(len(b)))
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return json.NewEncoder(w).Encode(fsopTailOut{Size: st.Size(), ModTime: st.ModTime().UTC().Format(time.RFC3339), Content: string(b[:k])})
}

func safeJoin(dest, name string) (string, error) {
	p := filepath.Join(dest, name)
	if !strings.HasPrefix(p, filepath.Clean(dest)+"/") && p != filepath.Clean(dest) {
		return "", fmt.Errorf("archive entry escapes destination: %s", name)
	}
	return p, nil
}

// phpBinaryAllowed says whether fsop run may execute bin: the site's own
// data/bin/php symlink, or a PHP CLI of the distribution / Remi.
func phpBinaryAllowed(home, bin string) bool {
	if bin == "php" || bin == filepath.Join(home, "data", "bin", "php") {
		return true
	}
	return phpBinRe.MatchString(bin)
}

var phpBinRe = regexp.MustCompile(`^(/usr/bin/php[0-9.]*|/opt/remi/php[0-9]+/root/usr/bin/php)$`)

// stripComponents drops the first n path components of an archive entry; an
// entry that has no more than n components (the top-level folder itself)
// yields "" and is skipped.
func stripComponents(name string, n int) string {
	parts := strings.Split(strings.Trim(name, "/"), "/")
	if len(parts) <= n {
		return ""
	}
	return strings.Join(parts[n:], "/")
}

// extractArchive unpacks arc into dest, which it makes. Every entry's name is
// checked before anything is written: an archive that would write outside
// dest (../.., an absolute name) is refused whole, and so is one that cannot
// be read to its end — nothing of it lands on disk. Regular files and
// directories are made; links (symbolic and hard) and special entries
// (devices, FIFOs) are counted and left out: the panel makes no link an
// archive names. A write that fails halfway says how many files were
// extracted before it.
func extractArchive(arc, dest string, strip int) (apitypes.FileExtract, error) {
	var res apitypes.FileExtract
	var err error
	switch {
	case strings.HasSuffix(arc, ".zip"):
		err = extractZip(arc, dest, strip, &res)
	case strings.HasSuffix(arc, ".tar.gz") || strings.HasSuffix(arc, ".tgz") || strings.HasSuffix(arc, ".tar"):
		err = extractTar(arc, dest, strip, &res)
	default:
		return res, errors.New("unsupported archive (zip, tar, tar.gz)")
	}
	if err != nil && res.Files+res.Dirs > 0 {
		err = fmt.Errorf("%w (%d files and %d directories had been extracted into %s before the error)", err, res.Files, res.Dirs, dest)
	}
	return res, err
}

func extractZip(arc, dest string, strip int, res *apitypes.FileExtract) error {
	r, err := zip.OpenReader(arc)
	if err != nil {
		return err
	}
	defer r.Close() //nolint:errcheck // cleanup
	// The first pass checks every name and reads the data of every file it
	// would write, as the tar's does: the checksum of a zip entry is only
	// checked at its end, and a broken entry further down the archive would
	// otherwise stop it after the ones before were written.
	for _, f := range r.File {
		name := stripComponents(f.Name, strip)
		if name == "" {
			continue
		}
		if _, err := safeJoin(dest, name); err != nil {
			return err
		}
		if f.Mode().IsRegular() {
			if err := checkZipEntry(f); err != nil {
				return err
			}
		}
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	for _, f := range r.File {
		name := stripComponents(f.Name, strip)
		if name == "" {
			continue
		}
		p, _ := safeJoin(dest, name)
		mode := f.Mode()
		switch {
		case mode.IsDir():
			if err := os.MkdirAll(p, 0o755); err != nil {
				return err
			}
			res.Dirs++
			continue
		case mode&os.ModeSymlink != 0:
			res.SkippedLinks++
			continue
		case !mode.IsRegular():
			res.SkippedOther++
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		err = writeEntry(p, rc, mode.Perm())
		rc.Close()
		if err != nil {
			return err
		}
		res.Files++
	}
	return nil
}

// checkZipEntry reads a file of a zip to its end, which checks its
// checksum, and writes it nowhere.
func checkZipEntry(f *zip.File) error {
	rc, err := f.Open()
	if err != nil {
		return fmt.Errorf("%s: %w", f.Name, err)
	}
	_, err = io.Copy(io.Discard, rc)
	if cerr := rc.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("%s: %w", f.Name, err)
	}
	return nil
}

// tarReader opens a tar, gzipped by its name or not; close closes both.
func tarReader(arc string) (*tar.Reader, func(), error) {
	f, err := os.Open(arc)
	if err != nil {
		return nil, nil, err
	}
	if strings.HasSuffix(arc, ".tar") {
		return tar.NewReader(f), func() { f.Close() }, nil
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return tar.NewReader(gz), func() { gz.Close(); f.Close() }, nil //nolint:errcheck // read-only: nothing to flush
}

func extractTar(arc, dest string, strip int, res *apitypes.FileExtract) error {
	// The first pass reads the whole archive, names and data: a bad name or
	// a broken archive stops it before anything is written.
	tr, closeTar, err := tarReader(arc)
	if err != nil {
		return err
	}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			closeTar()
			return err
		}
		if name := stripComponents(h.Name, strip); name != "" {
			if _, err := safeJoin(dest, name); err != nil {
				closeTar()
				return err
			}
		}
	}
	closeTar()
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	tr, closeTar, err = tarReader(arc)
	if err != nil {
		return err
	}
	defer closeTar()
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := stripComponents(h.Name, strip)
		if name == "" {
			continue
		}
		p, err := safeJoin(dest, name)
		if err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(p, 0o755); err != nil {
				return err
			}
			res.Dirs++
		case tar.TypeReg, tar.TypeGNUSparse:
			if err := writeEntry(p, tr, os.FileMode(h.Mode).Perm()); err != nil {
				return err
			}
			res.Files++
		case tar.TypeSymlink, tar.TypeLink:
			res.SkippedLinks++
		case tar.TypeXGlobalHeader:
			// Metadata of the archive itself, not an entry: git archive and
			// every GitHub release tarball start with one
			// (pax_global_header).
		default:
			// devices, FIFOs and types this reader does not know
			res.SkippedOther++
		}
	}
}

// writeEntry writes a file of an archive: the permission bits of the entry
// (never setuid, setgid or sticky), at least readable and writable by the
// account.
func writeEntry(p string, r io.Reader, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm|0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, r)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}
