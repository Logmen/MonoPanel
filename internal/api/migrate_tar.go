package api

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strings"
)

// The files of an account arrive as a tar the source made, and tar -x runs as
// root here (it has to: the home belongs to root for an SFTP-only account, and
// the ownership is fixed afterwards). GNU tar already refuses names with ..
// and defuses symlinks that lead out, but as root it also creates what an
// account's files never are: a device node — a copy of /dev/mem or of the
// disk under an innocent name — or a FIFO, and it keeps setuid bits on files
// owned by root until the chown. The ownership fix would then hand the device
// to the account. migrateTar re-writes the stream member by member before it
// reaches tar and keeps only regular files, directories, symlinks and hard
// links inside the tree, with plain permission bits.
//
// The mail store needs more: every Maildir there belongs to vmail, and dovecot
// follows a symlink wherever it leads, so a mailbox that is a link to another
// domain's Maildir would hand that mail to whoever knows the new mailbox's
// password. GNU tar only delays such links, it still makes them. There
// (confined) a symlink must stay below its own directory: a relative target
// without "..", like the .dovecot.sieve → sieve/… link managesieve keeps.
//
// The adapters of other panels rewrite absolute symlink targets on the source
// (tar --transform) to the account's home here: a Bitrix link site's bitrix/
// and upload/ arrive as links to /var/www/<login>/data/www/<main>/…. Such a
// target is inside the tree, only spelled from the root of the file system;
// it is made relative before the check, and an absolute target anywhere else
// is still refused.

// migrateTarHoleBudget is how many zero bytes the holes of sparse files may
// expand to in one archive. Go's tar writer cannot write a sparse member, so a
// hole arrives as zeros on the disk: without a limit a few kilobytes of the
// source's archive could claim terabytes here. An account that really has
// that much in holes (a disk image) has its files refused with the reason.
// A variable, so a test need not write gigabytes.
var migrateTarHoleBudget int64 = 4 << 30

// migrateTarLinkBudget is how much the filter keeps of the names of an
// archive's symlinks: it remembers every one, since nothing may go through
// them. A tree with a dozen node projects has some hundred thousand, tens of
// megabytes. A variable, so a test need not make that many.
var migrateTarLinkBudget = 128 << 20

// What a source's archive that is not whole is called. Go's tar reader ends the
// same way at the end mark (two zero blocks) and where the stream just stops
// between two members, so the filter tells them apart (countingReader.ended).
var (
	errTarCut   = errors.New("the source's archive breaks off before its end: tar failed there or the connection was lost; a MonoPanel source has the reason in its log (journalctl -u monopanel-api)")
	errTarEmpty = errors.New("the source sent nothing in place of an archive: the directory is not there or tar did not start; a MonoPanel source has the reason in its log (journalctl -u monopanel-api)")
)

// migrateTarStats says what the filter left out.
type migrateTarStats struct {
	dropped int
	first   string // the first member left out, for the job log
	// confined keeps symlinks below their own directory (the mail store).
	confined bool
	// owner is the login of the account whose home the archive is of, on a
	// MonoPanel source that sends the folders other accounts share with it
	// along ("" for any other archive); shares are the ones found: left out
	// (sharedDir).
	owner  string
	shares []tarShare
	// home is where the tree is unpacked: an absolute symlink target below it
	// becomes relative (see tarHomeLink).
	home string
	// holes counts the zeros sparse members expanded to so far.
	holes int64
	// err is why the filter stopped early; final once done is closed.
	err error
}

// migrateTar starts filtering src, a tree to unpack into home; the returned
// reader is the clean stream. done is closed once the filter is finished with
// src and the stats are final.
func migrateTar(src io.Reader, confined bool, home string) (out io.ReadCloser, stats *migrateTarStats, done <-chan struct{}) {
	return (&migrateTarStats{confined: confined, home: home}).start(src)
}

// start is migrateTar with what st says about the archive.
func (st *migrateTarStats) start(src io.Reader) (io.ReadCloser, *migrateTarStats, <-chan struct{}) {
	pr, pw := io.Pipe()
	fin := make(chan struct{})
	go func() {
		defer close(fin)
		st.err = st.copy(src, pw)
		pw.CloseWithError(st.err) //nolint:errcheck // a pipe's CloseWithError never fails
	}()
	return pr, st, fin
}

// tarShare is a folder of another account in the archive of a home.
type tarShare struct{ name, owner string }

// sharedDir tells whether a member is a folder that another account of the
// source shares with this one, by what the panel makes of it (ops_shares.go):
// a directory right in the home, never data, with the setgid bit, the login
// and the group of the account that owns its site. In the home of an account
// without a shell the folder is mounted, and the archive of an older panel
// follows it: its files are the other account's, and unpacked here they would
// become this one's. A folder of the web server's or another service's is no
// account's: the site's own, made for it to write to.
func (st *migrateTarStats) sharedDir(name string, h *tar.Header) bool {
	return st.owner != "" && h.Typeflag == tar.TypeDir && name != "." && name != "data" && !strings.Contains(name, "/") && h.Mode&0o2000 != 0 &&
		h.Uname != "" && h.Uname == h.Gname && h.Uid >= systemUIDMax() && h.Uname != st.owner
}

// inShare names the left out shared folder a path lies in, if any.
func (st *migrateTarStats) inShare(name string) string {
	top, _, _ := strings.Cut(name, "/")
	for _, sh := range st.shares {
		if sh.name == top {
			return top
		}
	}
	return ""
}

func (st *migrateTarStats) drop(name, why string) {
	if st.dropped == 0 {
		st.first = shown(name) + " (" + why + ")"
	}
	st.dropped++
}

// countingReader counts what the tar reader takes from the source: the bytes
// a member's data really occupies in the archive.
type countingReader struct {
	r io.Reader
	n int64
	// ended: the reader met the end of the stream. One that found the end
	// mark did not read that far.
	ended bool
	// err is the source's own error.
	err error
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	switch {
	case err == nil:
	case !errors.Is(err, io.EOF):
		c.err = err
	case n > 0:
		err = nil // the end comes with the next read
	default:
		c.ended = true
	}
	return n, err
}

// failure is why reading the archive stopped at err: the source's own word
// first, the tar reader's when the stream is there but no archive.
func (c *countingReader) failure(err error) error {
	switch {
	case c.err != nil:
		return c.err
	case c.ended && c.n == 0:
		return errTarEmpty
	case c.ended:
		return errTarCut
	}
	return fmt.Errorf("the source's archive: %w", err)
}

func (st *migrateTarStats) copy(src io.Reader, dst io.Writer) error {
	in := &countingReader{r: src}
	tr, tw := tar.NewReader(in), tar.NewWriter(dst)
	links := map[string]bool{} // symlinks seen so far: nothing goes through them
	room := migrateTarLinkBudget
	remember := func(link string) error {
		if room -= len(link) + 64; room < 0 {
			return fmt.Errorf("the source's archive: it has more symlinks than the panel keeps in mind (%d MiB of names, the last %s): move the directory that holds them by hand", migrateTarLinkBudget>>20, shown(link))
		}
		links[link] = true
		return nil
	}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) && !in.ended {
			// The end mark. How the source's tar did comes only with the real
			// end of the stream, behind the padding: an archive of what could
			// be read is whole too. tar here gets its own end mark last.
			if _, err := io.Copy(io.Discard, in); err != nil {
				return in.failure(err)
			}
			return tw.Close()
		}
		if errors.Is(err, tar.ErrInsecurePath) && h != nil {
			// Go says so itself with GODEBUG=tarinsecurepath=0.
			st.drop(h.Name, "a path outside the tree")
			continue
		}
		if err != nil {
			return in.failure(err)
		}
		name, ok := tarMemberPath(h.Name)
		if !ok {
			st.drop(h.Name, "a path outside the tree")
			continue
		}
		if under := tarUnderLink(name, links); under != "" {
			st.drop(h.Name, "inside the symlink "+under)
			continue
		}
		if st.sharedDir(name, h) {
			st.shares = append(st.shares, tarShare{name, h.Uname})
		}
		if st.inShare(name) != "" {
			continue // named as a whole (migrateFiles)
		}
		out := &tar.Header{Name: h.Name, ModTime: h.ModTime, Mode: h.Mode & 0o777}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeGNUSparse:
			// A sparse file comes expanded: its holes arrive as zeros.
			out.Typeflag, out.Size = tar.TypeReg, h.Size
		case tar.TypeDir:
			out.Typeflag = tar.TypeDir
		case tar.TypeSymlink:
			if st.confined && !tarConfinedLink(h.Linkname) {
				st.drop(h.Name, "a symlink to "+shown(h.Linkname)+", outside its own directory")
				continue
			}
			// tar -x runs as root, and the files arrive in more than one
			// pass (the copy, then what changed meanwhile): a link left by
			// one pass that leads out of the tree (data/x -> /etc) would
			// have the next one write /etc/cron.d/… through it. Only links
			// that stay inside the tree are made.
			target := h.Linkname
			if !st.confined {
				target = tarHomeLink(st.home, name, target)
				if !tarTreeLink(name, target) {
					st.drop(h.Name, "a symlink to "+shown(h.Linkname)+", outside the tree")
					// What was meant to go through it stays out too.
					if err := remember(name); err != nil {
						return err
					}
					continue
				}
			}
			out.Typeflag, out.Linkname = tar.TypeSymlink, target
			if err := remember(name); err != nil {
				return err
			}
		case tar.TypeLink:
			target, ok := tarMemberPath(h.Linkname)
			if !ok || tarUnderLink(target, links) != "" || st.inShare(target) != "" {
				st.drop(h.Name, "a hard link to "+shown(h.Linkname))
				continue
			}
			out.Typeflag, out.Linkname = tar.TypeLink, h.Linkname
		default:
			st.drop(h.Name, fmt.Sprintf("member type %q is not a file, a directory or a link", h.Typeflag))
			continue
		}
		if err := tw.WriteHeader(out); err != nil {
			return err
		}
		if out.Typeflag == tar.TypeReg {
			if err := st.copyData(tw, tr, in, h.Name); err != nil {
				return err
			}
		}
	}
}

// copyData copies the data of one member. What it writes beyond what it read
// from the archive is a sparse file's holes, which count against the budget.
func (st *migrateTarStats) copyData(tw io.Writer, tr io.Reader, in *countingReader, name string) error {
	start := in.n
	var written int64
	buf := make([]byte, 64<<10)
	for {
		n, err := tr.Read(buf)
		if n > 0 {
			if _, werr := tw.Write(buf[:n]); werr != nil {
				return werr
			}
			written += int64(n)
			// Written beyond what the archive held is holes coming out as zeros.
			if st.holes+written-(in.n-start) > migrateTarHoleBudget {
				return fmt.Errorf("the source's archive: its sparse files would arrive as more than %d MiB of zeros (%s); move such files by hand", migrateTarHoleBudget>>20, shown(name))
			}
		}
		if errors.Is(err, io.EOF) {
			st.holes += written - (in.n - start)
			return nil
		}
		if err != nil {
			return in.failure(err)
		}
	}
}

// tarMemberPath cleans a member name; one that is absolute or climbs out of
// the tree is not a member of it.
func tarMemberPath(name string) (string, bool) {
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsRune(name, 0) {
		return "", false
	}
	p := path.Clean(name)
	if p == ".." || strings.HasPrefix(p, "../") {
		return "", false
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return "", false
		}
	}
	return p, true
}

// tarConfinedLink says whether a symlink target stays below the link's own
// directory: relative and without "..". A chain of such links stays there
// too.
func tarConfinedLink(target string) bool {
	if target == "" || strings.HasPrefix(target, "/") || strings.ContainsRune(target, 0) {
		return false
	}
	for _, part := range strings.Split(target, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// tarTreeLink says whether a symlink at name (a cleaned member path) leads to
// a place inside the tree: a relative target that does not climb above the
// tree's top. An absolute one names a path of the source's file system.
func tarTreeLink(name, target string) bool {
	if target == "" || strings.HasPrefix(target, "/") || strings.ContainsRune(target, 0) {
		return false
	}
	p := path.Clean(path.Join(path.Dir(name), target))
	return p != ".." && !strings.HasPrefix(p, "../")
}

// tarHomeLink spells an absolute symlink target that lies inside home (where
// the tree is unpacked) relative to the link at name, a cleaned member path:
// /var/www/u/data/www/main/bitrix for data/www/shop/bitrix becomes
// ../main/bitrix. Any other target comes back as it was, for tarTreeLink to
// judge; the target is cleaned first, so /var/www/u/../../etc is not inside.
func tarHomeLink(home, name, target string) string {
	home = path.Clean(home)
	if !path.IsAbs(home) || home == "/" || !strings.HasPrefix(target, "/") || strings.ContainsRune(target, 0) {
		return target
	}
	abs := path.Clean(target)
	if abs != home && !strings.HasPrefix(abs, home+"/") {
		return target
	}
	rel, err := filepath.Rel(path.Join(home, path.Dir(name)), abs)
	if err != nil {
		return target
	}
	return filepath.ToSlash(rel)
}

// tarUnderLink names the symlink a path would be extracted through, if any.
func tarUnderLink(p string, links map[string]bool) string {
	for dir := path.Dir(p); dir != "." && dir != "/"; dir = path.Dir(dir) {
		if links[dir] {
			return dir
		}
	}
	return ""
}
