package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"monopanel/internal/agent/confcheck"
)

// php-fpm gives a pool's socket its owner and group (listen.owner,
// listen.group) when it makes the socket, and only then: a reload hands the
// sockets it has to the new master as they are. A pool file that names
// another owner would take effect with a restart, which cuts the requests
// that run, or at the next boot. Until then the account could go on opening
// the socket of its pool (templates/php-fpm/pool.conf.tmpl says why it may
// not), or its Apache could not open it after a switch to Apache mode. So
// config/apply gives the socket that is there the owner its pool file names.

// poolSockets are the sockets of the pool files among those of a set.
func poolSockets(files []FileSpec, contents [][]byte) []confcheck.PoolSocket {
	var out []confcheck.PoolSocket
	for i, f := range files {
		out = append(out, confcheck.PoolSockets(f.Path, contents[i])...)
	}
	return out
}

// ownPoolSockets gives the sockets that are there the owner and the group of
// their pools' files: with open those that go to an account, before the
// servers of the set reload — nginx sends the site to the account's Apache
// from then on —, without it those that go to root, after — until then the
// Apache serves the site. A socket that is not there yet is php-fpm's to
// make, with the owner of the file. What fails is logged: the configuration
// is in place, and the doctor looks at the sockets themselves.
func (s *Server) ownPoolSockets(ctx context.Context, sockets []confcheck.PoolSocket, open bool) {
	for _, k := range sockets {
		if (k.Owner != "root") != open {
			continue
		}
		if err := s.ownPoolSocket(ctx, k); err != nil {
			s.log.Warn("php-fpm: the socket of a pool does not get the owner of its pool file before php-fpm makes it anew (a restart)", "socket", k.Path, "owner", k.Owner, "group", k.Group, "err", err)
		}
	}
}

// ownPoolSocket acts on the socket in the directory opened, which is root's
// alone (roottrees.go): only the php-fpm masters put names there, and what is
// no socket is left alone.
func (s *Server) ownPoolSocket(ctx context.Context, k confcheck.PoolSocket) error {
	uid, err := lookupUID(k.Owner)
	if err != nil {
		return fmt.Errorf("owner %q: %w", k.Owner, err)
	}
	gid, err := lookupGID(k.Group)
	if err != nil {
		return fmt.Errorf("group %q: %w", k.Group, err)
	}
	if err := s.checkPHPSocketDir(ctx); err != nil {
		return err
	}
	dir, name := filepath.Split(k.Path)
	w, err := walkDir("/", filepath.Clean(dir), walkOpts{trust: s.trust(), follow: followAll, uid: -1, gid: -1})
	if err != nil {
		return err
	}
	defer w.close()
	st, ok, err := entryAt(w.fd, name, k.Path)
	if err != nil || !ok || st.Mode&unix.S_IFMT != unix.S_IFSOCK || int(st.Uid) == uid && int(st.Gid) == gid {
		return err
	}
	if err := s.chownAt(w.fd, name, uid, gid); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil // a pool that went meanwhile
		}
		return &os.PathError{Op: "chown", Path: k.Path, Err: err}
	}
	s.log.Info("php-fpm: the socket of a pool has the owner of its pool file", "socket", k.Path, "owner", k.Owner, "group", k.Group)
	return nil
}

func chownNoFollow(dir int, name string, uid, gid int) error {
	return unix.Fchownat(dir, name, uid, gid, unix.AT_SYMLINK_NOFOLLOW)
}
