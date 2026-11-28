package agent

import (
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"
)

// KeptFilesMax is how many entries keptFiles names; the doctor names fewer.
const KeptFilesMax = 100

// keptFiles lists what the web root holds that no account owns, two levels
// deep as the id allocator looks (newClientID): the homes a removal without
// --purge kept (homeLeftKept), and entries whose owner or group is a number
// no user or group has — homes and files an older panel left under the ids
// of the accounts it removed, which it then handed to the next account made.
// What lies in a kept home, or in a directory nobody owns, is not listed: it
// goes back, or goes, with it. Only the names of such entries leave the agent, nothing of a live
// account's files.
func (s *Server) keptFiles(ctx context.Context, _ *KeptFilesRequest) (*KeptFilesResponse, error) {
	unknownUser := func(uid int) bool {
		var unknown user.UnknownUserIdError
		_, err := user.LookupId(strconv.Itoa(uid))
		return errors.As(err, &unknown)
	}
	unknownGroup := func(gid int) bool {
		var unknown user.UnknownGroupIdError
		_, err := user.LookupGroupId(strconv.Itoa(gid))
		return errors.As(err, &unknown)
	}
	entries, more, err := keptEntries(ctx, filepath.Clean(s.cfg.WWWRoot), 0, 0, unknownUser, unknownGroup, KeptFilesMax)
	if err != nil {
		return nil, err
	}
	return &KeptFilesResponse{Entries: entries, More: more}, nil
}

// keptEntries is keptFiles on root, root being rootUID:rootGID and noUser,
// noGroup telling the numbers nobody has. A web root that is not there holds
// nothing; an entry that cannot be read is passed over.
func keptEntries(ctx context.Context, root string, rootUID, rootGID int, noUser, noGroup func(int) bool, limit int) ([]KeptFile, int, error) {
	out := []KeptFile{}
	more := 0
	add := func(e KeptFile) {
		if len(out) < limit {
			out = append(out, e)
		} else {
			more++
		}
	}
	entry := func(p string, st *unix.Stat_t) KeptFile {
		uid, gid := int(st.Uid), int(st.Gid)
		return KeptFile{Path: p, UID: uid, GID: gid, NoUser: uid != rootUID && noUser(uid), NoGroup: gid != rootGID && noGroup(gid), Mode: st.Mode & 0o7777, IsDir: st.Mode&unix.S_IFMT == unix.S_IFDIR}
	}
	orphan := func(st *unix.Stat_t) bool {
		e := entry("", st)
		return e.NoUser || e.NoGroup
	}
	names, err := namesIn(root)
	if errors.Is(err, os.ErrNotExist) {
		return out, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	slices.Sort(names)
	for _, n := range names {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		p := filepath.Join(root, n)
		var st unix.Stat_t
		if unix.Lstat(p, &st) != nil {
			continue
		}
		// A home is <www_root>/<login>: .shares, .restore and lost+found,
		// root's 0700 or not, are none.
		if nameRe.MatchString(n) && keptHomeState(&st, rootUID, rootGID, noUser, noGroup) {
			e := entry(p, &st)
			e.Home = true
			add(e)
			continue
		}
		// What lies in a directory nobody owns goes with it.
		if orphan(&st) {
			add(entry(p, &st))
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue
		}
		below, err := namesIn(p)
		if err != nil {
			continue
		}
		slices.Sort(below)
		for _, b := range below {
			q := filepath.Join(p, b)
			var bst unix.Stat_t
			if unix.Lstat(q, &bst) == nil && orphan(&bst) {
				add(entry(q, &bst))
			}
		}
	}
	return out, more, nil
}

// namesIn are the names in the directory p, which is opened without
// following a symlink.
func namesIn(p string) ([]string, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	defer unix.Close(fd) //nolint:errcheck // a directory opened for reading
	return readDirNames(fd)
}
