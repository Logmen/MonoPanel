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
// --purge kept (homeLeftKept), entries whose owner or group is a number no
// user or group has — homes and files an older panel left under the ids of
// the accounts it removed — and the homes of logins nobody has that belong
// to another account: up to 0.9.13 useradd gave a removed account's numbers
// to the next account made, which got the kept home with them. What lies in
// such a home, or in a directory nobody owns, is not listed: it goes back,
// or goes, with it. Only the names of such entries leave the agent, nothing
// of a live account's files.
func (s *Server) keptFiles(ctx context.Context, _ *KeptFilesRequest) (*KeptFilesResponse, error) {
	ids := keptIDs{
		noUser: func(uid int) bool {
			var unknown user.UnknownUserIdError
			_, err := user.LookupId(strconv.Itoa(uid))
			return errors.As(err, &unknown)
		},
		noGroup: func(gid int) bool {
			var unknown user.UnknownGroupIdError
			_, err := user.LookupGroupId(strconv.Itoa(gid))
			return errors.As(err, &unknown)
		},
		hasUser: func(login string) bool {
			// a lookup that fails otherwise than on an unknown login finds
			// the login taken: nothing is said of its home
			var unknown user.UnknownUserError
			_, err := user.Lookup(login)
			return !errors.As(err, &unknown)
		},
		userAccount: func(uid int) string {
			u, err := user.LookupId(strconv.Itoa(uid))
			if err != nil || s.checkPanelAccount(u) != nil {
				return ""
			}
			return u.Username
		},
		groupAccount: func(gid int) string {
			// an account's own group is named and numbered as the account
			g, err := user.LookupGroupId(strconv.Itoa(gid))
			if err != nil {
				return ""
			}
			u, err := user.Lookup(g.Name)
			if err != nil || u.Gid != g.Gid || s.checkPanelAccount(u) != nil {
				return ""
			}
			return u.Username
		},
	}
	entries, more, err := keptEntries(ctx, filepath.Clean(s.cfg.WWWRoot), ids, KeptFilesMax)
	if err != nil {
		return nil, err
	}
	return &KeptFilesResponse{Entries: entries, More: more}, nil
}

// keptIDs tells keptEntries whose the numbers of an entry are.
type keptIDs struct {
	// rootUID and rootGID are root's (the test's own user in tests).
	rootUID, rootGID int
	// noUser and noGroup tell the numbers no user or group has.
	noUser, noGroup func(int) bool
	// hasUser tells whether there is a user by the login.
	hasUser func(login string) bool
	// userAccount and groupAccount are the login of the panel account
	// (checkPanelAccount) whose uid, or whose own group's gid, the number
	// is; "" for none.
	userAccount, groupAccount func(int) string
}

// keptEntries is keptFiles on root. A web root that is not there holds
// nothing; an entry that cannot be read is passed over. The web root itself
// is reached as the agent reaches the system's directories (openDirTrusted:
// a /var/www an administrator moved elsewhere is a symlink of root's), and
// from there on no symlink is followed.
func keptEntries(ctx context.Context, root string, ids keptIDs, limit int) ([]KeptFile, int, error) {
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
		return KeptFile{Path: p, UID: uid, GID: gid, NoUser: uid != ids.rootUID && ids.noUser(uid), NoGroup: gid != ids.rootGID && ids.noGroup(gid), Mode: st.Mode & 0o7777, IsDir: st.Mode&unix.S_IFMT == unix.S_IFDIR}
	}
	orphan := func(st *unix.Stat_t) bool {
		e := entry("", st)
		return e.NoUser || e.NoGroup
	}
	// otherAccount is the account other than login whose numbers the
	// directory st, named login, has: the home a removal kept, which the
	// account got with the removed one's numbers.
	otherAccount := func(login string, st *unix.Stat_t) string {
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return ""
		}
		a := ""
		if uid := int(st.Uid); uid != ids.rootUID {
			a = ids.userAccount(uid)
		}
		if gid := int(st.Gid); (a == "" || a == login) && gid != ids.rootGID {
			a = ids.groupAccount(gid)
		}
		if a == "" || a == login || ids.hasUser(login) {
			return ""
		}
		return a
	}
	top, err := openDirTrusted(root)
	if errors.Is(err, os.ErrNotExist) {
		return out, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer unix.Close(top) //nolint:errcheck // a directory opened for reading
	names, err := readDirNames(top)
	if err != nil {
		return nil, 0, &os.PathError{Op: "readdir", Path: root, Err: err}
	}
	slices.Sort(names)
	for _, n := range names {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		p := filepath.Join(root, n)
		var st unix.Stat_t
		if unix.Fstatat(top, n, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			continue
		}
		// A home is <www_root>/<login>: .shares, .restore and lost+found,
		// root's 0700 or not, are none.
		if nameRe.MatchString(n) && keptHomeState(&st, ids.rootUID, ids.rootGID, ids.noUser, ids.noGroup) {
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
		if nameRe.MatchString(n) {
			if a := otherAccount(n, &st); a != "" {
				e := entry(p, &st)
				e.Home, e.Account = true, a
				add(e)
				continue
			}
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue
		}
		dir, err := unix.Openat(top, n, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		below, err := readDirNames(dir)
		if err != nil {
			unix.Close(dir) //nolint:errcheck // a directory opened for reading
			continue
		}
		slices.Sort(below)
		for _, b := range below {
			var bst unix.Stat_t
			if unix.Fstatat(dir, b, &bst, unix.AT_SYMLINK_NOFOLLOW) == nil && orphan(&bst) {
				add(entry(filepath.Join(p, b), &bst))
			}
		}
		unix.Close(dir) //nolint:errcheck // a directory opened for reading
	}
	return out, more, nil
}
