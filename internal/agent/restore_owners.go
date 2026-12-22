package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"monopanel/internal/config"
)

// restic gives the files of a snapshot back the numbers their owners had
// when it was made. Those are of that server on that day: an account removed
// and made again, or made on another server, has other ones, and the old
// ones may be somebody else's by now. So a restore gives everything it
// brings an owner of this server while it lies staged, in a directory of
// root's alone: before anybody else can reach a file, and before a process
// of any account can have it open.
//
// In the home of an account, what was root's stays root's, the groups the
// panel shares between accounts stay those groups, and everything else is
// the account's. Elsewhere an owner is who has its name here, and root when
// nobody has. Whose a number was, the snapshot says itself: restic keeps the
// names with every file (snapshotOwners). For a number without a name — one
// only an ACL has, or a backup that could not read the names — the layout of
// the home tells the account's and the web group's (restoreOwners.home).

// ownerNames are a snapshot's names for the numbers of its owners.
type ownerNames struct {
	users, groups map[int]string
}

// ownerNamesMax bounds the numbers kept: the snapshot is the API's choice,
// and no server has as many users.
const ownerNamesMax = 1 << 17

// snapshotOwners reads the names in the snapshot id with restic find: ls
// prints the numbers alone. It asks for every node, not for the restored
// ones: an ACL names accounts whose own files lie elsewhere.
func (s *Server) snapshotOwners(run toolRun, id string) (*ownerNames, error) {
	pr, pw := io.Pipe()
	names := &ownerNames{users: map[int]string{}, groups: map[int]string{}}
	var rerr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		rerr = names.read(pr)
		io.Copy(io.Discard, pr) //nolint:errcheck // what follows an error is not needed
	}()
	code, err := run([]string{"find", "--json", "--snapshot", id, "*"}, pw)
	pw.Close() //nolint:errcheck // a pipe's writer
	<-done
	switch {
	case err != nil:
		return nil, err
	case code != 0:
		return nil, fmt.Errorf("restic find: exit %d", code)
	case rerr != nil:
		return nil, fmt.Errorf("restic find: %w", rerr)
	}
	return names, nil
}

// ownerNamesOf is snapshotOwners for a restore, which goes on without the
// names: the layout of the homes says who their accounts are, and what
// belongs to nobody known becomes root's.
func (s *Server) ownerNamesOf(ctx context.Context, run toolRun, id string, out io.Writer) (*ownerNames, error) {
	names, err := s.snapshotOwners(run, id)
	if cerr := ctx.Err(); cerr != nil {
		return nil, cerr
	}
	if err != nil {
		fmt.Fprintf(out, "the names of the snapshot's owners could not be read (%v): the accounts are told by the layout of their homes\n", err)
	}
	return names, nil
}

// read takes the names out of restic find --json, one list on one line:
// [{"matches":[{node},…],"hits":N,"snapshot":"…"}]. The nodes are read one
// by one, a snapshot may hold millions.
func (n *ownerNames) read(r io.Reader) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		b, err := br.Peek(1)
		if err != nil {
			return errors.New("it printed no list")
		}
		if b[0] == '[' {
			break
		}
		// a notice of restic's own (repository opened …)
		for {
			if _, err := br.ReadSlice('\n'); !errors.Is(err, bufio.ErrBufferFull) {
				break
			}
		}
	}
	dec := json.NewDecoder(br)
	expect := func(want json.Delim) error {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		if t != want {
			return fmt.Errorf("%v where %v belongs", t, want)
		}
		return nil
	}
	if err := expect('['); err != nil {
		return err
	}
	for dec.More() {
		if err := expect('{'); err != nil {
			return err
		}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if key != "matches" {
				var other json.RawMessage
				if err := dec.Decode(&other); err != nil {
					return err
				}
				continue
			}
			if err := expect('['); err != nil {
				return err
			}
			for dec.More() {
				var node struct {
					UID   uint32 `json:"uid"`
					GID   uint32 `json:"gid"`
					User  string `json:"user"`
					Group string `json:"group"`
				}
				if err := dec.Decode(&node); err != nil {
					return err
				}
				keepName(n.users, node.UID, node.User)
				keepName(n.groups, node.GID, node.Group)
			}
			if err := expect(']'); err != nil {
				return err
			}
		}
		if err := expect('}'); err != nil {
			return err
		}
	}
	return expect(']')
}

// keepName keeps the first name of a number. One that no line of
// /etc/passwd or /etc/group can hold is none.
func keepName(names map[int]string, id uint32, name string) {
	if name == "" || len(name) > 256 || strings.ContainsAny(name, ":\n\x00") || len(names) >= ownerNamesMax {
		return
	}
	if _, ok := names[int(id)]; !ok {
		names[int(id)] = name
	}
}

// The owner of a staged entry and its change; tests, which cannot give a
// file to another account, stand theirs in here.
var (
	stagedIDs = func(_ string, st fs.FileInfo) (uid, gid int) {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			return int(sys.Uid), int(sys.Gid)
		}
		return -1, -1
	}
	chownStaged = os.Lchown
)

// restoreOwners finds the owner of what a restore brings.
type restoreOwners struct {
	s     *Server
	names *ownerNames
	// rootUID and rootGID are root's (the test's own user in tests).
	rootUID, rootGID int
	homes            map[string]*homeOwners
	files            map[fileID]firstName
	uids, gids       map[string]int
	// wasService is the service group's number in the snapshot, as the
	// configuration directory's own group shows it: -1 when it does not, -2
	// before it was looked at.
	wasService int
}

// homeOwners is whose the files of one home are: of a directory of the web
// root, or of the directory a guest's shared folders are mounted in. The one
// without a login stands for everything outside the homes.
type homeOwners struct {
	dir, login string
	// uid and gid are the account's here, -1 without one.
	uid, gid int
	// The account's and the web group's numbers in the snapshot as the
	// layout of the home shows them, -1 when it does not.
	wasUID, wasGID, wasWeb int
}

// fileID is a file whatever its names are, firstName the first of them.
type fileID struct{ dev, ino uint64 }

type firstName struct{ area, path string }

func newRestoreOwners(s *Server, names *ownerNames) *restoreOwners {
	if names == nil {
		names = &ownerNames{}
	}
	return &restoreOwners{
		s: s, names: names, rootUID: s.rootUID, rootGID: os.Getegid(), wasService: -2,
		homes: map[string]*homeOwners{}, files: map[fileID]firstName{}, uids: map[string]int{}, gids: map[string]int{},
	}
}

// user is the uid of the user of that name here, -1 for nobody.
func (o *restoreOwners) user(name string) int {
	return cachedID(o.uids, name, func() (string, error) {
		u, err := lookupAccount(name)
		if err != nil {
			return "", err
		}
		return u.Uid, nil
	})
}

// group is the gid of the group of that name here, -1 for none.
func (o *restoreOwners) group(name string) int {
	return cachedID(o.gids, name, func() (string, error) {
		g, err := lookupGroup(name)
		if err != nil {
			return "", err
		}
		return g.Gid, nil
	})
}

func cachedID(cache map[string]int, name string, lookup func() (string, error)) int {
	id, ok := cache[name]
	if !ok {
		id = -1
		if v, err := lookup(); err == nil {
			if n, err := strconv.Atoi(v); err == nil {
				id = n
			}
		}
		cache[name] = id
	}
	return id
}

// sharedGroup is the group here of a group the panel shares between
// accounts, by the name the snapshot has for it: the web group, whatever
// either server calls it, and the SFTP clients'. -1: it is none of them.
func (o *restoreOwners) sharedGroup(name string) int {
	switch name {
	case "":
	case o.s.cfg.WebGroup, config.Default().WebGroup:
		return o.group(o.s.cfg.WebGroup)
	case sftpGroup:
		return o.group(sftpGroup)
	}
	return -1
}

// home is whose dst is, a path of the snapshot staged below staging. The
// first question about a home reads its layout, so it has to come before
// anything in it changes hands: the walk meets the home itself first.
func (o *restoreOwners) home(staging, dst string) *homeOwners {
	www := filepath.Clean(o.s.cfg.WWWRoot)
	dir, login := "", ""
	if rel, ok := strings.CutPrefix(dst, www+"/"); ok {
		parts := strings.SplitN(rel, "/", 3)
		switch {
		case parts[0] != sharesDirName:
			dir, login = filepath.Join(www, parts[0]), parts[0]
		case len(parts) > 1:
			dir, login = filepath.Join(www, sharesDirName, parts[1]), parts[1]
		}
	}
	if h := o.homes[dir]; h != nil {
		return h
	}
	h := &homeOwners{dir: dir, login: login, uid: -1, gid: -1, wasUID: -1, wasGID: -1, wasWeb: -1}
	o.homes[dir] = h
	if login == "" {
		return h
	}
	if u, err := lookupAccount(login); err == nil && filepath.Clean(u.HomeDir) == filepath.Join(www, login) {
		uid, uerr := strconv.Atoi(u.Uid)
		gid, gerr := strconv.Atoi(u.Gid)
		if uerr == nil && gerr == nil && uid != 0 && uid != o.rootUID {
			h.uid, h.gid = uid, gid
		}
	}
	// The panel's layout: the home is <login>:<login> or, a chroot,
	// root:<login>, its data directory <login>:<login>, and the way to the
	// sites carries one entry of the web group's, which lets it through and
	// no more.
	var web []int
	for _, sub := range []string{"", "data", "data/www"} {
		p := filepath.Join(staging, dir, sub)
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() {
			break
		}
		uid, gid := stagedIDs(p, st)
		if h.wasUID < 0 && uid != o.rootUID {
			h.wasUID = uid
		}
		if h.wasGID < 0 && gid != o.rootGID && o.sharedGroup(o.names.groups[gid]) < 0 {
			h.wasGID = gid
		}
		acl, err := readACL(p, aclAccess)
		if err != nil {
			continue
		}
		for _, e := range acl {
			if e.tag == aclGroup && e.perm == aclExecute && o.names.groups[int(e.id)] == "" && !slices.Contains(web, int(e.id)) {
				web = append(web, int(e.id))
			}
		}
	}
	web = slices.DeleteFunc(web, func(id int) bool { return id == h.wasGID })
	switch now := o.group(o.s.cfg.WebGroup); {
	case len(web) == 1:
		h.wasWeb = web[0]
	case slices.Contains(web, now), len(web) == 0 && now != h.wasGID:
		// Nothing says another number: on the server the snapshot is of,
		// the web server must not lose its way into the sites.
		h.wasWeb = now
	}
	return h
}

// sharedView tells the staged directory p, dst of the snapshot, as the place
// where an account sees a folder another one shares with it: a directory of
// somebody else's right in its home, or in its directory of .shares. A backup
// of the web root reads the folder there a second time, and restic makes the
// hard links in it names of one file in both places. The file is the
// folder's, so what is seen there is settled last (sanitize), whichever home
// the walk meets first.
func (o *restoreOwners) sharedView(staging, p, dst string, st fs.FileInfo) bool {
	if !st.IsDir() {
		return false
	}
	h := o.home(staging, dst)
	if h.login == "" || filepath.Dir(dst) != h.dir {
		return false
	}
	uid, _ := stagedIDs(p, st)
	return uid != o.rootUID && uid != h.wasUID && o.names.users[uid] != h.login
}

// uid is the owner here of what belonged to id in the home h; false when
// nobody here is, and it is root's for that.
func (o *restoreOwners) uid(h *homeOwners, id int) (int, bool) {
	switch {
	case id == o.rootUID:
		return id, true
	case h.uid >= 0:
		return h.uid, true
	}
	if to := o.named(o.names.users[id], h, o.user); to >= 0 {
		return to, true
	}
	return o.rootUID, false
}

// gid is uid for the group.
func (o *restoreOwners) gid(h *homeOwners, id int) (int, bool) {
	if id == o.rootGID {
		return id, true
	}
	if to := o.webOrShared(h, id); to >= 0 {
		return to, true
	}
	if h.gid >= 0 {
		return h.gid, true
	}
	if to := o.named(o.names.groups[id], h, o.group); to >= 0 {
		return to, true
	}
	return o.rootGID, false
}

// webOrShared is the shared group (sharedGroup) of that number in the
// snapshot, by its name or, without one, by the layout of the home. -1: none.
func (o *restoreOwners) webOrShared(h *homeOwners, id int) int {
	name := o.names.groups[id]
	if name == "" && id == h.wasWeb {
		name = o.s.cfg.WebGroup
	}
	return o.sharedGroup(name)
}

// named looks up a name of the snapshot's here. In the home of an account
// that is gone its name is nobody's: a group left with that name is not it.
func (o *restoreOwners) named(name string, h *homeOwners, lookup func(string) int) int {
	if name == "" || (name == h.login && o.user(name) < 0) {
		return -1
	}
	return lookup(name)
}

// aclID is who an entry of an ACL is for here; false when nobody is, and the
// entry goes. Unlike a file, an entry need not be anybody's: given to the
// account, or to root, it would say nothing.
func (o *restoreOwners) aclID(h *homeOwners, tag uint16, id int) (int, bool) {
	names, was, now, root, lookup := o.names.users, h.wasUID, h.uid, o.rootUID, o.user
	if tag == aclGroup {
		names, was, now, root, lookup = o.names.groups, h.wasGID, h.gid, o.rootGID, o.group
		if to := o.webOrShared(h, id); to >= 0 {
			return to, true
		}
	}
	name := names[id]
	switch {
	case id == root:
		return id, true
	case now >= 0 && (name == h.login || (name == "" && id == was)):
		return now, true
	}
	to := o.named(name, h, lookup)
	return to, to >= 0
}

// service tells the service group by its number in the snapshot staged
// below staging: a file of the configuration directory keeps that group.
func (o *restoreOwners) service(staging string, id, now int) bool {
	if o.wasService == -2 {
		o.wasService = -1
		p := filepath.Join(staging, o.s.cfg.ConfigDir)
		if st, err := os.Lstat(p); err == nil && st.IsDir() {
			if _, gid := stagedIDs(p, st); gid != o.rootGID {
				o.wasService = gid
			}
		}
	}
	switch name := o.names.groups[id]; {
	case name != "":
		return name == o.s.cfg.ServiceGroup || name == config.Default().ServiceGroup
	case o.wasService >= 0:
		return id == o.wasService
	}
	return id == now
}

// again tells a further name of a file the walk has met, and the first one:
// its owner is settled, and its numbers are not the snapshot's any more.
func (o *restoreOwners) again(st fs.FileInfo, area, dst string) (firstName, bool) {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || st.IsDir() || sys.Nlink < 2 {
		return firstName{}, false
	}
	id := fileID{uint64(sys.Dev), sys.Ino} //nolint:unconvert // Dev is narrower on some architectures
	first, seen := o.files[id]
	if !seen {
		o.files[id] = firstName{area, dst}
	}
	return first, seen
}

// where names the restore in what it prints.
func (m *restoreMerge) where() string {
	if m.aside {
		return "aside"
	}
	return "in place"
}

// linkedElsewhere takes a further name of a file out when its first one lies
// in another area — another home, or the panel's data next to its
// configuration: one file cannot be of two owners, and whoever got it would
// reach into the other's. Where an account sees a shared folder nothing is
// missed: the file is in the folder.
func (m *restoreMerge) linkedElsewhere(p, dst string, first firstName) error {
	why := fmt.Errorf("the snapshot has it as a hard link to %s, which has another owner: restore it by itself", first.path)
	switch {
	case m.inViews:
		m.skip("hard links where an account sees a shared folder (they are in the folder itself)")
	case m.aside:
		const kind = "hard links to a file of another home"
		m.skip(kind)
		if m.why[kind] <= 20 {
			fmt.Fprintf(m.out, "aside: %s: %v\n", dst, why)
		}
	default:
		m.fail(dst, why)
	}
	return os.Remove(p)
}

// settle gives the staged entry p, dst of the snapshot, and the entries of
// its ACLs their owners here.
func (m *restoreMerge) settle(staging, p, dst string, st fs.FileInfo) error {
	o := m.owners
	h := o.home(staging, dst)
	if first, seen := o.again(st, h.dir, dst); seen {
		if first.area != h.dir {
			return m.linkedElsewhere(p, dst, first)
		}
		return nil
	}
	top := dst == h.dir
	if top && h.uid >= 0 && ((h.wasUID >= 0 && h.wasUID != h.uid) || (h.wasGID >= 0 && h.wasGID != h.gid)) {
		fmt.Fprintf(m.out, "%s: %s: the snapshot is of an account with other numbers; the files are given to %s, %d:%d here\n", m.where(), dst, h.login, h.uid, h.gid)
	}
	uid, gid := stagedIDs(p, st)
	toUID, uok := o.uid(h, uid)
	toGID, gok := o.gid(h, gid)
	switch {
	case uok && gok:
	case top && st.IsDir():
		// A home whose account is not here: closed, as a removal leaves
		// one, so that an account made with this login takes it over.
		toUID, toGID = o.rootUID, o.rootGID
		if err := os.Chmod(p, keptHomeMode); err != nil {
			return err
		}
		fmt.Fprintf(m.out, "%s: %s: there is no account %s here: the directory is closed and its files are root's until one is made (mp user add %s)\n", m.where(), dst, h.login, h.login)
	case h.login == "" || top:
		m.skip("files whose owner or group is not on this server, now root's")
	}
	if toUID != uid || toGID != gid {
		if err := chownStaged(p, toUID, toGID); err != nil {
			return err
		}
	}
	return m.settleACLs(p, h, st)
}

// settleACLs gives the entries of the ACLs of p, staged for the home h, to
// who they are for here.
func (m *restoreMerge) settleACLs(p string, h *homeOwners, st fs.FileInfo) error {
	if st.Mode()&fs.ModeSymlink != 0 {
		return nil
	}
	for _, name := range []string{aclAccess, aclDefault} {
		acl, err := readACL(p, name)
		if err != nil {
			return err
		}
		to, dropped := m.owners.acl(h, acl)
		if dropped > 0 {
			m.skip("ACL entries of users or groups the snapshot does not name or this server does not have")
		}
		if slices.Equal(acl, to) {
			continue
		}
		if err := writeACL(p, name, to); err != nil {
			return err
		}
	}
	return nil
}

// acl gives the entries of an ACL to who they are for here, and counts those
// for nobody, which go.
func (o *restoreOwners) acl(h *homeOwners, acl []aclEntry) (out []aclEntry, dropped int) {
	for _, e := range acl {
		if e.tag == aclUser || e.tag == aclGroup {
			to, ok := o.aclID(h, e.tag, int(e.id))
			if !ok {
				dropped++
				continue
			}
			e.id = uint32(to) //nolint:gosec // an id of the account database
		}
		out = append(out, e)
	}
	// In the order the kernel wants them, by tag, and one entry for each:
	// two numbers of the snapshot may be the same account here.
	slices.SortStableFunc(out, func(a, b aclEntry) int {
		if a.tag != b.tag {
			return int(a.tag) - int(b.tag)
		}
		if a.tag == aclUser || a.tag == aclGroup {
			return int(int64(a.id) - int64(b.id))
		}
		return 0
	})
	merged := out[:0]
	for _, e := range out {
		if n := len(merged); n > 0 && merged[n-1].tag == e.tag && merged[n-1].id == e.id {
			merged[n-1].perm |= e.perm
			continue
		}
		merged = append(merged, e)
	}
	return merged, dropped
}

// The extended attributes of an inode's POSIX ACLs (sharemount.go has their
// form).
const (
	aclAccess  = "system.posix_acl_access"
	aclDefault = "system.posix_acl_default"
	aclExecute = 0x01
)

// aclEntry is one entry of an ACL; id counts for named users and groups
// only.
type aclEntry struct {
	tag, perm uint16
	id        uint32
}

// readACL reads an ACL of p, which is no symlink; nil when it has none.
func readACL(p, name string) ([]aclEntry, error) {
	n, err := unix.Lgetxattr(p, name, nil)
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || (err == nil && n == 0) {
		return nil, nil
	}
	buf := make([]byte, max(n, 0))
	if err == nil {
		n, err = unix.Lgetxattr(p, name, buf)
	}
	if err != nil {
		return nil, &os.PathError{Op: "getxattr", Path: p, Err: err}
	}
	if n < 4 || (n-4)%8 != 0 || binary.LittleEndian.Uint32(buf) != aclXattrVersion {
		return nil, &os.PathError{Op: "read the ACL of", Path: p, Err: unix.EINVAL}
	}
	acl := make([]aclEntry, 0, (n-4)/8)
	for off := 4; off+8 <= n; off += 8 {
		acl = append(acl, aclEntry{binary.LittleEndian.Uint16(buf[off:]), binary.LittleEndian.Uint16(buf[off+2:]), binary.LittleEndian.Uint32(buf[off+4:])})
	}
	return acl, nil
}

// writeACL replaces an ACL of p, which is no symlink.
func writeACL(p, name string, acl []aclEntry) error {
	buf := binary.LittleEndian.AppendUint32(nil, aclXattrVersion)
	for _, e := range acl {
		buf = binary.LittleEndian.AppendUint16(buf, e.tag)
		buf = binary.LittleEndian.AppendUint16(buf, e.perm)
		buf = binary.LittleEndian.AppendUint32(buf, e.id)
	}
	if err := unix.Lsetxattr(p, name, buf, 0); err != nil {
		return &os.PathError{Op: "setxattr", Path: p, Err: err}
	}
	return nil
}
