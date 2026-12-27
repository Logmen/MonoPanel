package agent

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// What a backup reads of a home beyond what the home has on the disk.
//
// The backup of a server reads the homes of all its accounts in one run, and
// the run has a time limit: an account that keeps restic busy takes
// everybody's backup with it. That costs the account nothing, whatever its
// quota says. A file of holes takes no block and is read as zeros, terabytes
// of them; a file with tens of thousands of hard links is read under every
// name, and a clone of a file (cp --reflink) once more; and what is made while
// restic reads has no end. The first three come about innocently, too: a log
// truncated under a program that goes on writing at its old offset, copies of
// a site made with cp -al.
//
// So whatever one account writes into — a home, a folder of it that others
// have a share of, a mail domain — answers for itself (excessUnit), and may
// have restic read only so much more than there is of it (excessRoom). What
// goes beyond is left out before the run, as little of it as does it
// (overread); and while restic reads, the agent looks at how much, and of
// what (restic_watch.go): when somebody makes more of it meanwhile, the run
// begins again without that. Nobody else's files go with it: not the home a
// folder is shared from, when it was the guest who filled it. The API is told
// what was left out (leftOutLine) and puts it on the run, and the snapshot
// keeps the patterns: a restore finds there what it cannot bring back.

const (
	// excessRoomDefault is a few minutes of restic's time: it reads half a
	// gigabyte to three of zeros, or of a file in memory, a second.
	excessRoomDefault = 256 << 30
	// excessShares is how many times that all of them may have together, and
	// a quarter of what there is besides: whoever has many units has no more
	// of restic for it. Those with less than their part keep it all.
	excessShares = 4
	// excessName is the least another name of a file counts for: restic
	// opens and records each as a file of its own.
	excessName = 100 << 10
	// excessFloor is what a file may lack in blocks before its holes are
	// looked for — unless a unit has very many that lack a little (small) —,
	// and excessClone how large it is before its blocks are held against those
	// of the others.
	excessFloor = 1 << 20
	excessClone = 64 << 10
	// excessKids is how many paths of a unit are left out by name. One that
	// needs more is left out where they come together.
	excessKids = 50
	// excessLevels is how deep below a unit the looking for them goes: each
	// level is a walk of the whole unit, as long as those walks have not seen
	// excessDeeper names in all.
	excessLevels = 8
	excessDeeper = 50_000_000
	// excessUnitArgs and excessArgs are how long the names left out may be
	// together, of one unit and in all: an account picks them, restic holds
	// each file against each of them, and every snapshot carries them, for
	// each list of the snapshots to print again.
	excessUnitArgs = 4 << 10
	excessArgs     = 32 << 10
	// excessNames ends the walk of a unit that has no end: somebody makes
	// its files faster than they can be counted.
	excessNames = 100_000_000
	// excessInodes bounds the files with several names that are remembered;
	// one more counts as seen before.
	excessInodes = 2_000_000
	// excessPieces is how many pieces of a file are looked at before its
	// blocks have to say how much there is of it.
	excessPieces = 10_000
	// excessMercy is how often a run begins again with a second look at the
	// unit that made it; after that the unit is left out at once. And it is how
	// often the folders of one home that others write into may do it together:
	// one more time, and all of them go.
	excessMercy = 2
	// leftOutNamed is how many of the paths left out the API is told by name,
	// and leftOutName how much of each: the line must leave restic's own
	// summary, which stands before it, in the output that is kept.
	leftOutNamed = 10
	leftOutName  = 300
)

// Why a path is left out for what it did while restic read it.
const (
	whyGrew  = "grew"  // more of it was read than there had been
	whyBusy  = "busy"  // restic had no end of it, however little it read
	whyWaits = "waits" // restic was kept waiting at its files
)

// leftOut is a path a backup goes without, and what restic would have read of
// it beyond what it takes on the disk. Why is empty for one found before the
// run. Whole is a unit as such, of which only the directory stays.
type leftOut struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
	Why   string `json:"why,omitempty"`
	Whole bool   `json:"whole,omitempty"`
}

// leftOutLine is how the API hears of them: a line of the agent's own behind
// restic's, with their number, how many of them are whole units, and the first
// of them, those before the others.
type leftOutLine struct {
	MessageType string    `json:"message_type"`
	Count       int       `json:"count"`
	Whole       int       `json:"whole"`
	LeftOut     []leftOut `json:"left_out"`
}

// addExcess adds what restic reads: file sizes go up to 8 EiB, and two of them
// would come out negative.
func addExcess(a, b int64) int64 {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// errExcessNames ends the walk of a unit with more names than excessNames, and
// errExcessTime one that takes too long: whoever writes into a file can keep
// others from looking at it for a second at a time.
var (
	errExcessNames = errors.New("more files than can be counted")
	errExcessTime  = errors.New("the files cannot be looked at in time")
)

// endless is why a unit is left out that cannot be walked to its end, "" for
// any other failure.
func endless(err error) string {
	switch {
	case errors.Is(err, errExcessNames):
		return whyGrew
	case errors.Is(err, errExcessTime):
		return whyBusy
	}
	return ""
}

// excessUnit is a part of a backup that answers for itself. home is the unit
// it lies in, itself when that is none, root the tree, and seen its path as the
// kernel names it, the root's symlinks resolved: /var/mail is one on Enterprise
// Linux, and an administrator may have made /var/www one.
type excessUnit struct{ path, home, root, seen string }

// excessWalk goes through a unit and adds up what restic reads of it beyond
// what it has on the disk. For node, one of the unit's directories, it keeps
// what comes of each entry.
type excessWalk struct {
	ctx    context.Context
	node   string
	apart  map[string]bool // not entered: units of their own
	skip   string          // the agent's own area
	limit  int64           // the most one file counts for in sums (excess)
	floor  int64           // what a file may lack without being opened for it
	seen   map[[2]uint64]struct{}
	clones bool // files may share their blocks here
	blocks sharedBlocks
	// data is what there is of the unit, each file once, files how many of
	// them there are, and directories, and names how many names they have.
	data, files, names int64
	// small is what those files lack together that were not opened for it: it
	// is in data.
	small int64

	// of node
	excess, bytes int64
	kids          []excessKid // the largest, at most twice excessKids of them
}

// excessKid is an entry of the node: excess is what it counts for, each file
// up to the walk's limit, so that sums and their differences hold; bytes is
// what restic would read, as near as an int64 comes.
type excessKid struct {
	path          string
	dir           bool
	excess, bytes int64
}

func (w *excessWalk) dir(fd int, path string) (excess, bytes int64, err error) {
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	w.files++
	at := path == w.node
	for {
		// A thousand at a time: a directory may hold millions.
		names, rerr := f.Readdirnames(1024)
		if w.names += int64(len(names)); w.names > excessNames {
			return 0, 0, errExcessNames
		}
		for _, name := range names {
			if err := w.ctx.Err(); err != nil {
				return 0, 0, err
			}
			k := excessKid{path: path + "/" + name}
			if len(k.path) >= unix.PathMax || k.path == w.skip || w.apart[k.path] {
				continue // too long for restic to open; not this unit's
			}
			var st unix.Stat_t
			if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
				continue // gone meanwhile
			}
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFDIR:
				sub, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if err != nil {
					continue
				}
				k.dir = true
				if k.excess, k.bytes, err = w.dir(sub, k.path); err != nil {
					return 0, 0, err
				}
			case unix.S_IFREG:
				k.bytes = w.file(fd, name, &st)
				k.excess = min(k.bytes, w.limit)
			}
			if k.excess <= 0 {
				continue
			}
			excess, bytes = addExcess(excess, k.excess), addExcess(bytes, k.bytes)
			if at {
				w.keep(k)
			}
		}
		if rerr != nil || len(names) == 0 {
			break // the end, or a directory that cannot be read
		}
	}
	if at {
		w.excess, w.bytes = excess, bytes
	}
	return excess, bytes, nil
}

// file is what restic reads of a file beyond what it has on the disk: its
// holes and the blocks it shares with a file seen before, or all of it once it
// was there under another name.
func (w *excessWalk) file(dir int, name string, st *unix.Stat_t) int64 {
	if st.Nlink > 1 {
		key := [2]uint64{uint64(st.Dev), st.Ino} //nolint:unconvert // Dev is narrower on some platforms
		if _, again := w.seen[key]; again || len(w.seen) >= excessInodes {
			return max(st.Size, excessName)
		}
		w.seen[key] = struct{}{}
	}
	excess := w.beyond(dir, name, st)
	w.data, w.files = addExcess(w.data, st.Size-excess), w.files+1
	return excess
}

// weight is what there is of the unit for restic: its data, and what it needs
// for each file and directory besides.
func (w *excessWalk) weight() int64 { return addExcess(w.data, w.files*excessName) }

// beyond is what a file's size is more than what there is of it for itself.
func (w *excessWalk) beyond(dir int, name string, st *unix.Stat_t) int64 {
	lacks := max(st.Size-st.Blocks*512, 0)
	holes, clones := lacks > w.floor, w.clones && st.Size >= excessClone
	if !holes {
		w.small, lacks = addExcess(w.small, lacks), 0
	}
	if !holes && !clones {
		return 0
	}
	// O_NONBLOCK: whatever took the name meanwhile, and a file its owner
	// holds a lease on, do not keep the agent waiting.
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return lacks
	}
	defer unix.Close(fd) //nolint:errcheck // a file opened for reading
	var now unix.Stat_t
	if unix.Fstat(fd, &now) != nil || now.Dev != st.Dev || now.Ino != st.Ino {
		return lacks
	}
	if holes {
		if data, ok := dataBelow(fd, st.Size); ok {
			lacks = st.Size - data
		}
	}
	if clones {
		lacks += min(w.blocks.shared(fd, st.Size, w.limit), st.Size-lacks)
	}
	return lacks
}

// dataBelow adds up what there is of a file before off. Its blocks do not say
// it where the file system compresses them. false: the file is in too many
// pieces, or the file system cannot tell.
func dataBelow(fd int, off int64) (data int64, ok bool) {
	pos := int64(0)
	for range excessPieces {
		start, err := unix.Seek(fd, pos, unix.SEEK_DATA)
		if errors.Is(err, unix.ENXIO) || err == nil && start >= off {
			return data, true // nothing but a hole from here on
		}
		if err != nil {
			return 0, false
		}
		end, err := unix.Seek(fd, start, unix.SEEK_HOLE)
		if err != nil || end <= start {
			return 0, false
		}
		data += min(end, off) - start
		if pos = end; pos >= off {
			return data, true
		}
	}
	return 0, false
}

// keep remembers k if it is among the largest entries.
func (w *excessWalk) keep(k excessKid) {
	if w.kids = append(w.kids, k); len(w.kids) >= 2*excessKids {
		w.sort()
	}
}

func (w *excessWalk) sort() {
	slices.SortFunc(w.kids, func(a, b excessKid) int { return cmp.Compare(b.excess, a.excess) })
	w.kids = w.kids[:min(len(w.kids), excessKids)]
}

// walkUnit walks a unit for what comes of each entry of node, a directory of
// it or the unit itself. Files that lack no more than floor are not opened.
func (s *Server) walkUnit(ctx context.Context, u excessUnit, apart map[string]bool, node string, floor int64) (*excessWalk, error) {
	in, cancel := context.WithTimeout(ctx, s.excessTime/excessTurn)
	defer cancel()
	w := &excessWalk{ctx: in, node: node, apart: apart, skip: s.restoreArea(), limit: 2 * s.excessRoom, floor: floor, seen: map[[2]uint64]struct{}{}, blocks: sharedBlocks{}}
	err := s.walkExcess(w, u)
	if err != nil && in.Err() != nil && ctx.Err() == nil {
		err = errExcessTime
	}
	w.sort()
	w.seen, w.blocks = nil, nil // of no use any more, and large
	return w, err
}

// walkExcess walks a unit, or looks at the one file it is, without following
// a symlink on the way to it or in it.
func (s *Server) walkExcess(w *excessWalk, u excessUnit) error {
	dir, base := filepath.Split(u.path)
	dfd, err := openDirBelow(u.root, filepath.Clean(dir), false, 0)
	if err != nil {
		return nil //nolint:nilerr // gone, or a symlink by now: restic reads nothing there either
	}
	defer unix.Close(dfd) //nolint:errcheck // a directory opened for reading
	var st unix.Stat_t
	if unix.Fstatat(dfd, base, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return nil
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		w.clones = sharesBlocks(dfd)
		w.bytes = w.file(dfd, base, &st)
		w.excess = min(w.bytes, w.limit)
	case unix.S_IFDIR:
		fd, err := unix.Openat(dfd, base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil //nolint:nilerr // as above
		}
		// A unit is on one file system: what is mounted in it is another.
		w.clones = sharesBlocks(fd)
		_, _, err = w.dir(fd, u.path)
		return err
	}
	return nil
}

// overread finds what to leave out of a unit for the rest of it to have
// restic read no more than room beyond what is there: from the unit down, the
// largest entries go until the rest fits, and of the last of them, a
// directory, only what is needed. When they are too many to name, or their
// names too long, the directory goes they lie in. w is the walk of the unit
// itself; every level below takes one more from its top, for a file with
// several names to count under the same one each time. A unit of very many
// files is not gone through again: there the directory goes. stays is what the
// rest has beyond what is there.
func (s *Server) overread(ctx context.Context, u excessUnit, apart map[string]bool, w *excessWalk, room int64) (out []leftOut, stays int64, err error) {
	stays = w.excess
	args := 0 // the names in out, which leave room for the next node's
	for level, names := 0, int64(0); w.excess > room; level++ {
		rest, i := w.excess, 0
		for i < len(w.kids) && rest-w.kids[i].excess > room {
			rest -= w.kids[i].excess
			args += len(resticPattern(w.kids[i].path))
			i++
		}
		if i == len(w.kids) || len(out)+i >= excessKids || args+len(resticPattern(w.kids[i].path)) > excessUnitArgs {
			return append(out, leftOut{Path: w.node, Bytes: w.bytes, Whole: w.node == u.path}), max(stays-w.excess, 0), nil
		}
		for _, k := range w.kids[:i] {
			out = append(out, leftOut{Path: k.path, Bytes: k.bytes})
		}
		stays -= w.excess - rest
		last := w.kids[i]
		if names += w.names; !last.dir || level == excessLevels || names > excessDeeper {
			return append(out, leftOut{Path: last.path, Bytes: last.bytes}), max(stays-last.excess, 0), nil
		}
		room -= rest - last.excess
		if w, err = s.walkUnit(ctx, u, apart, last.path, w.floor); err != nil {
			return nil, 0, err
		}
	}
	return out, stays, nil
}

// excessUnits are the parts of a backup of paths that answer for themselves:
// the homes in the web root and the domains of the mail store, or the home or
// the site that is backed up itself, and in them what others than their owner
// write into — the folders they gave somebody a share of and those mounted in
// them, which are another account's. apart are the latter two, which the walk
// of the unit around them does not enter.
func (s *Server) excessUnits(paths []string) (units []excessUnit, apart map[string]bool) {
	area := s.restoreArea()
	apart = map[string]bool{}
	mounts, shared := mountPoints(), s.sharedSources()
	for _, root := range []string{filepath.Clean(s.cfg.WWWRoot), s.mailRoot()} {
		real, err := filepath.EvalSymlinks(root)
		if err != nil {
			real = root
		}
		add := func(p, home string) {
			if !atOrBelow(p, area) {
				units = append(units, excessUnit{path: p, home: home, root: root, seen: real + strings.TrimPrefix(p, root)})
			}
		}
		inner := slices.Clone(shared)
		for _, m := range mounts {
			if below(m, real) {
				inner = append(inner, root+strings.TrimPrefix(m, real))
			}
		}
		for _, p := range paths {
			switch {
			case p == root:
				entries, _ := os.ReadDir(root) // none: nothing restic reads either
				for _, e := range entries {
					add(filepath.Join(root, e.Name()), filepath.Join(root, e.Name()))
				}
			case below(p, root):
				add(p, p)
			default:
				continue
			}
			for _, m := range inner {
				if below(m, p) && !atOrBelow(m, area) {
					home := p
					if p == root {
						top, _, _ := strings.Cut(strings.TrimPrefix(m, root+"/"), "/")
						home = filepath.Join(root, top)
					}
					apart[m] = true
					add(m, home)
				}
			}
		}
	}
	slices.SortFunc(units, func(a, b excessUnit) int {
		return cmp.Or(strings.Compare(a.path, b.path), strings.Compare(a.home, b.home))
	})
	return slices.CompactFunc(units, func(a, b excessUnit) bool { return a.path == b.path }), apart
}

// mailRoot is the mail store; tests move it.
func (s *Server) mailRoot() string { return cmp.Or(s.mailDir, mailStore) }

// sharedSources are the folders other accounts have a share of: the guest
// writes into them.
func (s *Server) sharedSources() []string {
	recs, err := s.shareRecords()
	if err != nil {
		s.log.Warn("backup: the records of the shared folders cannot be read; each counts as its owner's", "err", err)
	}
	var out []string
	for _, r := range recs {
		if cleanAbs(r.What) {
			out = append(out, r.What)
		}
	}
	return out
}

// mountPoints are the mount points of the agent's mount namespace.
var mountPoints = func() []string {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if fields := strings.Fields(sc.Text()); len(fields) >= 5 {
			out = append(out, unescapeMountinfo(fields[4]))
		}
	}
	return out
}

// unitPlan is what a run may read of a unit: what there is of it, how much
// more than that, and how many names it has.
type unitPlan struct{ data, excess, names int64 }

// fairRoom is how much each of them may have for all to have no more than
// total: whoever has less than that keeps it all, and none may have more than
// most.
func fairRoom(have []int64, most, total int64) int64 {
	slices.Sort(have)
	for i, h := range have {
		part := total / int64(len(have)-i)
		if h > part {
			return min(part, most)
		}
		total -= h
	}
	return most
}

// excessPlan finds what a run goes without: the units in gone as such, and of
// the others what they have too much of. plans are for the units restic is
// going to read.
func (s *Server) excessPlan(ctx context.Context, units []excessUnit, apart map[string]bool, gone map[string]leftOut) (left []leftOut, plans map[string]unitPlan, err error) {
	inGone := func(p string, self bool) bool {
		for g := range gone {
			if below(p, g) || self && p == g {
				return true
			}
		}
		return false
	}
	type walked struct {
		unit  excessUnit
		walk  *excessWalk
		exact bool // every file was opened that lacks anything
		over  []leftOut
		args  int
	}
	var by []*walked
	for _, u := range units { // a unit comes before those in it
		if inGone(u.path, true) {
			continue
		}
		w, err := s.walkUnit(ctx, u, apart, u.path, excessFloor)
		if why := endless(err); why != "" {
			gone[u.path] = leftOut{Path: u.path, Why: why, Whole: true}
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		by = append(by, &walked{unit: u, walk: w})
	}
	// How much each of them may have hangs on what all of them have. Files that
	// lack a little each are looked into only where they are too many: with a
	// file system that compresses them they lack nothing.
	var room int64
	for again := true; again; {
		var have []int64
		weight := int64(0)
		for _, b := range by {
			have = append(have, min(addExcess(b.walk.excess, b.walk.small), s.excessRoom))
			weight = addExcess(weight, b.walk.weight())
		}
		room, again = fairRoom(have, s.excessRoom, addExcess(excessShares*s.excessRoom, weight/4)), false
		for i, b := range by {
			if b.exact || b.walk.small == 0 || addExcess(b.walk.excess, b.walk.small) <= room {
				continue
			}
			w, err := s.walkUnit(ctx, b.unit, apart, b.unit.path, 0)
			if why := endless(err); why != "" {
				gone[b.unit.path] = leftOut{Path: b.unit.path, Why: why, Whole: true}
				by, again = slices.Delete(by, i, i+1), true
				break
			}
			if err != nil {
				return nil, nil, err
			}
			b.walk, b.exact, again = w, true, true
		}
	}
	plans = map[string]unitPlan{}
	for _, b := range by {
		var stays int64
		b.over, stays, err = s.overread(ctx, b.unit, apart, b.walk, room)
		if why := endless(err); why != "" {
			b.over, stays = []leftOut{{Path: b.unit.path, Why: why, Whole: true}}, 0
		} else if err != nil {
			return nil, nil, err
		}
		plans[b.unit.path] = unitPlan{data: b.walk.data, excess: stays, names: b.walk.names}
		for _, o := range b.over {
			b.args += len(resticPattern(o.Path))
		}
	}
	for p, g := range gone {
		if !inGone(p, false) {
			left = append(left, g)
		}
	}
	// The shortest lists first: whoever has long names, or many, is the one
	// who is left out as a whole when they become too many.
	slices.SortStableFunc(by, func(a, b *walked) int { return cmp.Compare(a.args, b.args) })
	long := 0
	for _, b := range by {
		if len(b.over) > 0 && !b.over[0].Whole && (b.args > excessUnitArgs || long+b.args > excessArgs) {
			sum := int64(0)
			for _, o := range b.over {
				sum = addExcess(sum, o.Bytes)
			}
			left = append(left, leftOut{Path: b.unit.path, Bytes: sum, Whole: true})
			continue
		}
		long += b.args
		left = append(left, b.over...)
	}
	for i, l := range left { // a file in the web root itself is a unit, and one path like any other
		if st, err := os.Lstat(l.Path); l.Whole && err == nil && !st.IsDir() {
			left[i].Whole = false
		}
	}
	// What is told by name: whole units first, whoever did it on purpose before
	// the others, then the most.
	slices.SortStableFunc(left, func(a, b leftOut) int {
		if a.Whole != b.Whole {
			if a.Whole {
				return -1
			}
			return 1
		}
		return cmp.Or(strings.Compare(b.Why, a.Why), cmp.Compare(b.Bytes, a.Bytes), strings.Compare(a.Path, b.Path))
	})
	return left, plans, nil
}

// excludeArgs are the options that have restic go without left. A unit keeps
// its directory: restic refuses to back up nothing at all.
func excludeArgs(left []leftOut) []string {
	var args []string
	for _, o := range left {
		p := resticPattern(o.Path)
		if o.Whole {
			p += "/*"
		}
		args = append(args, "--exclude="+p)
	}
	return args
}

// excessRun runs restic's backup of paths without what its units have too
// much of, and again when one of them makes more of itself meanwhile: what is
// too much of it by then is left out by name, and the unit as a whole when
// that is not to be had — it is not a matter of size, or it does it once more.
func (s *Server) excessRun(plan *toolPlan, paths []string) func(ctx context.Context, run toolRun, out io.Writer) (int, error) {
	return func(ctx context.Context, run toolRun, out io.Writer) (int, error) {
		units, apart := s.excessUnits(paths)
		gone, struck := map[string]leftOut{}, map[string]int{}
		for again := 1; ; again++ {
			left, plans, err := s.excessPlan(ctx, units, apart, gone)
			if err != nil {
				return 0, err
			}
			w := s.newExcessWatch(ctx, plan, units, plans, paths, again)
			plan.started = w.start
			code, err := run(append(slices.Clone(plan.args), excludeArgs(left)...), nil)
			w.end()
			end, bounded := ctx.Deadline()
			over := bounded && time.Until(end) < s.excessTime/excessTurnLeast // no time to begin again
			// 0 and 3 are a snapshot made: the end came before the signal.
			if len(w.found) == 0 || over || code == 0 || code == 3 || err != nil || ctx.Err() != nil {
				switch {
				case code == 0 || code == 3:
				case w.late:
					fmt.Fprintf(out, "\nmonopanel-agent: the backup was ended: it took more than %s%s\n", w.limit.Round(time.Second), w.unknown())
				case len(w.found) > 0:
					fmt.Fprintf(out, "\nmonopanel-agent: the backup was ended: %s kept it busy (%s), and there is no time left to begin again\n", strconv.Quote(clipName(w.found[0].Path)), w.found[0].Why)
				}
				s.tellLeftOut(left, out)
				return code, err
			}
			for _, f := range w.found {
				if struck[f.Path]++; f.Why != whyGrew || struck[f.Path] > 1 || again > excessMercy {
					gone[f.Path] = f
				}
				// Whoever has many folders others write into, or many of others
				// in the home, has no more beginnings for it. The home itself is
				// not among them: it is its owner's, and they may be the guest's.
				i := slices.IndexFunc(units, func(u excessUnit) bool { return u.path == f.Path })
				if home := units[i].home; home != f.Path {
					if struck[home+"/"]++; struck[home+"/"] > excessMercy {
						for _, u := range units {
							if _, is := gone[u.path]; !is && u.home == home && u.path != home {
								gone[u.path] = leftOut{Path: u.path, Why: f.Why, Whole: true}
							}
						}
					}
				}
				s.log.Warn("backup: begins again, for restic had no end of it", "path", f.Path, "why", f.Why, "beyond", f.Bytes, "late", w.late)
				fmt.Fprintf(out, "\nmonopanel-agent: %s kept the backup busy (%s); it begins again without that\n", strconv.Quote(clipName(f.Path)), f.Why)
			}
		}
	}
}

// tellLeftOut tells the API what a run went without.
func (s *Server) tellLeftOut(left []leftOut, out io.Writer) {
	if len(left) == 0 {
		return
	}
	s.log.Warn("backup: left out what would have been read far beyond what it takes on the disk", "paths", len(left), "first", left[0].Path)
	line := leftOutLine{MessageType: "left_out", Count: len(left)}
	for _, o := range left {
		if o.Whole {
			line.Whole++
		}
	}
	for _, o := range left[:min(len(left), leftOutNamed)] {
		o.Path = clipName(o.Path)
		line.LeftOut = append(line.LeftOut, o)
	}
	b, _ := json.Marshal(line) // strings and numbers
	fmt.Fprintf(out, "\n%s\n", b)
}

// clipName is the beginning of a path an account may have made as long as it
// likes.
func clipName(p string) string {
	if len(p) <= leftOutName {
		return p
	}
	end := leftOutName
	for end > leftOutName-utf8.UTFMax && !utf8.RuneStart(p[end]) {
		end--
	}
	return p[:end] + "…"
}
