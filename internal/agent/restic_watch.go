package agent

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// The watch over a backup's restic.
//
// What a unit has too much of before the run is left out of it
// (restic_excess.go). What somebody makes while restic reads is seen by what
// restic does. It holds a file open while it reads it, and the kernel tells
// whose that is and how far it has come: a unit may have it read what was there
// of it, what the plan let it have besides, and a quarter more. A file stays
// with the unit it was first seen in, and one that has left its unit by then
// goes to the unit of its owner: renaming it away helps nobody. What was read
// while only small files were open is held against nobody, for it may have been
// anybody's.
//
// Those show in the processor time. What the bytes of the large files explain
// of it is theirs. The rest goes to names — files made ahead of restic and
// removed behind it, directories without an end — and belongs to whoever it had
// such things open of. A unit may keep it at work for a part of the run beyond
// what the plan explains.
//
// And restic opens a file by a name it has looked at before. A pipe put there
// in between has it wait for somebody to write to it, for good. A signal ends
// the wait: the kernel starts the call anew, and by then the file may be back.
// A unit that has it wait for longer than an accident does so on purpose.
//
// There are more ways to hold up whoever reads one's files than these. So a run
// that takes too long is not the end of everybody's backup: it begins again
// without the one it was at longest for the least.

const (
	// excessTime is how long restic may take for one run: what begins again
	// has it anew, up to the time the API gives the whole call.
	excessTime = 6 * time.Hour
	// excessLook is how often the watch judges what restic has done, and
	// excessSamples how often it looks at its files meanwhile. excessStop is
	// how long restic may take to end when told to.
	excessLook    = 2 * time.Second
	excessSamples = 20
	excessStop    = 30 * time.Second
	// excessWait is how many looks long restic may be kept waiting at the
	// pipes of one unit: a minute.
	excessWait = 30
	// excessPace is what restic reads and writes in a second of processor
	// time at the least, and excessMoves how often new data goes by: read,
	// written to a pack, read to be hashed and again to be sent, and sent;
	// restic hashes, compresses and encrypts it meanwhile. With
	// RESTIC_COMPRESSION=max that takes it excessSlow times as long.
	excessPace  = 50 << 20
	excessMoves = 5
	excessSlow  = 20
	// excessNameTime is what a name takes that restic only looks at, and
	// excessNamed how much there has to be of a unit for each name of it that
	// is to explain anything: an empty file costs whoever makes it nothing.
	excessNameTime = 500 * time.Microsecond
	excessNamed    = 4 << 10
	// excessTurn is the part of the run one unit may take beyond that: a
	// third, and half of that after every beginning, down to excessTurnLeast.
	// All of them together may take half as much again.
	excessTurn      = 3
	excessTurnLeast = 24
)

// Who restic does something for: a unit, by its path, or one of these.
const (
	partyPanel = ""  // what the panel backs up of its own
	partyNone  = "?" // somebody no unit is known of
)

// unitDid is what restic has done for one of them in a run.
type unitDid struct {
	// read is how much of its files was read, by how far restic was seen to
	// come in them, and other what was read besides while its small files
	// were open: the first speaks against a unit, the second only for one.
	read, other int64
	busy        time.Duration // the processor time that took
	held        time.Duration // how much of the run restic was at its files
	waited      time.Duration // and how much of that at a pipe
}

// openFile is a file restic has open: whose it is, and how far it has come.
type openFile struct {
	dev, ino uint64
	party    string
	pos      int64
}

// shares is how much of something each of them has.
type shares map[string]time.Duration

// excessWatch looks at what restic does while it runs, and ends it once it has
// no end of one of its units.
type excessWatch struct {
	units     []excessUnit            // the innermost first
	own       []string                // what else the backup reads: the panel's
	store     []string                // restic's own: its repository when it is here, its cache
	ownerHome func(uid uint32) string // the home of a file's owner
	plans     map[string]unitPlan
	grow      int64 // how much more than planned may be read of one unit; excessShares times that of all
	pace      int64
	limit     time.Duration // of the run
	turn      time.Duration // what one unit may take of the processor beyond what explains it
	wait      time.Duration
	look      time.Duration
	stop      time.Duration

	done  chan struct{}
	wg    sync.WaitGroup
	found []leftOut // the units restic was ended for
	late  bool      // because it took too long, whoever is to blame for that

	did   map[string]*unitDid
	open  map[int]*openFile // by descriptor
	calls map[int]string    // the open(2) each thread was in, by thread
	homes map[uint32]string

	// Of the present look: how much of whose files went by, who had something
	// small open and for how long, whom that time was for, and how much of it
	// nobody was seen. last is who it was the last time somebody was.
	moved           map[string]int64
	small, at, last shares
	blank           time.Duration
}

func (s *Server) newExcessWatch(ctx context.Context, plan *toolPlan, units []excessUnit, plans map[string]unitPlan, paths []string, again int) *excessWatch {
	w := &excessWatch{plans: plans, grow: s.excessRoom / 4, pace: excessPace, limit: s.excessTime, look: s.excessLook, stop: excessStop,
		wait: excessWait * s.excessLook, ownerHome: s.ownerHome, did: map[string]*unitDid{}, homes: map[uint32]string{}}
	if w.ownerHome == nil {
		w.ownerHome = ownerHome
	}
	w.newLook()
	w.turn = max(w.limit/excessTurn>>min(again-1, excessTurnLeast), w.limit/excessTurnLeast)
	if end, ok := ctx.Deadline(); ok {
		w.limit = min(w.limit, time.Until(end))
	}
	for _, u := range units {
		if _, read := plans[u.path]; read {
			w.units = append(w.units, u)
		}
	}
	slices.SortStableFunc(w.units, func(a, b excessUnit) int { return cmp.Compare(len(b.path), len(a.path)) })
	// Go's runtime keeps the limits of its cgroup open.
	w.own, w.store = seenAs(paths), []string{s.resticCacheDir(), s.resticTmpDir(), "/proc", "/sys"}
	for _, e := range plan.env {
		if e == "RESTIC_COMPRESSION=max" {
			w.pace /= excessSlow
		}
		if repo, ok := strings.CutPrefix(e, "RESTIC_REPOSITORY="); ok && cleanAbs(repo) {
			w.store = append(w.store, repo)
		}
	}
	w.store = seenAs(w.store)
	return w
}

// seenAs are paths as the kernel names them.
func seenAs(paths []string) []string {
	out := slices.Clone(paths)
	for i, p := range out {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			out[i] = real
		}
	}
	return out
}

func (w *excessWatch) start(p *os.Process) {
	w.done = make(chan struct{})
	w.wg.Go(func() { w.follow(p) })
}

// end waits for the watch to be over: found and late say how it ended.
func (w *excessWatch) end() {
	if w.done != nil {
		close(w.done)
		w.wg.Wait()
	}
}

func (w *excessWatch) follow(p *os.Process) {
	began := time.Now()
	last, looked := began, began
	was, _ := toilOf(p.Pid)
	tick := time.NewTicker(max(w.look/excessSamples, time.Microsecond))
	defer tick.Stop()
	for {
		select {
		case <-w.done:
			return
		case <-tick.C:
		}
		now := time.Now()
		w.sample(p.Pid, min(now.Sub(last), w.look))
		if last = now; now.Sub(looked) < w.look {
			continue
		}
		looked = now
		if t, ok := toilOf(p.Pid); ok {
			w.settle(toil{t.read - was.read, t.written - was.written, t.busy - was.busy})
			was = t
		}
		if w.found = w.tooMuch(); w.found == nil && now.Sub(began) > w.limit {
			w.found, w.late = w.toBlame(), true
		}
		if w.found != nil || w.late {
			w.interrupt(p)
			return
		}
	}
}

// of is what was done for one of them.
func (w *excessWatch) of(party string) *unitDid {
	d := w.did[party]
	if d == nil {
		d = &unitDid{}
		w.did[party] = d
	}
	return d
}

func (w *excessWatch) newLook() {
	w.moved, w.small, w.at, w.blank = map[string]int64{}, shares{}, shares{}, 0
}

// sample looks at the files restic has open, and at the calls its threads are
// held up in. Whoever it does something for has had it for the d since the last
// time. A large file it has come no further in, and is not trying to, is nobody's
// doing: it waits for its repository then.
func (w *excessWatch) sample(pid int, d time.Duration) {
	dir := "/proc/" + strconv.Itoa(pid)
	fds, err := os.ReadDir(dir + "/fd")
	if err != nil {
		return // over
	}
	reads, opens, pipes := w.heldUp(pid)
	at, small, idle := map[string]bool{}, map[string]bool{}, false
	open := make(map[int]*openFile, len(w.open))
	for _, e := range fds {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		path, st, pos, ok := seenOpen(dir, e.Name())
		if !ok {
			continue
		}
		kind := st.Mode & unix.S_IFMT
		if kind == unix.S_IFDIR {
			if party, ok := w.whose(path, st.Uid); ok {
				at[party], small[party] = true, true
			}
			continue
		}
		if kind != unix.S_IFREG {
			continue
		}
		f := w.open[fd]
		first := f == nil || f.dev != uint64(st.Dev) || f.ino != st.Ino //nolint:unconvert // Dev is narrower on some platforms
		if first {
			party, ok := w.whose(path, st.Uid)
			if !ok {
				continue
			}
			f = &openFile{dev: uint64(st.Dev), ino: st.Ino, party: party} //nolint:unconvert // as above
		}
		open[fd] = f
		n := pos - f.pos
		if n < 0 {
			n = pos // opened again, under another of its names
		}
		f.pos = pos
		w.moved[f.party] += n
		switch {
		case first || pos >= st.Size: // on its way to being closed
			at[f.party], small[f.party] = true, true
		case n > 0 || reads[fd]:
			at[f.party] = true
		default:
			idle = true
		}
	}
	w.open = open
	for _, path := range opens {
		if party := w.given(path); party != partyNone { // else restic's own
			at[party], small[party] = true, true
		}
	}
	waited := map[string]bool{}
	for _, path := range pipes {
		party := w.given(path)
		at[party], small[party], waited[party] = true, true, true
	}
	for party := range waited {
		w.of(party).waited += d
	}
	for party := range at {
		w.at[party] += d / time.Duration(len(at))
	}
	for party := range small {
		w.small[party] += d
	}
	if len(at) == 0 && !idle {
		w.blank += d
	}
}

// settle shares out what restic has done in a look. The files it has come
// further in are the ones it has read, so they are no more than that together,
// whatever a look at them made of it.
func (w *excessWatch) settle(t toil) {
	var bytes, seen int64
	var known time.Duration
	for _, n := range w.moved {
		seen = addExcess(seen, n)
	}
	for party, n := range w.moved {
		if seen > t.read {
			n = int64(float64(n) / float64(seen) * float64(max(t.read, 0)))
			w.moved[party] = n
		}
		w.of(party).read += n
		bytes, known = bytes+n, known+w.forBytes(n)
	}
	part := 1.0
	if known > t.busy {
		part = float64(t.busy) / float64(known)
	}
	for party, n := range w.moved {
		w.of(party).busy += time.Duration(part * float64(w.forBytes(n)))
	}
	for party, d := range w.at {
		w.of(party).held += d
	}
	// What is left is for small things: a file of a few kilobytes is open for
	// the fraction of a millisecond, and most looks catch none.
	by := w.small
	if len(by) == 0 {
		by = w.at
	}
	if len(by) == 0 {
		by = w.last
	}
	w.last = by
	var all time.Duration
	for _, d := range by {
		all += d
	}
	for party, d := range by {
		mine, did := float64(d)/float64(max(all, 1)), w.of(party)
		did.busy += time.Duration(mine * float64(max(t.busy-known, 0)))
		did.other += int64(mine * float64(max(t.content()-bytes, 0)))
		if t.busy > w.look/20 { // else it waits for its repository
			did.held += time.Duration(mine * float64(w.blank))
		}
	}
	w.newLook()
}

// forBytes is what so much new data takes of the processor at the most.
func (w *excessWatch) forBytes(n int64) time.Duration {
	return time.Duration(min(float64(n)*excessMoves/float64(w.pace), 1e9) * float64(time.Second))
}

// explained is what a unit takes of restic at the most, by what there is of it
// and what was read: all of that as if it were new, and a look at each of its
// files, at as many as there is something in.
func (w *excessWatch) explained(p unitPlan, read int64) time.Duration {
	there := addExcess(p.data, p.excess)
	return w.forBytes(max(there, read)) + time.Duration(min(p.names, there/excessNamed))*excessNameTime
}

// most is how much restic may read of a unit before that counts as more.
func (p unitPlan) most() int64 { return addExcess(p.data, addExcess(p.data/4, p.excess)) }

// tooMuch are the units restic has no end of: those that keep it waiting, or
// the one that goes beyond what one may — or, once all of them together do,
// the one that does it most.
func (w *excessWatch) tooMuch() []leftOut {
	var waits []leftOut
	var grew, busy leftOut
	var most, all int64
	var longest, long time.Duration
	for u, d := range w.did {
		p, read := w.plans[u]
		if !read {
			continue // the panel's own, or nobody's
		}
		f := leftOut{Path: u, Bytes: max(d.read-p.data, 0), Whole: true}
		if d.waited > w.wait {
			f.Why = whyWaits
			waits = append(waits, f)
		}
		if n := d.read - p.most(); n > 0 {
			if all = addExcess(all, n); n > most {
				f.Why = whyGrew
				most, grew = n, f
			}
		}
		if n := d.busy - w.explained(p, d.read); n > 0 {
			if long += n; n > longest {
				f.Why = whyBusy
				longest, busy = n, f
			}
		}
	}
	switch {
	case len(waits) > 0:
		return waits
	case most > w.grow || all > excessShares*w.grow:
		return []leftOut{grew}
	case longest > w.turn || long > w.turn*3/2:
		return []leftOut{busy}
	}
	return nil
}

// toBlame is whom a run that took too long goes on without. What is read takes
// its time, everybody's the same, so it is whoever restic was at for longer than
// that, by what the plan has of it, and for longer than there is anything for in
// it: small files are no match for a large one that goes by at full speed, and
// what is read of them beside it is not seen. When nobody stands out there is
// simply too much for one run, and the one it was at longest goes for the others
// to have their backup. nil when it was at nobody's that is known, or when there
// would be nothing left.
func (w *excessWatch) toBlame() []leftOut {
	cost := func(u string, d *unitDid) int64 {
		n := addExcess(d.read, d.other)
		if p, ok := w.plans[u]; ok {
			n = min(n, p.most())
		}
		return n
	}
	held, read := time.Duration(0), 1.0
	for u, d := range w.did {
		held, read = held+d.held, read+float64(cost(u, d))
	}
	var odd, long string
	over, most := w.limit/excessTurnLeast, time.Duration(0)
	for u, d := range w.did {
		if u == partyPanel {
			continue
		}
		mine := cost(u, d)
		if n := d.held - max(time.Duration(float64(held)*float64(mine)/read), w.explained(w.plans[u], mine)); n > over {
			over, odd = n, u
		}
		if d.held > most {
			most, long = d.held, u
		}
	}
	who := cmp.Or(odd, long)
	i := slices.IndexFunc(w.units, func(u excessUnit) bool { return u.path == who })
	if i < 0 || who == w.units[i].home && !slices.ContainsFunc(w.units, func(u excessUnit) bool { return u.home != who }) {
		return nil
	}
	return []leftOut{{Path: who, Bytes: max(w.did[who].read-w.plans[who].data, 0), Why: whyBusy, Whole: true}}
}

// unknown says how much of a run that took too long went by at files of which
// it cannot be told whose they are.
func (w *excessWatch) unknown() string {
	if d := w.did[partyNone]; d != nil && d.held > w.limit/excessTurnLeast {
		return ", " + d.held.Round(time.Second).String() + " of it at files of which it cannot be told whose they are"
	}
	return ""
}

// whose says for whom restic has a file open. The kernel names it by where it
// is now; one that is in none of the trees that are backed up has left them
// since, and is its owner's. false: it is restic's own, or the system's.
func (w *excessWatch) whose(path string, uid uint32) (party string, ok bool) {
	for _, u := range w.units {
		if atOrBelow(path, u.seen) {
			return u.path, true
		}
	}
	in := func(p string) bool { return atOrBelow(path, p) }
	if slices.ContainsFunc(w.own, in) {
		return partyPanel, true
	}
	if uid == 0 || slices.ContainsFunc(w.store, in) {
		return "", false
	}
	home, known := w.homes[uid]
	if !known {
		home = w.ownerHome(uid)
		w.homes[uid] = home
	}
	for _, u := range slices.Backward(w.units) { // the outermost first
		if below(home, u.root) && (atOrBelow(home, u.path) || below(u.path, home)) {
			return u.path, true
		}
	}
	return partyNone, true
}

// given says for whom restic opens a path, by the names it was given.
func (w *excessWatch) given(path string) string {
	for _, u := range w.units {
		if atOrBelow(path, u.path) {
			return u.path
		}
	}
	if slices.ContainsFunc(w.own, func(p string) bool { return atOrBelow(path, p) }) {
		return partyPanel
	}
	return partyNone
}

// ownerHome is the home of a user, or of the one who has that id for the
// containers they run (/etc/subuid): their files are of such ids. "" when there
// is none.
func ownerHome(uid uint32) string {
	id := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(id); err == nil {
		return u.HomeDir
	}
	b, _ := os.ReadFile(subuidFile) // none: nobody has any
	u, err := user.Lookup(subuidOf(string(b), uid))
	if err != nil {
		return ""
	}
	return u.HomeDir
}

const subuidFile = "/etc/subuid"

// subuidOf is the login a list like /etc/subuid (login:first:count) gives an
// id to.
func subuidOf(list string, uid uint32) string {
	for line := range strings.Lines(list) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) != 3 {
			continue
		}
		first, err1 := strconv.ParseUint(f[1], 10, 32)
		n, err2 := strconv.ParseUint(f[2], 10, 32)
		if err1 == nil && err2 == nil && uint64(uid) >= first && uint64(uid)-first < n {
			return f[0]
		}
	}
	return ""
}

// interrupt ends restic the way Ctrl-C does — it takes its lock off the
// repository then — and by force when it does not come to it. Threads that
// wait at a pipe are woken meanwhile: restic waits for them.
func (w *excessWatch) interrupt(p *os.Process) {
	if p.Signal(unix.SIGINT) != nil {
		return // over by itself
	}
	over := time.NewTimer(w.stop)
	defer over.Stop()
	tick := time.NewTicker(w.look)
	defer tick.Stop()
	for {
		select {
		case <-w.done:
			return
		case <-over.C:
			p.Kill() //nolint:errcheck // over meanwhile
			return
		case <-tick.C:
			w.heldUp(p.Pid)
		}
	}
}

// toil is what a process has done: the bytes it has read and written, and the
// processor time it has taken.
type toil struct {
	read, written int64
	busy          time.Duration
}

// content is how much of the files restic has read. What it writes, a pack
// and the pack on its way to the repository, it reads as often; before 0.14
// once less, and nothing of new files would show.
func (t toil) content() int64 { return max(t.read-t.written, t.written/3) }

func toilOf(pid int) (t toil, ok bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	io, err := os.ReadFile(dir + "/io")
	if err != nil {
		return t, false
	}
	stat, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return t, false
	}
	lines := strings.SplitN(string(io), "\n", 3)
	// utime and stime are the 14th and the 15th field; the second is the
	// program's name, in parentheses, and the count goes on behind it.
	fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	if len(lines) < 3 || len(fields) < 13 {
		return t, false
	}
	var errs [4]error
	var user, system int64
	t.read, errs[0] = strconv.ParseInt(strings.TrimPrefix(lines[0], "rchar: "), 10, 64)
	t.written, errs[1] = strconv.ParseInt(strings.TrimPrefix(lines[1], "wchar: "), 10, 64)
	user, errs[2] = strconv.ParseInt(fields[11], 10, 64)
	system, errs[3] = strconv.ParseInt(fields[12], 10, 64)
	t.busy = time.Duration(user+system) * time.Second / 100
	return t, errs == [4]error{}
}

// seenOpen is what a process has open under a descriptor, dir being its
// directory in /proc: the file's name, what it is, and how far the process has
// come in it. Each of these is a look of its own, and by the next one restic may
// have another file under the same number, or a directory, whose position is
// that of no file: they count only when it was the same one before and after.
// false when it was not, and for what has no path, like a socket.
func seenOpen(dir, fd string) (path string, st unix.Stat_t, pos int64, ok bool) {
	link := dir + "/fd/" + fd
	var before unix.Stat_t
	if unix.Stat(link, &before) != nil {
		return "", st, 0, false
	}
	path, err := os.Readlink(link)
	if err != nil || !strings.HasPrefix(path, "/") {
		return "", st, 0, false
	}
	pos, ok = posOf(dir + "/fdinfo/" + fd)
	if !ok || unix.Stat(link, &st) != nil {
		return "", st, 0, false
	}
	return path, st, pos, st.Dev == before.Dev && st.Ino == before.Ino
}

// posOf is how far a process has come in a file it has open.
func posOf(fdinfo string) (int64, bool) {
	b, err := os.ReadFile(fdinfo)
	if err != nil {
		return 0, false
	}
	line, _, _ := strings.Cut(string(b), "\n")
	n, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "pos:")), 10, 64)
	return n, err == nil
}

// heldUp looks for the threads of restic that do not come on: reads are the
// descriptors they read from, opens the paths they open, and pipes those they
// open where a pipe has them wait — "" for one the kernel does not tell. A
// thread that is at the same pipe as the last time is woken, with the signal
// Go's runtime sends its own threads all the time: restic takes no notice of it.
func (w *excessWatch) heldUp(pid int) (reads map[int]bool, opens, pipes []string) {
	was := w.calls
	reads, w.calls = map[int]bool{}, map[int]string{}
	dir := "/proc/" + strconv.Itoa(pid) + "/task/"
	tasks, _ := os.ReadDir(dir) // none once it is over
	for _, t := range tasks {
		tid, err := strconv.Atoi(t.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(dir + t.Name() + "/syscall")
		call, path := strings.Fields(string(b)), ""
		secret := errors.Is(err, os.ErrPermission) // kernel.yama.ptrace_scope = 3
		switch {
		case secret:
		case err != nil || len(call) < 3:
			continue // over, or running
		case call[0] == strconv.Itoa(unix.SYS_READ) || call[0] == strconv.Itoa(unix.SYS_PREAD64):
			if fd, err := strconv.ParseInt(call[1], 0, 32); err == nil {
				reads[int(fd)] = true
			}
			continue
		case call[0] == strconv.Itoa(unix.SYS_OPENAT) || call[0] == strconv.Itoa(unix.SYS_OPENAT2):
			path = stringAt(pid, call[2])
		default:
			continue
		}
		now := string(b) + path
		again := was[tid] == now && !secret
		switch {
		case waitsForSomebody(dir+t.Name(), again):
			pipes = append(pipes, path)
			if w.calls[tid] = now; again || secret {
				unix.Tgkill(pid, tid, unix.SIGURG) //nolint:errcheck // over meanwhile
			}
		case !secret:
			opens, w.calls[tid] = append(opens, path), now
		}
	}
	return reads, opens, pipes
}

// waitsForSomebody says whether a thread that opens a file sleeps until
// somebody else does something: at a pipe, or where the holder of a lease on
// the file is asked to give it up. The kernel tells where a thread sleeps, if
// it was built to. If not, one that sleeps twice in the same call (again), and
// not for the disk, is taken for one.
func waitsForSomebody(task string, again bool) bool {
	if at, err := os.ReadFile(task + "/wchan"); err == nil && len(at) > 1 {
		return slices.ContainsFunc([]string{"wait_for_partner", "fifo_open", "__break_lease"}, func(f string) bool { return strings.HasPrefix(string(at), f) })
	}
	stat, err := os.ReadFile(task + "/stat")
	return again && err == nil && bytes.HasPrefix(stat[bytes.LastIndexByte(stat, ')')+1:], []byte(" S"))
}

// stringAt is the path a process has at an address (0x…) of its memory, ""
// when it cannot be read.
func stringAt(pid int, addr string) string {
	at, err := strconv.ParseInt(strings.TrimPrefix(addr, "0x"), 16, 64)
	if err != nil {
		return ""
	}
	mem, err := os.Open("/proc/" + strconv.Itoa(pid) + "/mem")
	if err != nil {
		return ""
	}
	defer mem.Close()
	var out []byte
	for page := int64(os.Getpagesize()); len(out) <= unix.PathMax; {
		// Up to the end of its page: the next one need not be there.
		buf := make([]byte, page-at%page)
		n, err := mem.ReadAt(buf, at)
		if i := bytes.IndexByte(buf[:n], 0); i >= 0 {
			return string(append(out, buf[:i]...))
		}
		if err != nil || n == 0 {
			return ""
		}
		out, at = append(out, buf[:n]...), at+int64(n)
	}
	return ""
}
