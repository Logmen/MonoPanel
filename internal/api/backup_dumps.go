package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

// The dumps of a backup. A run of the whole server takes the databases of
// every account, and what one account does to its own must not cost the others
// their backup: a view whose table was dropped — an everyday thing — ends
// mysqldump, and a table kept locked in a session left open (LOCK TABLES …
// WRITE) has it wait, for a year by MySQL's default. So a database that cannot
// be dumped is left out by name while the run goes on, one with something
// broken in it is dumped without that, and the time is given out (dumpTimes):
// those with the least to dump go first, whoever keeps the run waiting is put
// off until all the others are done, and nobody takes more than their part of
// what is left for all.

// dumpTimes is what the dumps of a run may take.
type dumpTimes struct {
	// patience is how long those of one account's databases may take beyond
	// what their size explains, and account how long they may take in all.
	patience, account time.Duration
	// total is how long all of them together may take.
	total time.Duration
}

var dumpTimesDefault = dumpTimes{patience: 30 * time.Minute, account: 2 * time.Hour, total: dumpTotal}

const (
	dumpTotal = 4 * time.Hour
	// dumpLimit is the most one dump may take.
	dumpLimit = time.Hour
	// dumpFirst is the part of its patience an account has before it is put
	// off.
	dumpFirst = 10
	// dumpPace is the slowest a dump comes from a server that works, in bytes
	// a second, dumpBrisk what is enough of it not to be put off, and dumpStart
	// what mysqldump needs before its first byte.
	dumpPace  = 1 << 20
	dumpBrisk = 4 << 20
	dumpStart = time.Second
	// dumpTries is how often a dump is begun anew without what turned out to
	// be broken, dumpLooks how often what is broken is looked for before each
	// of them — mysqldump names a few at a time —, and dumpWithout how much
	// may be broken for a dump to be worth it.
	dumpTries   = 5
	dumpLooks   = 50
	dumpWithout = 500
)

var (
	// errDumpSlow ends a dump that kept the run waiting for too long, and
	// errDumpLong one that ran out of its time.
	errDumpSlow = errors.New("the dump did not come on (a table locked in a session left open?)")
	errDumpLong = errors.New("the dump took longer than those of one account, or all of them, may")
)

// mysqlBrokenRe finds in mysqldump's messages an object of the database that
// is broken in itself, whatever the server does: a view over a table or a
// column that is gone (1356) or of a definer that is (1449), a MERGE table over
// one that is (1168), a table dropped meanwhile (1146), without its files (29,
// 1017, 1812, 1814, 1932) or damaged (126 to 132, 144, 145, 1034, 1035, 1194,
// 1195, 1712, 1877). Anything else — the connection lost, the server going
// down — is no dump.
var mysqlBrokenRe = func() *regexp.Regexp {
	const codes = `(?:1356|1449|1168|1146|29|1017|1812|1814|1932|126|127|130|132|144|145|1034|1035|1194|1195|1712|1877)`
	return regexp.MustCompile(`\(` + codes + `\)|[Ee]rror:? ` + codes + `:`)
}()

// mysqlNamedRe finds the object such a message is about: the one in
// mysqldump's statement (SHOW FIELDS FROM `v`) or behind it (when dumping table
// `t`), or the one the server names (View 'shop.v', Table './shop/t').
var mysqlNamedRe = regexp.MustCompile("(?i)(?:from|table|view) `((?:[^`]|``)+)`|(?:view|table) '(?:\\./)?([^'./]+)[./]([^']+)'")

// mysqldumpSaysRe is where a message of mysqldump's begins.
var mysqldumpSaysRe = regexp.MustCompile(`(?:^| )(?:/[^ ]*/)?mysqldump: `)

// dumped is what came of the dumps of a run: the files, the databases among
// them that are dumped without a view that is broken — its definition, and no
// row of anybody's —, those without a table that is damaged, and those that are
// not dumped at all.
type dumped struct {
	files, lacking   []string
	damaged, missing []missingDump
}

// missingDump is a database a backup goes without, or not all of; name is
// empty for the panel's own.
type missingDump struct{ name, why string }

func (m missingDump) String() string {
	if m.name == "" {
		return m.why
	}
	return m.name + ": " + m.why
}

func namesOf(dumps []missingDump) []string {
	names := make([]string, len(dumps))
	for i, d := range dumps {
		names[i] = d.name
	}
	return names
}

// dumpDatabases dumps the databases of a run into dir, a file each, and into
// its other directory (agent.IncompleteDumps) those that go without a table. It
// fails only when the run itself is over: its time limit, a shutdown.
//
// It goes through them twice. The first time an account has so long for its
// dumps as there is on the disk to dump, and a tenth of its patience: once
// that is over, what is left of it waits until all the others are done. The
// second time it has the rest of its patience, and its other databases go
// before the one that kept the run waiting. Each time it has no more than its
// part of what is left for all of them: whoever has less to dump goes before
// it, and as long as there is time for everybody that is more than it takes.
func (s *Server) dumpDatabases(ctx context.Context, jc *jobs.Context, dbs []*store.Database, dir string) (*dumped, error) {
	res := &dumped{}
	sizes := s.dumpSizes(ctx, dbs)
	type account struct {
		waiting         []*store.Database
		size            int64
		fair, all, slow time.Duration // what its dumps may take, and took
	}
	var accounts []*account
	byID := map[int64]*account{}
	for _, d := range dbs {
		a := byID[d.UserID]
		if a == nil {
			a = &account{}
			byID[d.UserID], accounts = a, append(accounts, a)
		}
		a.waiting, a.size = append(a.waiting, d), a.size+sizes[d.Name]
	}
	slices.SortStableFunc(accounts, func(a, b *account) int { return cmp.Compare(a.size, b.size) })
	times := s.dumpTimes
	end := time.Now().Add(times.total)
	for _, last := range []bool{false, true} {
		accounts = slices.DeleteFunc(accounts, func(a *account) bool { return len(a.waiting) == 0 })
		for i, a := range accounts {
			var untried, stalled []*store.Database
			part := time.Now().Add(time.Until(end) / time.Duration(len(accounts)-i))
			for _, d := range a.waiting {
				slow, all := times.patience-a.slow, min(dumpLimit, times.account-a.all, time.Until(part))
				if !last {
					a.fair += dumpStart + dumpTime(sizes[d.Name], dumpBrisk)
					slow, all = times.patience/dumpFirst-a.slow, min(all, times.patience/dumpFirst+a.fair-a.all)
				}
				if slow <= 0 || all <= 0 {
					if !last {
						untried = append(untried, d)
						continue
					}
					res.missing = append(res.missing, missingDump{d.Name, "not tried, the dumps before it had used up the time there is for them"})
					jc.Logf("warning: database %s not dumped: the dumps before it had used up the time there is for them", d.Name)
					continue
				}
				out, start := filepath.Join(dir, d.Name+".sql"), time.Now()
				broken, damaged, took, err := s.dumpDatabase(ctx, d.Name, out, slow, start.Add(all))
				a.all, a.slow = a.all+time.Since(start), a.slow+took
				if ctx.Err() != nil {
					return nil, errors.Join(ctx.Err(), err)
				}
				if err != nil {
					// What came before it broke off is no dump, and a snapshot
					// must not hold it as one.
					os.Remove(out) //nolint:errcheck // the run's directory goes with the run
					if !last && (errors.Is(err, errDumpSlow) || errors.Is(err, errDumpLong)) {
						stalled = append(stalled, d)
						jc.Logf("database %s put off, the others go first: %v", d.Name, err)
						continue
					}
					res.missing = append(res.missing, missingDump{d.Name, clip(toolOutput(err.Error()), 200)})
					jc.Logf("warning: database %s not dumped: %v", d.Name, err)
					continue
				}
				if damaged {
					res.damaged = append(res.damaged, missingDump{d.Name, clip(broken, 200)})
					if out, err = asIncomplete(out); err != nil {
						return nil, err
					}
				} else if broken != "" {
					res.lacking = append(res.lacking, d.Name+": "+clip(broken, 200))
				}
				if res.files = append(res.files, out); broken != "" {
					jc.Logf("warning: dumped %s without what is broken in it: %s", d.Name, clip(broken, 4000))
					continue
				}
				jc.Logf("dumped %s", d.Name)
			}
			a.waiting = append(untried, stalled...)
		}
	}
	return res, nil
}

// dumpSizes is how much there is of each database on the disk; the last the
// panel has seen when MySQL does not tell in time, for this must not be held up
// either.
func (s *Server) dumpSizes(ctx context.Context, dbs []*store.Database) map[string]int64 {
	sizes := map[string]int64{}
	for _, d := range dbs {
		sizes[d.Name] = d.SizeBytes
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if len(dbs) > 0 {
		if inv, err := s.dbInventory(ctx); err == nil {
			sizes = inv.sizes
		}
	}
	return sizes
}

// dumpTime is how long a dump of that size takes at so many bytes a second.
func dumpTime(size, pace int64) time.Duration {
	return time.Duration(float64(size) / float64(pace) * float64(time.Second))
}

// asIncomplete moves a dump that goes without a table to where the snapshot
// says so of it.
func asIncomplete(dump string) (string, error) {
	dir := filepath.Dir(dump) + agent.IncompleteDumps
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	to := filepath.Join(dir, filepath.Base(dump))
	return to, os.Rename(dump, to)
}

// dumpDatabase writes the dump of a database into out, a file of the API's
// own: mysqldump runs as root through the agent's stream, and its output
// arrives here instead of being written by root into the API's directory.
//
// Where mysqldump stops at something broken in the database, it is run again
// without that, named with --ignore-table. With --force alone it would go on
// by itself, but what it writes then is no dump: the definition of a broken
// view is in it, and the lock of a table that broke off, and loading it stops
// there. It would stop as well at a view, as good as it is, over a table that
// is not in the dump: those are left out along with it. broken says what all
// that is, and damaged that a table is among it.
//
// slow is how long the dumps took beyond what their size explains: patience
// at most, and all of them end by until.
func (s *Server) dumpDatabase(ctx context.Context, name, out string, patience time.Duration, until time.Time) (broken string, damaged bool, slow time.Duration, err error) {
	var without, said []string
	run := func(w io.Writer, more ...string) error {
		for _, o := range without {
			more = append(more, "--ignore-table="+name+"."+o)
		}
		took, err := s.streamDump(ctx, name, w, patience-slow, until, more...)
		slow += took
		return err
	}
	for range dumpTries {
		if err = dumpInto(out, func(w io.Writer) error { return run(w) }); err == nil {
			return strings.Join(said, "; "), len(without) > 0 && s.tablesAmong(ctx, name, without), slow, nil
		}
		// What it stopped at, and then, a few at a time, all that is broken
		// in its definition: no row is read for that.
		for look, more := 0, err; more != nil && look < dumpLooks; look++ {
			found, other := brokenIn(name, more)
			if other != "" {
				return "", false, slow, fmt.Errorf("mysqldump %s: %s", name, other)
			}
			known := len(without)
			for _, b := range found {
				if !slices.Contains(without, b.name) {
					without, said = append(without, b.name), append(said, b.said)
				}
			}
			if len(without) == known && len(found) > 0 && look > 0 {
				break // nothing new
			}
			if len(without) == known || len(without) > dumpWithout {
				return "", false, slow, more
			}
			more = run(io.Discard, "--force", "--no-data")
		}
		over, oerr := s.viewsOver(ctx, name, without)
		if oerr != nil {
			said = append(said, "whether there are views over it cannot be told: "+oerr.Error())
		}
		for _, v := range over {
			without, said = append(without, v), append(said, "the view "+sqlName(v)+" is over it")
		}
		if len(without) > dumpWithout {
			return "", false, slow, err
		}
	}
	return "", false, slow, err
}

// viewsOver are the views of a database that read one of those tables and
// views, and the views over them. MySQL keeps a view's definition with every
// name in it written out, `shop`.`orders`.
func (s *Server) viewsOver(ctx context.Context, db string, names []string) (views []string, err error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for look := names; len(look) > 0 && len(views) <= dumpWithout; {
		in := make([]string, len(look))
		for i, n := range look {
			in[i] = "LOCATE(" + sqlString(sqlName(db)+"."+sqlName(n)) + ", VIEW_DEFINITION) > 0"
		}
		out, err := s.mysqlExec(ctx, fmt.Sprintf("SELECT TABLE_NAME FROM information_schema.VIEWS WHERE TABLE_SCHEMA = %s AND (%s);\n", sqlString(db), strings.Join(in, " OR ")))
		if err != nil {
			return views, err
		}
		look = nil
		for _, line := range strings.Split(out, "\n") {
			if v := mysqlBatchValue(strings.TrimRight(line, "\r")); v != "" && !slices.Contains(names, v) && !slices.Contains(views, v) {
				views, look = append(views, v), append(look, v)
			}
		}
	}
	return views, nil
}

// tablesAmong says whether one of those is a table with rows of its own: not a
// view, not a MERGE table, which has those of others, and not one that was
// dropped while the dump came. When MySQL does not tell, it is.
func (s *Server) tablesAmong(ctx context.Context, db string, names []string) bool {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	in := make([]string, len(names))
	for i, n := range names {
		in[i] = sqlString(n)
	}
	out, err := s.mysqlExec(ctx, fmt.Sprintf("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s AND TABLE_TYPE <> 'VIEW' AND COALESCE(ENGINE, '') <> 'MRG_MYISAM' AND TABLE_NAME IN (%s);\n", sqlString(db), strings.Join(in, ", ")))
	return err != nil || strings.TrimSpace(out) != "0"
}

// dumpInto has a dump written into a file made anew.
func dumpInto(out string, dump func(w io.Writer) error) error {
	os.Remove(out) //nolint:errcheck // an earlier try's: O_EXCL says so when it stays
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = dump(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// brokenObject is a table or a view that is broken in itself, with what
// mysqldump says of it.
type brokenObject struct{ name, said string }

// brokenIn reads out of a dump's failure what is broken in the database, or
// the first thing mysqldump said that is not that (mysqlBrokenRe), or is about
// something it does not name: then the dump failed. The messages arrive on one
// line, their end if they were many (the agent's streamOut): what stands before
// the first whole one is no message.
func brokenIn(db string, err error) (out []brokenObject, other string) {
	var ae *agent.Error
	if !errors.As(err, &ae) || ae.ExitCode <= 0 {
		return nil, ""
	}
	for i, m := range mysqldumpSaysRe.Split(ae.Output, -1) {
		if i == 0 || strings.TrimSpace(m) == "" || strings.HasPrefix(m, "[Warning]") {
			continue
		}
		name := ""
		if n := mysqlNamedRe.FindStringSubmatch(m); n != nil && mysqlBrokenRe.MatchString(m) {
			switch {
			case n[1] != "":
				name = strings.ReplaceAll(n[1], "``", "`")
			case n[2] == db:
				name = n[3]
			}
		}
		if name == "" {
			return nil, toolOutput(m)
		}
		if !slices.ContainsFunc(out, func(b brokenObject) bool { return b.name == name }) {
			out = append(out, brokenObject{name, toolOutput(m)})
		}
	}
	return out, ""
}

// streamDump runs mysqldump for one database into w, and says how long that
// took beyond what its size explains.
func (s *Server) streamDump(ctx context.Context, name string, w io.Writer, patience time.Duration, until time.Time, more ...string) (slow time.Duration, err error) {
	left := time.Until(until)
	if left <= 0 {
		return 0, fmt.Errorf("mysqldump %s: %w", name, errDumpLong)
	}
	dctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	d := &pacedDump{w: w, start: time.Now()}
	go func() {
		look := time.NewTicker(max(min(patience/10, 5*time.Second), time.Millisecond))
		defer look.Stop()
		end := time.NewTimer(left)
		defer end.Stop()
		for {
			select {
			case <-dctx.Done():
				return
			case <-end.C:
				cancel(errDumpLong)
				return
			case <-look.C:
				if d.slow() >= patience {
					cancel(errDumpSlow)
					return
				}
			}
		}
	}()
	args := append([]string{"--protocol=socket", "--single-transaction", "--routines", "--triggers", "--events"}, more...)
	err = s.agent.StreamOut(dctx, &agent.StreamRequest{Name: "mysqldump", Args: append(args, "--databases", name), TimeoutSeconds: seconds(left) + 60}, d)
	if cause := context.Cause(dctx); err != nil && (errors.Is(cause, errDumpSlow) || errors.Is(cause, errDumpLong)) {
		err = cause
	}
	if err != nil {
		return d.slow(), fmt.Errorf("mysqldump %s: %w", name, err)
	}
	return d.slow(), nil
}

// pacedDump counts what a dump brought.
type pacedDump struct {
	w     io.Writer
	start time.Time
	n     atomic.Int64
}

func (p *pacedDump) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	p.n.Add(int64(n))
	return n, err
}

// slow is how much longer the dump has taken than one of its size does.
func (p *pacedDump) slow() time.Duration {
	return max(time.Since(p.start)-dumpStart-dumpTime(p.n.Load(), dumpPace), 0)
}

// lacks is a line about what a snapshot goes without: how many of what, and
// the first three of all of them by name, when there is a name of any.
func lacks(head string, what []string, all int) string {
	shown := what[:min(len(what), 3)]
	if len(shown) == 0 {
		return head
	}
	line := head + ": " + strings.Join(shown, "; ")
	if n := all - len(shown); n > 0 {
		line += fmt.Sprintf(" and %d more", n)
	}
	return line
}

// counted is a number of things: 1 database, 2 databases.
func counted(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
