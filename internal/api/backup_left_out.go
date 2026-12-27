package api

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

// What a snapshot goes without. The agent leaves out of a backup what would
// keep restic reading for hours without there being that much of it
// (internal/agent/restic_excess.go), and a database that cannot be dumped is
// left out by name, or dumped without a table that is damaged (dumpDatabases).
// The run says so, and the snapshot can be asked: its paths name the dumps it
// has, those that go without a table in a directory of their own, and its
// exclude patterns what the agent left out. A restore asks before it says that
// it is done, and the retention keeps the last snapshot that has what the new
// ones lack.

const (
	// retentionPatience is how long the retention keeps the last snapshot
	// that has what the new ones lack.
	retentionPatience = 30 * 24 * time.Hour
	// lacksNamed is how much of what a snapshot lacks a restore names.
	lacksNamed = 20
	// agentLines begin what the agent itself says in a backup's output.
	agentLines = "monopanel-agent: "
)

// leftOutLine is what the agent says of the sources a backup went without:
// how many, how many of them are a home, a shared folder or a mail domain as a
// whole, and the first of them, those before the others.
type leftOutLine struct {
	Count   int `json:"count"`
	Whole   int `json:"whole"`
	LeftOut []struct {
		Path  string `json:"path"`
		Bytes int64  `json:"bytes"`
		Why   string `json:"why"`
		Whole bool   `json:"whole"`
	} `json:"left_out"`
}

// gaps says what of that the snapshot is without: folders as a whole, and
// paths in the others.
func (l *leftOutLine) gaps() (whole, some string) {
	var wholes, paths []string
	for _, o := range l.LeftOut {
		why := humanBytes(o.Bytes) + " too much"
		switch o.Why {
		case "grew":
			why = "it grew while it was read"
		case "busy":
			why = "the backup came to no end with it"
		case "waits":
			why = "it kept the backup waiting at its files"
		}
		if what := clip(cleanText(o.Path, false), 200) + " (" + why + ")"; o.Whole {
			wholes = append(wholes, what)
		} else {
			paths = append(paths, what)
		}
	}
	if l.Whole > 0 {
		whole = lacks("the snapshot is without all of "+counted(l.Whole, "folder"), wholes, l.Whole)
	}
	if n := l.Count - l.Whole; n > 0 {
		some = lacks("the snapshot is without "+counted(n, "path")+" that would have kept the backup far longer than what is there explains (files of holes, hard links, clones)", paths, n)
	}
	return whole, some
}

// leftOutOf reads what a snapshot goes without from the patterns it was made
// with, which the agent writes (resticPattern): paths, and one for all that is
// in a directory with a slash at its end.
func leftOutOf(excludes []string) []string {
	var out []string
	for _, p := range excludes {
		p, all := strings.CutSuffix(p, "/*")
		var b strings.Builder
		for i := 0; i < len(p); i++ {
			if p[i] == '\\' && i+1 < len(p) {
				i++
			}
			b.WriteByte(p[i])
		}
		if all {
			b.WriteByte('/')
		}
		out = append(out, b.String())
	}
	return out
}

// snapshotWithout is what a snapshot goes without of p: all of it, or some of
// what is below it.
func snapshotWithout(snap *apitypes.Snapshot, p string) (all bool, some []string) {
	p = filepath.Clean(p)
	for _, l := range snap.LeftOut {
		switch dir := strings.TrimSuffix(l, "/"); {
		case p == dir || strings.HasPrefix(p, dir+"/"):
			return true, nil
		case p == "/" || strings.HasPrefix(dir, p+"/"):
			some = append(some, l)
		}
	}
	return false, some
}

// leftOutErr is why a snapshot that goes without p does not restore it.
func leftOutErr(snap *apitypes.Snapshot, p string) string {
	return fmt.Sprintf("snapshot %s is without %s: the backup left it out, for it would have kept the backup far longer than what is there explains; take an earlier snapshot", shortID(snap), p)
}

// namedLacks bounds what a restore names of what its snapshot lacks.
func namedLacks(what []string) []string {
	if more := len(what) - lacksNamed; more > 0 {
		return append(slices.Clone(what[:lacksNamed]), fmt.Sprintf("and %d more", more))
	}
	return what
}

// heldScope is a scope whose newest snapshot lacks something an earlier one of
// it has: what, and since when the first of those was made.
type heldScope struct {
	scope string
	made  bool // the newest is the one just made
	what  []string
	since time.Time
}

// heldSnapshots looks through this server's snapshots for what the newest of a
// scope lacks and an earlier one of it has: databases, and homes, shared
// folders and mail domains that were left out as a whole. The retention counts
// snapshots and knows nothing of what is in them: night after night it would
// come closer to the last one that has them, and remove it. After
// retentionPatience that goes like any other, or a table somebody broke would
// keep the repository from ever getting smaller.
//
// It looks at every scope, for the retention does: the run of an account, all
// there, must not take what the runs of the server are holding on to. made is
// the snapshot of the run, lost its databases that are not in it as a whole;
// host is who made it, by restic's own account of it.
func (s *Server) heldSnapshots(ctx context.Context, t *store.BackupTarget, made string, lost []string) (host string, held []heldScope, err error) {
	host = s.snapshotHost(t)
	list, err := s.listSnapshots(ctx, t)
	if err != nil {
		return host, nil, err
	}
	dbs, err := s.db.ListDatabases(ctx, 0)
	if err != nil {
		return host, nil, err
	}
	// An older restic says the short id of the snapshot it made.
	mine := func(snap apitypes.Snapshot) bool { return strings.HasPrefix(snap.ID, made) }
	if i := slices.IndexFunc(list, mine); i >= 0 {
		host = list[i].Hostname
	}
	var tags []string
	scopes := map[string][]apitypes.Snapshot{}
	for _, snap := range newestFirst(ownSnapshots(list, host)) {
		key := strings.Join(slices.Sorted(slices.Values(snap.Tags)), ",")
		if len(scopes[key]) == 0 {
			tags = append(tags, key)
		}
		scopes[key] = append(scopes[key], snap)
	}
	for _, key := range tags {
		newest, earlier := scopes[key][0], scopes[key][1:]
		h := heldScope{scope: key, made: mine(newest)}
		if _, scope, ok := strings.Cut(key, "scope="); ok {
			h.scope = scope
		}
		look := func(name string, in func(snap *apitypes.Snapshot) bool) {
			i := slices.IndexFunc(earlier, func(snap apitypes.Snapshot) bool { return in(&snap) })
			if i < 0 {
				return
			}
			at, err := time.Parse(time.RFC3339Nano, earlier[i].Time)
			if err != nil || time.Since(at) >= retentionPatience {
				return
			}
			if h.what = append(h.what, name); h.since.IsZero() || at.Before(h.since) {
				h.since = at
			}
		}
		for _, d := range dbs {
			// What this run could not dump it knows. Of another scope's: a
			// database that is there and in earlier snapshots of it.
			if h.made && !slices.Contains(lost, d.Name) || s.wholeDump(&newest, d.Name) {
				continue
			}
			look(d.Name, func(snap *apitypes.Snapshot) bool { return s.wholeDump(snap, d.Name) })
		}
		for _, l := range newest.LeftOut {
			if dir, whole := strings.CutSuffix(l, "/"); whole {
				look(dir, func(snap *apitypes.Snapshot) bool {
					without, _ := snapshotWithout(snap, dir)
					return !without && snapshotHolds(snap, dir)
				})
			}
		}
		if len(h.what) > 0 {
			held = append(held, h)
		}
	}
	return host, held, nil
}

// keepHeld says since when the snapshots stay for what heldSnapshots found,
// zero when nothing is held, and what the run has to say of it: what its own
// snapshot lacks goes on the run, the rest into the job's log.
func (s *Server) keepHeld(ctx context.Context, jc *jobs.Context, t *store.BackupTarget, made string, lost []string) (host string, since time.Time, gap string) {
	host, held, err := s.heldSnapshots(ctx, t, made, lost)
	if err != nil {
		since = time.Now().Add(-retentionPatience)
		jc.Logf("warning: whether an earlier snapshot has what the newest ones lack cannot be told, and those since %s stay: %v", since.Format(time.DateOnly), err)
		return host, since, ""
	}
	for _, h := range held {
		if since.IsZero() || h.since.Before(since) {
			since = h.since
		}
		from, until := h.since.Format(time.DateOnly), h.since.Add(retentionPatience).Format(time.DateOnly)
		if h.made {
			gap = lacks("no snapshot since "+from+" is removed before "+until+", for one has what this one lacks", h.what, len(h.what))
			continue
		}
		jc.Logf("%s", lacks("no snapshot since "+from+" is removed before "+until+", for the newest of "+h.scope+" lacks what one of them has", h.what, len(h.what)))
	}
	return host, since, gap
}

// readLeftOut finds what the agent says in a backup's output: what the
// snapshot goes without, behind restic's summary, and that it had to begin
// again, which goes to the job's log. ran is what the run that counts printed.
func readLeftOut(jc *jobs.Context, out string) (over leftOutLine, ran string) {
	ran = out
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, agentLines):
			jc.Logf("warning: %s", clip(cleanText(strings.TrimPrefix(line, agentLines), false), 500))
			_, ran, _ = strings.Cut(ran, line)
		case strings.HasPrefix(line, `{"message_type":"summary"`):
			over = leftOutLine{}
		case strings.HasPrefix(line, `{"message_type":"left_out"`):
			_ = json.Unmarshal([]byte(line), &over)
		}
	}
	return over, ran
}
