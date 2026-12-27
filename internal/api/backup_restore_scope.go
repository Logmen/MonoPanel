package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/secrets"
	"monopanel/internal/store"
)

// A restore takes a part of a snapshot the way a backup takes a part of the
// server (backupPaths): an account — its home and its databases —, a site's
// files, a database, or the whole snapshot. The panel finds the paths and the
// dumps in the snapshot itself. Aside, they land in the agent's restore
// directory, the dumps as .sql files; in place, the files go back where they
// were, and each dump is loaded back into its database (restoreDatabases).

// listSnapshots lists the panel's snapshots in a target's repository. A
// target is registered without touching its repository, and its first run
// initialises it: where restic finds no repository and no run of the target
// made a snapshot, there are none yet. Once one did, a repository that is
// not there is a failure — it went, or the path or bucket does not lead to
// it any more.
func (s *Server) listSnapshots(ctx context.Context, t *store.BackupTarget) ([]apitypes.Snapshot, error) {
	env, err := s.resticEnv(t)
	if err != nil {
		return nil, huma.Error422UnprocessableEntity(err.Error())
	}
	res, err := s.resticReading(ctx, env, 120, "snapshots", "--json", "--tag", "monopanel")
	if err != nil {
		return nil, huma.Error502BadGateway(err.Error())
	}
	if res.ExitCode != 0 {
		if noRepository(res) {
			made, err := s.db.BackupTargetMadeSnapshots(ctx, t.ID)
			if err != nil {
				return nil, err
			}
			if !made {
				return []apitypes.Snapshot{}, nil
			}
			return nil, huma.Error502BadGateway(repositoryGone(t, res))
		}
		return nil, huma.Error502BadGateway("restic: " + strings.TrimSpace(res.Output))
	}
	list, err := parseSnapshots(res.Output)
	if err != nil {
		return nil, huma.Error502BadGateway(err.Error())
	}
	// The agent's own area of the web root is in no backup, and nobody's to
	// miss.
	area := filepath.Join(s.cfg.WWWRoot, agent.RestoreAreaName)
	for i := range list {
		list[i].LeftOut = slices.DeleteFunc(list[i].LeftOut, func(p string) bool { return p == area })
		for _, p := range list[i].Paths {
			if name, ok := s.incompleteDump(p); ok {
				list[i].LeftOut = append(list[i].LeftOut, damagedIn(name))
			}
		}
	}
	return list, nil
}

// repositoryGone says that restic finds no repository where runs of a target
// made snapshots.
func repositoryGone(t *store.BackupTarget, res *agent.ToolResponse) string {
	return "no restic repository at " + secrets.ShowURL(t.Repository) + " any more, though runs of " + t.Name + " made snapshots there: " + lastLinesJoin(res.Output, 3)
}

// resticReading runs restic for a request that reads a repository — its
// snapshots, a directory of one —, installing restic first where it is not
// installed yet. A backup run installs it (jobBackupRun), so a server no run
// went on yet has none: a new one, say, registering the repository of the
// server it replaces to restore from it, where "tool not installed" would
// have been all it learnt of its snapshots.
func (s *Server) resticReading(ctx context.Context, env []string, timeout int, args ...string) (*agent.ToolResponse, error) {
	res, err := s.restic(ctx, env, timeout, args...)
	var ae *agent.Error
	if !errors.As(err, &ae) || ae.Message != "tool not installed: restic" {
		return res, err
	}
	if err := s.ensurePackages(ctx, nil, "restic"); err != nil {
		return nil, fmt.Errorf("restic is not installed, and installing it failed: %w", err)
	}
	return s.restic(ctx, env, timeout, args...)
}

// noRepository tells restic's answer where the repository is not there:
// "Is there a repository at the following location?" after the error, and
// the exit code 10 from restic 0.17 on.
func noRepository(res *agent.ToolResponse) bool {
	return res.ExitCode == 10 || strings.Contains(res.Output, "Is there a repository at the following location?")
}

// noSnapshot tells restic's answer to a snapshot id it found no snapshot by.
func noSnapshot(res *agent.ToolResponse) bool {
	return strings.Contains(res.Output, "no matching ID found") || noRepository(res)
}

// snapshotOf finds a snapshot of a target the way restic reads its name: by
// its id or the start of it (8 characters at least, as the snapshots' list
// shows), or latest — the newest of the panel's snapshots this server made
// in the repository (ownSnapshots).
func (s *Server) snapshotOf(ctx context.Context, t *store.BackupTarget, id string) (*apitypes.Snapshot, error) {
	list, err := s.listSnapshots(ctx, t)
	if err != nil {
		return nil, err
	}
	return pickSnapshot(list, t.Name, id, s.snapshotHost(t))
}

// snapshotHost is the host name this server's runs give their snapshots:
// restic's own, the machine's (os.Hostname), unless the target's variables
// name another (RESTIC_HOST, restic 0.17 on). "" when it cannot be told.
func (s *Server) snapshotHost(t *store.BackupTarget) string {
	if env, err := s.resticEnv(t); err == nil {
		for _, e := range env {
			if v, ok := strings.CutPrefix(e, "RESTIC_HOST="); ok && v != "" {
				return v
			}
		}
	}
	host, err := s.machineName()
	if err != nil {
		return ""
	}
	return host
}

// ownSnapshots are the snapshots of a list that host made — all of them when
// the host cannot be told. Retention keeps each host's snapshots apart in a
// repository servers share (forgetArgs), and latest takes this server's
// alone: another server's newest would bring its files, or its database of
// the same name, over this one's.
func ownSnapshots(list []apitypes.Snapshot, host string) []apitypes.Snapshot {
	if host == "" {
		return list
	}
	var own []apitypes.Snapshot
	for _, snap := range list {
		if snap.Hostname == host {
			own = append(own, snap)
		}
	}
	return own
}

// pickSnapshot is snapshotOf in a list of snapshots, host this server's.
func pickSnapshot(list []apitypes.Snapshot, target, id, host string) (*apitypes.Snapshot, error) {
	if id == "latest" {
		own := ownSnapshots(list, host)
		if len(own) == 0 {
			return nil, noOwnSnapshot(list, target, host)
		}
		newest := newestFirst(own)
		return &newest[0], nil
	}
	var found *apitypes.Snapshot
	for i := range list {
		if len(id) >= 8 && strings.HasPrefix(list[i].ID, id) || list[i].ShortID == id {
			if found != nil && found.ID != list[i].ID {
				return nil, huma.Error422UnprocessableEntity("the snapshot id " + id + " is the start of more than one in " + target + ": give more of it")
			}
			found = &list[i]
		}
	}
	if found == nil {
		return nil, huma.Error404NotFound("no snapshot " + id + " in " + target)
	}
	return found, nil
}

// noOwnSnapshot is the 404 of latest where this server made no snapshot in
// the repository: none there at all, or only other servers' — whose newest
// it names, to be taken by its id.
func noOwnSnapshot(list []apitypes.Snapshot, target, host string) error {
	if len(list) == 0 {
		return huma.Error404NotFound("no snapshot in " + target + " yet")
	}
	newest := newestFirst(list)[0]
	return huma.Error404NotFound(fmt.Sprintf("no snapshot of this server (%s) in %s: latest is this server's newest; the newest there, %s, is %s's — give its id to take it", host, target, shortID(&newest), newest.Hostname))
}

// newestFirst sorts a copy of the snapshots by time, the newest first.
func newestFirst(list []apitypes.Snapshot) []apitypes.Snapshot {
	out := append([]apitypes.Snapshot{}, list...)
	at := func(s apitypes.Snapshot) time.Time {
		t, _ := time.Parse(time.RFC3339Nano, s.Time)
		return t
	}
	sort.SliceStable(out, func(i, j int) bool { return at(out[i]).After(at(out[j])) })
	return out
}

// shortID is a snapshot's id as restic shows it.
func shortID(snap *apitypes.Snapshot) string {
	if snap.ShortID != "" {
		return snap.ShortID
	}
	if len(snap.ID) > 8 {
		return snap.ID[:8]
	}
	return snap.ID
}

// restorePart is what a restore by scope takes of a snapshot: the paths to
// bring back, the dumps among them by database, and what the snapshot lacks of
// the scope.
type restorePart struct {
	include []string
	dumps   map[string]string
	lacks   []string
}

// restoreSnapshot finds the snapshot a restore by scope takes and what it
// restores from it (restorePlan). latest is the newest snapshot of this
// server's that holds what the scope restores — the newest of all may be
// another scope's, or another server's, or one that went without it.
func (s *Server) restoreSnapshot(ctx context.Context, t *store.BackupTarget, id, scope string) (*apitypes.Snapshot, *restorePart, error) {
	if err := s.restoreScopeErr(ctx, scope); err != nil {
		return nil, nil, err
	}
	list, err := s.listSnapshots(ctx, t)
	if err != nil {
		return nil, nil, err
	}
	host := s.snapshotHost(t)
	if id != "latest" {
		snap, err := pickSnapshot(list, t.Name, id, host)
		if err != nil {
			return nil, nil, err
		}
		part, err := s.restorePlan(ctx, snap, scope)
		return snap, part, err
	}
	own := ownSnapshots(list, host)
	if len(own) == 0 {
		return nil, nil, noOwnSnapshot(list, t.Name, host)
	}
	var newestErr error
	for _, snap := range newestFirst(own) {
		part, err := s.restorePlan(ctx, &snap, scope)
		if err == nil {
			return &snap, part, nil
		}
		if newestErr == nil {
			newestErr = err
		}
	}
	return nil, nil, huma.Error422UnprocessableEntity(fmt.Sprintf("no snapshot of this server in %s holds what %s restores; the newest: %s", t.Name, scope, newestErr.Error()))
}

// includedDumps finds the dumps an in-place restore by paths brings back, by
// database: a dump goes back where its run wrote it, into the panel's own
// directory of the runs, and is loaded into its database and removed from
// there (restoreDatabases), as a restore of the database by its scope does.
// Left there it was loaded nowhere, it stayed for good, and a later run
// that got the same id failed on it. The copy of the panel's own database
// is restored aside only: nothing loads it in place.
func (s *Server) includedDumps(ctx context.Context, snap *apitypes.Snapshot, includes []string) (map[string]string, error) {
	tmp := filepath.Join(s.cfg.DataDir, "backups", "tmp")
	dumps := map[string]string{}
	for _, p := range snap.Paths {
		inc := ""
		for _, i := range includes {
			if c := filepath.Clean(i); c == p || c == "/" || strings.HasPrefix(p, c+"/") {
				inc = i
				break
			}
		}
		if inc == "" || !strings.HasPrefix(p, tmp+"/") {
			continue
		}
		base := filepath.Base(p)
		switch {
		case base == "panel.db":
			return nil, huma.Error422UnprocessableEntity(fmt.Sprintf("restoring %s in place: the copy of the panel's database (%s) is restored aside only; restore the dumps by themselves, or the databases with --scope db:<name>", inc, p))
		case strings.HasSuffix(base, ".sql"):
			name := strings.TrimSuffix(base, ".sql")
			if _, err := s.db.GetDatabaseByName(ctx, name); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return nil, huma.Error422UnprocessableEntity(fmt.Sprintf("restoring %s in place: %s is the dump of the database %s, which the panel has not; restore it aside and load it by hand", inc, p, name))
				}
				return nil, err
			}
			dumps[name] = p
		}
	}
	return dumps, nil
}

// snapshotHolds says whether a snapshot's paths take p in: p itself or a
// directory above it.
func snapshotHolds(snap *apitypes.Snapshot, p string) bool {
	for _, sp := range snap.Paths {
		if p == sp || strings.HasPrefix(p, strings.TrimSuffix(sp, "/")+"/") {
			return true
		}
	}
	return false
}

// snapshotDump is the path of a database's dump in a snapshot: a backup run
// writes <data>/backups/tmp/run-<id>/<name>.sql and backs it up as a path of
// its own (jobBackupRun), and one that goes without a table as
// …/run-<id>-incomplete/<name>.sql (dumpDatabases).
func (s *Server) snapshotDump(snap *apitypes.Snapshot, name string) string {
	dir := filepath.Join(s.cfg.DataDir, "backups", "tmp") + "/"
	for _, p := range snap.Paths {
		if strings.HasPrefix(p, dir) && filepath.Base(p) == name+".sql" {
			return p
		}
	}
	return ""
}

// wholeDump says whether a snapshot has a database with every table in it.
func (s *Server) wholeDump(snap *apitypes.Snapshot, name string) bool {
	p := s.snapshotDump(snap, name)
	_, incomplete := s.incompleteDump(p)
	return p != "" && !incomplete
}

// incompleteDump is the database whose dump a path of a snapshot is, when that
// goes without a table.
func (s *Server) incompleteDump(p string) (name string, ok bool) {
	dir := filepath.Dir(p)
	name, ok = strings.CutSuffix(filepath.Base(p), ".sql")
	return name, ok && filepath.Dir(dir) == filepath.Join(s.cfg.DataDir, "backups", "tmp") && strings.HasSuffix(dir, agent.IncompleteDumps)
}

// damagedIn is what a snapshot lacks of a database it has such a dump of.
func damagedIn(name string) string { return "the damaged tables of the database " + name }

// restorePlan resolves what a scope restores from a snapshot: the paths to
// bring back and, by database, the dump to load. A part the snapshot does
// not hold is a 422 that says so, and what it goes without of a part it holds
// is named.
func (s *Server) restorePlan(ctx context.Context, snap *apitypes.Snapshot, scope string) (*restorePart, error) {
	if err := s.restoreScopeErr(ctx, scope); err != nil {
		return nil, err
	}
	part := &restorePart{dumps: map[string]string{}}
	files := func(p string) error {
		if !snapshotHolds(snap, p) {
			return huma.Error422UnprocessableEntity(fmt.Sprintf("snapshot %s holds no %s (its paths: %s)", snap.ShortID, p, strings.Join(snap.Paths, ", ")))
		}
		all, some := snapshotWithout(snap, p)
		if all {
			return huma.Error422UnprocessableEntity(leftOutErr(snap, p))
		}
		part.include, part.lacks = append(part.include, p), append(part.lacks, some...)
		return nil
	}
	database := func(name string, required bool) error {
		p := s.snapshotDump(snap, name)
		if p == "" {
			if required {
				return huma.Error422UnprocessableEntity(fmt.Sprintf("snapshot %s holds no dump of the database %s", snap.ShortID, name))
			}
			part.lacks = append(part.lacks, "a dump of the database "+name)
			return nil
		}
		if _, incomplete := s.incompleteDump(p); incomplete {
			part.lacks = append(part.lacks, damagedIn(name))
		}
		part.dumps[name] = p
		part.include = append(part.include, p)
		return nil
	}
	kind, arg, _ := strings.Cut(scope, ":")
	switch kind {
	case "user":
		u, err := s.db.GetUserByLogin(ctx, arg)
		if err != nil {
			return nil, err
		}
		if err := files(s.homeOf(u)); err != nil {
			return nil, err
		}
		dbs, _ := s.db.ListDatabases(ctx, u.ID)
		for _, d := range dbs {
			if err := database(d.Name, false); err != nil {
				return nil, err
			}
		}
	case "site":
		site, err := s.db.GetSiteByDomain(ctx, arg)
		if err != nil {
			return nil, err
		}
		u, err := s.db.GetUserByID(ctx, site.UserID)
		if err != nil {
			return nil, err
		}
		if err := files(s.layoutFor(site, u).siteRoot); err != nil {
			return nil, err
		}
	case "db":
		if err := database(arg, true); err != nil {
			return nil, err
		}
	default:
		return nil, huma.Error422UnprocessableEntity("restore by scope: user:<login>, site:<domain> or db:<name>; the whole snapshot is restored aside")
	}
	return part, nil
}

// restoreScopeErr is the refusal of a restore by a scope that names what
// the panel has not, nil when it has it.
func (s *Server) restoreScopeErr(ctx context.Context, scope string) error {
	kind, _, _ := strings.Cut(scope, ":")
	if kind != "user" && kind != "site" && kind != "db" {
		return huma.Error422UnprocessableEntity("restore by scope: user:<login>, site:<domain> or db:<name>; the whole snapshot is restored aside")
	}
	if err := s.validateScope(ctx, scope); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return huma.Error422UnprocessableEntity("restore " + scope + ": " + err.Error() + "; one that is gone is restored aside by its paths")
		}
		return huma.Error422UnprocessableEntity(err.Error())
	}
	return nil
}

// restoreDatabases loads the dumps an in-place restore brought back into
// their databases — as root over the socket, the dump's own CREATE DATABASE
// IF NOT EXISTS and USE leading it to its database, each table replaced
// (mysqldump writes DROP TABLE IF EXISTS before each) — and removes each
// dump once loaded or not: it lies in the panel's data directory, which the
// next backup run does not want. A database removed from the panel since the
// request is not brought back.
func (s *Server) restoreDatabases(ctx context.Context, jc *jobs.Context, dumps map[string]string) error {
	names := make([]string, 0, len(dumps))
	for name := range dumps {
		names = append(names, name)
	}
	sort.Strings(names)
	var failed []string
	for _, name := range names {
		p := dumps[name]
		err := s.loadRestoredDump(ctx, name, p)
		// The run's directory too, once empty: the panel's own, and a
		// leftover is only clutter.
		os.Remove(p)               //nolint:errcheck // see above
		os.Remove(filepath.Dir(p)) //nolint:errcheck // not empty: another dump of it waits for its turn
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		jc.Logf("database %s loaded from the snapshot", name)
	}
	if len(failed) > 0 {
		return fmt.Errorf("databases not restored: %s", strings.Join(failed, "; "))
	}
	return nil
}

// loadRestoredDump loads a dump back into its database the way a migration
// loads one (migrate_dump.go): as the database's own account, which may do
// anything inside it and nothing outside — a dump from a repository somebody
// else could write to must not run as MySQL's root —, through the filter that
// points every DEFINER at that account. The account takes auth_socket for
// root while it loads and gets its own authentication back after it, the hash
// read from mysql.user, whatever happened in between.
func (s *Server) loadRestoredDump(ctx context.Context, name, p string) error {
	d, err := s.db.GetDatabaseByName(ctx, name)
	if err != nil {
		return fmt.Errorf("not in the panel any more: %w", err)
	}
	if !strings.HasPrefix(p, filepath.Join(s.cfg.DataDir, "backups", "tmp")+"/") {
		return errors.New("a dump outside the backup runs' directory")
	}
	account := s.restoreAccount(ctx, d)
	if account == "" {
		return errors.New("the database has no account of its own on localhost to load it as: restore its dump aside and load it with mysql by hand")
	}
	out, err := s.mysqlExec(ctx, fmt.Sprintf("SELECT plugin, HEX(authentication_string) FROM mysql.user WHERE user=%s AND host='localhost';", sqlString(account)))
	if err != nil {
		return err
	}
	plugin, hash, ok := strings.Cut(strings.TrimSpace(out), "\t")
	if !ok || !mysqlAccountRe.MatchString(plugin) || !hexRe.MatchString(hash) {
		return fmt.Errorf("the account %s@localhost: its authentication could not be read", account)
	}
	user := sqlAccount(account, "localhost")
	if _, err := s.mysqlExec(ctx, fmt.Sprintf("ALTER USER %s %s;", user, loaderAuth)); err != nil {
		return err
	}
	loadErr := s.streamRestoredDump(ctx, name, account, p)
	back := fmt.Sprintf("ALTER USER %s IDENTIFIED WITH %s AS 0x%s;", user, plugin, hash)
	if hash == "" {
		back = fmt.Sprintf("ALTER USER %s IDENTIFIED WITH %s;", user, plugin)
	}
	if _, err := s.mysqlExec(context.WithoutCancel(ctx), back); err != nil {
		return errors.Join(loadErr, fmt.Errorf("the account %s@localhost did not get its password back and stays on auth_socket: mp db passwd %s sets one (and the site's settings need it): %w", account, name, err))
	}
	return loadErr
}

// mysqlAccountRe is a MySQL account or plugin name the panel writes into SQL
// unquoted-safe; hexRe a hex string.
var (
	mysqlAccountRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`)
	hexRe          = regexp.MustCompile(`^[0-9A-Fa-f]*$`)
)

func (s *Server) streamRestoredDump(ctx context.Context, name, account, p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	// --local-infile=0 and --binary-mode as for a migration's dump.
	out, err := s.agent.StreamIn(ctx, &agent.StreamRequest{Name: "mysql", Args: []string{"--protocol=socket", "--binary-mode", "--local-infile=0", "--user=" + account, name}, TimeoutSeconds: seconds(resticLimit)}, newDumpFilter(f))
	if err != nil {
		return err
	}
	if out.ExitCode != 0 {
		return fmt.Errorf("mysql: %s", toolOutput(out.Output))
	}
	return nil
}

type snapshotLsInput struct {
	Ref      string `path:"ref"`
	Snapshot string `path:"snapshot" pattern:"^([0-9a-f]{8,64}|latest)$"`
	Path     string `query:"path" maxLength:"4096" doc:"an absolute directory of the snapshot; empty lists the snapshot's own paths"`
}

type snapshotLsOutput struct {
	Body apitypes.SnapshotListing
}

// registerSnapshotBrowse is the listing a restore picks its paths from, a
// file at a time if need be: one directory of a snapshot, its entries with
// type, size and time — names, never content.
func (s *Server) registerSnapshotBrowse() {
	huma.Register(s.api, huma.Operation{
		OperationID: "backup-snapshot-ls", Method: http.MethodGet, Path: "/backups/targets/{ref}/snapshots/{snapshot}/ls", Summary: "What a directory of a snapshot holds", Tags: []string{"backups"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *snapshotLsInput) (*snapshotLsOutput, error) {
		t, err := s.loadTarget(ctx, in.Ref)
		if err != nil {
			return nil, err
		}
		if in.Path == "" {
			snap, err := s.snapshotOf(ctx, t, in.Snapshot)
			if err != nil {
				return nil, err
			}
			return &snapshotLsOutput{Body: s.snapshotTop(ctx, t, snap)}, nil
		}
		p := filepath.Clean(in.Path)
		if !filepath.IsAbs(p) || p != in.Path && p+"/" != in.Path {
			return nil, huma.Error422UnprocessableEntity("path must be a clean absolute path")
		}
		// latest is what the panel's snapshots say it is (snapshotOf), as
		// at the top and for a restore: restic's own latest would be the
		// newest snapshot of the repository, the panel's or not, this
		// server's or not. An id goes
		// to restic as it is — the listing a click — and one restic finds
		// no snapshot by is the same 404 as at the top.
		id := in.Snapshot
		if id == "latest" {
			snap, err := s.snapshotOf(ctx, t, id)
			if err != nil {
				return nil, err
			}
			id = snap.ID
		}
		env, err := s.resticEnv(t)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		res, err := s.resticReading(ctx, env, 300, "ls", "--json", id, p)
		if err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
		if res.ExitCode != 0 {
			if noSnapshot(res) {
				return nil, huma.Error404NotFound("no snapshot " + in.Snapshot + " in " + t.Name)
			}
			return nil, huma.Error502BadGateway("restic: " + lastLinesJoin(res.Output, 3))
		}
		listing, found := parseSnapshotLs(p, res.Output)
		if !found {
			return nil, huma.Error404NotFound("snapshot " + in.Snapshot + " holds nothing at " + p)
		}
		return &snapshotLsOutput{Body: listing}, nil
	})
}

// snapshotTop is the top of a snapshot's listing: its own paths, the
// directories it backed up and the files of its run — the dumps, the copy of
// the panel's database —, those with their size and time, read from the
// listing of their directory (one restic run for the run's directory). When
// that fails, a file is listed without them, which clients show as unknown.
func (s *Server) snapshotTop(ctx context.Context, t *store.BackupTarget, snap *apitypes.Snapshot) apitypes.SnapshotListing {
	out := apitypes.SnapshotListing{Path: "", Entries: []apitypes.SnapshotEntry{}}
	dirs := map[string]bool{}
	for _, p := range snap.Paths {
		kind := "dir"
		if ext := filepath.Ext(p); ext == ".sql" || ext == ".db" {
			kind = "file"
			dirs[filepath.Dir(p)] = true
		}
		out.Entries = append(out.Entries, apitypes.SnapshotEntry{Name: p, Type: kind, Path: p})
	}
	if len(dirs) == 0 {
		return out
	}
	env, err := s.resticEnv(t)
	if err != nil {
		return out
	}
	known := map[string]apitypes.SnapshotEntry{}
	for dir := range dirs {
		res, err := s.restic(ctx, env, 300, "ls", "--json", snap.ID, dir)
		if err != nil || res.ExitCode != 0 {
			continue
		}
		listing, _ := parseSnapshotLs(dir, res.Output)
		for _, e := range listing.Entries {
			known[e.Path] = e
		}
	}
	for i, e := range out.Entries {
		if k, ok := known[e.Path]; ok {
			out.Entries[i].Type, out.Entries[i].Size, out.Entries[i].MTime = k.Type, k.Size, k.MTime
		}
	}
	return out
}

// parseSnapshotLs reads restic ls --json: the snapshot's line, then one line
// a node — the directory itself among them, left out (a file asked for is
// its only entry). The agent keeps the last 512 KiB of a tool's output: a
// directory of more entries comes back cut at its start, which says so.
// found is false when the snapshot holds nothing at dir: restic lists dir
// itself when it is there (but for /, which holds the rest), and output cut
// at its start may have lost that line.
func parseSnapshotLs(dir, out string) (listing apitypes.SnapshotListing, found bool) {
	listing = apitypes.SnapshotListing{Path: dir, Entries: []apitypes.SnapshotEntry{}}
	listing.Truncated = strings.HasPrefix(out, "[...truncated...]")
	var self *apitypes.SnapshotEntry
	for _, line := range strings.Split(out, "\n") {
		var n struct {
			Name        string `json:"name"`
			Type        string `json:"type"`
			Path        string `json:"path"`
			Size        int64  `json:"size"`
			MTime       string `json:"mtime"`
			StructType  string `json:"struct_type"`
			MessageType string `json:"message_type"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(line)), &n) != nil || n.Path == "" || n.StructType == "snapshot" || n.MessageType == "snapshot" {
			continue
		}
		e := apitypes.SnapshotEntry{Name: n.Name, Type: n.Type, Path: n.Path, Size: n.Size, MTime: n.MTime}
		if n.Path == dir {
			self = &e
			continue
		}
		if filepath.Dir(n.Path) == dir {
			listing.Entries = append(listing.Entries, e)
		}
	}
	found = self != nil || len(listing.Entries) > 0 || listing.Truncated
	if len(listing.Entries) == 0 && self != nil && self.Type != "dir" {
		listing.Entries = append(listing.Entries, *self)
	}
	sort.SliceStable(listing.Entries, func(i, j int) bool {
		a, b := listing.Entries[i], listing.Entries[j]
		if (a.Type == "dir") != (b.Type == "dir") {
			return a.Type == "dir"
		}
		return a.Name < b.Name
	})
	return listing, found
}
