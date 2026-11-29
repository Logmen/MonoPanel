package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"monopanel/internal/osprofile"
	"monopanel/internal/systemd"
)

// Update states written to state.json. The panel restarts in the middle of an
// update, so the file is the only thing that survives to tell what happened.
const (
	StatusInstalling = "installing"
	StatusDone       = "done"
	StatusFailed     = "failed"
	StatusRolledBack = "rolled-back"
)

// State is the outcome of the last update attempt.
type State struct {
	Status   string    `json:"status"`
	From     string    `json:"from,omitempty"`
	To       string    `json:"to,omitempty"`
	Started  time.Time `json:"started,omitzero"`
	Finished time.Time `json:"finished,omitzero"`
	Error    string    `json:"error,omitempty"`
	Log      string    `json:"log,omitempty"`
}

// StateFile is where an in-flight update records itself.
func StateFile(dir string) string { return filepath.Join(dir, "state.json") }

// ReadState returns the last update state; a missing file is not an error.
func ReadState(dir string) (*State, error) {
	b, err := os.ReadFile(StateFile(dir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// writeStateFile is the plain writer of the state, for tests and for a Dir
// nobody but root may write to.
func writeStateFile(dir string, b []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := StateFile(dir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, StateFile(dir))
}

func (i *Installer) writeState(st *State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	write := i.WriteState
	if write == nil {
		write = writeStateFile
	}
	return write(i.Dir, append(b, '\n'))
}

func (i *Installer) backupDir() string {
	if i.BackupDir != "" {
		return i.BackupDir
	}
	return i.Dir
}

// Packages is what the installer needs of the host's package manager; the
// panel's (osprofile.PackageManager) has it all.
type Packages interface {
	// Env is the package manager's environment: apt's noninteractive
	// frontend, and NEEDRESTART_MODE=l, without which Ubuntu's needrestart
	// restarts every service an upgrade left on an old library — the
	// database server too, and none after the configuration check the panel
	// runs before restarts of its own.
	Env() []string
	InstallArgv(pkgs []string) []string
	// ReinstallArgv installs the package again over its own version, and
	// PackageFileArgv prints a package file's "<name> <version>" in the form
	// QueryInstalledArgv and ParseQuery give the installed version.
	ReinstallArgv(pkgs []string) []string
	PackageFileArgv(file string) []string
	QueryInstalledArgv(pkgs []string) []string
	ParseQuery(out string) map[string]string
	// IndexMidSync names the repositories an install failed on only because
	// their mirrors were caught in the middle of a sync, nil when it failed
	// otherwise (osprofile.PackageManager.IndexMidSync).
	IndexMidSync(output string) []string
}

// midSyncPauses are the pauses before each install again of a package that
// failed only on repositories caught in the middle of a sync of their
// mirrors (Packages.IndexMidSync), as long as the agent's own runs pause
// (internal/agent/midsync.go). Tests shorten them.
var midSyncPauses = []time.Duration{20 * time.Second, time.Minute, 2 * time.Minute}

// defaultEnv is the package manager's environment when Packages gives none.
var defaultEnv = []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "LC_ALL=C.UTF-8"}

// Installer replaces the running panel with a staged package. It runs as root
// in a transient unit of its own, because installing the package restarts both
// the API and the agent — whoever asked for the update is gone by step three.
type Installer struct {
	Package string // staged .deb or .rpm
	SHA256  string // expected digest of Package
	To      string // version being installed
	From    string // version being replaced
	Dir     string // state of the update, which the API reads
	// BackupDir keeps the binary being replaced (Dir when empty). A rollback
	// copies it over Binary as root, so nobody but root may write there.
	BackupDir string
	// WriteState writes the state file into Dir; nil writes it by path. The
	// panel's Dir belongs to the API, and root must not follow a symlink the
	// API left there.
	WriteState func(dir string, data []byte) error
	Binary     string   // /usr/bin/monopanel
	Packages   Packages // the package manager that installs Package
	Units      []string // units to restart, the API last
	// Ready reports the version the panel answers with, and is polled until it
	// matches To. Without it an update is called done as soon as it installs.
	Ready func(context.Context) (string, error)
	// Timeout bounds the package manager; Settle bounds the readiness wait.
	Timeout, Settle time.Duration
	Log             *slog.Logger
}

func (i *Installer) log() *slog.Logger {
	if i.Log != nil {
		return i.Log
	}
	return slog.Default()
}

// Run installs the package and restarts the panel, rolling back to the
// previous binary if the new one fails to install or fails to answer.
func (i *Installer) Run(ctx context.Context) (err error) {
	if i.Timeout <= 0 {
		i.Timeout = 10 * time.Minute
	}
	if i.Settle <= 0 {
		i.Settle = 90 * time.Second
	}
	st := &State{Status: StatusInstalling, From: i.From, To: i.To, Started: time.Now()}
	if err := i.writeState(st); err != nil {
		return err
	}
	finish := func(status string, cause error, output string) error {
		st.Status, st.Finished, st.Log = status, time.Now(), tail(output, 4000)
		if cause != nil {
			st.Error = cause.Error()
		}
		if werr := i.writeState(st); werr != nil {
			i.log().Error("update state", "err", werr)
		}
		return cause
	}

	sum, err := FileSHA256(i.Package)
	if err != nil {
		return finish(StatusFailed, err, "")
	}
	if !strings.EqualFold(sum, i.SHA256) {
		return finish(StatusFailed, fmt.Errorf("package digest %s does not match the release", sum), "")
	}

	backup, err := i.backupBinary()
	if err != nil {
		return finish(StatusFailed, err, "")
	}

	out, err := i.install(ctx)
	if err != nil {
		i.restore(ctx, backup)
		return finish(StatusFailed, fmt.Errorf("package install failed: %w", err), out)
	}

	if err := i.restart(ctx, true); err != nil {
		i.restore(ctx, backup)
		_ = i.restart(ctx, false)
		return finish(StatusRolledBack, err, out)
	}
	if i.Ready != nil {
		if err := i.wait(ctx); err != nil {
			i.log().Error("new version did not answer; rolling back", "err", err)
			i.restore(ctx, backup)
			if rerr := i.restart(ctx, false); rerr != nil {
				i.log().Error("restart after rollback", "err", rerr)
			}
			return finish(StatusRolledBack, err, out)
		}
	}
	i.log().Info("panel updated", "from", i.From, "to", i.To)
	i.pruneBackups(backup)
	return finish(StatusDone, nil, out)
}

// install has the package manager install Package — again, when the package
// database holds its version already: an update that rolled back put the
// previous binary back, while the package database kept the version it
// rolled back from, its scripts having run, so that an install of the same
// file would change nothing ("already the newest version", "Nothing to do")
// and the retry would roll back once more. The output says so at its end,
// which the state keeps. What keeps that from being told — the file's query
// fails — leaves the install as it was.
func (i *Installer) install(ctx context.Context) (string, error) {
	if i.Packages == nil {
		return "", errors.New("no install command for this system")
	}
	argv, note := i.Packages.InstallArgv([]string{i.Package}), ""
	version, err := i.installedAlready(ctx)
	switch {
	case err != nil:
		i.log().Warn("cannot tell whether the package database holds this version already; installing as usual", "package", i.Package, "err", err)
	case version != "":
		if again := i.Packages.ReinstallArgv([]string{i.Package}); len(again) > 0 {
			argv = again
			note = "the package database held " + version + " already, so it was installed again"
		}
	}
	i.log().Info("installing panel package", "package", i.Package, "version", i.To, "reinstall", note != "")
	out, err := i.run(ctx, i.Timeout, argv...)
	out, err = i.retryMidSync(ctx, argv, out, err)
	if note != "" {
		out = strings.TrimSpace(out + "\n" + note)
	}
	return out, err
}

// retryMidSync installs the package again after a pause while the install
// failed only because a repository was caught in the middle of a sync of its
// mirror: dnf fetches what expired of the metadata before it installs a
// package file, and a mirror that serves a new repomd.xml and not yet the
// files it names (Remi's, EPEL's, nginx.org's) fails every fetch for a few
// minutes, which librepo's tries at once do not wait out. Such an install
// changed nothing: the panel runs on as it was. apt installs the file without
// fetching an index, and never matches. The end of ctx (the update's unit
// stopped) ends the pauses; the error of an install mid-sync at every try
// names the repositories and the tries, beside the package manager's words.
func (i *Installer) retryMidSync(ctx context.Context, argv []string, out string, err error) (string, error) {
	if err == nil {
		return out, nil
	}
	repos := i.Packages.IndexMidSync(out)
	if repos == nil {
		return out, err
	}
	start, tries := time.Now(), len(midSyncPauses)+1
	for n, pause := range midSyncPauses {
		i.log().Warn("an index file did not match its repository's Release file or repomd.xml, as on a mirror in the middle of a sync: the package is installed again after a pause",
			"repositories", repos, "try", n+2, "of", tries, "pause", pause)
		select {
		case <-ctx.Done():
			return out, fmt.Errorf("%w; %s: the update stopped before the next try", err, osprofile.MidSyncNote(repos, n+1, time.Since(start)))
		case <-time.After(pause):
		}
		out, err = i.run(ctx, i.Timeout, argv...)
		if err == nil {
			i.log().Info("the package went in at a later try: the repository's index files matched again", "try", n+2)
			return out, nil
		}
		next := i.Packages.IndexMidSync(out)
		if next == nil {
			return out, err
		}
		repos = next
	}
	return out, fmt.Errorf("%w; %s: try again later", err, osprofile.MidSyncNote(repos, tries, time.Since(start)))
}

// installedAlready is Package's version when the package database holds
// that very version of it, "" when it holds another one or none. A package
// not installed at all — a panel set up from the binary alone taking the
// package now — fails the query (dpkg-query, rpm -q), which says just that.
func (i *Installer) installedAlready(ctx context.Context) (string, error) {
	q := i.Packages.PackageFileArgv(i.Package)
	if len(q) == 0 {
		return "", nil
	}
	out, err := i.run(ctx, time.Minute, q...)
	if err != nil {
		return "", err
	}
	name, version, ok := nameVersion(out)
	if !ok {
		return "", fmt.Errorf("%s: no package name and version in %q", i.Package, tail(out, 200))
	}
	installed, _ := i.run(ctx, time.Minute, i.Packages.QueryInstalledArgv([]string{name})...)
	if v := i.Packages.ParseQuery(installed)[name]; v != version {
		return "", nil
	}
	return version, nil
}

// nameVersion reads the first "<name> <version>" line of a package file's
// query; a warning the tool prints on the way (rpm's about a signature key)
// is none.
func nameVersion(out string) (name, version string, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 2 && !strings.HasSuffix(f[0], ":") {
			return f[0], f[1], true
		}
	}
	return "", "", false
}

// backupBinary keeps the running executable so a bad release can be undone
// without network access.
func (i *Installer) backupBinary() (string, error) {
	if i.Binary == "" {
		return "", nil
	}
	src, err := os.ReadFile(i.Binary)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", i.Binary, err)
	}
	dir := i.backupDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := "monopanel-" + Version(i.From)
	if i.From == "" {
		name = "monopanel-previous"
	}
	dst := filepath.Join(dir, name)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, src, 0o700); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return "", err
	}
	return dst, nil
}

// pruneBackups keeps only the binary we can still roll back to; each one is
// tens of megabytes and older ones are of no use once an update succeeded.
func (i *Installer) pruneBackups(keep string) {
	dir := i.backupDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if e.IsDir() || path == keep || !strings.HasPrefix(e.Name(), "monopanel-") {
			continue
		}
		if err := os.Remove(path); err != nil {
			i.log().Warn("remove old backup", "path", path, "err", err)
		}
	}
}

func (i *Installer) restore(ctx context.Context, backup string) {
	if backup == "" || i.Binary == "" {
		return
	}
	b, err := os.ReadFile(backup)
	if err != nil {
		i.log().Error("rollback: backup unreadable", "path", backup, "err", err)
		return
	}
	// Write through a temporary file: the old binary may still be executing.
	tmp := i.Binary + ".rollback"
	if err := os.WriteFile(tmp, b, 0o755); err != nil {
		i.log().Error("rollback: write", "err", err)
		return
	}
	if err := os.Rename(tmp, i.Binary); err != nil {
		i.log().Error("rollback: rename", "err", err)
		return
	}
	i.log().Warn("rolled back to the previous binary", "version", i.From)
	_ = ctx
}

// unitManager is what the restart needs of systemd; tests stand in for it.
type unitManager interface {
	DaemonReload(ctx context.Context) error
	Restart(ctx context.Context, unit string) error
	Status(ctx context.Context, unit string) (systemd.Status, error)
	MainPID(ctx context.Context, unit string) (uint32, error)
	JobQueued(ctx context.Context, unit string) (bool, error)
	Close()
}

// connectUnits reaches systemd; tests replace it.
var connectUnits = func(ctx context.Context) (unitManager, error) { return systemd.Connect(ctx) }

// procRoot is where the restart looks at the units' processes; tests point
// it elsewhere. settlePoll and settleWait pace the wait for a unit that is
// still starting or stopping, execWait the wait for a process that has not
// executed its program yet; callWait bounds each question to systemd.
var (
	procRoot   = "/proc"
	settlePoll = 200 * time.Millisecond
	settleWait = 30 * time.Second
	execWait   = 2 * time.Second
	callWait   = 10 * time.Second
)

// restart restarts i.Units in their order, the API last. After the install
// (onlyStale) it restarts only a unit whose main process does not run the
// binary just installed: the package's own scripts restart the agent and the
// API as they install it (postinstall.sh), and a restart of them both once
// more cut the first start of the new version short — the API stopped a
// second after it began its one-time moves —, while the agent's restart
// alone restarts the API again (its unit Requires= the agent's). Each unit is
// looked at once the one before has settled: a restart it took from the
// unit before is not taken for one still due. A unit that is not running,
// whose process cannot be read or that runs another file restarts as always,
// and so do all of them after a rollback, which put the previous binary back
// under the processes of the new one.
func (i *Installer) restart(ctx context.Context, onlyStale bool) error {
	conn, err := connectUnits(ctx)
	if err != nil {
		return fmt.Errorf("systemd unreachable: %w", err)
	}
	defer conn.Close()
	if err := conn.DaemonReload(ctx); err != nil {
		return fmt.Errorf("daemon-reload: %w", err)
	}
	for _, unit := range i.Units {
		if onlyStale {
			pid, why := i.runsInstalled(ctx, conn, unit)
			if why == "" {
				i.log().Info("runs the version just installed already: the package restarted it", "unit", unit, "pid", pid)
				continue
			}
			i.log().Info("restarting: it does not run the version just installed", "unit", unit, "pid", pid, "why", why)
		}
		rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		err := conn.Restart(rctx, unit)
		cancel()
		if err != nil {
			return fmt.Errorf("restart %s: %w", unit, err)
		}
	}
	return nil
}

// runsInstalled tells, once unit has settled (no job of it is under way and
// it is neither starting, nor stopping, nor reloading), whether it is active
// and its main process runs the file now at Binary — the one the install put
// there, not the one it replaced, which the kernel keeps for the process as
// "<path> (deleted)". why is "" when it does, and says what was found when
// it does not.
func (i *Installer) runsInstalled(ctx context.Context, conn unitManager, unit string) (pid uint32, why string) {
	if st := settled(ctx, conn, unit); st != "active" {
		if st == "" {
			st = "still on its way, or systemd does not tell"
		}
		return 0, "the unit is " + st
	}
	installed, err := os.Stat(i.Binary)
	if err != nil {
		return 0, err.Error()
	}
	// A unit of Type=simple is active from the fork on, before its process
	// has executed the program: until then /proc shows systemd's executor
	// there, a moment that a restart of the agent, which restarts the API
	// with it, may well be looked at in.
	deadline := time.Now().Add(execWait)
	for {
		cctx, cancel := context.WithTimeout(ctx, callWait)
		pid, err = conn.MainPID(cctx, unit)
		cancel()
		if err != nil || pid == 0 {
			return 0, "no main process"
		}
		exe := filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10), "exe")
		running, err := os.Stat(exe)
		if err != nil {
			return pid, err.Error()
		}
		if os.SameFile(running, installed) {
			return pid, ""
		}
		target, _ := os.Readlink(exe)
		if target == i.Binary || target == i.Binary+" (deleted)" || time.Now().After(deadline) {
			return pid, "runs " + target
		}
		select {
		case <-ctx.Done():
			return pid, ctx.Err().Error()
		case <-time.After(settlePoll):
		}
	}
}

// settled is unit's active state once it is no longer on its way (a job of
// it waits or runs, or it is starting, stopping or reloading), "" when
// systemd cannot tell or it is still on its way after settleWait.
func settled(ctx context.Context, conn unitManager, unit string) string {
	deadline := time.Now().Add(settleWait)
	for {
		cctx, cancel := context.WithTimeout(ctx, callWait)
		st, err := conn.Status(cctx, unit)
		var queued bool
		if err == nil {
			queued, err = conn.JobQueued(cctx, unit)
		}
		cancel()
		if err != nil {
			return ""
		}
		switch st.ActiveState {
		case "activating", "deactivating", "reloading", "refreshing":
		default:
			if !queued {
				return st.ActiveState
			}
		}
		if time.Now().After(deadline) {
			return ""
		}
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(settlePoll):
		}
	}
}

// wait polls the panel until it answers with the version just installed.
func (i *Installer) wait(ctx context.Context) error {
	deadline := time.Now().Add(i.Settle)
	var last error
	for time.Now().Before(deadline) {
		v, err := i.Ready(ctx)
		switch {
		case err != nil:
			last = err
		case Version(v) == Version(i.To):
			return nil
		default:
			last = fmt.Errorf("panel answers %s, expected %s", v, i.To)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return fmt.Errorf("panel did not come up after the update: %w", last)
}

func (i *Installer) run(ctx context.Context, timeout time.Duration, argv ...string) (string, error) {
	if len(argv) == 0 {
		return "", errors.New("no install command for this system")
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(rctx, argv[0], argv[1:]...)
	env := defaultEnv
	if i.Packages != nil && len(i.Packages.Env()) > 0 {
		env = i.Packages.Env()
	}
	cmd.Env = append(os.Environ(), env...)
	b, err := cmd.CombinedOutput()
	out := strings.TrimSpace(string(b))
	if err != nil {
		if out != "" {
			return out, fmt.Errorf("%s: %s", err, tail(out, 400))
		}
		return out, err
	}
	return out, nil
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}
