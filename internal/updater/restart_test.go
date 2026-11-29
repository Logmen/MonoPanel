package updater

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"monopanel/internal/systemd"
)

// fakeUnits is systemd as the restart sees it: each unit's state, its job
// and its main process, a /proc whose <pid>/exe links to the file that
// process runs, and the restarts asked for. A restart of the agent restarts
// the API too, as its unit's Requires= makes systemd do, the API passing
// through "activating" for a few looks first.
type fakeUnits struct {
	t          *testing.T
	dir, proc  string
	installed  string // the binary the install put in place
	state      map[string]string
	pid        map[string]uint32
	runs       map[uint32]string // pid → the file it runs
	activate   map[string]int    // looks a unit stays "activating" for
	queued     map[string]int    // looks a job of a unit stays queued for
	exec       map[string]int    // looks of the main process before it has executed the program
	restarts   []string
	nextPID    uint32
	requiredBy map[string][]string
}

func newFakeUnits(t *testing.T) *fakeUnits {
	dir := t.TempDir()
	f := &fakeUnits{t: t, dir: dir, proc: filepath.Join(dir, "proc"), installed: filepath.Join(dir, "monopanel"),
		state: map[string]string{}, pid: map[string]uint32{}, runs: map[uint32]string{}, activate: map[string]int{},
		queued: map[string]int{}, exec: map[string]int{},
		nextPID: 100, requiredBy: map[string][]string{"monopanel-agent.service": {"monopanel-api.service"}}}
	f.file(f.installed)
	return f
}

func (f *fakeUnits) file(p string) string {
	if err := os.WriteFile(p, []byte(filepath.Base(p)), 0o755); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// run starts unit's main process on file (the installed binary, or another).
func (f *fakeUnits) run(unit, file string) {
	f.nextPID++
	pid := f.nextPID
	f.state[unit], f.pid[unit] = "active", pid
	if err := os.MkdirAll(filepath.Join(f.proc, strconv.FormatUint(uint64(pid), 10)), 0o755); err != nil {
		f.t.Fatal(err)
	}
	f.point(pid, file)
}

// point makes pid run file.
func (f *fakeUnits) point(pid uint32, file string) {
	exe := filepath.Join(f.proc, strconv.FormatUint(uint64(pid), 10), "exe")
	_ = os.Remove(exe)
	if err := os.Symlink(file, exe); err != nil {
		f.t.Fatal(err)
	}
	f.runs[pid] = file
}

// old is the replaced binary as /proc shows it to the processes that still
// run it: "<path> (deleted)".
func (f *fakeUnits) old() string { return f.file(f.installed + " (deleted)") }

// executor is what /proc shows of a process systemd forked that has not
// executed the unit's program yet.
func (f *fakeUnits) executor() string { return f.file(filepath.Join(f.dir, "systemd-executor")) }

func (f *fakeUnits) DaemonReload(context.Context) error { return nil }
func (f *fakeUnits) Close()                             {}

func (f *fakeUnits) Restart(_ context.Context, unit string) error {
	f.restarts = append(f.restarts, unit)
	f.run(unit, f.installed)
	for _, dep := range f.requiredBy[unit] {
		if f.state[dep] == "active" {
			f.run(dep, f.installed)
			f.state[dep], f.activate[dep] = "activating", 3
		}
	}
	return nil
}

func (f *fakeUnits) Status(_ context.Context, unit string) (systemd.Status, error) {
	if f.activate[unit] > 0 {
		f.activate[unit]--
		if f.activate[unit] == 0 {
			f.state[unit] = "active"
		}
		return systemd.Status{Unit: unit, ActiveState: "activating"}, nil
	}
	st := f.state[unit]
	if st == "" {
		st = "inactive"
	}
	return systemd.Status{Unit: unit, ActiveState: st}, nil
}

func (f *fakeUnits) JobQueued(_ context.Context, unit string) (bool, error) {
	if f.queued[unit] > 0 {
		f.queued[unit]--
		if f.queued[unit] == 0 && f.state[unit] != "active" {
			f.run(unit, f.installed) // the start job ran
		}
		return true, nil
	}
	return false, nil
}

func (f *fakeUnits) MainPID(_ context.Context, unit string) (uint32, error) {
	if f.state[unit] != "active" && f.state[unit] != "activating" {
		return 0, nil
	}
	pid := f.pid[unit]
	if f.exec[unit] > 0 {
		f.exec[unit]--
		if f.exec[unit] == 0 {
			f.point(pid, f.installed) // the execve
		}
	}
	return pid, nil
}

// After the install the panel restarts only what does not run the binary
// just installed yet: the package's scripts restart the agent and the API
// (postinstall.sh), and update-run's restart of them both once more stopped
// the new API a second after its start, in the middle of its one-time moves
// (seen on every mp update apply up to 0.9.14). What still runs the replaced
// file, what does not run, and what /proc does not show restarts, the API
// after the agent; a restart of the agent restarts the API with it (its
// Requires=), and the API is looked at only once it has settled — its job
// done, its process past the execve of the program — so that it is not
// restarted a second time. After a rollback every unit restarts.
func TestRestartLeavesWhatRunsTheNewBinary(t *testing.T) {
	const agentU, apiU = "monopanel-agent.service", "monopanel-api.service"
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	prevConnect, prevProc, prevPoll, prevExec := connectUnits, procRoot, settlePoll, execWait
	t.Cleanup(func() { connectUnits, procRoot, settlePoll, execWait = prevConnect, prevProc, prevPoll, prevExec })
	settlePoll, execWait = time.Millisecond, time.Second
	for _, c := range []struct {
		what      string
		set       func(f *fakeUnits)
		onlyStale bool
		want      []string
	}{
		{"the package restarted both", func(f *fakeUnits) { f.run(agentU, f.installed); f.run(apiU, f.installed) }, true, nil},
		{"the API runs the replaced binary", func(f *fakeUnits) { f.run(agentU, f.installed); f.run(apiU, f.old()) }, true, []string{apiU}},
		{"both run the replaced binary", func(f *fakeUnits) { old := f.old(); f.run(agentU, old); f.run(apiU, old) }, true, []string{agentU}},
		{"the API has not executed the program yet", func(f *fakeUnits) {
			f.run(agentU, f.installed)
			f.run(apiU, f.executor())
			f.exec[apiU] = 3
		}, true, nil},
		{"a start job of the API is queued", func(f *fakeUnits) { f.run(agentU, f.installed); f.state[apiU], f.queued[apiU] = "inactive", 3 }, true, nil},
		{"the API does not run", func(f *fakeUnits) { f.run(agentU, f.installed) }, true, []string{apiU}},
		{"the API is failed", func(f *fakeUnits) { f.run(agentU, f.installed); f.state[apiU] = "failed" }, true, []string{apiU}},
		{"/proc does not show the API", func(f *fakeUnits) {
			f.run(agentU, f.installed)
			f.run(apiU, f.installed)
			if err := os.RemoveAll(filepath.Join(f.proc, strconv.FormatUint(uint64(f.pid[apiU]), 10))); err != nil {
				t.Fatal(err)
			}
		}, true, []string{apiU}},
		{"after a rollback", func(f *fakeUnits) { f.run(agentU, f.installed); f.run(apiU, f.installed) }, false, []string{agentU, apiU}},
	} {
		t.Run(c.what, func(t *testing.T) {
			f := newFakeUnits(t)
			c.set(f)
			connectUnits = func(context.Context) (unitManager, error) { return f, nil }
			procRoot = f.proc
			i := &Installer{Binary: f.installed, Units: []string{agentU, apiU}, Log: quiet}
			start := time.Now()
			if err := i.restart(context.Background(), c.onlyStale); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(f.restarts, c.want) {
				t.Fatalf("restarted %v, want %v", f.restarts, c.want)
			}
			// a replaced binary is told at once, not after the wait for an execve
			if took := time.Since(start); took > execWait/2 {
				t.Fatalf("the restart took %s", took)
			}
			// whatever it restarted, both run the installed binary now
			if c.onlyStale {
				for _, u := range []string{agentU, apiU} {
					if f.state[u] != "active" || f.runs[f.pid[u]] != f.installed {
						t.Fatalf("%s: %s, runs %s", u, f.state[u], f.runs[f.pid[u]])
					}
				}
			}
		})
	}
}

// A unit that stays on its way (starting, stopping) past the wait, and one
// whose process shows no program of the panel past the wait for its execve,
// are restarted, as before: nothing tells that they will come up on the new
// file.
func TestRestartOfAUnitThatDoesNotSettle(t *testing.T) {
	const apiU = "monopanel-api.service"
	prevConnect, prevProc, prevPoll, prevWait, prevExec := connectUnits, procRoot, settlePoll, settleWait, execWait
	t.Cleanup(func() {
		connectUnits, procRoot, settlePoll, settleWait, execWait = prevConnect, prevProc, prevPoll, prevWait, prevExec
	})
	settlePoll, settleWait, execWait = time.Millisecond, 20*time.Millisecond, 20*time.Millisecond
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, c := range []struct {
		what string
		set  func(f *fakeUnits)
	}{
		{"still activating", func(f *fakeUnits) { f.run(apiU, f.installed); f.state[apiU], f.activate[apiU] = "activating", 1<<30 }},
		{"a job that stays queued", func(f *fakeUnits) { f.run(apiU, f.installed); f.queued[apiU] = 1 << 30 }},
		{"no execve", func(f *fakeUnits) { f.run(apiU, f.executor()) }},
	} {
		t.Run(c.what, func(t *testing.T) {
			f := newFakeUnits(t)
			c.set(f)
			connectUnits = func(context.Context) (unitManager, error) { return f, nil }
			procRoot = f.proc
			i := &Installer{Binary: f.installed, Units: []string{apiU}, Log: quiet}
			start := time.Now()
			if err := i.restart(context.Background(), true); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(f.restarts, []string{apiU}) {
				t.Fatalf("restarted %v", f.restarts)
			}
			if time.Since(start) > 5*time.Second {
				t.Fatalf("the wait took %s", time.Since(start))
			}
		})
	}
}
