package jobs

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"monopanel/internal/store"
)

func waitFor(t *testing.T, ch <-chan Event, typ string) Event {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case e := <-ch:
			if e.Type == typ {
				return e
			}
		case <-deadline:
			t.Fatalf("timeout waiting for %s", typ)
		}
	}
}

// A job cut off by a shutdown is not a failure: it stays running and the
// next start of the panel queues it again.
func TestShutdownRequeuesRunningJob(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	started := make(chan struct{})
	r := NewRunner(db, 1, nil)
	r.Register("slow", func(ctx context.Context, jc *Context) error {
		close(started)
		<-ctx.Done()
		return errors.New("agent unreachable: " + ctx.Err().Error())
	})
	r.Start(ctx)
	j, err := r.Enqueue(ctx, "slow", nil)
	if err != nil {
		t.Fatal(err)
	}
	<-started
	cancel()
	r.Wait()
	got, _ := db.GetJob(context.Background(), j.ID)
	if got.Status != store.JobRunning || !strings.Contains(got.Log, "interrupted by shutdown") {
		t.Fatalf("после остановки: %s %q", got.Status, got.Error)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	r2 := NewRunner(db, 1, nil)
	r2.Register("slow", func(context.Context, *Context) error { return nil })
	all, stop := r2.Broker().Subscribe(0, 16)
	defer stop()
	r2.Start(ctx2)
	waitFor(t, all, "done")
	if got, _ := db.GetJob(ctx2, j.ID); got.Status != store.JobDone {
		t.Fatalf("после перезапуска: %s", got.Status)
	}
	cancel2()
	r2.Wait()
}

func TestRunnerLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r := NewRunner(db, 2, nil)
	r.Register("ok", func(ctx context.Context, jc *Context) error {
		var p struct{ Name string }
		jc.Unmarshal(&p)
		jc.Progress(50, "half")
		jc.Logf("hello %s", p.Name)
		return nil
	})
	r.Register("boom", func(ctx context.Context, jc *Context) error { return errors.New("kaboom") })
	r.Register("panic", func(ctx context.Context, jc *Context) error { panic("oops") })
	r.Start(ctx)

	all, stop := r.Broker().Subscribe(0, 64)
	defer stop()
	j, err := r.Enqueue(ctx, "ok", map[string]string{"Name": "world"}, WithRequestedBy("alex"))
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, all, "done")
	got, _ := db.GetJob(ctx, j.ID)
	if got.Status != store.JobDone || !strings.Contains(got.Log, "hello world") || got.Message != "half" {
		t.Fatalf("job %+v", got)
	}

	jb, _ := r.Enqueue(ctx, "boom", nil)
	e := waitFor(t, all, "failed")
	if e.JobID != jb.ID || e.Error != "kaboom" {
		t.Fatalf("failed event %+v", e)
	}
	jp, _ := r.Enqueue(ctx, "panic", nil)
	waitFor(t, all, "failed")
	got, _ = db.GetJob(ctx, jp.ID)
	if !strings.Contains(got.Error, "panic: oops") {
		t.Fatalf("panic not captured: %+v", got)
	}
	if _, err := r.Enqueue(ctx, "unknown", nil); err == nil {
		t.Fatal("unknown type must be rejected")
	}
	cancel()
	r.Wait()
}

// Those who open a job while it runs read its log as the job wrote it: what
// was there when they came, then every line that followed, each once.
func TestFollowTellsEveryLineOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const lines, readers = 400, 40
	r := NewRunner(db, 1, nil)
	written := make(chan int, lines)
	r.Register("talk", func(_ context.Context, jc *Context) error {
		for i := range lines {
			jc.Logf("line %d", i)
			written <- i
		}
		return nil
	})
	j, err := r.Enqueue(ctx, "talk", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Start(ctx)
	type read struct {
		came int // how much of the log was there
		log  string
		err  error
	}
	got := make(chan read, readers)
	for range readers {
		// One comes every few lines, while the job goes on writing.
		for range lines / readers / 2 {
			<-written
		}
		go func() {
			now, ch, stop, err := r.Follow(ctx, j.ID, lines+16)
			if err != nil {
				got <- read{err: err}
				return
			}
			defer stop()
			out := read{came: len(now.Log), log: now.Log}
			for now.Status != store.JobDone {
				select {
				case e := <-ch:
					if e.Type == "log" {
						out.log += e.Line + "\n"
					}
					if e.Type == "done" {
						now.Status = store.JobDone
					}
				case <-time.After(20 * time.Second):
					out.err = errors.New("the end of the job did not come")
					now.Status = store.JobDone
				}
			}
			got <- out
		}()
	}
	var want strings.Builder
	for i := range lines {
		fmt.Fprintf(&want, "line %d\n", i)
	}
	midway := 0
	for range readers {
		out := <-got
		if out.err != nil {
			t.Fatal(out.err)
		}
		if out.log != want.String() {
			t.Errorf("came at %d bytes of %d, read %d", out.came, want.Len(), len(out.log))
		}
		if out.came > 0 && out.came < want.Len() {
			midway++
		}
	}
	if midway == 0 {
		t.Error("nobody came while the job was writing")
	}
	if _, _, _, err := r.Follow(ctx, j.ID+1, 1); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a job that is not there: %v", err)
	}
	cancel()
	r.Wait()
}

// The daily upgrade and the panel's update never run together, in either
// order, though free workers wait and their lock keys differ: the one that
// comes second stays queued until the first is over and then runs — it does
// not fail. A job of another type runs beside either.
func TestExclusiveJobsWaitForEachOther(t *testing.T) {
	for _, order := range [][2]string{{"stack.upgrade", "panel.update"}, {"panel.update", "stack.upgrade"}} {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel) // a failure ends the handlers it holds
		db, err := store.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
		if err != nil {
			t.Fatal(err)
		}
		r := NewRunner(db, 3, nil)
		release := map[string]chan struct{}{}
		started := make(chan string, 8)
		for _, typ := range []string{"stack.upgrade", "panel.update", "site.apply"} {
			release[typ] = make(chan struct{})
			r.Register(typ, func(ctx context.Context, jc *Context) error {
				started <- jc.Type
				select {
				case <-release[jc.Type]:
				case <-ctx.Done():
				}
				return nil
			})
		}
		next := func() string {
			select {
			case typ := <-started:
				return typ
			case <-time.After(5 * time.Second):
				return "nothing"
			}
		}
		r.Exclusive("stack.upgrade", "panel.update")
		all, stop := r.Broker().Subscribe(0, 64)
		r.Start(ctx)
		keys := map[string]string{"stack.upgrade": "stack", "panel.update": "panel:update"}
		first, err := r.Enqueue(ctx, order[0], nil, WithLockKey(keys[order[0]]))
		if err != nil {
			t.Fatal(err)
		}
		if got := next(); got != order[0] {
			t.Fatalf("%v: started %s", order, got)
		}
		second, _ := r.Enqueue(ctx, order[1], nil, WithLockKey(keys[order[1]]))
		r.Enqueue(ctx, "site.apply", nil, WithLockKey("site:1")) //nolint:errcheck // registered above
		if got := next(); got != "site.apply" {
			t.Fatalf("%v: started %s beside %s", order, got, order[0])
		}
		time.Sleep(1500 * time.Millisecond) // the workers' ticks claim what they may
		if got, _ := db.GetJob(ctx, second.ID); got.Status != store.JobQueued {
			t.Fatalf("%v: %s %s while %s runs", order, order[1], got.Status, order[0])
		}
		close(release[order[0]])
		if got := next(); got != order[1] {
			t.Fatalf("%v: started %s", order, got)
		}
		close(release[order[1]])
		close(release["site.apply"])
		for done := 0; done < 3; done++ {
			waitFor(t, all, "done")
		}
		a, _ := db.GetJob(ctx, first.ID)
		b, _ := db.GetJob(ctx, second.ID)
		if a.Status != store.JobDone || b.Status != store.JobDone || b.StartedAt.Before(*a.FinishedAt) {
			t.Fatalf("%v: %s %s→%v, %s %s from %v", order, a.Type, a.Status, a.FinishedAt, b.Type, b.Status, b.StartedAt)
		}
		stop()
		cancel()
		r.Wait()
		db.Close()
	}
}

// Held workers claim nothing until the hold is over — a job queued before
// the API's agent listens is not claimed only to fail on "agent unreachable"
// — and then run what waits; a runner stopped while held simply ends.
func TestHeldWorkersClaimNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	release := make(chan struct{})
	r := NewRunner(db, 2, nil)
	r.Register("ok", func(context.Context, *Context) error { return nil })
	r.Hold(func(ctx context.Context) {
		select {
		case <-release:
		case <-ctx.Done():
		}
	})
	all, stop := r.Broker().Subscribe(0, 16)
	defer stop()
	r.Start(ctx)
	j, err := r.Enqueue(ctx, "ok", nil)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if got, _ := db.GetJob(ctx, j.ID); got.Status != store.JobQueued {
		t.Fatalf("claimed while held: %s", got.Status)
	}
	close(release)
	waitFor(t, all, "done")
	if got, _ := db.GetJob(ctx, j.ID); got.Status != store.JobDone {
		t.Fatalf("after the hold: %s", got.Status)
	}
	cancel()
	r.Wait()

	ctx2, cancel2 := context.WithCancel(context.Background())
	r2 := NewRunner(db, 1, nil)
	r2.Hold(func(ctx context.Context) { <-ctx.Done() })
	r2.Start(ctx2)
	cancel2()
	done := make(chan struct{})
	go func() { r2.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a held runner does not stop")
	}
}

// A job type with a limit of its own runs past the default limit — a
// backup's restic gets hours —, while a job of another type is still cut at
// the default, and one with a shorter limit of its own at that. A limit that
// is not positive leaves the default. The default hour is shortened here.
func TestTypeLimitOutlastsTheDefault(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	r := NewRunner(db, 3, nil)
	if r.Limit("backup.run") != DefaultLimit || DefaultLimit != time.Hour {
		t.Fatalf("the default: %s, %s", r.Limit("backup.run"), DefaultLimit)
	}
	r.timeout = 300 * time.Millisecond
	release := make(chan struct{})
	wait := func(ctx context.Context, _ *Context) error {
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	for _, typ := range []string{"backup.run", "backup.restore", "site.apply"} {
		r.Register(typ, wait)
	}
	r.SetLimit("backup.run", time.Minute)
	r.SetLimit("backup.restore", 600*time.Millisecond)
	r.SetLimit("site.apply", time.Minute)
	r.SetLimit("site.apply", 0)
	if got := r.Limit("site.apply"); got != 300*time.Millisecond {
		t.Fatalf("site.apply after a limit of 0: %s", got)
	}
	r.SetLimit("site.apply", time.Minute)
	r.SetLimit("site.apply", -time.Minute)
	if got := r.Limit("site.apply"); got != 300*time.Millisecond {
		t.Fatalf("site.apply after a negative limit: %s", got)
	}
	all, stop := r.Broker().Subscribe(0, 64)
	defer stop()
	r.Start(ctx)
	backup, err := r.Enqueue(ctx, "backup.run", nil)
	if err != nil {
		t.Fatal(err)
	}
	restore, _ := r.Enqueue(ctx, "backup.restore", nil)
	apply, _ := r.Enqueue(ctx, "site.apply", nil)
	cut := map[int64]time.Duration{}
	for range 2 {
		e := waitFor(t, all, "failed")
		got, _ := db.GetJob(ctx, e.JobID)
		if got.Error != context.DeadlineExceeded.Error() || got.StartedAt == nil || got.FinishedAt == nil {
			t.Fatalf("job %d %s: %s %q", got.ID, got.Type, got.Status, got.Error)
		}
		cut[got.ID] = got.FinishedAt.Sub(*got.StartedAt)
	}
	if d, ok := cut[apply.ID]; !ok || d < 300*time.Millisecond {
		t.Errorf("site.apply cut after %s (%v)", d, ok)
	}
	if d, ok := cut[restore.ID]; !ok || d < 600*time.Millisecond {
		t.Errorf("backup.restore cut after %s (%v)", d, ok)
	}
	if got, _ := db.GetJob(ctx, backup.ID); got.Status != store.JobRunning {
		t.Fatalf("backup.run past the default limit: %s %q", got.Status, got.Error)
	}
	close(release)
	e := waitFor(t, all, "done")
	if got, _ := db.GetJob(ctx, backup.ID); e.JobID != backup.ID || got.Status != store.JobDone {
		t.Fatalf("backup.run: %s %q", got.Status, got.Error)
	}
	cancel()
	r.Wait()
}

// A step of a job — the site's apply inside a CMS install — reports its
// progress from 0 to 100 as on its own, and the job shows it in the share
// it gave the step: never 100 % in the middle of the job, never back.
func TestStepProgressStaysInItsShare(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r := NewRunner(db, 1, nil)
	r.Register("outer", func(ctx context.Context, jc *Context) error {
		jc.Progress(2, "step")
		step := jc.Step(2, 10)
		if !step.Nested() || jc.Nested() {
			t.Error("Nested: the step is one, the job is not")
		}
		step.Progress(10, "inner")
		step.Progress(55, "inner")
		// A step of the step: the second half of the first one's share.
		inner := step.Step(50, 100)
		inner.Progress(0, "deeper")
		inner.Progress(100, "deeper")
		step.Progress(100, "inner")
		jc.Progress(10, "next")
		return nil
	})
	r.Start(ctx)
	all, stop := r.Broker().Subscribe(0, 64)
	defer stop()
	if _, err := r.Enqueue(ctx, "outer", nil); err != nil {
		t.Fatal(err)
	}
	var got []int
	for e := waitFor(t, all, "progress"); ; e = waitFor(t, all, "progress") {
		got = append(got, e.Progress)
		if e.Message == "next" {
			break
		}
	}
	want := []int{2, 2, 6, 6, 10, 10, 10}
	if len(got) != len(want) {
		t.Fatalf("progress %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("progress %v, want %v", got, want)
		}
	}
	cancel()
	r.Wait()
}
