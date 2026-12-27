package jobs

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"monopanel/internal/store"
)

// lockedDB is a store whose file another connection can hold, as another
// process would: the store's own writes fail at once meanwhile.
func lockedDB(t *testing.T) (db *store.DB, hold func() (release func())) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "p.db")
	db, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	other, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	db.SQL().SetMaxOpenConns(1)
	if _, err := db.SQL().Exec(`PRAGMA busy_timeout=1`); err != nil {
		t.Fatal(err)
	}
	return db, func() func() {
		conn, err := other.SQL().Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.ExecContext(context.Background(), `BEGIN IMMEDIATE`); err != nil {
			t.Fatal(err)
		}
		return func() {
			if _, err := conn.ExecContext(context.Background(), `ROLLBACK`); err != nil {
				t.Error(err)
			}
			conn.Close()
		}
	}
}

// The end of a job that cannot be saved is saved once the database can be
// written again: the job does not stay running, does not hold its lock key,
// and the next start does not run it once more.
func TestTheEndOfAJobIsSavedInTheEnd(t *testing.T) {
	for _, tc := range []struct {
		status string
		result error
	}{{store.JobDone, nil}, {store.JobFailed, errors.New("nginx -t failed")}} {
		t.Run(tc.status, func(t *testing.T) {
			db, hold := lockedDB(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var runs atomic.Int32
			release := make(chan func(), 1)
			r := NewRunner(db, 1, nil)
			r.savePause = 5 * time.Millisecond
			r.Register("work", func(context.Context, *Context) error {
				if runs.Add(1) == 1 {
					release <- hold()
				}
				return tc.result
			})
			all, stop := r.Broker().Subscribe(0, 256)
			defer stop()
			j, err := r.Enqueue(ctx, "work", nil, WithLockKey("site:a.example.com"))
			if err != nil {
				t.Fatal(err)
			}
			r.Start(ctx)
			free := <-release
			quiet := time.After(200 * time.Millisecond)
			for waiting := true; waiting; {
				select {
				case e := <-all:
					if e.Type == "done" || e.Type == "failed" {
						t.Fatalf("%s was told before it was saved", e.Type)
					}
				case <-quiet:
					waiting = false
				}
			}
			free()
			waitFor(t, all, tc.status)
			got, err := db.GetJob(ctx, j.ID)
			if err != nil || got.Status != tc.status {
				t.Fatalf("saved: %+v %v", got, err)
			}
			if next, _ := r.Enqueue(ctx, "work", nil, WithLockKey("site:a.example.com")); next.ID == j.ID {
				t.Fatal("the next job of the lock key is the one that is over")
			}
			waitFor(t, all, tc.status)
			cancel()
			r.Wait()
			if n, _ := db.RequeueStaleJobs(context.Background()); n != 0 {
				t.Fatalf("%d jobs that are over would run again", n)
			}
			if n := runs.Load(); n != 2 {
				t.Fatalf("%d runs of two jobs", n)
			}
		})
	}
}

// A panel that stops while the end of a job is not saved yet goes on trying
// for a while.
func TestAStopWaitsForTheEndToBeSaved(t *testing.T) {
	db, hold := lockedDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan func(), 1)
	r := NewRunner(db, 1, nil)
	r.savePause = 5 * time.Millisecond
	r.Register("work", func(context.Context, *Context) error {
		release <- hold()
		return nil
	})
	j, err := r.Enqueue(ctx, "work", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Start(ctx)
	free := <-release
	cancel()
	time.AfterFunc(100*time.Millisecond, free)
	r.Wait()
	if got, _ := db.GetJob(context.Background(), j.ID); got.Status != store.JobDone {
		t.Fatalf("after the stop: %s", got.Status)
	}
}

func TestCancelledJobsAreToldAndNeverRun(t *testing.T) {
	db, _ := lockedDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := NewRunner(db, 1, nil)
	ran := make(chan int64, 8)
	r.Register("work", func(_ context.Context, jc *Context) error { ran <- jc.ID; return nil })
	first, err := r.Enqueue(ctx, "work", nil)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := r.Enqueue(ctx, "work", nil)
	_, events, stop, err := r.Follow(ctx, first.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if j, err := r.Cancel(ctx, first.ID, "cancelled by alex"); err != nil || j.Status != store.JobCancelled {
		t.Fatalf("%+v %v", j, err)
	}
	if e := waitFor(t, events, "cancelled"); e.Error != "cancelled by alex" {
		t.Fatalf("%+v", e)
	}
	r.Start(ctx)
	if id := <-ran; id != second.ID {
		t.Fatalf("ran #%d, want #%d", id, second.ID)
	}
	cancel()
	r.Wait()
	if len(ran) != 0 {
		t.Fatal("the cancelled job ran")
	}
	if _, err := r.Cancel(context.Background(), second.ID, "x"); !errors.Is(err, store.ErrJobNotQueued) {
		t.Fatalf("a finished job: %v", err)
	}
}

// Jobs of one requester that hold every worker do not keep another's from
// running.
func TestOneRequesterDoesNotHoldEveryWorker(t *testing.T) {
	db, _ := lockedDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := NewRunner(db, 2, nil)
	r.SetLimit("backup.run", 12*time.Hour)
	block, ran := make(chan struct{}), make(chan string, 8)
	r.Register("site.fix", func(ctx context.Context, jc *Context) error {
		if jc.RequestedBy == "alex" {
			select {
			case <-block:
			case <-ctx.Done():
			}
		}
		ran <- jc.RequestedBy
		return nil
	})
	for _, site := range []string{"a", "b", "c", "d"} {
		if _, err := r.Enqueue(ctx, "site.fix", nil, WithLockKey("site:"+site), WithRequestedBy("alex")); err != nil {
			t.Fatal(err)
		}
	}
	r.Start(ctx)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if n, _ := db.CountJobs(ctx); n[store.JobRunning] == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("alex's jobs do not hold both workers")
		}
	}
	if _, err := r.Enqueue(ctx, "site.fix", nil, WithLockKey("site:k"), WithRequestedBy("kate")); err != nil {
		t.Fatal(err)
	}
	select {
	case who := <-ran:
		if who != "kate" {
			t.Fatalf("%s's job ended first", who)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("kate's job waits for alex's")
	}
	close(block)
	cancel()
	r.Wait()
}
