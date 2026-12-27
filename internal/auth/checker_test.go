package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// Only so many checks run at once; a caller waits its turn, but not for ever,
// and a crowd is turned away at once. A known caller has a slot of its own.
func TestCheckerSlots(t *testing.T) {
	ctx := context.Background()
	c := NewChecker(2, 1, 50*time.Millisecond)
	var held []func()
	for range 2 {
		done, err := c.slot(ctx, false)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, done)
	}
	started := time.Now()
	if _, err := c.slot(ctx, false); !errors.Is(err, ErrBusy) || time.Since(started) < 50*time.Millisecond {
		t.Fatalf("a third check ran after %v: %v", time.Since(started), err)
	}
	known, err := c.slot(ctx, true)
	if err != nil {
		t.Fatalf("a known caller waits behind strangers: %v", err)
	}
	if _, err := c.slot(ctx, true); !errors.Is(err, ErrBusy) {
		t.Fatalf("known callers have more than one slot of their own: %v", err)
	}
	known()

	// One waits, the next is one too many.
	c.wait = time.Minute
	got := make(chan error, 1)
	go func() {
		done, err := c.slot(ctx, false)
		if err == nil {
			done()
		}
		got <- err
	}()
	for c.waiting.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	started = time.Now()
	if _, err := c.slot(ctx, false); !errors.Is(err, ErrBusy) || time.Since(started) > 10*time.Second {
		t.Fatalf("one more than may wait: %v after %v", err, time.Since(started))
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.slot(gone, true); err != nil {
		t.Fatalf("a free slot of its own: %v", err)
	} else if _, err := c.slot(gone, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("a caller that has gone away: %v", err)
	}
	held[0]()
	if err := <-got; err != nil {
		t.Fatalf("the one that waited: %v", err)
	}
	held[1]()
}

func TestCheckerVerifiesAndHashes(t *testing.T) {
	ctx := context.Background()
	c := NewChecker(2, 100, time.Minute)
	h, err := c.Hash(ctx, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			password, want := "correct horse", true
			if i%2 == 1 {
				password, want = "wrong horse", false
			}
			if ok, err := c.Verify(ctx, i%3 == 0, password, h); err != nil || ok != want {
				t.Errorf("%q: %v %v", password, ok, err)
			}
		})
	}
	wg.Wait()
	if len(c.open) != 0 || len(c.kept) != 0 || c.waiting.Load() != 0 {
		t.Fatalf("slots left taken: %d %d, %d waiting", len(c.open), len(c.kept), c.waiting.Load())
	}
	if _, err := c.Hash(ctx, ""); err == nil {
		t.Fatal("an empty password hashed")
	}
}
