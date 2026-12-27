package auth

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

// ErrBusy means every slot of a Checker stayed taken for as long as a caller
// may wait.
var ErrBusy = errors.New("too many passwords are being checked at once")

// Checker runs argon2 in a few slots at a time. One run takes 19 MiB and a
// core for some tens of milliseconds, and the sign-in form is open to
// everybody: with a run per request a few hundred requests at once would
// take the server's memory.
type Checker struct {
	open    chan struct{} // for anybody
	kept    chan struct{} // for callers known already, whatever the others do
	wait    time.Duration
	waiting atomic.Int32
	crowd   int32 // no more than this many wait: the rest is told so at once
}

// NewChecker returns a Checker of that many slots and one more for known
// callers. A caller waits for a slot for wait at most.
func NewChecker(slots, crowd int, wait time.Duration) *Checker {
	return &Checker{open: make(chan struct{}, slots), kept: make(chan struct{}, 1), wait: wait, crowd: int32(crowd)}
}

// slot takes a slot and returns what gives it back.
func (c *Checker) slot(ctx context.Context, known bool) (func(), error) {
	free := func(ch chan struct{}) func() { return func() { <-ch } }
	var kept chan struct{} // nil: a send to it never goes through
	if known {
		kept = c.kept
	}
	select {
	case c.open <- struct{}{}:
		return free(c.open), nil
	case kept <- struct{}{}:
		return free(kept), nil
	default:
	}
	if n := c.waiting.Add(1); n > c.crowd && !known {
		c.waiting.Add(-1)
		return nil, ErrBusy
	}
	defer c.waiting.Add(-1)
	t := time.NewTimer(c.wait)
	defer t.Stop()
	select {
	case c.open <- struct{}{}:
		return free(c.open), nil
	case kept <- struct{}{}:
		return free(kept), nil
	case <-t.C:
		return nil, ErrBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Verify is VerifyPassword in a slot; known is a caller the panel knows
// already: signed in, or at a sign-in form in a place the account signed in
// from before.
func (c *Checker) Verify(ctx context.Context, known bool, password, encoded string) (bool, error) {
	done, err := c.slot(ctx, known)
	if err != nil {
		return false, err
	}
	defer done()
	return VerifyPassword(password, encoded)
}

// Hash is HashPassword in a slot: only a caller that is signed in sets
// passwords.
func (c *Checker) Hash(ctx context.Context, password string) (string, error) {
	done, err := c.slot(ctx, true)
	if err != nil {
		return "", err
	}
	defer done()
	return HashPassword(password)
}
