package systemd

import (
	"context"
	"fmt"
)

// MainPID is the main process of a service unit, 0 when it has none.
func (c *Conn) MainPID(ctx context.Context, unit string) (uint32, error) {
	p, err := c.c.GetServicePropertyContext(ctx, unit, "MainPID")
	if err != nil {
		return 0, fmt.Errorf("MainPID of %s: %w", unit, err)
	}
	pid, _ := p.Value.Value().(uint32)
	return pid, nil
}

// PIDFile is the PID file a service unit names (PIDFile=), "" for none.
func (c *Conn) PIDFile(ctx context.Context, unit string) (string, error) {
	p, err := c.c.GetServicePropertyContext(ctx, unit, "PIDFile")
	if err != nil {
		return "", fmt.Errorf("PIDFile of %s: %w", unit, err)
	}
	f, _ := p.Value.Value().(string)
	return f, nil
}

// JobQueued tells whether a job of unit — a start, stop, restart or reload —
// is waiting or running: until it is done the unit's state is not the one it
// is going to.
func (c *Conn) JobQueued(ctx context.Context, unit string) (bool, error) {
	p, err := c.c.GetUnitPropertyContext(ctx, unit, "Job")
	if err != nil {
		return false, fmt.Errorf("Job of %s: %w", unit, err)
	}
	// (uo): the job's id and object path, 0 and "/" when there is none
	if v, ok := p.Value.Value().([]any); ok && len(v) > 0 {
		if id, ok := v[0].(uint32); ok {
			return id != 0, nil
		}
	}
	return false, nil
}

// SocketListen is what a socket unit listens on (Listen=): the addresses of
// its stream sockets, "[::]:22" or a path.
func (c *Conn) SocketListen(ctx context.Context, unit string) ([]string, error) {
	p, err := c.c.GetUnitTypePropertyContext(ctx, unit, "Socket", "Listen")
	if err != nil {
		return nil, fmt.Errorf("Listen of %s: %w", unit, err)
	}
	// a(ss): the kind of each socket and its address
	list, _ := p.Value.Value().([][]any)
	var out []string
	for _, l := range list {
		if len(l) != 2 || l[0] != "Stream" {
			continue
		}
		if a, ok := l[1].(string); ok {
			out = append(out, a)
		}
	}
	return out, nil
}
