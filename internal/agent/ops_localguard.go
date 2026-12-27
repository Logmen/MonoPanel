package agent

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"

	"monopanel/internal/localguard"
	"monopanel/internal/nft"
)

// localGuardFile is where the agent keeps what the guard is to let through.
func (s *Server) localGuardFile() string {
	return filepath.Join(s.cfg.AgentStateDir(), localguard.StateFile)
}

// localGuardApply keeps which accounts may connect to the services they
// share, and whether they reach port 25 of other hosts, and loads the
// guard's table (internal/localguard). The API names services and logins:
// the ports, the uids, the accounts' directory and every word nft reads are
// the agent's. A call that changes nothing about a table that is loaded does
// nothing, so that the API may ask after every change of the accounts, at
// its start and once an hour. A unit an administrator disabled is left so
// unless the call asks for it (Enable).
func (s *Server) localGuardApply(ctx context.Context, req *LocalGuardRequest) (*LocalGuardStatus, error) {
	s.localGuardMu.Lock()
	defer s.localGuardMu.Unlock()
	file := s.localGuardFile()
	was, unread := localguard.Read(file)
	first := unread == nil && was.Empty()
	if len(req.Services) == 0 && !req.SMTP {
		if first {
			return &LocalGuardStatus{}, nil
		}
		return &LocalGuardStatus{}, s.localGuardRetire(ctx, file)
	}
	want := localguard.State{Homes: filepath.Clean(s.cfg.WWWRoot), Services: map[string][]string{}, SMTP: req.SMTP}
	for name, logins := range req.Services {
		l := append([]string{}, logins...)
		slices.Sort(l)
		want.Services[name] = slices.Compact(l)
	}
	if len(want.Services) > 0 && len(req.Accounts) > 0 {
		host, err := localguard.ReadHost(s.procRoot())
		if err != nil {
			return nil, &Error{Message: "local guard: the server's users do not read", Output: err.Error()}
		}
		want.People = host.People(want.Homes, req.Accounts)
	}
	if err := want.Check(); err != nil {
		return nil, &Error{Status: http.StatusBadRequest, Message: "local guard: " + err.Error()}
	}
	st, err := s.localGuardLook(ctx, want)
	if err != nil {
		return nil, err
	}
	conn, err := connectSystemd(ctx)
	if err != nil {
		return nil, &Error{Message: "systemd unreachable", Output: err.Error()}
	}
	defer conn.Close()
	// Before the state is kept: from then on a disabled unit is taken for an
	// administrator's choice, and a systemd that did not answer just now, in
	// the middle of an update of its own, would pass for one.
	enable := (req.Enable || first) && !st.Enabled
	if enable {
		if err := conn.Enable(ctx, localguard.Unit); err != nil {
			return nil, &Error{Message: "enable " + localguard.Unit + " failed", Output: err.Error()}
		}
	}
	if unread != nil || !sameGuard(was, want) {
		if err := localguard.Write(file, want); err != nil {
			return nil, &Error{Message: "local guard: its state is not kept", Output: err.Error()}
		}
	}
	if !enable && (!st.Enabled || st.Table == localguard.TableLoaded) {
		return st, nil
	}
	// A start does nothing to a guard that is active, whatever became of
	// its table; this loads it again, and starts one that is not.
	if err := s.startUnit(ctx, conn, "reload-or-restart", localguard.Unit); err != nil {
		return nil, &Error{Message: "reload-or-restart " + localguard.Unit + " failed", Output: err.Error()}
	}
	return s.localGuardLook(ctx, want)
}

// sameGuard compares two states; a file may hold null for an empty list.
func sameGuard(a, b localguard.State) bool {
	if a.Homes != b.Homes || a.SMTP != b.SMTP || !slices.Equal(a.People, b.People) || len(a.Services) != len(b.Services) {
		return false
	}
	for name, logins := range a.Services {
		other, ok := b.Services[name]
		if !ok || len(logins) != len(other) || len(logins) > 0 && !reflect.DeepEqual(logins, other) {
			return false
		}
	}
	return true
}

// localGuardRetire takes the guard away once there is nothing left to guard.
// Its state goes last: a call that comes after one that failed halfway finds
// it, and tries again.
func (s *Server) localGuardRetire(ctx context.Context, file string) error {
	conn, err := connectSystemd(ctx)
	if err != nil {
		return &Error{Message: "systemd unreachable", Output: err.Error()}
	}
	defer conn.Close()
	err = errors.Join(conn.Stop(ctx, localguard.Unit), conn.Disable(ctx, localguard.Unit))
	// The stop deletes the table; not that of a unit that was not active.
	if err := errors.Join(err, nft.Delete(ctx, localguard.Table)); err != nil {
		return &Error{Message: "local guard: it is not taken away", Output: err.Error()}
	}
	if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return &Error{Message: "local guard: its state stays", Output: err.Error()}
	}
	return nil
}

// localGuardStatus tells what the guard is to let through, and whether its
// table does.
func (s *Server) localGuardStatus(ctx context.Context, _ *struct{}) (*LocalGuardStatus, error) {
	st, err := localguard.Read(s.localGuardFile())
	if err != nil {
		return nil, &Error{Message: "local guard: its state does not read", Output: err.Error()}
	}
	return s.localGuardLook(ctx, st)
}

// localGuardLook compares the table with the state. That nft or systemd does
// not answer is the answer, not a failure of the call.
func (s *Server) localGuardLook(ctx context.Context, want localguard.State) (*LocalGuardStatus, error) {
	st := &LocalGuardStatus{Services: want.Services, SMTP: want.SMTP}
	if want.Empty() {
		return st, nil
	}
	look, err := localguard.Look(ctx, want, s.procRoot())
	if err != nil {
		st.Error = err.Error()
	}
	st.Table, st.Refused = look.Table, look.Refused
	conn, err := connectSystemd(ctx)
	if err != nil {
		return nil, &Error{Message: "systemd unreachable", Output: err.Error()}
	}
	defer conn.Close()
	if unit, err := conn.Status(ctx, localguard.Unit); err == nil {
		st.Enabled = unit.UnitFileState == "enabled"
	}
	return st, nil
}
