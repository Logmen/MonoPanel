package agent

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"monopanel/internal/localguard"
)

// guardHost is an agent on a host with two hosting accounts, an nft that
// keeps the one table it is given, and a systemd whose guard unit loads the
// table as monopanel-guard.service does.
func guardHost(t *testing.T) (s *Server, sd *fakeSystemd, table string) {
	t.Helper()
	s = policyServer(t, debian13)
	dir := t.TempDir()
	s.cfg.Agent.StateDir = filepath.Join(dir, "agent")
	s.procRootPath = dir
	for _, d := range []string{s.cfg.Agent.StateDir, filepath.Join(dir, "etc")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	passwd := "root:x:0:0:root:/root:/bin/bash\npostfix:x:107:111::/var/spool/postfix:/usr/sbin/nologin\n" +
		"alex:x:1001:1001::" + s.cfg.WWWRoot + "/alex:/bin/bash\nbob:x:1002:1002::" + s.cfg.WWWRoot + "/bob:/bin/bash\n"
	if err := os.WriteFile(filepath.Join(dir, "etc/passwd"), []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}
	table = filepath.Join(dir, "table")
	fakeNft(t, `case "$1" in
-f) cat > "`+table+`" ;;
list) cat "`+table+`" 2>/dev/null || { echo "Error: No such file or directory" >&2; exit 1; } ;;
delete) rm "`+table+`" 2>/dev/null || { echo "Error: No such file or directory" >&2; exit 1; } ;;
esac`)
	sd = withFakeSystemd(t)
	sd.setDisabled(localguard.Unit, true)
	sd.afterJob = func(action, unit string) {
		if unit == localguard.Unit && action == "reload-or-restart" {
			if _, err := localguard.Load(context.Background(), s.localGuardFile(), dir); err != nil {
				t.Errorf("the unit does not load the table: %v", err)
			}
		}
	}
	return s, sd, table
}

func TestLocalGuardApply(t *testing.T) {
	ctx := context.Background()
	s, sd, table := guardHost(t)
	apply := func(req *LocalGuardRequest) *LocalGuardStatus {
		t.Helper()
		sd.mu.Lock()
		sd.calls = nil
		sd.mu.Unlock()
		st, err := s.localGuardApply(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	loaded := func() string { b, _ := os.ReadFile(table); return string(b) }

	// Nothing to guard on a host that never guarded anything: nothing done.
	if st := apply(&LocalGuardRequest{}); st.Table != "" || sd.asked() != "" {
		t.Fatalf("an empty request: %+v, %s", st, sd.asked())
	}
	st := apply(&LocalGuardRequest{Services: map[string][]string{"memcached": {"bob", "alex", "bob"}}})
	if st.Table != localguard.TableLoaded || !st.Enabled || sd.asked() != "enable "+localguard.Unit+", reload-or-restart "+localguard.Unit {
		t.Fatalf("the first list: %+v, %s", st, sd.asked())
	}
	if fi, err := os.Stat(s.localGuardFile()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the state: %v %v", fi, err)
	}
	if got := loaded(); !strings.Contains(got, "meta skuid != { 0-999, 1001-1002, 61184-65534 }") {
		t.Errorf("the table:\n%s", got)
	}
	// The same again, in another order: the table is loaded, nothing runs.
	if apply(&LocalGuardRequest{Services: map[string][]string{"memcached": {"alex", "bob"}}, Enable: true}); sd.asked() != "" {
		t.Errorf("the same list again: %s", sd.asked())
	}
	// Another list, or a table that something emptied: loaded again.
	if apply(&LocalGuardRequest{Services: map[string][]string{"memcached": {"alex"}}}); sd.asked() != "reload-or-restart "+localguard.Unit || !strings.Contains(loaded(), "{ 0-999, 1001, 61184-65534 }") {
		t.Errorf("another list: %s\n%s", sd.asked(), loaded())
	}
	if err := os.Remove(table); err != nil {
		t.Fatal(err)
	}
	if st, err := s.localGuardStatus(ctx, nil); err != nil || st.Table != localguard.TableMissing {
		t.Errorf("a table that is gone: %+v %v", st, err)
	}
	if st := apply(&LocalGuardRequest{Services: map[string][]string{"memcached": {"alex"}}}); st.Table != localguard.TableLoaded {
		t.Errorf("a table that was gone: %+v", st)
	}
	// Port 25 is one more rule of the same table.
	if apply(&LocalGuardRequest{Services: map[string][]string{"memcached": {"alex"}}, SMTP: true}); !strings.Contains(loaded(), `oifname != "lo" tcp dport 25 meta skuid != { 0, 107 }`) {
		t.Errorf("port 25:\n%s", loaded())
	}
	// What an administrator disabled stays so, until somebody asks for it.
	sd.setDisabled(localguard.Unit, true)
	if err := os.Remove(table); err != nil {
		t.Fatal(err)
	}
	if st := apply(&LocalGuardRequest{Services: map[string][]string{"memcached": {"bob"}}}); st.Table != localguard.TableMissing || st.Enabled || sd.asked() != "" {
		t.Errorf("a disabled guard comes back by itself: %+v, %s", st, sd.asked())
	}
	if st := apply(&LocalGuardRequest{Services: map[string][]string{"memcached": {"bob"}}, Enable: true}); st.Table != localguard.TableLoaded || !st.Enabled {
		t.Errorf("a disabled guard asked for: %+v", st)
	}
	// Nothing left to guard: the unit, its table and the state go.
	apply(&LocalGuardRequest{})
	if _, err := os.Stat(s.localGuardFile()); err == nil || loaded() != "" || sd.asked() != "stop "+localguard.Unit+", disable "+localguard.Unit {
		t.Errorf("the guard stays: %v, %s\n%s", err, sd.asked(), loaded())
	}
}

// A systemd that does not answer, as while it replaces itself in an update,
// is not an administrator who disabled the guard: the next call, which asks
// for nothing special, enables it. Nor is it a guard that is gone.
func TestLocalGuardIsTriedAgain(t *testing.T) {
	ctx := context.Background()
	s, sd, table := guardHost(t)
	answering := connectSystemd
	away := func(context.Context) (systemdConn, error) { return nil, errors.New("connection reset by peer") }
	list := &LocalGuardRequest{Services: map[string][]string{"memcached": {"alex"}}}

	connectSystemd = away
	if st, err := s.localGuardApply(ctx, list); err == nil {
		t.Fatalf("applied without systemd: %+v", st)
	}
	connectSystemd = answering
	if st, err := s.localGuardApply(ctx, list); err != nil || !st.Enabled || st.Table != localguard.TableLoaded {
		t.Fatalf("the call after it: %+v %v, %s", st, err, sd.asked())
	}

	connectSystemd = away
	if _, err := s.localGuardApply(ctx, &LocalGuardRequest{}); err == nil {
		t.Fatal("taken away without systemd")
	}
	connectSystemd = answering
	if _, err := os.Stat(table); err != nil {
		t.Fatalf("the table: %v", err)
	}
	if _, err := s.localGuardApply(ctx, &LocalGuardRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(table); err == nil {
		t.Error("the guard that could not be taken away at once stays for good")
	}
}

// The API names services and logins, nothing nft would read as its own.
func TestLocalGuardRefusesWhatIsNoLogin(t *testing.T) {
	s, sd, table := guardHost(t)
	for name, services := range map[string]map[string][]string{
		"another service": {"mysql": {"alex"}},
		"nft's syntax":    {"memcached": {"alex } accept #"}},
		"no login":        {"sphinx": {""}},
	} {
		_, err := s.localGuardApply(context.Background(), &LocalGuardRequest{Services: services, Enable: true})
		var ae *Error
		if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := os.Stat(table); err == nil || sd.asked() != "" {
		t.Errorf("something ran: %s", sd.asked())
	}
}

// That nft does not answer is told, with the state it was asked about.
func TestLocalGuardStatusWithoutNft(t *testing.T) {
	s, _, _ := guardHost(t)
	if _, err := s.localGuardApply(context.Background(), &LocalGuardRequest{Services: map[string][]string{"sphinx": {"alex"}}}); err != nil {
		t.Fatal(err)
	}
	fakeNft(t, `echo "Error: Operation not permitted" >&2; exit 1`)
	st, err := s.localGuardStatus(context.Background(), nil)
	if err != nil || st.Table != "" || !strings.Contains(st.Error, "not permitted") || len(st.Services["sphinx"]) != 1 {
		t.Fatalf("%+v %v", st, err)
	}
}
