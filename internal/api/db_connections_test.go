package api

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
)

func TestDBUserConnections(t *testing.T) {
	for conns, want := range map[int]int{1000: 800, 228: 183, 132: 106, 100: 80, 50: 40, 30: 20, 20: 10, 10: 5, 1: 1} {
		if got := dbUserConnections(conns); got != want || (conns > 1 && got >= conns) {
			t.Errorf("%d connections: %d, want %d", conns, got, want)
		}
	}
}

// runningMySQL is a server that runs with a limit of its own and takes
// another while it runs.
type runningMySQL struct {
	mu       sync.Mutex
	all, one int
	refuses  bool // SET GLOBAL fails
	sets     []string
}

var setLimitRe = regexp.MustCompile(`^SET GLOBAL max_user_connections = (\d+);$`)

func (m *runningMySQL) answer(sql string) *agent.ToolResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sql == "SELECT @@GLOBAL.max_connections, @@GLOBAL.max_user_connections;" {
		return &agent.ToolResponse{Output: fmt.Sprintf("%d\t%d\n", m.all, m.one)}
	}
	if set := setLimitRe.FindStringSubmatch(sql); set != nil {
		m.sets = append(m.sets, set[1])
		if m.refuses {
			return &agent.ToolResponse{ExitCode: 1, Output: "ERROR 1227 (42000) at line 1: Access denied"}
		}
		fmt.Sscan(set[1], &m.one) //nolint:errcheck // digits only
	}
	return nil
}

// limitFixture is a server with 4 GB of memory whose MySQL has run for an
// hour with the file the previous version wrote.
func limitFixture(t *testing.T, one int, old func(string) string) (*siteFixture, *runningMySQL) {
	t.Helper()
	f := newSiteFixture(t)
	f.installDB()
	f.agent.MemTotalBytes = 4 << 30
	m := &runningMySQL{all: 164, one: one}
	newFakeMySQL(f, m.answer)
	conf := osprofile.DB(f.s.profile, store.EnginePercona).ConfFile
	inst, err := f.db.GetDBInstance(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	now, err := f.s.applyDBConfig(f.ctx, inst, false)
	if err != nil {
		t.Fatal(err)
	}
	f.hostFiles(map[string][]byte{conf: []byte(old(dbConfWithout(now, userConnectionsKey)))})
	started := time.Now().Add(-time.Hour)
	f.agent.ActiveSince = map[string]time.Time{"mysql.service": started}
	f.agent.ModTime = map[string]time.Time{conf: started.Add(-time.Hour)}
	f.agent.SetBefore(func(p string, body []byte) {
		if p == "/v1/config/apply" && strings.Contains(string(body), "zz-monopanel.cnf") {
			f.agent.ModTime = map[string]time.Time{conf: time.Now()}
		}
	})
	return f, m
}

func dbLine(f *siteFixture, name string) *apitypes.Check {
	for _, c := range f.s.dbDoctorChecks(f.ctx) {
		if c.Name == name {
			return &c
		}
	}
	return nil
}

// One account cannot take every connection of MySQL. A server that updates
// gets the limit while it runs: MySQL is not restarted, and none is due.
func TestMySQLConnectionsAreLimitedWhileItRuns(t *testing.T) {
	same := func(s string) string { return s }
	f, m := limitFixture(t, 0, same)
	if c := dbLine(f, "mysql connections"); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "may take all 164 connections") {
		t.Errorf("before: %+v", c)
	}
	f.agent.Reset()
	f.s.refreshDBConfig(f.ctx)
	conf, req := lastDBConfig(t, f)
	if !strings.Contains(conf, "\nmax_user_connections = 132\n") {
		t.Errorf("zz-monopanel.cnf:\n%s", conf)
	}
	if len(req.Restart) != 0 || len(req.Reload) != 0 || len(m.sets) != 1 || m.one != 132 {
		t.Errorf("restart %v, reload %v, given to the running server: %v", req.Restart, req.Reload, m.sets)
	}
	if c := dbLine(f, "mysql config"); c != nil {
		t.Errorf("a restart is due for a limit that is in force: %+v", c)
	}
	if c := dbLine(f, "mysql connections"); c == nil || c.Status != "ok" || !strings.Contains(c.Detail, "at most 132 of the 164") {
		t.Errorf("after: %+v", c)
	}
	// The next start has nothing to do.
	f.hostFiles(map[string][]byte{osprofile.DB(f.s.profile, store.EnginePercona).ConfFile: []byte(conf)})
	f.s.refreshDBConfig(f.ctx)
	if len(m.sets) != 1 {
		t.Errorf("given again: %v", m.sets)
	}
}

// Something else in the file changed with it, or a restart was due before:
// the doctor goes on saying so.
func TestMySQLRestartStaysDue(t *testing.T) {
	f, m := limitFixture(t, 0, func(s string) string {
		return strings.Replace(s, "table_open_cache = 4000", "table_open_cache = 2000", 1)
	})
	f.s.refreshDBConfig(f.ctx)
	if c := dbLine(f, "mysql config"); c == nil || m.one != 132 {
		t.Errorf("another setting changed too: %+v, limit %d", c, m.one)
	}
	f, m = limitFixture(t, 0, func(s string) string { return s })
	f.agent.ModTime = map[string]time.Time{osprofile.DB(f.s.profile, store.EnginePercona).ConfFile: time.Now().Add(-time.Minute)}
	f.s.refreshDBConfig(f.ctx)
	if c := dbLine(f, "mysql config"); c == nil || m.one != 132 {
		t.Errorf("a restart was due already: %+v, limit %d", c, m.one)
	}
	// The running server does not take the limit: said, not hidden.
	f, m = limitFixture(t, 0, func(s string) string { return s })
	m.refuses = true
	f.s.refreshDBConfig(f.ctx)
	if c := dbLine(f, "mysql connections"); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "mp db engine tune") {
		t.Errorf("a refused limit: %+v", c)
	}
	if c := dbLine(f, "mysql config"); c == nil {
		t.Error("the limit waits for a restart, and nobody says so")
	}
}

// The running server may have another number of connections than its file
// says, until its next restart: the limit is a share of those it has. One
// that is set in the panel is given as it is.
func TestMySQLLimitIsAShareOfWhatRuns(t *testing.T) {
	same := func(s string) string { return s }
	for all, want := range map[int]int{100: 80, 400: 320} {
		f, m := limitFixture(t, 0, same)
		m.all = all
		f.s.refreshDBConfig(f.ctx)
		if m.one != want {
			t.Errorf("%d connections: %d for one account, want %d", all, m.one, want)
		}
		if c := dbLine(f, "mysql connections"); c == nil || c.Status != "ok" {
			t.Errorf("%d connections: %+v", all, c)
		}
	}
	f, m := limitFixture(t, 0, same)
	m.all = 100
	if err := f.s.saveDBOverrides(f.ctx, map[string]string{userConnectionsKey: "120"}); err != nil {
		t.Fatal(err)
	}
	f.s.refreshDBConfig(f.ctx)
	if m.one != 120 {
		t.Errorf("an administrator's limit: %d", m.one)
	}
}

// A limit an administrator set past the panel stays, and is among the
// panel's settings from then on; one set in the panel wins over the panel's.
func TestMySQLConnectionsOfAnAdministrator(t *testing.T) {
	f, m := limitFixture(t, 25, func(s string) string { return s })
	f.s.refreshDBConfig(f.ctx)
	conf, _ := lastDBConfig(t, f)
	if !strings.Contains(conf, "\nmax_user_connections = 25\n") || len(m.sets) != 0 {
		t.Errorf("an administrator's limit: set %v\n%s", m.sets, conf)
	}
	var cfg apitypes.DBConfig
	f.call(http.MethodGet, "/db/engine/config", nil, http.StatusOK, &cfg)
	value := func(key string) string {
		for _, v := range cfg.Values {
			if v.Key == key {
				return v.Source + " " + v.Value
			}
		}
		return ""
	}
	if got := value(userConnectionsKey); got != "custom 25" {
		t.Errorf("mp db config: %q", got)
	}
	f.call(http.MethodPut, "/db/engine/config", map[string]any{"settings": map[string]string{"max_user_connections": "", "max_connections": "60"}}, http.StatusOK, &cfg)
	if got := value(userConnectionsKey); got != "default 48" {
		t.Errorf("the limit does not follow max_connections: %q", got)
	}
	f.call(http.MethodPut, "/db/engine/config", map[string]any{"settings": map[string]string{"max_user_connections": "0"}}, http.StatusOK, &cfg)
	if got := value(userConnectionsKey); got != "custom 0" {
		t.Errorf("no limit, as asked: %q", got)
	}
	m.one = 0
	if c := dbLine(f, "mysql connections"); c == nil || c.Status != "ok" || !strings.Contains(c.Detail, "as set in the panel") {
		t.Errorf("doctor: %+v", c)
	}
}
