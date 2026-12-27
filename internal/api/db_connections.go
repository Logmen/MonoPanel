package api

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"monopanel/internal/apitypes"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
)

// How many of MySQL's connections one account holds. The limit
// (max_user_connections, dbUserConnections) is a line of zz-monopanel.cnf
// like the others, but a server that updates to a version with it gets it at
// once: MySQL takes the value while it runs, for the connections opened from
// then on, and those that are open stay. MySQL is never restarted for it.

// connectionLimits are max_connections and max_user_connections of the
// running server.
func (s *Server) connectionLimits(ctx context.Context) (all, one int, err error) {
	out, err := s.mysqlExec(ctx, "SELECT @@GLOBAL.max_connections, @@GLOBAL.max_user_connections;")
	if err != nil {
		return 0, 0, err
	}
	f := strings.Fields(out)
	if len(f) != 2 {
		return 0, 0, fmt.Errorf("mysql: unexpected answer %q", shown(strings.TrimSpace(out)))
	}
	if all, err = strconv.Atoi(f[0]); err != nil {
		return 0, 0, err
	}
	one, err = strconv.Atoi(f[1])
	return all, one, err
}

// setsDBKey tells whether a configuration file of the panel sets a key.
func setsDBKey(conf, key string) bool {
	return dbConfWithout(conf, key) != dbConfWithout(conf, "")
}

// dbConfWithout is a configuration file without its comments and without the
// lines that set key.
func dbConfWithout(conf, key string) string {
	var out []string
	for _, l := range strings.Split(conf, "\n") {
		l = strings.TrimSpace(l)
		name, _, _ := strings.Cut(l, "=")
		if l == "" || strings.HasPrefix(l, "#") || (key != "" && dbKey(name) == key) {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// keepUserConnections takes a limit an administrator gave the running server
// past the panel (another file of MySQL's, SET PERSIST) into the panel's
// settings, before a file of the panel's sets its own for the first time:
// mp db config shows it, and the server keeps it.
func (s *Server) keepUserConnections(ctx context.Context, before string) {
	overrides := s.dbOverrides(ctx)
	if before == "" || setsDBKey(before, userConnectionsKey) || overrides[userConnectionsKey] != "" {
		return
	}
	_, one, err := s.connectionLimits(ctx)
	if err != nil || one <= 0 {
		return
	}
	overrides[userConnectionsKey] = strconv.Itoa(one)
	if err := s.saveDBOverrides(ctx, overrides); err != nil {
		s.log.Warn("database config: max_user_connections", "err", err)
		return
	}
	s.log.Info("database config: MySQL had max_user_connections set past the panel; it is among its settings now (mp db config)", "max_user_connections", one)
}

// limitUserConnections gives the running server the limit its file has.
// before is what the file held until the panel wrote after to it, wasDue
// whether a restart was due already: when the limit is all that changed, none
// is due for it.
func (s *Server) limitUserConnections(ctx context.Context, inst *store.DBInstance, before, after string, wasDue bool) {
	want := ""
	for _, l := range strings.Split(after, "\n") {
		if name, v, ok := strings.Cut(l, "="); ok && dbKey(name) == userConnectionsKey {
			want = strings.TrimSpace(v)
		}
	}
	n, err := strconv.Atoi(want)
	if err != nil {
		return
	}
	all, one, err := s.connectionLimits(ctx)
	if err != nil {
		return // it does not run: it reads the file when it starts
	}
	// A share of the connections it has: a server that waits for a restart
	// may run with fewer than its file gives it, and one account would take
	// them all until then. What is set in the panel is the administrator's.
	if s.dbOverrides(ctx)[userConnectionsKey] == "" {
		n = dbUserConnections(all)
	}
	if one != n {
		if _, err := s.mysqlExec(ctx, fmt.Sprintf("SET GLOBAL max_user_connections = %d;", n)); err != nil {
			s.log.Warn("database config: the limit of connections per account waits for MySQL's next restart", "err", err)
			return
		}
		s.log.Info("database config: one MySQL account holds at most so many connections from now on; mp db config changes it", "max_user_connections", n)
	}
	if wasDue || before == "" || dbConfWithout(before, userConnectionsKey) != dbConfWithout(after, userConnectionsKey) {
		return
	}
	if _, changed, _ := s.dbConfigPending(ctx, inst); !changed.IsZero() {
		if err := s.db.SetSetting(ctx, settingDBConfigLive, changed.UTC().Format(time.RFC3339)); err != nil {
			s.log.Warn("database config", "err", err)
		}
	}
}

// dbConfFile is zz-monopanel.cnf as it is on the host, "" when it cannot be
// read.
func (s *Server) dbConfFile(inst *store.DBInstance) string {
	b, err := os.ReadFile(s.hostPath(osprofile.DB(s.profile, inst.Engine).ConfFile))
	if err != nil {
		return ""
	}
	return string(b)
}

// dbConnectionsCheck says whether one account can take every connection of
// MySQL and leave the sites of the others without their databases.
func (s *Server) dbConnectionsCheck(ctx context.Context) *apitypes.Check {
	all, one, err := s.connectionLimits(ctx)
	if err != nil {
		return nil
	}
	const name = "mysql connections"
	switch {
	case one > 0 && one < all:
		return checkPtr(name, "ok", fmt.Sprintf("one MySQL account holds at most %d of the %d connections", one, all))
	case s.dbOverrides(ctx)[userConnectionsKey] != "":
		return checkPtr(name, "ok", fmt.Sprintf("one MySQL account may take all %d connections, as set in the panel (max_user_connections = %d); mp db config unset max_user_connections goes back to the panel's limit", all, one))
	}
	return checkPtr(name, "warn", fmt.Sprintf("one MySQL account may take all %d connections, and the sites of the others are refused with \"Too many connections\" then: the limit in zz-monopanel.cnf is not in force in the running server. It is once MySQL restarts: mp db engine tune does it now (the sites lose their databases for a few seconds)", all))
}
