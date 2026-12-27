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

// dbConfNumber is the number a configuration file of the panel gives key; ok
// is false when it gives none.
func dbConfNumber(conf, key string) (n int, ok bool) {
	for _, l := range strings.Split(conf, "\n") {
		if name, v, found := strings.Cut(l, "="); found && dbKey(name) == key {
			var err error
			n, err = strconv.Atoi(strings.TrimSpace(v))
			ok = err == nil
		}
	}
	return n, ok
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

// keepConnections takes into the panel's settings what an administrator gave
// MySQL past the panel, in another of its files or with SET PERSIST: a limit
// of one account, and more connections for all of them. mp db config shows
// them then, the server keeps them, and the file the panel writes says the
// same: a share of the panel's own number there would hold again as soon as
// MySQL restarts. before is the panel's file as it is, which the running
// server has read unless a restart is due. Fewer connections than it names
// are nobody's wish: MySQL goes down by itself to what its open files allow.
func (s *Server) keepConnections(ctx context.Context, before string, restartDue bool) {
	if before == "" {
		return
	}
	all, one, err := s.connectionLimits(ctx)
	if err != nil {
		return
	}
	overrides := s.dbOverrides(ctx)
	taken := map[string]int{}
	if filed, ok := dbConfNumber(before, maxConnectionsKey); ok && all > filed && !restartDue {
		taken[maxConnectionsKey] = all
	}
	filed, ok := dbConfNumber(before, userConnectionsKey)
	switch {
	case !ok && one > 0: // the file of a version that set none
		taken[userConnectionsKey] = one
	case ok && one != filed && one != dbUserConnections(all) && !restartDue: // nor the panel's (limitUserConnections)
		taken[userConnectionsKey] = one
	}
	for key, n := range taken {
		if overrides[key] != "" {
			delete(taken, key)
			continue
		}
		overrides[key] = strconv.Itoa(n)
	}
	if len(taken) == 0 {
		return
	}
	if err := s.saveDBOverrides(ctx, overrides); err != nil {
		s.log.Warn("database config: the connections set past the panel", "err", err)
		return
	}
	s.log.Info("database config: MySQL had these set past the panel; they are among its settings now (mp db config)", "settings", taken)
}

// limitUserConnections gives the running server the limit its file has.
// before is what the file held until the panel wrote after to it, wasDue
// whether a restart was due already: when all that changed is in force in the
// running server, none is due for it.
func (s *Server) limitUserConnections(ctx context.Context, inst *store.DBInstance, before, after string, wasDue bool) {
	n, ok := dbConfNumber(after, userConnectionsKey)
	if !ok {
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
	was, is := dbConfWithout(before, userConnectionsKey), dbConfWithout(after, userConnectionsKey)
	if filed, ok := dbConfNumber(after, maxConnectionsKey); ok && filed == all {
		was, is = dbConfWithout(was, maxConnectionsKey), dbConfWithout(is, maxConnectionsKey)
	}
	if wasDue || before == "" || was != is {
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
