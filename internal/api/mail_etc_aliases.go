package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
)

// etcAliases is the alias table of the panel's main.cf (alias_maps and
// alias_database, templates/mail/main.cf.tmpl): local(8) looks root, the
// postmaster and every other local recipient up in its database, and smtpd
// checks the local recipients against it. Without the database local(8)
// defers all their mail ("alias database unavailable", 4.3.0) and the queue
// grows. Debian's and Ubuntu's postfix, which the panel installs with the
// mailer type "No configuration", makes no /etc/aliases; the agent makes the
// distributions' minimum where it is missing, before newaliases runs.
const etcAliases = "/etc/aliases"

// aliasDB is the database newaliases makes of /etc/aliases for the lookup
// table type of main.cf.
func aliasDB(c mailConfig) string {
	if c.mapType() == "lmdb" {
		return etcAliases + ".lmdb"
	}
	return etcAliases + ".db"
}

// mailAliases runs newaliases, the agent making a missing /etc/aliases
// first: always (the install), or only where /etc/aliases or its database is
// missing (the start of the panel, mp mail apply). It says through logf what
// was missing and made, and — where a postfix ran before, so that mail can
// have waited (queued: the start, mp mail apply, an install over a postfix
// that was there) — that the mail deferred meanwhile goes out at postfix's
// next queue run: nothing is flushed or deleted. A postfix the install has
// just put on the host deferred nothing yet. repaired says that something
// was missing; the error is newaliases' failure, which leaves the mail to
// local recipients waiting in the queue.
func (s *Server) mailAliases(ctx context.Context, c mailConfig, always, queued bool, logf func(string, ...any)) (repaired bool, err error) {
	db := aliasDB(c)
	var src, dbe agent.StatEntry
	known := false
	st, err := s.agent.Stat(ctx, etcAliases, db)
	switch {
	case err == nil && len(st.Entries) == 2:
		src, dbe, known = st.Entries[0], st.Entries[1], true
	case !always:
		if err == nil {
			err = fmt.Errorf("%d entries", len(st.Entries))
		}
		return false, fmt.Errorf("cannot look at %s and %s: %w", etcAliases, db, err)
	}
	repaired = known && (!src.Exists || !dbe.Exists)
	if !always && !repaired {
		return false, nil
	}
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "newaliases", TimeoutSeconds: 30})
	if err == nil && res.ExitCode != 0 {
		err = fmt.Errorf("exit code %d", res.ExitCode)
		if out := strings.TrimSpace(res.Output); out != "" {
			err = errors.New(out)
		}
	}
	if err != nil {
		return repaired, fmt.Errorf("newaliases failed: %v; mail to local recipients (root@localhost, the postmaster) waits in the queue, alias database unavailable, until newaliases works", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(res.Output), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			logf("newaliases: %s", line)
		}
	}
	switch {
	case known && !src.Exists:
		logf("%s was missing (the postfix package made none): made it with postmaster: root, and its alias database %s", etcAliases, db)
	case known && !dbe.Exists:
		logf("the alias database %s was missing: newaliases made it", db)
	}
	if repaired && queued {
		logf("mail to local recipients deferred meanwhile (alias database unavailable) goes out at postfix's next queue run by itself")
	}
	return repaired, nil
}

// refreshMailAliases is the start's repair of a host whose mail server the
// panel installed and whose /etc/aliases or alias database is missing — any
// Debian 13 or Ubuntu host whose mail an earlier version installed: the
// agent makes the file, newaliases the database. A file that is there is
// never touched, nor is a database older than it rebuilt (mp doctor names
// that one: the administrator's edit may be half done).
func (s *Server) refreshMailAliases(ctx context.Context) {
	c := s.loadMailConfig(ctx)
	if !c.Installed {
		return
	}
	if _, err := s.mailAliases(ctx, c, false, true, s.mailLogf); err != nil {
		s.log.Warn("mail: " + err.Error() + "; the next start tries again")
	}
}

// mailAliasesCheck is the doctor's "mail aliases" line while the mail server
// is installed: /etc/aliases and its database are there, and the database is
// not older than the file — postfix goes by the database alone, and warns of
// an older one in its log only.
func (s *Server) mailAliasesCheck(ctx context.Context, c mailConfig) *apitypes.Check {
	const name = "mail aliases"
	db := aliasDB(c)
	st, err := s.agent.Stat(ctx, etcAliases, db)
	if err != nil || len(st.Entries) != 2 {
		return nil
	}
	src, dbe := st.Entries[0], st.Entries[1]
	var out apitypes.Check
	switch {
	case !src.Exists:
		out = check(name, "warn", fmt.Sprintf("no %s, which main.cf reads (alias_maps): mail to local recipients (root@localhost, the postmaster) waits in the queue, alias database unavailable; mp mail apply makes it with postmaster: root", etcAliases))
	case !dbe.Exists:
		out = check(name, "warn", fmt.Sprintf("no alias database %s: mail to local recipients (root@localhost, the postmaster) waits in the queue, alias database unavailable; newaliases makes it (mp mail apply runs it too)", db))
	case olderThan(dbe, src):
		out = check(name, "warn", fmt.Sprintf("the alias database %s is older than %s: postfix goes by the aliases as they were before its last change; newaliases", db, etcAliases))
	default:
		out = check(name, "ok", fmt.Sprintf("%s and its database %s", etcAliases, db))
	}
	return &out
}

// olderThan says whether a was modified before b; false where the agent
// gave a time for either that does not read.
func olderThan(a, b agent.StatEntry) bool {
	ta, errA := time.Parse(time.RFC3339, a.ModTime)
	tb, errB := time.Parse(time.RFC3339, b.ModTime)
	return errA == nil && errB == nil && ta.Before(tb)
}
