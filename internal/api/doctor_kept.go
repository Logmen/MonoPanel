package api

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
)

// keptFilesShown is how many entries the doctor's "kept files" names; the
// rest it counts.
const keptFilesShown = 10

// keptFilesCheck is the doctor's "kept files" (a warning, nil when there is
// nothing): what the web root holds that no account owns, two levels deep
// as the id allocator looks — the homes removals without --purge kept, root's
// now, and homes and files older panels left under the numbers of the
// accounts they removed (which up to 0.9.13 went to the next account made).
// Nothing is at risk any more: the panel never hands those numbers out again.
// The line says, for each, how to give it back to an account or remove it.
func (s *Server) keptFilesCheck(ctx context.Context) *apitypes.Check {
	res, err := s.agent.KeptFiles(ctx)
	if err != nil {
		c := check("kept files", "warn", "the web root was not looked through: "+err.Error())
		return &c
	}
	total := len(res.Entries) + res.More
	if total == 0 {
		return nil
	}
	accounts := map[string]bool{}
	if users, err := s.db.ListUsers(ctx); err == nil {
		for _, u := range users {
			accounts[u.Login] = true
		}
	}
	root := path.Clean(s.cfg.WWWRoot)
	var parts []string
	for i, e := range res.Entries {
		if i == keptFilesShown {
			break
		}
		parts = append(parts, keptFileHint(root, e, accounts))
	}
	if rest := total - len(parts); rest > 0 {
		parts = append(parts, fmt.Sprintf("and %d more", rest))
	}
	what := "entries"
	if total == 1 {
		what = "entry"
	}
	c := check("kept files", "warn", fmt.Sprintf("%d %s in %s no account owns: %s", total, what, root, strings.Join(parts, "; ")))
	return &c
}

// keptFileHint is one entry of "kept files" and what to do with it.
func keptFileHint(root string, e agent.KeptFile, accounts map[string]bool) string {
	p := shellWord(e.Path)
	rm := "rm -rf " + p
	if !e.IsDir {
		rm = "rm " + p
	}
	owner := keptOwner(e)
	if e.Home {
		login := path.Base(e.Path)
		if accounts[login] {
			return fmt.Sprintf("%s (%s): the home of the account %s, whose provision did not finish handing it back (its job log says why); the next provision does, and a change of its mode queues one (mp user set %s --sftp-only, then --shell again, or the other way round)", e.Path, owner, login, login)
		}
		return fmt.Sprintf("%s (%s): the home of a removed account %s — mp user add %s gives it back with its files, or remove it (%s)", e.Path, owner, login, login, rm)
	}
	if dir := path.Dir(e.Path); dir != root && accounts[path.Base(dir)] {
		login := path.Base(dir)
		return fmt.Sprintf("%s (%s): in the home of %s — give it to %s (chown -R %s: %s) or remove it (%s)", e.Path, owner, login, login, login, p, rm)
	}
	return fmt.Sprintf("%s (%s): give it to an account (chown -R <login>: %s) or remove it (%s)", e.Path, owner, p, rm)
}

// keptOwner says whose an entry of "kept files" is: root's (a home a removal
// kept), or the numbers nobody has.
func keptOwner(e agent.KeptFile) string {
	switch {
	case e.NoUser && e.NoGroup:
		return fmt.Sprintf("owner %d and group %d, which no account has", e.UID, e.GID)
	case e.NoUser:
		return fmt.Sprintf("owner %d, which no account has", e.UID)
	case e.NoGroup:
		return fmt.Sprintf("group %d, which no account has", e.GID)
	}
	return fmt.Sprintf("root's, %04o", e.Mode)
}

// plainWord is what a shell takes as one word as it is.
var plainWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// shellWord is s as one word of a shell command line: as it is when it has
// nothing a shell reads otherwise, else in single quotes.
func shellWord(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
