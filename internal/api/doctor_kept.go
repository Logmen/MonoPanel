package api

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// keptFilesShown is how many entries the doctor's "kept files" names; the
// rest it counts.
const keptFilesShown = 10

// keptFilesCheck is the doctor's "kept files" (a warning, nil when there is
// nothing): what the web root holds that no account owns, two levels deep
// as the id allocator looks — the homes removals without --purge kept, root's
// now, and homes and files older panels left under the numbers of the
// accounts they removed: numbers nobody has, or, as up to 0.9.13 useradd
// gave them to the next account made, that account's, which got the home
// with them. The panel never hands such numbers out again. The line says,
// for each, how to give it back to an account, close it, or remove it.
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
	accounts := map[string]*store.User{}
	if users, err := s.db.ListUsers(ctx); err == nil {
		for _, u := range users {
			accounts[u.Login] = u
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
func keptFileHint(root string, e agent.KeptFile, accounts map[string]*store.User) string {
	p := shellWord(e.Path)
	rm := "rm -rf " + p
	if !e.IsDir {
		rm = "rm " + p
	}
	owner := keptOwner(e)
	if e.Home {
		login := path.Base(e.Path)
		if u := accounts[login]; u != nil {
			return fmt.Sprintf("%s (%s): the home of the account %s, whose provision did not finish handing it back (its job log says why); %s", e.Path, owner, login, nextProvision(u))
		}
		if e.Account != "" {
			// Only the top is closed (then it is a kept home, out of the
			// account's reach): below it the account's numbers stay on the
			// files until the home is given back. A chown -R by hand, as
			// root, would walk a tree the account could write into — a hard
			// link it made to a file of root's, a symlink a chown that
			// follows them would take — which the panel's own handover
			// (mp user add) walks safely.
			return fmt.Sprintf("%s (%s): the home of a removed account %s, which older panels gave with its numbers to the account %s — close it to %s (chown root:root %s && chmod 0700 %s), mp user add %s gives it back with its files, or remove it (%s)", e.Path, owner, login, e.Account, e.Account, p, p, login, rm)
		}
		return fmt.Sprintf("%s (%s): the home of a removed account %s — mp user add %s gives it back with its files, or remove it (%s)", e.Path, owner, login, login, rm)
	}
	if dir := path.Dir(e.Path); dir != root && accounts[path.Base(dir)] != nil {
		login := path.Base(dir)
		return fmt.Sprintf("%s (%s): in the home of %s — give it to %s (chown -R %s: %s) or remove it (%s)", e.Path, owner, login, login, login, p, rm)
	}
	return fmt.Sprintf("%s (%s): give it to an account (chown -R <login>: %s) or remove it (%s)", e.Path, owner, p, rm)
}

// nextProvision says how the handover of a kept home to the account u,
// made again, is done again: by its next provision, which only a change of
// its mode queues. An SFTP-only account switched to a shell and back has SSH
// in between, which the line says rather than hides.
func nextProvision(u *store.User) string {
	if u.Shell {
		return fmt.Sprintf("its next provision does it, and a change of its mode queues one: mp user set %s --sftp-only, then mp user set %s --shell", u.Login, u.Login)
	}
	return fmt.Sprintf("its next provision does it, and only a change of its mode queues one: mp user set %s --shell, then at once mp user set %s --sftp-only — %s has an SSH shell between the two, so mend what the job log names first", u.Login, u.Login, u.Login)
}

// keptOwner says whose an entry of "kept files" is: root's (a home a removal
// kept), the numbers nobody has, or another account's.
func keptOwner(e agent.KeptFile) string {
	if e.Account != "" {
		if e.UID == 0 {
			return fmt.Sprintf("root:%d %04o, the group of the account %s", e.GID, e.Mode, e.Account)
		}
		return fmt.Sprintf("%d:%d %04o, the numbers of the account %s", e.UID, e.GID, e.Mode, e.Account)
	}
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
