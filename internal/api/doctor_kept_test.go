package api

import (
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/store"
)

// The doctor names what the web root holds that no account owns, with how
// to give it back or remove it: a home a removal kept (mp user add brings it
// back), one an older panel left under numbers nobody has, a file of such a
// number in a live account's home (chown to that account), and one whose
// account was made again but whose handover did not finish — by a change of
// its mode, which for an SFTP-only account means a shell for a while, as the
// line says. A home an account got with a removed one's numbers (0.9.13's
// useradd) is named with that account and how to close it. Nothing kept: no
// line.
func TestDoctorNamesKeptFiles(t *testing.T) {
	f := newSiteFixture(t)
	if got := f.doctorCheck("kept files"); got != "" {
		t.Fatalf("nothing kept: %q", got)
	}
	if err := f.db.CreateUser(f.ctx, &store.User{Login: "sftpu", Role: store.RoleUser, Status: store.UserActive}); err != nil {
		t.Fatal(err)
	}
	f.agent.Kept = []agent.KeptFile{
		{Path: "/var/www/bob", Mode: 0o700, IsDir: true, Home: true},
		{Path: "/var/www/uitest", UID: 0, GID: 1013, NoGroup: true, Mode: 0o750, IsDir: true, Home: true},
		{Path: "/var/www/alex/old site.zip", UID: 1012, GID: 1013, NoUser: true, NoGroup: true, Mode: 0o640},
		{Path: "/var/www/Old.Site", UID: 1012, GID: 1000, NoUser: true, Mode: 0o755, IsDir: true},
		{Path: "/var/www/alex", Mode: 0o700, IsDir: true, Home: true},
		{Path: "/var/www/sftpu", Mode: 0o700, IsDir: true, Home: true},
		{Path: "/var/www/rvkold", UID: 1040, GID: 1040, Mode: 0o710, IsDir: true, Home: true, Account: "rvka"},
		{Path: "/var/www/sftpold", UID: 0, GID: 1041, Mode: 0o750, IsDir: true, Home: true, Account: "rvkb"},
	}
	got := f.doctorCheck("kept files")
	for _, want := range []string{
		"warn: 8 entries in /var/www no account owns: ",
		"/var/www/sftpu (root's, 0700): the home of the account sftpu, whose provision did not finish handing it back (its job log says why); its next provision does it, and only a change of its mode queues one: mp user set sftpu --shell, then at once mp user set sftpu --sftp-only — sftpu has an SSH shell between the two",
		"/var/www/rvkold (1040:1040 0710, the numbers of the account rvka): the home of a removed account rvkold, which older panels gave with its numbers to the account rvka — close it to rvka (chown root:root /var/www/rvkold && chmod 0700 /var/www/rvkold), mp user add rvkold gives it back with its files, or remove it (rm -rf /var/www/rvkold)",
		"/var/www/sftpold (root:1041 0750, the group of the account rvkb): the home of a removed account sftpold",
		"/var/www/bob (root's, 0700): the home of a removed account bob — mp user add bob gives it back with its files, or remove it (rm -rf /var/www/bob)",
		"/var/www/uitest (group 1013, which no account has): the home of a removed account uitest — mp user add uitest gives it back",
		"/var/www/alex/old site.zip (owner 1012 and group 1013, which no account has): in the home of alex — give it to alex (chown -R alex: '/var/www/alex/old site.zip') or remove it (rm '/var/www/alex/old site.zip')",
		"/var/www/Old.Site (owner 1012, which no account has): give it to an account (chown -R <login>: /var/www/Old.Site) or remove it (rm -rf /var/www/Old.Site)",
		"/var/www/alex (root's, 0700): the home of the account alex, whose provision did not finish handing it back (its job log says why); its next provision does it, and a change of its mode queues one: mp user set alex --sftp-only, then mp user set alex --shell;",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("kept files lacks %q:\n%s", want, got)
		}
	}

	// Many: the first ten, the rest counted, the agent's own count too.
	f.agent.Kept = nil
	for range 12 {
		f.agent.Kept = append(f.agent.Kept, agent.KeptFile{Path: "/var/www/alex/x", UID: 1012, GID: 1012, NoUser: true, NoGroup: true})
	}
	if got := f.doctorCheck("kept files"); !strings.HasPrefix(got, "warn: 12 entries") || !strings.HasSuffix(got, "; and 2 more") || strings.Count(got, "/var/www/alex/x (") != 10 {
		t.Errorf("many: %s", got)
	}

	// An agent that cannot look says so.
	f.agent.Fail["/v1/users/kept"] = "permission denied"
	if got := f.doctorCheck("kept files"); !strings.HasPrefix(got, "warn: the web root was not looked through: ") {
		t.Errorf("a failing agent: %q", got)
	}
}
