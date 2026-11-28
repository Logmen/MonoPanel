package api

import (
	"strings"
	"testing"

	"monopanel/internal/agent"
)

// The doctor names what the web root holds that no account owns, with how
// to give it back or remove it: a home a removal kept (mp user add brings it
// back), one an older panel left under numbers nobody has, a file of such a
// number in a live account's home (chown to that account), and one whose
// account was made again but whose handover did not finish. Nothing kept:
// no line.
func TestDoctorNamesKeptFiles(t *testing.T) {
	f := newSiteFixture(t)
	if got := f.doctorCheck("kept files"); got != "" {
		t.Fatalf("nothing kept: %q", got)
	}
	f.agent.Kept = []agent.KeptFile{
		{Path: "/var/www/bob", Mode: 0o700, IsDir: true, Home: true},
		{Path: "/var/www/uitest", UID: 0, GID: 1013, NoGroup: true, Mode: 0o750, IsDir: true, Home: true},
		{Path: "/var/www/alex/old site.zip", UID: 1012, GID: 1013, NoUser: true, NoGroup: true, Mode: 0o640},
		{Path: "/var/www/Old.Site", UID: 1012, GID: 1000, NoUser: true, Mode: 0o755, IsDir: true},
		{Path: "/var/www/alex", Mode: 0o700, IsDir: true, Home: true},
	}
	got := f.doctorCheck("kept files")
	for _, want := range []string{
		"warn: 5 entries in /var/www no account owns: ",
		"/var/www/bob (root's, 0700): the home of a removed account bob — mp user add bob gives it back with its files, or remove it (rm -rf /var/www/bob)",
		"/var/www/uitest (group 1013, which no account has): the home of a removed account uitest — mp user add uitest gives it back",
		"/var/www/alex/old site.zip (owner 1012 and group 1013, which no account has): in the home of alex — give it to alex (chown -R alex: '/var/www/alex/old site.zip') or remove it (rm '/var/www/alex/old site.zip')",
		"/var/www/Old.Site (owner 1012, which no account has): give it to an account (chown -R <login>: /var/www/Old.Site) or remove it (rm -rf /var/www/Old.Site)",
		"/var/www/alex (root's, 0700): the home of the account alex, whose provision did not finish handing it back",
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
