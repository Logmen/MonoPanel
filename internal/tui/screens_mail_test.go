package tui

import (
	"strings"
	"testing"

	"monopanel/internal/apitypes"
)

// The mail screen names the account the webmail runs in and warns of what
// shares it; the way out is offered only where the webmail is to leave: the
// account the panel made for it stays the webmail's.
func TestMailStatusNamesTheWebmailsAccount(t *testing.T) {
	const move = "--own-account"
	n := &apitypes.WebmailNeighbours{Sites: []string{"a.example.com", "b.example.com"}, Apps: []string{"bot"}, Shell: true}
	const what = "sites a.example.com, b.example.com; apps bot; shell"
	st := func(user string, own bool, shared *apitypes.WebmailNeighbours) *apitypes.MailStatus {
		return &apitypes.MailStatus{Installed: true, Webmail: "webmail.example.com", WebmailURL: "https://webmail.example.com/", WebmailUser: user, WebmailOwn: own, WebmailShared: shared}
	}
	for name, c := range map[string]struct {
		st   *apitypes.MailStatus
		want []string
		not  []string
	}{
		"to itself":           {st("webmail", true, nil), []string{"account webmail"}, []string{"!", move}},
		"shared":              {st("alex", false, n), []string{"account alex", what, "mp mail webmail webmail.example.com " + move}, nil},
		"its own, but shared": {st("webmail", true, n), []string{"account webmail", what, "keep nothing else in it"}, []string{move}},
		"an ordinary account": {st("", false, nil), []string{"Webmail: https://webmail.example.com/"}, []string{"account", "!"}},
	} {
		out := strings.Join(mailStatusLines(c.st), "\n")
		// The lines above the webmail's have a word of an account of their own.
		_, out, _ = strings.Cut(out, "\nWebmail: ")
		out = "Webmail: " + out
		for _, want := range c.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: %q is not said:\n%s", name, want, out)
			}
		}
		for _, not := range c.not {
			if strings.Contains(out, not) {
				t.Errorf("%s: %q is said:\n%s", name, not, out)
			}
		}
	}
}
