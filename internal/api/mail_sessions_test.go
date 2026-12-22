package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/agent/confcheck"
)

// kicked are the mailboxes whose sessions the panel ended after the first
// from tool calls, in order.
func kicked(f *siteFixture, from int) []string {
	f.t.Helper()
	var out []string
	for _, tool := range f.agent.Tools()[from:] {
		if tool.Name != "doveadm" {
			continue
		}
		if len(tool.Args) != 2 || tool.Args[0] != "kick" {
			f.t.Fatalf("doveadm %v", tool.Args)
		}
		out = append(out, tool.Args[1])
	}
	return out
}

// Dovecot asks for the password once, when a client signs in: whoever knew
// the old one, or read a mailbox that is gone, went on over the connection
// they had. Every change that ends a mailbox's sign-in ends its open
// sessions too, once the users file says so, and nobody else's.
func TestMailChangesEndTheSessionsOfTheirMailboxes(t *testing.T) {
	f := newMailFixture(t)
	f.userWithPassword("bob", "secret-password", 1502)
	for domain, user := range map[string]string{"example.com": "alex", "example.org": "alex", "example.net": "bob"} {
		f.call(http.MethodPost, "/mail/domains", map[string]any{"name": domain, "user": user}, http.StatusCreated, nil)
		for _, local := range []string{"anna", "boris", "clara"} {
			f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": local + "@" + domain}, http.StatusCreated, nil)
		}
	}
	if got := kicked(f, 0); got != nil {
		t.Fatalf("new mailboxes ended the sessions of %v", got)
	}

	// A kick before the users file has its new state lets the client come
	// back with the old password; so does one within the second in which
	// dovecot last read the file (signInsSettle).
	var settled bool
	f.s.signInsSettle = func(time.Time) time.Duration { settled = true; return 0 }
	var gone string // what no line of the users file may start with at the kick
	f.agent.SetBefore(func(path string, body []byte) {
		var req agent.ToolRequest
		if path != "/v1/tool" || json.Unmarshal(body, &req) != nil || req.Name != "doveadm" {
			return
		}
		if users, _ := f.agent.File(dovecotUsers); strings.Contains(users, "\n"+gone) {
			t.Errorf("doveadm %v ran while the users file still had %q", req.Args, gone)
		}
		if !settled {
			t.Errorf("doveadm %v ran at once: dovecot may still sign in by the file it read this second", req.Args)
		}
	})
	line := func(address string) string {
		users, _ := f.agent.File(dovecotUsers)
		for _, l := range strings.Split(users, "\n") {
			if strings.HasPrefix(l, address+":") {
				return strings.Join(strings.SplitN(l, ":", 3)[:2], ":")
			}
		}
		t.Fatalf("%s is not in the users file:\n%s", address, users)
		return ""
	}
	for _, c := range []struct {
		name, method, path string
		body               map[string]any
		status             int
		watch              string
		want               []string
	}{
		{"a name", http.MethodPatch, "/mail/mailboxes/anna@example.com", map[string]any{"name": "Anna"}, http.StatusOK, "", nil},
		{"a quota", http.MethodPatch, "/mail/mailboxes/anna@example.com", map[string]any{"quota_mb": 5}, http.StatusOK, "", nil},
		{"an alias", http.MethodPost, "/mail/aliases", map[string]any{"address": "info@example.com", "destinations": []string{"anna@example.com"}}, http.StatusCreated, "", nil},
		{"a new password", http.MethodPatch, "/mail/mailboxes/anna@example.com", map[string]any{"password": "another-Secret-1"}, http.StatusOK, "anna@example.com", []string{"anna@example.com"}},
		{"a mailbox disabled", http.MethodPatch, "/mail/mailboxes/anna@example.com", map[string]any{"active": false}, http.StatusOK, "anna@example.com", []string{"anna@example.com"}},
		{"a disabled mailbox deleted", http.MethodDelete, "/mail/mailboxes/anna@example.com", nil, http.StatusNoContent, "", nil},
		{"a mailbox deleted", http.MethodDelete, "/mail/mailboxes/boris@example.com", nil, http.StatusNoContent, "boris@example.com", []string{"boris@example.com"}},
		{"a mail domain disabled", http.MethodPatch, "/mail/domains/example.org", map[string]any{"active": false}, http.StatusOK, "anna@example.org", []string{"anna@example.org", "boris@example.org", "clara@example.org"}},
		{"and enabled again", http.MethodPatch, "/mail/domains/example.org", map[string]any{"active": true}, http.StatusOK, "", nil},
		{"a mail domain deleted", http.MethodDelete, "/mail/domains/example.org", nil, http.StatusNoContent, "anna@example.org", []string{"anna@example.org", "boris@example.org", "clara@example.org"}},
		{"an account deleted", http.MethodDelete, "/users/bob", nil, http.StatusAccepted, "anna@example.net", []string{"anna@example.net", "boris@example.net", "clara@example.net"}},
	} {
		calls := len(f.agent.Tools())
		settled, gone = false, "\x00"
		if c.watch != "" {
			gone = line(c.watch)
		}
		f.call(c.method, c.path, c.body, c.status, nil)
		f.settle()
		if got := kicked(f, calls); !slices.Equal(got, c.want) {
			t.Errorf("%s ended the sessions of %v, want %v", c.name, got, c.want)
		}
	}
	if users, _ := f.agent.File(dovecotUsers); !strings.Contains(users, "\nclara@example.com:") {
		t.Fatalf("the mailbox nobody touched:\n%s", users)
	}
}

// The change is made whatever becomes of the sessions: a dovecot that does
// not answer is said in the log, once and with the command that ends them,
// and "no such session" (dovecot 2.3 exits 68) is no failure.
func TestMailSessionsThatDoNotEndFailNothing(t *testing.T) {
	f := newMailFixture(t)
	logs := &logBuffer{}
	f.s.log = slog.New(slog.NewTextHandler(logs, nil))
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	answer := agent.ToolResponse{}
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name != "doveadm" {
			return nil
		}
		return &answer
	}
	disable := func(want ...string) {
		t.Helper()
		for _, local := range []string{"anna", "boris"} {
			f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": local + "@example.com"}, http.StatusCreated, nil)
		}
		calls := len(f.agent.Tools())
		f.call(http.MethodPatch, "/mail/domains/example.com", map[string]any{"active": false}, http.StatusOK, nil)
		if got := kicked(f, calls); !slices.Equal(got, want) {
			t.Errorf("doveadm kick ran for %v, want %v", got, want)
		}
		if users, _ := f.agent.File(dovecotUsers); strings.Contains(users, "@example.com:") {
			t.Errorf("the disabled domain's mailboxes still sign in:\n%s", users)
		}
		f.call(http.MethodPatch, "/mail/domains/example.com", map[string]any{"active": true}, http.StatusOK, nil)
		for _, local := range []string{"anna", "boris"} {
			f.call(http.MethodDelete, "/mail/mailboxes/"+local+"@example.com", nil, http.StatusNoContent, nil)
		}
	}
	const warning = "their open sessions were not ended"

	answer = agent.ToolResponse{ExitCode: 68, Output: "no users kicked\n"}
	disable("anna@example.com", "boris@example.com")
	if s := logs.String(); strings.Contains(s, warning) {
		t.Fatalf("mailboxes without a session are a warning:\n%s", s)
	}
	answer = agent.ToolResponse{ExitCode: 75, Output: "Error: net_connect_unix(anvil) failed: No such file or directory"}
	disable("anna@example.com")
	if s := logs.String(); !strings.Contains(s, warning) || !strings.Contains(s, "anna@example.com, boris@example.com") || !strings.Contains(s, "doveadm kick <address>") {
		t.Fatalf("the log does not name the sessions left:\n%s", s)
	}
}

// The wait ends with the second of the change, never before it.
func TestUntilNextSecond(t *testing.T) {
	for _, at := range []time.Time{time.Unix(1700000000, 0), time.Unix(1700000000, 1), time.Unix(1700000000, 999999999)} {
		end := at.Add(untilNextSecond(at))
		if end.Unix() != at.Unix()+1 || end.Nanosecond() > int(100*time.Millisecond) {
			t.Errorf("%s: the wait ends at %s", at.Format(time.StampNano), end.Format(time.StampNano))
		}
	}
}

// The lookup tables name every account's domains, mailboxes and forwarding
// addresses: the daemon that reads them does, no account of the server.
func TestMailTablesAreTheirDaemonsToRead(t *testing.T) {
	f := newMailFixture(t)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "anna@example.com"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "info@example.com", "destinations": []string{"outside@example.net"}}, http.StatusCreated, nil)

	named := 0
	for _, p := range f.agent.Files() {
		if !strings.HasPrefix(p, postfixMapsDir+"/") && !strings.HasPrefix(p, dkimDir+"/") && p != dovecotUsers {
			continue
		}
		spec, _ := f.agent.FileSpec(p)
		// What the real agent asks of it.
		if err := confcheck.CheckOwnership(p, spec.Owner, spec.Group, spec.Mode); err != nil {
			t.Errorf("the agent refuses %s: %v", p, err)
		}
		if strings.Contains(spec.Content, "example.com") || strings.Contains(spec.Content, "example\\.com") {
			named++
			if spec.Mode&0o007 != 0 || (spec.Mode&0o040 != 0 && spec.Group == "") {
				t.Errorf("%s names the server's domains or addresses and is %04o %s:%s", p, spec.Mode, spec.Owner, spec.Group)
			}
		}
	}
	if named < 7 {
		t.Fatalf("only %d of the tables name anything: %v", named, f.agent.Files())
	}

	// A host an earlier version set up gets them closed at the first start,
	// by one render, and none after it.
	sets, calls := 0, 0
	renders := func() int {
		n := 0
		for _, set := range f.agent.ConfigSets()[sets:] {
			if set.Origin == "mail:data" {
				n++
			}
		}
		return n
	}
	if err := f.db.DeleteSetting(f.ctx, settingMailTables); err != nil {
		t.Fatal(err)
	}
	sets, calls = len(f.agent.ConfigSets()), len(f.agent.Tools())
	f.s.closeMailTables(f.ctx)
	if renders() != 1 {
		t.Fatalf("%d renders at the first start, want one", renders())
	}
	compiled := 0
	for _, tool := range f.agent.Tools()[calls:] {
		if tool.Name == "postmap" {
			compiled++
		}
	}
	if compiled != 5 {
		t.Fatalf("%d tables were compiled again, want all five", compiled)
	}
	f.s.closeMailTables(f.ctx)
	if renders() != 1 {
		t.Fatal("the next start rendered again")
	}

	// A render that fails is tried again within the hour.
	if err := f.db.DeleteSetting(f.ctx, settingMailTables); err != nil {
		t.Fatal(err)
	}
	f.agent.CheckFails = map[string]string{"/usr/sbin/postfix": "postfix/postconf: fatal: bad boolean"}
	f.s.closeMailTables(f.ctx)
	f.agent.CheckFails = nil
	if v, _ := f.db.GetSetting(f.ctx, settingMailTables); v == mailTables {
		t.Fatal("a failed render counts as done")
	}
	f.s.refreshed.Store(true)
	f.s.retryMoves(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingMailTables); v != mailTables {
		t.Fatal("the hourly retry did not render")
	}
}

// mailRenders counts the renders of the mail configuration from the n-th
// config/apply on.
func mailRenders(f *siteFixture, n int) int { return len(setsOf(f, n, "mail:data")) }

// The start of the API closes the tables an earlier version left, and does
// it again when that version came back meanwhile: a rollback's next mail
// change writes them for every account to read, and the upgrade after it
// finds the first one's work marked done.
func TestTheStartClosesTheMailTables(t *testing.T) {
	f := newMailFixture(t)
	f.agent.StatWritten = true
	table := postfixMapsDir + "/mailboxes"
	open := func() bool {
		spec, _ := f.agent.FileSpec(table)
		return spec.Mode != confcheck.DaemonTableMode
	}

	f.agent.Chmod(table, 0o644)
	if err := f.db.DeleteSetting(f.ctx, settingMailTables); err != nil {
		t.Fatal(err)
	}
	sets := len(f.agent.ConfigSets())
	f.s.startupRefresh(f.ctx)
	if n := mailRenders(f, sets); n != 1 || open() {
		t.Fatalf("the first start: %d renders, the table open: %v", n, open())
	}
	sets = len(f.agent.ConfigSets())
	f.s.startupRefresh(f.ctx)
	if n := mailRenders(f, sets); n != 0 {
		t.Fatalf("the next start rendered %d times with nothing to close", n)
	}

	f.agent.Chmod(table, 0o644)
	sets = len(f.agent.ConfigSets())
	f.s.startupRefresh(f.ctx)
	if n := mailRenders(f, sets); n != 1 || open() {
		t.Fatalf("the start after a rollback: %d renders, the table open: %v", n, open())
	}
}

// With signing switched off opendkim's tables are no longer rendered: what
// they held, the domains of all accounts, goes, and they are closed. They
// stay for an opendkim that still runs on them, and a server that never
// signed gets none.
func TestSigningOffEmptiesTheKeyTables(t *testing.T) {
	f := newMailFixture(t)
	f.agent.StatWritten = true
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	tables := []string{dkimDir + "/KeyTable", dkimDir + "/SigningTable"}
	for _, p := range tables {
		if text, _ := f.agent.File(p); !strings.Contains(text, "example.com") {
			t.Fatalf("%s names no domain to begin with:\n%s", p, text)
		}
		f.agent.Chmod(p, 0o644)
	}
	f.call(http.MethodPut, "/mail/settings", map[string]any{"dkim": false}, http.StatusOK, nil)
	for _, p := range tables {
		spec, ok := f.agent.FileSpec(p)
		if !ok || strings.Contains(spec.Content, "example.com") || spec.Mode != confcheck.DaemonTableMode || spec.Group != "opendkim" {
			t.Errorf("%s with signing off: %v %04o %s\n%s", p, ok, spec.Mode, spec.Group, spec.Content)
		}
	}
	f.call(http.MethodPut, "/mail/settings", map[string]any{"dkim": true}, http.StatusOK, nil)
	for _, p := range tables {
		if text, _ := f.agent.File(p); !strings.Contains(text, "example.com") {
			t.Errorf("%s with signing on again:\n%s", p, text)
		}
	}

	g := newSiteFixture(t)
	g.agent.StatWritten = true
	g.s.closeKeyTables(g.ctx)
	for _, p := range tables {
		if _, ok := g.agent.File(p); ok {
			t.Errorf("a server that never signed got %s", p)
		}
	}
}

// When the time of the change ends between two mailboxes, the log names
// every one whose sessions go on, not only the one at hand.
func TestMailSessionsLeftAreAllNamed(t *testing.T) {
	f := newMailFixture(t)
	logs := &logBuffer{}
	f.s.log = slog.New(slog.NewTextHandler(logs, nil))
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name == "doveadm" && req.Args[1] == "anna@example.com" {
			cancel()
		}
		return nil
	}
	var said []string
	f.s.endMailSessions(ctx, func(format string, args ...any) { said = append(said, fmt.Sprintf(format, args...)) },
		[]string{"anna@example.com", "boris@example.com", "clara@example.com"})
	for where, text := range map[string]string{"the journal": logs.String(), "the job's log": strings.Join(said, "\n")} {
		if !strings.Contains(text, "boris@example.com, clara@example.com") {
			t.Errorf("%s does not name the mailboxes left:\n%s", where, text)
		}
	}
}
