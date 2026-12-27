package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"monopanel/internal/agent"
)

// dovecotRun is dovecot on the fake host: its master makes the sockets in
// the run directory anew at every reload, each as dovecot.conf has it or,
// where that does not name it, open to everybody.
type dovecotRun struct {
	f       *siteFixture
	reloads int
}

func runDovecot(f *siteFixture) *dovecotRun {
	f.t.Helper()
	d := &dovecotRun{f: f}
	if err := os.MkdirAll(f.s.hostPath(dovecotRunDir), 0o755); err != nil {
		f.t.Fatal(err)
	}
	conf, _ := f.agent.File(dovecotConf)
	d.sockets(conf)
	f.agent.SetBefore(func(p string, body []byte) {
		var req agent.ApplyConfigSetRequest
		if p != "/v1/config/apply" || json.Unmarshal(body, &req) != nil || !slices.Contains(req.Reload, dovecotService) {
			return
		}
		if len(f.agent.CheckFails) > 0 {
			return // refused before any reload
		}
		conf, changed := "", req.Force
		for _, file := range req.Files {
			old, ok := f.agent.File(file.Path)
			changed = changed || !ok || old != file.Content
			if file.Path == dovecotConf {
				conf = file.Content
			}
		}
		if changed {
			d.reloads++
			d.sockets(conf)
		}
	})
	return d
}

func (d *dovecotRun) sockets(conf string) {
	for _, name := range dovecotSockets {
		mode := os.FileMode(0o666)
		if strings.Contains(conf, "\n  unix_listener "+name+" {\n    mode = 0600\n") {
			mode = 0o600
		}
		d.socket(name, mode)
	}
}

func (d *dovecotRun) socket(name string, mode os.FileMode) {
	p := filepath.Join(d.f.s.hostPath(dovecotRunDir), name)
	os.Remove(p) //nolint:errcheck // not there the first time
	if err := syscall.Mknod(p, syscall.S_IFSOCK|0o600, 0); err != nil {
		d.f.t.Error(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		d.f.t.Error(err)
	}
}

// openDovecotTemplate is a template of dovecot.conf as every version before
// 0.9.18 had it: with no word on the sockets dovecot makes by itself, but
// for auth-userdb.
func openDovecotTemplate(f *siteFixture, name string) string {
	f.t.Helper()
	src := builtin(f.t, f.s.render, name)
	for _, s := range dovecotSockets {
		if s != "auth-userdb" {
			src = strings.ReplaceAll(src, "  unix_listener "+s+" {\n", "  unix_listener /var/spool/postfix/private/was-"+s+" {\n")
		}
	}
	return src
}

// Dovecot's own sockets were open to every account of the server. A server
// that is updated gets them closed by the first start of this version, with
// one render and one reload of dovecot and no more after it, for dovecot
// 2.3 and 2.4 alike.
func TestTheStartClosesDovecotsSockets(t *testing.T) {
	for _, tc := range []struct{ version, template string }{
		{"1:2.3.21+dfsg1-3", "mail/dovecot.conf.tmpl"},
		{"1:2.4.1+dfsg1-6", "mail/dovecot24.conf.tmpl"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			f := newMailFixtureWith(t, map[string]string{"dovecot-core": tc.version})
			if got := f.doctorCheck("mail sockets"); got != "" {
				t.Fatalf("dovecot does not run, and the doctor says %q", got)
			}
			d := runDovecot(f)
			if open := f.s.openMailSockets(); open != nil {
				t.Fatalf("a new server has %v open", open)
			}

			// As the earlier version left it.
			f.override(tc.template, openDovecotTemplate(f, tc.template))
			if err := f.s.applyMailConfig(f.ctx, nil, false); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(f.s.cfg.TemplatesDir, tc.template)); err != nil {
				t.Fatal(err)
			}
			if err := f.db.DeleteSetting(f.ctx, settingMailSockets); err != nil {
				t.Fatal(err)
			}
			was := []string{"dns-client", "imap-urlauth", "indexer", "lmtp"}
			if open := f.s.openMailSockets(); !slices.Equal(open, was) {
				t.Fatalf("the earlier version has %v open, want %v", open, was)
			}
			if got := f.doctorCheck("mail sockets"); got != "warn: every account of the server can connect to dovecot's own sockets dns-client, imap-urlauth, indexer, lmtp in /run/dovecot; mp mail apply closes them" {
				t.Fatalf("the doctor: %q", got)
			}

			start := func(renders, reloads int, what string) {
				t.Helper()
				sets, before := len(f.agent.ConfigSets()), d.reloads
				f.s.startupRefresh(f.ctx)
				if n := mailRenders(f, sets); n != renders || d.reloads-before != reloads {
					t.Fatalf("%s: %d renders and %d reloads of dovecot, want %d and %d", what, n, d.reloads-before, renders, reloads)
				}
				if open := f.s.openMailSockets(); open != nil {
					t.Fatalf("%s: %v are still open", what, open)
				}
			}
			start(1, 1, "the first start")
			start(0, 0, "the next start")
			if got := f.doctorCheck("mail sockets"); got != "" {
				t.Fatalf("closed, and the doctor says %q", got)
			}

			// A render that wrote dovecot.conf and failed at the reload: the
			// file has the lines, the running dovecot does not.
			if err := f.db.DeleteSetting(f.ctx, settingMailSockets); err != nil {
				t.Fatal(err)
			}
			d.sockets("")
			start(1, 1, "the start after a reload that failed")
		})
	}
}

// After a rollback the earlier version's next mail change opens the sockets
// again, and the upgrade that follows closes them again; a render that fails
// is tried again within the hour.
func TestDovecotsSocketsAreClosedAgain(t *testing.T) {
	f := newMailFixture(t)
	d := runDovecot(f)
	const template = "mail/dovecot.conf.tmpl"
	marker, _ := f.db.GetSetting(f.ctx, settingMailSockets)
	if marker == "" {
		t.Fatal("the render did not record its template")
	}
	f.override(template, openDovecotTemplate(f, template))
	if err := f.s.applyMailConfig(f.ctx, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(f.s.cfg.TemplatesDir, template)); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetSetting(f.ctx, settingMailSockets, marker); err != nil {
		t.Fatal(err)
	}
	if len(f.s.openMailSockets()) == 0 {
		t.Fatal("the rollback left the sockets closed")
	}

	f.agent.CheckFails = map[string]string{"/usr/bin/doveconf": "doveconf: Fatal: Error in configuration file"}
	f.s.closeMailSockets(f.ctx)
	if len(f.s.openMailSockets()) == 0 {
		t.Fatal("a configuration dovecot refused closed the sockets")
	}
	f.agent.CheckFails = nil
	f.s.refreshed.Store(true)
	before := d.reloads
	f.s.retryMoves(f.ctx)
	if open := f.s.openMailSockets(); open != nil || d.reloads != before+1 {
		t.Fatalf("the hourly retry left %v open after %d reloads", open, d.reloads-before)
	}
}

// A server with its own copy of the template keeps what the copy says: it
// is rendered once, not at every start and every hour, and the doctor names
// the sockets, the copy and what to do.
func TestDovecotsSocketsOfAnOwnTemplate(t *testing.T) {
	f := newMailFixture(t)
	const template = "mail/dovecot.conf.tmpl"
	p := f.override(template, openDovecotTemplate(f, template))
	d := runDovecot(f)
	d.sockets("")
	if err := f.db.DeleteSetting(f.ctx, settingMailSockets); err != nil {
		t.Fatal(err)
	}
	sets := len(f.agent.ConfigSets())
	f.s.closeMailSockets(f.ctx)
	if n := mailRenders(f, sets); n != 1 {
		t.Fatalf("%d renders from the copy, want one", n)
	}
	reloads := d.reloads
	f.s.closeMailSockets(f.ctx)
	f.s.refreshed.Store(true)
	f.s.retryMoves(f.ctx)
	if n := mailRenders(f, sets); n != 1 || d.reloads != reloads {
		t.Fatalf("%d renders and %d more reloads for a copy that leaves the sockets open", n, d.reloads-reloads)
	}
	want := "warn: every account of the server can connect to dovecot's own sockets dns-client, imap-urlauth, indexer, lmtp in /run/dovecot; the override " + p +
		" leaves them as dovecot has them: mp config templates diff mail/dovecot.conf.tmpl shows the service blocks that close them, then mp mail apply"
	if got := f.doctorCheck("mail sockets"); got != want {
		t.Fatalf("the doctor:\n got %q\nwant %q", got, want)
	}

	// The copy with the lines taken over: the next render closes them.
	f.override(template, builtin(t, f.s.render, template)+"# mine\n")
	f.s.closeMailSockets(f.ctx)
	if open := f.s.openMailSockets(); open != nil {
		t.Fatalf("the corrected copy leaves %v open", open)
	}
	if got := f.doctorCheck("mail sockets"); got != "" {
		t.Fatalf("closed, and the doctor says %q", got)
	}
}
