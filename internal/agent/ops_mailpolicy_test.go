package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"monopanel/internal/mailpolicy"
	"monopanel/internal/nft"
)

// The probe asks where postfix reaches the policy on this OS family — the
// caller names nothing — and says why it got no answer.
func TestMailPolicyProbe(t *testing.T) {
	for rel, want := range map[string]string{debian13: mailpolicy.SocketPath, alma9: mailpolicy.TCPAddress} {
		s := policyServer(t, rel)
		res, err := s.mailPolicyProbe(context.Background(), &struct{}{})
		if err != nil {
			t.Fatal(err)
		}
		if res.Listener != want {
			t.Errorf("%s: asked %s, want %s", rel, res.Listener, want)
		}
		if rel == debian13 && (res.OK || res.Error == "") {
			t.Errorf("%s: no policy runs on this machine, yet: %+v", rel, res)
		}
	}
}

// fakeNft has the agent run a script for nft: it lists the tables named and
// knows no other.
func fakeNft(t *testing.T, script string) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "nft")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := nft.Command
	nft.Command = func() string { return bin }
	t.Cleanup(func() { nft.Command = old })
}

// On EL the probe looks at the guard's table itself: its unit is a oneshot
// that stays active whatever empties nft's rules afterwards. Debian has no
// guard, and nft is not asked.
func TestMailPolicyProbeLooksAtTheGuard(t *testing.T) {
	for name, c := range map[string]struct{ rel, script, guard, problem string }{
		"loaded":                {alma9, `[ "$*" = "list table inet monopanel_mailguard" ] && echo "table inet monopanel_mailguard {}"`, GuardLoaded, ""},
		"flushed":               {alma9, `echo "Error: No such file or directory" >&2; exit 1`, GuardMissing, ""},
		"nft fails":             {alma9, `echo "Error: Could not process rule: Operation not permitted" >&2; exit 1`, "", "Operation not permitted"},
		"Debian needs no guard": {debian13, `exit 1`, "", ""},
	} {
		fakeNft(t, c.script)
		res, err := policyServer(t, c.rel).mailPolicyProbe(context.Background(), &struct{}{})
		if err != nil {
			t.Fatal(err)
		}
		if res.Guard != c.guard || !strings.Contains(res.GuardError, c.problem) || (c.problem == "") != (res.GuardError == "") {
			t.Errorf("%s: %q %q", name, res.Guard, res.GuardError)
		}
	}
}

// The probe reads main.cf — postfix asks the policy only where its milter
// lists begin with it (review r2 F1) — and on EL makes sure that what
// listens on the port is systemd's socket, not an account's process that
// took the port (reviews r1 F2, r2 F4/F10).
func TestMailPolicyProbeChecksMainCfAndTheListener(t *testing.T) {
	dir := t.TempDir()
	s := policyServer(t, alma9)
	s.mainCFPath = filepath.Join(dir, "main.cf")
	el := mailpolicy.ListenerFor(false)
	if err := os.WriteFile(s.mainCFPath, []byte("smtpd_milters = "+el.MilterToken()+", inet:127.0.0.1:8891\nnon_smtpd_milters = "+el.MilterToken()+", inet:127.0.0.1:8891\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	proc := filepath.Join(dir, "proc", "net")
	if err := os.MkdirAll(proc, 0o755); err != nil {
		t.Fatal(err)
	}
	s.procRootPath = dir
	squatter := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:22BA 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 3001 1 0000000000000000 100 0 0 10 0\n"
	if err := os.WriteFile(filepath.Join(proc, "tcp"), []byte(squatter), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := s.mailPolicyProbe(context.Background(), &struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Configured || res.OK || !strings.Contains(res.Error, "uid 1000 listens on 127.0.0.1:8890") || res.NoListener {
		t.Errorf("an account on the policy's port: %+v", res)
	}
	// Nothing on the port at all: a restart of the socket unit mends that
	// (NoListener), and the API does it.
	if err := os.WriteFile(filepath.Join(proc, "tcp"), []byte("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res, _ := s.mailPolicyProbe(context.Background(), &struct{}{}); res.OK || !res.NoListener || !strings.Contains(res.Error, "nothing listens on 127.0.0.1:8890") {
		t.Errorf("nothing on the policy's port: %+v", res)
	}
	if err := os.WriteFile(s.mainCFPath, []byte("smtpd_milters = inet:127.0.0.1:8891\nnon_smtpd_milters = inet:127.0.0.1:8891\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res, _ := s.mailPolicyProbe(context.Background(), &struct{}{}); res.Configured || !strings.Contains(res.ConfigError, "smtpd_milters does not begin with") {
		t.Errorf("main.cf without the policy: %+v", res)
	}
}
