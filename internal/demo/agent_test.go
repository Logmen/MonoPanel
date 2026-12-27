package demo

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/config"
)

// The panel's sshd drop-ins reload sshd only while it runs (TryReload): the
// pretend server starts no sshd for them, reloads one that runs, and holds
// the units to the real agent's service policy as it does for a reload.
func TestPretendConfigApplyTryReload(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	a := NewAgent(cfg, "", nil)
	ctx := context.Background()
	file := agent.FileSpec{Path: "/etc/ssh/sshd_config.d/30-monopanel-kex.conf", Content: "KexAlgorithms mlkem768x25519-sha256\n", Mode: 0o644}
	res, err := a.applyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{file}, TryReload: []string{"sshd.service"}})
	if err != nil || len(res.Reloaded) != 0 || a.st.Units["sshd.service"] != nil && a.st.Units["sshd.service"].Active {
		t.Fatalf("a stopped sshd: %+v %v", res, err)
	}
	a.mu.Lock()
	a.unit("sshd.service").start()
	a.mu.Unlock()
	file.Content = "KexAlgorithms sntrup761x25519-sha512\n"
	if res, err := a.applyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{file}, TryReload: []string{"sshd.service"}}); err != nil || !slices.Equal(res.Reloaded, []string{"sshd.service"}) {
		t.Fatalf("a running sshd: %+v %v", res, err)
	}
	if _, err := a.applyConfigSet(ctx, &agent.ApplyConfigSetRequest{TryReload: []string{"debug-shell.service"}, Force: true}); err == nil {
		t.Error("a unit the policy refuses")
	}
}

// The pretend mail server answers on the host's address as the real one
// would: not on the ports of a daemon the panel's configuration binds to
// the loopback (the mail setting listen=local), so that the doctor and the
// mail page of the demo say what they say on a real host.
func TestPretendMailListensWhereConfigured(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	a := NewAgent(cfg, "", nil)
	a.st.Packages["postfix"] = "3.8.6"
	if !a.reach("192.0.2.10", 25) || !a.reach("192.0.2.10", 993) {
		t.Fatal("every address: the mail ports answer outside")
	}
	a.put("/etc/postfix/main.cf", "myhostname = mail.example.com\ninet_interfaces = loopback-only\ninet_protocols = all\n", 0o644)
	if a.reach("192.0.2.10", 25) || a.reach("192.0.2.10", 587) || !a.reach("192.0.2.10", 993) {
		t.Fatal("postfix on the loopback, dovecot on every address")
	}
	a.put("/etc/dovecot/dovecot.conf", "protocols = imap pop3 lmtp sieve\nlisten = 127.0.0.1, ::1\n", 0o644)
	if a.reach("192.0.2.10", 993) || a.reach("192.0.2.10", 4190) {
		t.Fatal("dovecot on the loopback still answers outside")
	}
}

// The pretend server's unix accounts are its own: a login is free there
// although the machine the demo is prepared on has a user of that name (the
// developer's own, the example account's namesake), and taken once the
// pretend server has it, by a user or by a group alone.
func TestPretendUnixAccounts(t *testing.T) {
	a := NewAgent(config.Default(), "", nil)
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if u, taken := a.unixAccount(me.Username); u != nil || taken {
		t.Fatalf("%s of this machine is a user of the pretend one: %+v %v", me.Username, u, taken)
	}
	ctx := context.Background()
	if _, err := a.ensureUnixUser(ctx, &agent.EnsureUnixUserRequest{Login: me.Username, Home: "/var/www/" + me.Username}); err != nil {
		t.Fatal(err)
	}
	if u, taken := a.unixAccount(me.Username); u == nil || !taken || u.HomeDir != "/var/www/"+me.Username || u.Uid != "1001" {
		t.Fatalf("the account the pretend server made: %+v %v", u, taken)
	}
	if _, err := a.ensureGroup(ctx, &agent.EnsureGroupRequest{Name: "staff2"}); err != nil {
		t.Fatal(err)
	}
	if u, taken := a.unixAccount("staff2"); u != nil || !taken {
		t.Fatalf("a group: %+v %v", u, taken)
	}
}

// A PHP extension's package puts its module in the branch's extension_dir
// and takes it away again: the panel lists an extension as installed when
// its module is there, so the demo's would all pass for missing without it.
func TestPretendPHPPackageBringsItsModule(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	a := NewAgent(cfg, "", nil)
	ctx := context.Background()
	so := "/usr/lib/php/20240924/memcache.so"
	if _, err := a.pkg(ctx, &agent.PkgRequest{Action: "install", Packages: []string{"php8.4-memcache"}}); err != nil {
		t.Fatal(err)
	}
	st, err := a.stat(ctx, &agent.StatRequest{Paths: []string{so, "/usr/lib/php/20240924/pdo_mysql.so"}})
	if err != nil || !st.Entries[0].Exists || st.Entries[1].Exists {
		t.Fatalf("after the install: %+v %v", st, err)
	}
	if _, err := a.pkg(ctx, &agent.PkgRequest{Action: "remove", Packages: []string{"php8.4-memcache"}}); err != nil {
		t.Fatal(err)
	}
	if st, _ := a.stat(ctx, &agent.StatRequest{Paths: []string{so}}); st.Entries[0].Exists {
		t.Fatal("the module stays after the package's removal")
	}
}

// An upload that breaks off ends its fsop with a word, not by killing it: the
// temporary file is its own to remove.
func TestDemoTellsFsopToStop(t *testing.T) {
	cfg := config.Default()
	cfg.WWWRoot = t.TempDir()
	home := filepath.Join(cfg.WWWRoot, "alex")
	self := filepath.Join(t.TempDir(), "monopanel")
	if err := os.WriteFile(self, []byte("#!/bin/sh\ntrap 'rm part; exit 1' TERM\n: > part\nwhile :; do sleep 0.05; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	a := NewAgent(cfg, self, nil)
	a.st.Users["alex"] = &unixUser{Home: home}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd, err := a.fsop(ctx, "alex", "receive", "--", "x")
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		t.Fatal(err)
	}
	part := filepath.Join(home, "part")
	for range 500 {
		if _, err := os.Stat(part); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := cmd.Wait(); err == nil {
		t.Error("it went on to its end")
	}
	if _, err := os.Stat(part); err == nil {
		t.Error("it was killed: the part of the upload is still there")
	}
}
