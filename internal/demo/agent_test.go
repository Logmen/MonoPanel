package demo

import (
	"context"
	"slices"
	"testing"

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
