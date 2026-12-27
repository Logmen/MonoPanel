package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/phpmyadmin"
	"monopanel/internal/store"
)

// portsFixture is a panel on 8443 behind a running firewalld that has ports
// open; its config.yaml is a real file, which the fake agent writes.
func portsFixture(t *testing.T, ports ...string) (*siteFixture, *fakeFirewalld) {
	t.Helper()
	f, _ := newConfigFixture(t, nil)
	fw := newFakeFirewalld(true, ports...)
	f.agent.ToolHook = fw.hook
	return f, fw
}

func wantPorts(t *testing.T, fw *fakeFirewalld, when string, want map[string]bool) {
	t.Helper()
	for port, open := range want {
		if runtime, permanent := fw.state(port); runtime != open || permanent != open {
			t.Errorf("%s: %s open now %v, for good %v, want %v", when, port, runtime, permanent, open)
		}
	}
}

func ownPorts(f *siteFixture) string {
	v, err := f.db.GetSetting(f.ctx, settingFirewalldPorts)
	if errors.Is(err, store.ErrNotFound) {
		return "none yet"
	}
	return v
}

// The port the panel leaves closes in firewalld once the panel has started on
// the new one, not before: the session that moves it needs it until then.
func TestTheOldPanelPortClosesInFirewalld(t *testing.T) {
	f, fw := portsFixture(t, "8443/tcp", "3000/tcp") // mp setup opened the panel's
	port := freePort(t)
	to := fmt.Sprintf("%d/tcp", port)
	f.call(http.MethodPut, "/system/config", map[string]any{"listen": fmt.Sprintf(":%d", port)}, http.StatusOK, nil)
	wantPorts(t, fw, "before the restart", map[string]bool{"8443/tcp": true, to: true})
	f.s.firewalldFollowPorts(f.ctx, t.Logf) // the hourly look
	wantPorts(t, fw, "an hour later, still not restarted", map[string]bool{"8443/tcp": true, to: true})

	f.s.cfg.Web.Listen = fmt.Sprintf(":%d", port) // the start with the new config.yaml
	f.s.startupRefresh(f.ctx)
	wantPorts(t, fw, "after the restart", map[string]bool{"8443/tcp": false, to: true, "3000/tcp": true})
	if got := ownPorts(f); got != to {
		t.Errorf("the panel's ports: %q, want %q", got, to)
	}
	n := len(f.agent.Tools())
	f.s.firewalldFollowPorts(f.ctx, t.Logf)
	if calls := firewallCalls(f, n); len(calls) != 0 {
		t.Errorf("with nothing to close firewalld is asked all the same: %v", calls)
	}
}

// A move taken back before the restart closes the port the panel never
// listened on; so does one whose write to config.yaml failed. The panel's own
// port stays in both.
func TestAMoveTakenBackClosesItsPort(t *testing.T) {
	f, fw := portsFixture(t, "8443/tcp")
	first, second := freePort(t), freePort(t)
	for second == first {
		second = freePort(t)
	}
	a, b := fmt.Sprintf("%d/tcp", first), fmt.Sprintf("%d/tcp", second)
	set := func(listen string) {
		t.Helper()
		f.call(http.MethodPut, "/system/config", map[string]any{"listen": listen}, http.StatusOK, nil)
	}
	set(fmt.Sprintf(":%d", first))
	set(fmt.Sprintf(":%d", second))
	wantPorts(t, fw, "moved on", map[string]bool{"8443/tcp": true, a: false, b: true})
	set(":8443")
	wantPorts(t, fw, "taken back", map[string]bool{"8443/tcp": true, a: false, b: false})

	f.agent.Fail["/v1/panel/config"] = "read-only file system"
	if code, _ := fwCall(f, http.MethodPut, "/system/config", map[string]any{"listen": fmt.Sprintf(":%d", first)}); code < 400 {
		t.Fatalf("the write that failed: %d", code)
	}
	wantPorts(t, fw, "the write failed", map[string]bool{"8443/tcp": true, a: false})

	// The panel's own table forgets the port the same way.
	g, _ := newConfigFixture(t, nil)
	if err := g.db.SetSetting(g.ctx, settingFirewall, "yes"); err != nil {
		t.Fatal(err)
	}
	g.call(http.MethodPut, "/system/config", map[string]any{"listen": fmt.Sprintf(":%d", first)}, http.StatusOK, nil)
	if rules, _ := g.agent.File(nftRulesPath); !strings.Contains(rules, fmt.Sprint(first)) {
		t.Fatalf("the table does not open %d:\n%s", first, rules)
	}
	g.call(http.MethodPut, "/system/config", map[string]any{"listen": ":8443"}, http.StatusOK, nil)
	if rules, _ := g.agent.File(nftRulesPath); strings.Contains(rules, fmt.Sprint(first)) || !strings.Contains(rules, "8443") {
		t.Fatalf("the table still opens %d:\n%s", first, rules)
	}
}

// Between the opening of the new port and the write of config.yaml nothing
// names it: the hourly look must not close it there.
func TestAPortOnItsWayStaysOpen(t *testing.T) {
	f, fw := portsFixture(t, "8443/tcp")
	port := freePort(t)
	to := fmt.Sprintf("%d/tcp", port)
	looked := false
	f.agent.SetBefore(func(path string, _ []byte) {
		if path == "/v1/panel/config" && !looked {
			looked = true
			f.s.firewalldFollowPorts(f.ctx, t.Logf)
		}
	})
	f.call(http.MethodPut, "/system/config", map[string]any{"listen": fmt.Sprintf(":%d", port)}, http.StatusOK, nil)
	if !looked {
		t.Fatal("the write was not seen")
	}
	wantPorts(t, fw, "looked at while it was written", map[string]bool{"8443/tcp": true, to: true})
	if len(f.s.firewalldComing) != 0 {
		t.Errorf("still held: %v", f.s.firewalldComing)
	}
}

// What somebody else opened stays open: a port open for good before the panel
// came to it, a port sshd answers on, a port of the mail protocols, and every
// port while sshd's are not known or firewalld does not run.
func TestFirewalldKeepsWhatIsNotThePanels(t *testing.T) {
	port := freePort(t)
	to := fmt.Sprintf("%d/tcp", port)
	move := func(t *testing.T, f *siteFixture) {
		t.Helper()
		f.call(http.MethodPut, "/system/config", map[string]any{"listen": fmt.Sprintf(":%d", port)}, http.StatusOK, nil)
		f.s.cfg.Web.Listen = fmt.Sprintf(":%d", port)
	}
	t.Run("an administrator's port", func(t *testing.T) {
		f, fw := portsFixture(t, "8443/tcp", to)
		f.call(http.MethodPut, "/system/config", map[string]any{"listen": fmt.Sprintf(":%d", port)}, http.StatusOK, nil)
		f.call(http.MethodPut, "/system/config", map[string]any{"listen": ":8443"}, http.StatusOK, nil)
		wantPorts(t, fw, "taken back", map[string]bool{"8443/tcp": true, to: true})
	})
	t.Run("sshd's port", func(t *testing.T) {
		f, fw := portsFixture(t, "8443/tcp")
		move(t, f)
		f.agent.SSHPorts = &agent.SSHPortsResponse{Ports: []int{22, 8443}}
		f.s.firewalldFollowPorts(f.ctx, t.Logf)
		wantPorts(t, fw, "sshd on it", map[string]bool{"8443/tcp": true, to: true})
	})
	t.Run("sshd's ports not known", func(t *testing.T) {
		f, fw := portsFixture(t, "8443/tcp")
		move(t, f)
		// No port of sshd is known from before either.
		if err := f.db.DeleteSetting(f.ctx, settingSSHPorts); err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
		f.agent.SSHPorts = &agent.SSHPortsResponse{Error: "systemd does not answer"}
		var said []string
		f.s.firewalldFollowPorts(f.ctx, func(format string, args ...any) { said = append(said, fmt.Sprintf(format, args...)) })
		wantPorts(t, fw, "not known", map[string]bool{"8443/tcp": true, to: true})
		if len(said) == 0 || !strings.Contains(said[0], "stay open for now") {
			t.Errorf("said: %q", said)
		}
		f.agent.SSHPorts = nil
		f.s.firewalldFollowPorts(f.ctx, t.Logf)
		wantPorts(t, fw, "known again", map[string]bool{"8443/tcp": false, to: true})
	})
	t.Run("firewalld does not run", func(t *testing.T) {
		f, fw := portsFixture(t, "8443/tcp")
		move(t, f)
		fw.mu.Lock()
		fw.running = false
		fw.mu.Unlock()
		f.s.firewalldFollowPorts(f.ctx, t.Logf)
		wantPorts(t, fw, "stopped", map[string]bool{"8443/tcp": true})
		if got := ownPorts(f); !strings.Contains(got, "8443/tcp") {
			t.Errorf("the record went with it: %q", got)
		}
	})
	t.Run("the agent refuses", func(t *testing.T) {
		f, fw := portsFixture(t, "8443/tcp")
		move(t, f)
		f.agent.ToolHook = func(req agentReq) *agentRes {
			if strings.Contains(strings.Join(req.Args, " "), "--permanent --remove-port") {
				return &agentRes{ExitCode: 1, Output: "busy"}
			}
			return fw.hook(req)
		}
		f.s.firewalldFollowPorts(f.ctx, t.Logf)
		wantPorts(t, fw, "refused", map[string]bool{"8443/tcp": true})
		f.agent.ToolHook = fw.hook
		f.s.refreshed.Store(true)
		f.s.retryMoves(f.ctx)
		wantPorts(t, fw, "the next hour", map[string]bool{"8443/tcp": false, to: true})
	})
	t.Run("below 1024", func(t *testing.T) {
		f, fw := portsFixture(t, "444/tcp")
		f.s.cfg.Web.Listen = ":444"
		if err := f.db.SetSetting(f.ctx, settingFirewalldPorts, "444/tcp"); err != nil {
			t.Fatal(err)
		}
		move(t, f)
		var said []string
		f.s.firewalldFollowPorts(f.ctx, func(format string, args ...any) { said = append(said, fmt.Sprintf(format, args...)) })
		wantPorts(t, fw, "left to the administrator", map[string]bool{"444/tcp": true, to: true})
		if len(said) != 1 || !strings.Contains(said[0], "firewall-cmd --permanent --remove-port=444/tcp") {
			t.Errorf("said: %q", said)
		}
		if got := ownPorts(f); got != to {
			t.Errorf("the panel's ports: %q", got)
		}
	})
}

// The panel's port as mp setup opened it is taken for the panel's at the first
// look, once: a port opened by hand later is the administrator's.
func TestFirewalldPortsAreAdoptedOnce(t *testing.T) {
	f, fw := portsFixture(t)
	f.s.firewalldFollowPorts(f.ctx, t.Logf)
	if got := ownPorts(f); got != "" {
		t.Fatalf("with nothing open: %q", got)
	}
	fw.set("8443/tcp", true, true)
	f.s.firewalldFollowPorts(f.ctx, t.Logf)
	if got := ownPorts(f); got != "" {
		t.Fatalf("a port opened by hand later: %q", got)
	}

	g, gw := portsFixture(t, "8443/tcp")
	g.agent.ToolHook = func(req agentReq) *agentRes {
		if strings.Contains(strings.Join(req.Args, " "), "--query-port") {
			return &agentRes{ExitCode: 251, Output: "firewalld is reloading"}
		}
		return gw.hook(req)
	}
	g.s.firewalldFollowPorts(g.ctx, t.Logf)
	if got := ownPorts(g); got != "none yet" {
		t.Fatalf("a query that failed decided: %q", got)
	}
	g.agent.ToolHook = gw.hook
	g.s.firewalldFollowPorts(g.ctx, t.Logf)
	if got := ownPorts(g); got != "8443/tcp" {
		t.Fatalf("the next look: %q", got)
	}
}

// firewalld that comes back for the panel's table opens the panel's port as
// the panel's, SSH and the sites as nobody's.
func TestFirewalldThatReturnsKnowsThePanelsPort(t *testing.T) {
	f, fw := portsFixture(t)
	withFirewalld(f, fw)
	fw.running = false
	if err := f.db.SetSetting(f.ctx, settingFirewalldRetired, "1"); err != nil {
		t.Fatal(err)
	}
	if back, err := f.s.firewalldReturn(f.ctx); err != nil || !back {
		t.Fatalf("back %v, %v", back, err)
	}
	wantPorts(t, fw, "back", map[string]bool{"22/tcp": true, "80/tcp": true, "443/tcp": true, "8443/tcp": true})
	if got := ownPorts(f); got != "8443/tcp" {
		t.Errorf("the panel's ports: %q", got)
	}
}

// phpMyAdmin's port opens once the settings name it, moves with it, closes
// with it, and opens again with the next installation.
func TestPMAPortInFirewalld(t *testing.T) {
	f, my := newPMAFixture(t)
	fw := newFakeFirewalld(true, "8443/tcp")
	f.agent.ToolHook = func(req agentReq) *agentRes {
		if res := fw.hook(req); res != nil {
			return res
		}
		return my.hook(req)
	}
	def := fmt.Sprintf("%d/tcp", phpmyadmin.DefaultPort)
	f.pmaInstalled(map[string]any{})
	wantPorts(t, fw, "installed", map[string]bool{def: true, "8443/tcp": true})
	f.pmaInstalled(map[string]any{"port": 2090})
	wantPorts(t, fw, "moved", map[string]bool{def: false, "2090/tcp": true, "8443/tcp": true})
	// Closed by hand: a repair of the installation leaves it so.
	fw.set("2090/tcp", false, false)
	f.pmaInstalled(map[string]any{})
	wantPorts(t, fw, "repaired", map[string]bool{"2090/tcp": false})
	fw.set("2090/tcp", true, true)
	if job := f.pmaJob(http.MethodDelete, nil); job.Status != store.JobDone {
		t.Fatalf("remove: %s %s", job.Status, job.Error)
	}
	wantPorts(t, fw, "removed", map[string]bool{"2090/tcp": false, "8443/tcp": true})
	f.pmaInstalled(map[string]any{"port": 2090})
	wantPorts(t, fw, "installed again", map[string]bool{"2090/tcp": true, "8443/tcp": true})
}

// The webmail's port the same: with a change of the settings, with its site,
// and again with a webmail that comes back to it.
func TestWebmailPortInFirewalld(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	fw := newFakeFirewalld(true, "8443/tcp")
	hook := f.agent.ToolHook
	f.agent.ToolHook = func(req agentReq) *agentRes {
		if res := fw.hook(req); res != nil {
			return res
		}
		if hook != nil {
			return hook(req)
		}
		return nil
	}
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	wantPorts(t, fw, "installed", map[string]bool{"2096/tcp": true, "8443/tcp": true})
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 2097}, http.StatusOK, nil)
	wantPorts(t, fw, "moved", map[string]bool{"2096/tcp": false, "2097/tcp": true, "8443/tcp": true})
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 0}, http.StatusOK, nil)
	wantPorts(t, fw, "switched off", map[string]bool{"2097/tcp": false, "8443/tcp": true})
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_port": 2097}, http.StatusOK, nil)
	wantPorts(t, fw, "on again", map[string]bool{"2097/tcp": true})

	domain := f.s.loadMailConfig(f.ctx).Webmail
	if err := f.s.forgetWebmail(f.ctx, t.Logf, domain); err != nil {
		t.Fatal(err)
	}
	wantPorts(t, fw, "its site gone", map[string]bool{"2097/tcp": false, "8443/tcp": true})
	if v, err := f.db.GetSetting(f.ctx, settingWebmailPortReady); err == nil {
		t.Errorf("the host is still prepared for port %q: a webmail that comes back would stay closed", v)
	}
}
