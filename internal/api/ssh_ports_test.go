package api

import (
	"net/http"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
)

// doctorLine is the doctor's check of a name, nil when it has none.
func doctorLine(f *siteFixture, name string) *apitypes.Check {
	f.t.Helper()
	for _, c := range f.s.doctor(f.ctx).Checks {
		if c.Name == name {
			return &c
		}
	}
	return nil
}

// jails are the panel's two jail files as they were written last, the ports
// first.
func (f *siteFixture) jails() string {
	ports, _ := f.agent.File(fail2banPortsPath)
	text, _ := f.agent.File(fail2banJailPath)
	return ports + text
}

func jailSection(t *testing.T, jail, name string) string {
	t.Helper()
	_, rest, ok := strings.Cut(jail, "\n["+name+"]\n")
	if !ok {
		t.Fatalf("no [%s] in the jails:\n%s", name, jail)
	}
	body, _, _ := strings.Cut(rest, "\n\n")
	return "\n" + body + "\n"
}

// A ban for SSH closes the ports sshd is on; one the panel cannot read
// changes nothing in the jails, and with none ever known every port closes —
// never 22 because nothing better was at hand.
func TestSSHJailClosesTheRealPorts(t *testing.T) {
	f := newSiteFixture(t)
	f.agent.SSHPorts = &agent.SSHPortsResponse{Error: "sshd -T: exit code 255"}
	f.installFail2ban(t)
	if got := jailSection(t, f.jails(), "sshd"); !strings.Contains(got, "\nport = 1:65535") {
		t.Fatalf("no port known:\n%s", got)
	}
	if c := doctorLine(f, "ssh ports"); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "exit code 255") {
		t.Fatalf("doctor with no port known: %+v", c)
	}
	f.agent.SSHPorts = &agent.SSHPortsResponse{Ports: []int{2222, 2200}}
	f.s.followSSHPorts(f.ctx)
	if got := jailSection(t, f.jails(), "sshd"); !strings.Contains(got, "\nport = 2222,2200") {
		t.Fatalf("a port that came to be known:\n%s", got)
	}
	if c := doctorLine(f, "ssh ports"); c == nil || c.Status != "ok" || c.Detail != "2222, 2200" {
		t.Fatalf("doctor: %+v", c)
	}
	// The host does not tell any more: the jails stay word for word, so
	// fail2ban is not restarted.
	was := f.jails()
	for name, broken := range map[string]func(){
		"sshd refuses its configuration and does not run": func() { f.agent.SSHPorts = &agent.SSHPortsResponse{Error: "sshd -T: exit code 255"} },
		"the agent does not answer":                       func() { f.agent.SetFail("/v1/ssh/ports", "no answer") },
	} {
		broken()
		f.s.refreshFail2ban(f.ctx)
		if got := f.jails(); got != was {
			t.Errorf("%s: the jails changed:\n%s", name, got)
		}
		if c := doctorLine(f, "ssh ports"); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "2222, 2200") {
			t.Errorf("%s: doctor: %+v", name, c)
		}
	}
	// A port changed by hand reaches the jails within the hour; the same
	// ports write nothing.
	f.agent.SetFail("/v1/ssh/ports", "")
	f.agent.SSHPorts = &agent.SSHPortsResponse{Ports: []int{2022}, ConfigError: "Bad configuration option: Prot"}
	f.s.refreshed.Store(true)
	f.s.retryMoves(f.ctx)
	if got := jailSection(t, f.jails(), "sshd"); !strings.Contains(got, "\nport = 2022") {
		t.Fatalf("a port changed by hand:\n%s", got)
	}
	if c := doctorLine(f, "ssh ports"); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "would not start again") {
		t.Fatalf("doctor on a configuration sshd refuses: %+v", c)
	}
	sets := len(f.agent.ConfigSets())
	f.s.followSSHPorts(f.ctx)
	if got := f.agent.ConfigSets()[sets:]; len(got) > 0 {
		t.Fatalf("written again for the same ports: %+v", got)
	}
}

// The nginx jails close every port nginx answers on: phpMyAdmin's and the
// webmail's along with the sites', and udp while a site serves HTTP/3.
func TestNginxJailsCloseWhatNginxServes(t *testing.T) {
	f := newSiteFixture(t)
	f.installFail2ban(t)
	want := func(when, ports, protocol string) {
		t.Helper()
		for _, name := range []string{"nginx-http-auth", "nginx-botsearch"} {
			if got := jailSection(t, f.jails(), name); !strings.Contains(got, "\nport = "+ports+"\nprotocol = "+protocol+"\n") {
				t.Errorf("%s: [%s] does not close %s over %s:\n%s", when, name, ports, protocol, got)
			}
		}
	}
	want("nothing but sites", "80,443", "tcp")
	http3Site(t, f, true)
	want("a site with HTTP/3", "80,443", "tcp,udp")
	setHTTP3(t, f, false)
	want("without it again", "80,443", "tcp")
	for k, v := range map[string]string{settingPMAVersion: "5.2.3", settingPMAPort: "2083", settingPMAPHP: "8.4"} {
		if err := f.db.SetSetting(f.ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.s.saveMailConfig(f.ctx, mailConfig{Installed: true, Webmail: "mail.example.com", WebmailPort: 2096}); err != nil {
		t.Fatal(err)
	}
	// The change of the webmail's port, as its job and its removal end.
	f.s.firewallFollowsMail(f.ctx, t.Logf)
	want("the webmail and phpMyAdmin on ports", "80,443,2096,2083", "tcp")
}

// The table opens the ports sshd is on. While the host does not tell them the
// last known stay open, and with none known no table is loaded at all: one
// with 22 in it would shut out whoever comes by another port.
func TestFirewallOpensTheRealSSHPorts(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	f.agent.SSHPorts = &agent.SSHPortsResponse{Error: "sshd -T: exit code 255"}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 502 || !strings.Contains(detail, "exit code 255") || !strings.Contains(detail, "nothing is loaded") {
		t.Fatalf("enable with no port known: %d %q", code, detail)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingFirewall); v == "yes" || f.agent.NftTable != "" {
		t.Fatalf("a table was loaded without the port of SSH: %q\n%s", v, f.agent.NftTable)
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "deny", "port": "2222", "source": "203.0.113.0/24"}); code != 422 || !strings.Contains(detail, "cannot be told") {
		t.Fatalf("a deny that may be SSH's: %d %q", code, detail)
	}
	f.agent.SSHPorts = &agent.SSHPortsResponse{Ports: []int{2222}}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	if !strings.Contains(f.agent.NftTable, "tcp dport { 80, 443, 2222, 8443 } accept") {
		t.Fatalf("the table:\n%s", f.agent.NftTable)
	}
	f.agent.SSHPorts = &agent.SSHPortsResponse{Error: "sshd -T: exit code 255"}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "port": "9000"}); code != 201 {
		t.Fatalf("a rule while the port is not told: %d %q", code, detail)
	}
	if !strings.Contains(f.agent.NftTable, "tcp dport { 80, 443, 2222, 8443 } accept") {
		t.Fatalf("the last known port did not stay:\n%s", f.agent.NftTable)
	}
	// The guard looks after the last known port as well.
	if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "deny", "port": "2222"}); code != 422 || !strings.Contains(detail, "SSH (port 2222)") {
		t.Fatalf("a deny on the last known port: %d %q", code, detail)
	}
	var st apitypes.FirewallStatus
	f.call(http.MethodGet, "/firewall", nil, http.StatusOK, &st)
	if len(st.SSHPorts) != 1 || st.SSHPorts[0] != 2222 || !strings.Contains(st.SSHPortsError, "exit code 255") {
		t.Fatalf("status: %v %q", st.SSHPorts, st.SSHPortsError)
	}
	// Moved by hand: the table follows by itself.
	f.agent.SSHPorts = &agent.SSHPortsResponse{Ports: []int{22, 2022}}
	f.s.followSSHPorts(f.ctx)
	if !strings.Contains(f.agent.NftTable, "tcp dport { 22, 80, 443, 2022, 8443 } accept") {
		t.Fatalf("the table did not follow sshd:\n%s", f.agent.NftTable)
	}
	n := len(f.agent.Tools())
	f.s.followSSHPorts(f.ctx)
	if calls := firewallCalls(f, n); len(calls) > 0 {
		t.Fatalf("the same ports loaded the table again: %v", calls)
	}
}
