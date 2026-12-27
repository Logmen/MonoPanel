package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

func (f *siteFixture) tableState() string {
	f.t.Helper()
	var st apitypes.FirewallStatus
	f.call(http.MethodGet, "/firewall", nil, http.StatusOK, &st)
	return st.Table
}

// withFirewalld puts a firewalld on the host that systemd starts and stops.
func withFirewalld(f *siteFixture, fw *fakeFirewalld) {
	f.agent.ToolHook = fw.hook
	f.agent.SetBefore(func(path string, body []byte) {
		var req agent.ServiceRequest
		if path != "/v1/service" || json.Unmarshal(body, &req) != nil || req.Unit != firewalldUnit {
			return
		}
		fw.mu.Lock()
		defer fw.mu.Unlock()
		switch req.Action {
		case "start":
			// What was open for good is open again, nothing else.
			fw.running, fw.runtime = true, map[string]bool{}
			for p := range fw.permanent {
				fw.runtime[p] = true
			}
		case "stop":
			fw.running = false
		}
	})
}

// monopanel-firewall.service stays active when something else empties nft's
// rules: the status and the doctor look at the table itself, and one command
// puts it back.
func TestFirewallTableIsLookedAt(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	if got := f.tableState(); got != apitypes.FirewallTableOff {
		t.Fatalf("never enabled: %s", got)
	}
	if c := doctorLine(f, "firewall table"); c == nil || c.Status != "ok" || !strings.Contains(c.Detail, "knows of nothing that filters") {
		t.Fatalf("doctor, never enabled: %+v", c)
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	loaded := f.agent.NftTable
	apply := func() {
		t.Helper()
		if code, detail := fwCall(f, http.MethodPost, "/firewall/apply", nil); code != 200 {
			t.Fatalf("apply: %d %q", code, detail)
		}
		if got := f.tableState(); got != apitypes.FirewallTableLoaded {
			t.Fatalf("after an apply: %s", got)
		}
	}
	for _, c := range []struct {
		name          string
		put           func()
		state, status string
		says          string
	}{
		{"as loaded", func() {}, "loaded", "ok", "as the panel wrote it"},
		{"nft flush ruleset", func() { f.agent.SetNftTable("") }, "missing", "fail", "mp firewall apply"},
		{"a rule put in by hand", func() { f.agent.SetNftTable(strings.Replace(loaded, "iif \"lo\" accept", "accept", 1)) }, "changed", "warn", "changed by hand"},
		{"sshd moved", func() { f.agent.SSHPorts = &agent.SSHPortsResponse{Ports: []int{2222}} }, "outdated", "warn", "mp firewall apply"},
		{"nft that does not answer", func() { f.agent.ToolOutput["nft"] = ""; f.agent.MissingTools = map[string]bool{"nft": true} }, "unknown", "warn", "cannot tell"},
	} {
		apply()
		c.put()
		if got := f.tableState(); got != c.state {
			t.Errorf("%s: %s, want %s", c.name, got, c.state)
		}
		if l := doctorLine(f, "firewall table"); l == nil || l.Status != c.status || !strings.Contains(l.Detail, c.says) {
			t.Errorf("%s: doctor: %+v", c.name, l)
		}
	}
	f.agent.MissingTools = nil
	delete(f.agent.ToolOutput, "nft")
	apply()
	// Another version of nft may list the same rules in other words.
	f.agent.SetNftTable(strings.ReplaceAll(f.agent.NftTable, "priority 0", "priority filter"))
	f.agent.PackageVersions = map[string]string{"nftables": "1.1.9"}
	if got := f.tableState(); got != apitypes.FirewallTableLoaded {
		t.Errorf("another version of nft: %s", got)
	}
}

// nftListing is a listing of the panel's table in nft's own words, of sets
// and chains in the order they were made.
func nftListing(parts ...string) string {
	return "table inet monopanel {\n" + strings.Join(parts, "\n") + "}\n"
}

// nft lists the chains of a table in the order they were made: the ones an
// update adds to the table that is loaded come last, until the next boot
// makes them all afresh in the order of the file. That, and counters that
// count, is no change by hand; a rule more, fewer or in another place is.
func TestFirewallTableIsTheSameAfterABoot(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	const (
		banned  = "\tset banned4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}\n"
		denied  = "\tchain denied {\n\t\tip saddr 203.0.113.7 drop\n\t}\n"
		input   = "\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tiif \"lo\" accept\n\t\tct state established,related accept\n\t\ttcp dport { 22, 80, 443, 8443 } counter packets 3 bytes 180 accept\n\t}\n"
		forward = "\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n\t}\n"
	)
	var listing atomic.Value
	listing.Store(nftListing(banned, input, forward, denied))
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name == "nft" && slices.Equal(req.Args, []string{"list", "table", "inet", "monopanel"}) {
			return &agent.ToolResponse{Output: listing.Load().(string)}
		}
		return nil
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	for _, c := range []struct{ name, listing, want string }{
		{"as loaded", nftListing(banned, input, forward, denied), apitypes.FirewallTableLoaded},
		{"after a boot", nftListing(banned, denied, input, forward), apitypes.FirewallTableLoaded},
		{"a counter that counts", nftListing(banned, denied, strings.Replace(input, "packets 3 bytes 180", "packets 4096 bytes 991234", 1), forward), apitypes.FirewallTableLoaded},
		{"a rule more", nftListing(banned, denied, strings.Replace(input, "\t}\n", "\t\ttcp dport 3000 accept\n\t}\n", 1), forward), apitypes.FirewallTableChanged},
		{"a rule fewer", nftListing(banned, denied, strings.Replace(input, "\t\tiif \"lo\" accept\n", "", 1), forward), apitypes.FirewallTableChanged},
		{"rules in another order", nftListing(banned, denied, strings.Replace(input, "\t\tiif \"lo\" accept\n\t\tct state established,related accept\n", "\t\tct state established,related accept\n\t\tiif \"lo\" accept\n", 1), forward), apitypes.FirewallTableChanged},
		{"a rule in another chain", nftListing(banned, strings.Replace(denied, "\t\tip saddr 203.0.113.7 drop\n", "", 1), input, strings.Replace(forward, "\t}\n", "\t\tip saddr 203.0.113.7 drop\n\t}\n", 1)), apitypes.FirewallTableChanged},
		{"a chain more", nftListing(banned, denied, input, forward, "\tchain mine {\n\t}\n"), apitypes.FirewallTableChanged},
		{"an address banned by hand", nftListing(strings.Replace(banned, "\t}\n", "\t\telements = { 192.0.2.9 }\n\t}\n", 1), denied, input, forward), apitypes.FirewallTableChanged},
	} {
		listing.Store(c.listing)
		if got := f.tableState(); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// The text of the table begins with a flush, which empties a chain somebody
// added to it by hand and leaves the chain where it is, hooked and with its
// policy: one with "policy drop" would then drop all it sees. Where there is
// such a chain, the table is made anew in its place, in one transaction too.
func TestFirewallApplyLeavesNoChainOfOthers(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	const flushed, anew = "\ntable inet monopanel {}\nflush table inet monopanel\ntable inet monopanel {\n", "\ntable inet monopanel {}\ndelete table inet monopanel\ntable inet monopanel {\n"
	begins := func(what, want, not string) {
		t.Helper()
		if text, _ := f.agent.File(nftRulesPath); !strings.Contains(text, want) || strings.Contains(text, not) {
			t.Fatalf("%s: the table's file lacks %q:\n%s", what, want, text)
		}
		if got := f.tableState(); got != apitypes.FirewallTableLoaded {
			t.Fatalf("%s: %s", what, got)
		}
	}
	begins("enabled", flushed, anew)
	own := f.agent.NftTable
	for _, chain := range []string{
		"\tchain mine {\n\t\ttype filter hook output priority filter; policy drop;\n\t\taccept\n\t}\n",
		"\tchain input2 {\n\t}\n",
	} {
		f.agent.SetNftTable(strings.TrimSuffix(own, "}\n") + "\n" + chain + "}\n")
		if got := f.tableState(); got != apitypes.FirewallTableChanged {
			t.Fatalf("a chain of somebody else's: %s", got)
		}
		if code, detail := fwCall(f, http.MethodPost, "/firewall/apply", nil); code != 200 {
			t.Fatalf("apply: %d %q", code, detail)
		}
		begins("with a chain of somebody else's", anew, flushed)
		if code, detail := fwCall(f, http.MethodPost, "/firewall/apply", nil); code != 200 {
			t.Fatalf("apply: %d %q", code, detail)
		}
		begins("without one", flushed, anew)
	}
	// The table of an earlier version, which had no chain for denied addresses.
	f.agent.SetNftTable(nftListing("\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n", "\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n\t}\n"))
	if code, detail := fwCall(f, http.MethodPost, "/firewall/apply", nil); code != 200 {
		t.Fatalf("apply: %d %q", code, detail)
	}
	begins("over an earlier version's", flushed, anew)
}

// The start of the API loads the table again where it is gone or made by an
// earlier version, and leaves alone one changed by hand and a host that
// firewalld filters.
func TestFirewallTableAtTheStart(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	loads := func(what func()) int {
		t.Helper()
		n := len(f.agent.Tools())
		what()
		c := 0
		for _, call := range firewallCalls(f, n) {
			if call == "nft -f "+nftRulesPath {
				c++
			}
		}
		return c
	}
	start := func() { f.s.refreshFirewallTable(f.ctx) }
	if n := loads(start); n != 0 {
		t.Fatalf("loaded with the firewall off: %d", n)
	}
	// As 0.9.17 left it: on, its table loaded, no record of it.
	f.db.SetSetting(f.ctx, settingFirewall, "yes") //nolint:errcheck // test
	f.agent.SetNftTable("table inet monopanel {\n}\n")
	if got := f.tableState(); got != apitypes.FirewallTableOutdated {
		t.Fatalf("a table of an earlier version: %s", got)
	}
	if n := loads(start); n != 1 || f.tableState() != apitypes.FirewallTableLoaded {
		t.Fatalf("a table of an earlier version: %d loads, %s", n, f.tableState())
	}
	unit, ok := f.agent.LastCall("/v1/units/apply")
	if !ok || !strings.Contains(string(unit.Body), "After=network-pre.target nftables.service") || !strings.Contains(string(unit.Body), "ReloadPropagatedFrom=nftables.service") {
		t.Fatalf("the unit does not load its table again with nftables.service: %s", unit.Body)
	}
	// With firewalld and nftables.service both enabled on EL, a unit that is
	// part of the latter keeps the former from starting at boot.
	if strings.Contains(string(unit.Body), "PartOf=") {
		t.Fatalf("the unit stops with nftables.service: %s", unit.Body)
	}
	if n := loads(start); n != 0 {
		t.Fatalf("loaded again as it was: %d", n)
	}
	f.agent.SetNftTable("")
	if n := loads(start); n != 1 || f.tableState() != apitypes.FirewallTableLoaded {
		t.Fatalf("a table that was gone: %d loads, %s", n, f.tableState())
	}
	f.agent.SetNftTable(f.agent.NftTable + "# mine\n")
	if n := loads(start); n != 0 {
		t.Fatalf("a table changed by hand was replaced: %d", n)
	}
	f.agent.SetNftTable("")
	withFirewalld(f, newFakeFirewalld(true, "22/tcp"))
	if n := loads(start); n != 0 || slices.Contains(f.agent.ServiceActions(), firewalldUnit+" stop") {
		t.Fatalf("the start stopped an administrator's firewalld: %d loads, %v", n, f.agent.ServiceActions())
	}
	if c := doctorLine(f, "firewall table"); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "firewalld filters the host instead") {
		t.Fatalf("doctor: %+v", c)
	}
}

// An apply does not switch a firewall on that is off, nor stop the firewalld
// that filters the host meanwhile.
func TestFirewallApplyLeavesAFirewallOff(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	fw := newFakeFirewalld(true, "22/tcp")
	withFirewalld(f, fw)
	code, detail := fwCall(f, http.MethodPost, "/firewall/apply", nil)
	if code != 409 || !strings.Contains(detail, "mp firewall enable") {
		t.Fatalf("apply with the firewall off: %d %q", code, detail)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingFirewall); v == "yes" || f.agent.NftTable != "" || !fw.running {
		t.Fatalf("the apply switched the firewall on: %q, firewalld runs %v", v, fw.running)
	}
	// Nor does one of the panel's own, made for a firewall that was on when
	// its caller looked.
	if err := f.s.applyFirewall(f.ctx); err != nil || f.agent.NftTable != "" || !fw.running {
		t.Fatalf("an apply that came after a disable: %v", err)
	}
}

// Enable stops firewalld once the panel's table is loaded, and disable gives
// the host back to it, with SSH, the sites, the panel and its services open.
func TestFirewallDisableGivesTheHostBack(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	f.agent.SSHPorts = &agent.SSHPortsResponse{Ports: []int{2222}}
	fw := newFakeFirewalld(true, "22/tcp", "8443/tcp")
	withFirewalld(f, fw)
	if err := f.s.saveMailConfig(f.ctx, mailConfig{Installed: true, Port25: true, Webmail: "mail.example.com", WebmailPort: 2096}); err != nil {
		t.Fatal(err)
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	var order []string
	for _, c := range f.agent.Calls() {
		switch body := string(c.Body); {
		case c.Path == "/v1/tool" && strings.Contains(body, `["-f"`):
			order = append(order, "load")
		case c.Path == "/v1/service" && strings.Contains(body, firewalldUnit) && strings.Contains(body, `"stop"`):
			order = append(order, "stop")
		}
	}
	if strings.Join(order, " ") != "load stop" || fw.running {
		t.Fatalf("the host was without a filter in between: %v, firewalld runs %v", order, fw.running)
	}
	f.agent.Reset()
	var st apitypes.FirewallStatus
	f.call(http.MethodPost, "/firewall/disable", nil, http.StatusOK, &st)
	if st.Enabled || st.Active || st.Table != apitypes.FirewallTableOff || st.Warning != "" || st.Firewalld == nil {
		t.Fatalf("after disable: %+v", st)
	}
	for _, port := range []string{"22/tcp", "2222/tcp", "80/tcp", "443/tcp", "8443/tcp", "25/tcp", "993/tcp", "2096/tcp"} {
		if runtime, permanent := fw.state(port); !runtime || !permanent {
			t.Errorf("%s is not open in the firewalld that took over: now %v, for good %v", port, runtime, permanent)
		}
	}
	actions := strings.Join(f.agent.ServiceActions(), ", ")
	for _, want := range []string{firewalldUnit + " start", firewalldUnit + " enable", nftUnit + " stop", nftUnit + " disable"} {
		if !strings.Contains(actions, want) {
			t.Errorf("no %s in %s", want, actions)
		}
	}
	// Once: a firewalld an administrator stops afterwards stays stopped.
	fw.running = false
	f.agent.Reset()
	f.call(http.MethodPost, "/firewall/enable", nil, http.StatusOK, nil)
	st = apitypes.FirewallStatus{}
	f.call(http.MethodPost, "/firewall/disable", nil, http.StatusOK, &st)
	if fw.running || st.Warning != "" || st.Firewalld != nil {
		t.Fatalf("a firewalld the panel had not stopped was started: %+v", st)
	}
}

// A firewalld that would shut the administrator out, or does not start, stays
// off: the firewall is disabled as asked, and the answer says that nothing
// filters the host.
func TestFirewallDisableWithoutFirewalld(t *testing.T) {
	for _, c := range []struct {
		name string
		put  func(f *siteFixture, fw *fakeFirewalld)
		says string
	}{
		{"it does not start", func(f *siteFixture, _ *fakeFirewalld) {
			f.agent.ServiceFails[firewalldUnit+" start"] = "Failed to start"
			f.agent.ActiveState = map[string]string{firewalldUnit: "failed"}
		}, "did not start"},
		{"it takes no port", func(f *siteFixture, fw *fakeFirewalld) {
			f.agent.ToolHook = func(req agentReq) *agentRes {
				if req.Name == "firewall-cmd" && strings.Contains(strings.Join(req.Args, " "), "--add-port") {
					return &agentRes{ExitCode: 13, Output: "Error: INVALID_ZONE"}
				}
				return fw.hook(req)
			}
		}, "INVALID_ZONE"},
	} {
		f := newSiteFixture(t)
		f.login()
		fw := newFakeFirewalld(true, "22/tcp")
		withFirewalld(f, fw)
		f.call(http.MethodPost, "/firewall/enable", nil, http.StatusOK, nil)
		c.put(f, fw)
		var st apitypes.FirewallStatus
		f.call(http.MethodPost, "/firewall/disable", nil, http.StatusOK, &st)
		if st.Enabled || st.Active || !strings.Contains(st.Warning, c.says) {
			t.Errorf("%s: %+v", c.name, st)
		}
		if last := f.agent.UnitAction(firewalldUnit); c.name == "it takes no port" && last != "stop" {
			t.Errorf("%s: firewalld was left running: %s", c.name, last)
		}
	}
}

// A client that leaves in the middle ends nothing: from the table's write on,
// the load runs to its end — firewalld stopped, fail2ban started again.
func TestFirewallLoadOutlivesTheRequest(t *testing.T) {
	f := newSiteFixture(t)
	fw := newFakeFirewalld(true, "22/tcp")
	ctx, leave := context.WithCancel(f.ctx)
	defer leave()
	withFirewalld(f, fw)
	f.agent.ToolHook = func(req agentReq) *agentRes {
		if req.Name == "nft" && slices.Equal(req.Args, []string{"-f", nftRulesPath}) {
			leave()
		}
		return fw.hook(req)
	}
	if err := f.s.loadStoredFirewall(ctx, true); err != nil {
		t.Fatal(err)
	}
	if f.agent.UnitAction(firewalldUnit) != "disable" || f.agent.UnitAction(fail2banService) != "start" || f.agent.UnitAction(nftUnit) != "start" {
		t.Fatalf("left half done: %v", f.agent.ServiceActions())
	}
}

// The denies that name an address hold for its open connections: their
// networks are in the sets, none inside another, and a deny of a port for
// everyone, however it is written, is not among them.
func TestFirewallDeniesThatCutConnections(t *testing.T) {
	deny := func(port, src string) *store.FirewallRule {
		return &store.FirewallRule{Kind: "deny", Proto: "tcp", Port: port, Source: src, Enabled: true}
	}
	rules := []*store.FirewallRule{
		deny("", "203.0.113.9"), deny("", "203.0.113.0/24"), deny("22", "198.51.100.7"), deny("8443", ""), deny("8443", "0.0.0.0/0"),
		deny("", "2001:db8:1::5"), deny("", "2001:db8::/32"), deny("", "2001:db7::1"),
		{Kind: "allow", Proto: "tcp", Port: "22", Source: "192.0.2.1", Enabled: true},
		{Kind: "deny", Proto: "any", Source: "192.0.2.77"}, // switched off
	}
	v4, v6 := deniedSources(liveRules(rules))
	if got := strings.Join(v4, " "); got != "198.51.100.7 203.0.113.0/24" {
		t.Errorf("IPv4: %s", got)
	}
	if got := strings.Join(v6, " "); got != "2001:db7::1 2001:db8::/32" {
		t.Errorf("IPv6: %s", got)
	}
	f := newSiteFixture(t)
	table, err := f.s.firewallTable(f.ctx, rules)
	if err != nil {
		t.Fatal(err)
	}
	_, chain, _ := strings.Cut(table.text, "chain denied {")
	chain, _, _ = strings.Cut(chain, "}")
	if strings.Contains(chain, "8443") || strings.Index(chain, "ip saddr 192.0.2.1 tcp dport 22 accept") > strings.Index(chain, "ip saddr 198.51.100.7 tcp dport 22 drop") || strings.Contains(chain, "192.0.2.77") {
		t.Errorf("the chain for open connections:\n%s", chain)
	}
}
