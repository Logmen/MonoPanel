package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/store"
)

// The chain is assembled in three tiers: per-source allows (exceptions),
// then every deny, then the always-open ports and port-wide allows. That is
// what makes "deny 8443 + allow 8443 from the VPN" mean "panel only from the
// VPN" instead of "panel closed for everyone".
func TestFirewallPlanTiers(t *testing.T) {
	rules := []*store.FirewallRule{
		{ID: 1, Kind: "allow", Proto: "tcp", Port: "25", Enabled: true},
		{ID: 2, Kind: "deny", Proto: "tcp", Port: "8443", Enabled: true},
		{ID: 3, Kind: "allow", Proto: "tcp", Port: "8443", Source: "31.3.209.5", Enabled: true},
		{ID: 4, Kind: "deny", Proto: "any", Source: "203.0.113.7", Enabled: true},
		{ID: 5, Kind: "allow", Proto: "udp", Port: "5000-5100", Source: "2001:db8::/32", Enabled: false},
	}
	p := planFirewall(rules)
	want := func(name string, got, exp []string) {
		t.Helper()
		if strings.Join(got, "|") != strings.Join(exp, "|") {
			t.Errorf("%s = %q, want %q", name, got, exp)
		}
	}
	want("except", p.except, []string{"ip saddr 31.3.209.5 tcp dport 8443 accept"})
	want("deny", p.deny, []string{"tcp dport 8443 drop", "ip saddr 203.0.113.7 drop"})
	want("allow", p.allow, []string{"tcp dport 25 accept"})
}

func TestFirewallPortAndSourceMatching(t *testing.T) {
	for _, c := range []struct {
		spec string
		port int
		ok   bool
	}{{"", 22, true}, {"22", 22, true}, {"22", 23, false}, {"8000-9000", 8443, true}, {"8000-9000", 7999, false}, {"x", 22, false}} {
		if got := portCovers(c.spec, c.port); got != c.ok {
			t.Errorf("portCovers(%q, %d) = %v", c.spec, c.port, got)
		}
	}
	for _, c := range []struct {
		src, ip string
		ok      bool
	}{{"10.0.0.0/8", "10.20.30.40", true}, {"10.0.0.0/8", "11.0.0.1", false}, {"203.0.113.7", "203.0.113.7", true}, {"203.0.113.7", "203.0.113.8", false}, {"::1", "local", false}} {
		if got := sourceHas(c.src, c.ip); got != c.ok {
			t.Errorf("sourceHas(%q, %q) = %v", c.src, c.ip, got)
		}
	}
}

func TestFirewallRestrictedPorts(t *testing.T) {
	rules := []*store.FirewallRule{
		{ID: 1, Kind: "deny", Proto: "tcp", Port: "8443", Enabled: true},
		{ID: 2, Kind: "allow", Proto: "tcp", Port: "8443", Source: "31.3.209.5", Enabled: true},
		{ID: 3, Kind: "allow", Proto: "any", Source: "83.97.77.254", Enabled: true}, // every port from there
		{ID: 4, Kind: "deny", Proto: "tcp", Port: "20-30", Enabled: true},
	}
	got := firewallRestricted(rules, []int{22, 80, 443, 8443})
	if len(got) != 2 || got[0].Port != 22 || len(got[0].Sources) != 1 || got[0].Sources[0] != "83.97.77.254" ||
		got[1].Port != 8443 || strings.Join(got[1].Sources, ",") != "31.3.209.5,83.97.77.254" {
		t.Fatalf("restricted = %+v", got)
	}
}

// fwCall is a raw request with the fixture's admin session; the guard's
// refusals come back as problem+json, so the detail is returned for asserts.
func fwCall(f *siteFixture, method, path string, body any) (int, string) {
	f.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body) //nolint:errcheck // test fixtures are encodable
	}
	req, _ := http.NewRequest(method, f.ts.URL+"/api/v1"+path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(f.cookie)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close() //nolint:errcheck // test
	var out struct {
		Detail string `json:"detail"`
	}
	json.NewDecoder(res.Body).Decode(&out) //nolint:errcheck // 204 has no body
	return res.StatusCode, out.Detail
}

// A deny that would lock the administrator out is refused with a hint; the
// same set in the right order is accepted, and the last exception cannot be
// removed while the deny stands.
func TestFirewallGuardRefusesLockout(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	deny := func(port, source string) (int, string) {
		return fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "deny", "proto": "tcp", "port": port, "source": source})
	}
	if code, detail := deny("8443", ""); code != 422 || !strings.Contains(detail, "allow") || !strings.Contains(detail, "127.0.0.1") {
		t.Fatalf("panel deny without exceptions: %d %q", code, detail)
	}
	if code, detail := deny("20-30", ""); code != 422 || !strings.Contains(detail, "SSH") {
		t.Fatalf("ssh range deny: %d %q", code, detail)
	}
	// The fixture connects from 127.0.0.1; a loopback source is refused as
	// such (it never matches), so the network that covers the caller is wider.
	if code, detail := deny("", "0.0.0.0/0"); code != 422 || !strings.Contains(detail, "127.0.0.1") {
		t.Fatalf("deny covering the caller: %d %q", code, detail)
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/ban", map[string]any{"ip": "127.0.0.1"}); code != 422 || !strings.Contains(detail, "your own address") {
		t.Fatalf("self-ban: %d %q", code, detail)
	}
	// 443 is open by default but not an access port: closing it is allowed.
	if code, detail := deny("443", ""); code != 201 {
		t.Fatalf("deny 443: %d %q", code, detail)
	}
	if code, _ := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "proto": "tcp", "port": "8443", "source": "198.51.100.4"}); code != 201 {
		t.Fatalf("allow with source: %d", code)
	}
	if code, detail := deny("8443", ""); code != 201 {
		t.Fatalf("deny after the exception: %d %q", code, detail)
	}
	rules, _ := f.db.ListFirewallRules(f.ctx)
	var allowID, denyID int64
	for _, r := range rules {
		if r.Port == "8443" && r.Kind == "allow" {
			allowID = r.ID
		}
		if r.Port == "8443" && r.Kind == "deny" {
			denyID = r.ID
		}
	}
	if code, detail := fwCall(f, http.MethodDelete, "/firewall/rules/"+itoa(allowID), nil); code != 409 || !strings.Contains(detail, "first delete deny #"+itoa(denyID)) {
		t.Fatalf("deleting the last exception: %d %q", code, detail)
	}
	if code, _ := fwCall(f, http.MethodDelete, "/firewall/rules/"+itoa(denyID), nil); code != 204 {
		t.Fatalf("deleting the deny: %d", code)
	}
	if code, _ := fwCall(f, http.MethodDelete, "/firewall/rules/"+itoa(allowID), nil); code != 204 {
		t.Fatalf("deleting the allow afterwards: %d", code)
	}
}

// Applying renders the exception above the deny and reports the restricted
// port with its sources.
func TestFirewallApplyOrdersExceptionsFirst(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	if code, _ := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "proto": "tcp", "port": "8443", "source": "198.51.100.4", "comment": "VPN"}); code != 201 {
		t.Fatal("allow")
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "deny", "proto": "tcp", "port": "8443"}); code != 201 {
		t.Fatalf("deny: %d %q", code, detail)
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	text, ok := f.agent.File(nftRulesPath)
	if !ok {
		t.Fatalf("no nft rules written; files: %v", f.agent.Files())
	}
	except := strings.Index(text, "ip saddr 198.51.100.4 tcp dport 8443 accept")
	drop := strings.Index(text, "tcp dport 8443 drop")
	open := strings.Index(text, "8443 } accept")
	if except < 0 || drop < 0 || open < 0 || !(except < drop && drop < open) {
		t.Fatalf("rule order wrong:\n%s", text)
	}
	var st struct {
		Restricted []struct {
			Port    int      `json:"port"`
			Sources []string `json:"sources"`
		} `json:"restricted"`
	}
	f.call(http.MethodGet, "/firewall", nil, http.StatusOK, &st)
	if len(st.Restricted) != 1 || st.Restricted[0].Port != 8443 || strings.Join(st.Restricted[0].Sources, ",") != "198.51.100.4" {
		t.Fatalf("restricted = %+v", st.Restricted)
	}
}

// Unbanning from the fail2ban list does just that: with the panel's firewall
// off it neither switches the firewall on nor retires firewalld (which on EL
// took fail2ban down with it, ozarign.kz 13.10.2026). A ban is a deny rule and
// needs the firewall, so it is refused while the firewall is off.
func TestFirewallUnbanLeavesFirewallOff(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	f.agent.ToolHook = func(req agentReq) *agentRes {
		if req.Name == "firewall-cmd" && len(req.Args) == 1 && req.Args[0] == "--state" {
			return &agentRes{ExitCode: 0, Output: "running\n"}
		}
		return nil
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/unban", map[string]any{"ip": "203.0.113.7"}); code != 200 {
		t.Fatalf("unban: %d %q", code, detail)
	}
	unbanned := false
	for _, tool := range f.agent.Tools() {
		args := strings.Join(tool.Args, " ")
		if tool.Name == "fail2ban-client" && args == "unban 203.0.113.7" {
			unbanned = true
		}
		if tool.Name == "nft" && strings.Contains(args, "-f") {
			t.Fatalf("the firewall was applied: nft %s", args)
		}
	}
	if !unbanned {
		t.Fatal("fail2ban was not asked to unban the address")
	}
	if a := f.agent.UnitAction("firewalld.service"); a != "" {
		t.Fatalf("firewalld touched: %s", a)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingFirewall); v == "yes" {
		t.Fatal("unban switched the firewall on")
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/ban", map[string]any{"ip": "203.0.113.8"}); code != 409 || !strings.Contains(detail, "firewall is off") {
		t.Fatalf("ban with the firewall off: %d %q", code, detail)
	}
	if rules, _ := f.db.ListFirewallRules(f.ctx); len(rules) != 0 {
		t.Fatalf("a refused ban left a rule: %+v", rules)
	}
}

// Enabling the firewall retires firewalld; the EL fail2ban unit is
// PartOf=firewalld.service and stops with it, so the panel starts it again.
// Without firewalld fail2ban is not touched.
func TestFirewallEnableBringsFail2banBack(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	f.agent.ToolHook = func(req agentReq) *agentRes {
		if req.Name == "firewall-cmd" && len(req.Args) == 1 && req.Args[0] == "--state" {
			return &agentRes{ExitCode: 0, Output: "running\n"}
		}
		return nil
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	if a := f.agent.UnitAction("firewalld.service"); a != "disable" {
		t.Fatalf("firewalld: %q", a)
	}
	if a := f.agent.UnitAction(fail2banService); a != "start" {
		t.Fatalf("fail2ban after firewalld was retired: %q", a)
	}

	g := newSiteFixture(t)
	g.login()
	if code, detail := fwCall(g, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable without firewalld: %d %q", code, detail)
	}
	if a := g.agent.UnitAction(fail2banService); a != "" {
		t.Fatalf("fail2ban touched without firewalld: %q", a)
	}
}

// A port nft would not take, a reversed range, a rule with neither port nor
// source (a bare accept: policy drop off) and a loopback source are refused
// with 422 before anything is stored or written; what passes is stored as
// nft and the guard compare it.
func TestFirewallRuleValidation(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	sets := len(f.agent.ConfigSets())
	for _, c := range []struct {
		rule map[string]any
		want string
	}{
		{map[string]any{"kind": "allow", "proto": "tcp", "port": "70000", "source": "198.51.100.0/24"}, "1-65535"},
		{map[string]any{"kind": "allow", "proto": "tcp", "port": "0"}, "1-65535"},
		{map[string]any{"kind": "allow", "proto": "tcp", "port": "9000-8000"}, "N<=M"},
		{map[string]any{"kind": "deny", "port": "65536-65540"}, "1-65535"},
		{map[string]any{"kind": "allow", "proto": "tcp"}, "a port or a source"},
		{map[string]any{"kind": "allow", "proto": "any", "port": " "}, "a port or a source"},
		{map[string]any{"kind": "deny"}, "a port or a source"},
		{map[string]any{"kind": "allow", "source": "127.0.0.1"}, "loopback"},
		{map[string]any{"kind": "deny", "port": "25", "source": "::1"}, "loopback"},
		{map[string]any{"kind": "allow", "port": "25", "source": "300.1.1.1"}, "IP or CIDR"},
		// Every address of a family on every port, ahead of every deny: the
		// bare accept of that family.
		{map[string]any{"kind": "allow", "source": "0.0.0.0/0"}, "every address"},
		{map[string]any{"kind": "allow", "proto": "any", "source": "::/0"}, "every address"},
		// A rule with a source alone matches every protocol: udp asked for less.
		{map[string]any{"kind": "allow", "proto": "udp", "source": "::/0"}, "proto udp needs a port"},
		{map[string]any{"kind": "deny", "proto": "udp", "source": "198.51.100.0/24"}, "proto udp needs a port"},
	} {
		if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", c.rule); code != 422 || !strings.Contains(detail, c.want) {
			t.Errorf("%v: %d %q, want 422 with %q", c.rule, code, detail, c.want)
		}
	}
	if rules, _ := f.db.ListFirewallRules(f.ctx); len(rules) != 0 {
		t.Fatalf("refused rules were stored: %+v", rules)
	}
	if n := len(f.agent.ConfigSets()); n != sets {
		t.Fatalf("refused rules were written: %d config sets after %d", n, sets)
	}
	for _, port := range []string{"1", "65535", "8000-8000", "1-65535"} {
		if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "proto": "tcp", "port": port, "source": "198.51.100.9"}); code != 201 {
			t.Errorf("port %s: %d %q", port, code, detail)
		}
	}
	// An address on every port stays valid, written as nft and unban compare it.
	if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "source": " 10.1.2.3/8 "}); code != 201 {
		t.Fatalf("allow a network on every port: %d %q", code, detail)
	}
	// With a port, every address is just the port's allow.
	if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "proto": "tcp", "port": "54321", "source": "0.0.0.0/0"}); code != 201 {
		t.Fatalf("allow a port from every address: %d %q", code, detail)
	}
	rules, _ := f.db.ListFirewallRules(f.ctx)
	found := false
	for _, r := range rules {
		// Stored as what it does: no port, every protocol.
		found = found || (r.Source == "10.0.0.0/8" && r.Proto == "any")
	}
	if !found {
		t.Fatalf("source not normalised or proto not any: %+v", rules)
	}
	text, _ := f.agent.File(nftRulesPath)
	for _, line := range strings.Split(text, "\n") {
		if l := strings.TrimSpace(line); l == "accept" || l == "drop" {
			t.Fatalf("a bare verb in the chain:\n%s", text)
		}
	}
}

// The table is written with the agent's nft -c as its check, so a table nft
// refuses is rolled back by the agent instead of waiting for the next boot;
// a rule whose table fails the check or does not load is not stored, the
// file is written back from the stored rules, and the attempt is audited.
func TestFirewallRuleChangeIsTransactional(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	checked := false
	for _, set := range f.agent.ConfigSets() {
		for _, v := range set.Validate {
			checked = checked || strings.Join(v, " ") == "/usr/sbin/nft -c -f "+nftRulesPath
		}
	}
	if !checked {
		t.Fatalf("the table was written without nft -c as its check: %+v", f.agent.ConfigSets())
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "proto": "tcp", "port": "8081", "source": "198.51.100.4", "comment": "kept"}); code != 201 {
		t.Fatalf("allow: %d %q", code, detail)
	}

	// nft refuses the table: nothing stored, the error names the check.
	f.agent.CheckFails = map[string]string{"/usr/sbin/nft": "Error: Service out of range"}
	code, detail := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "proto": "tcp", "port": "8082", "source": "198.51.100.5"})
	if code != 502 || !strings.Contains(detail, "nft check failed") || !strings.Contains(detail, "Service out of range") {
		t.Fatalf("refused table: %d %q", code, detail)
	}
	rules, _ := f.db.ListFirewallRules(f.ctx)
	if len(rules) != 1 || rules[0].Port != "8081" {
		t.Fatalf("a rule whose table nft refused was stored: %+v", rules)
	}
	// The same for a delete: the rule stays.
	if code, _ := fwCall(f, http.MethodDelete, "/firewall/rules/"+itoa(rules[0].ID), nil); code != 502 {
		t.Fatalf("delete with a refused table: %d", code)
	}
	if rules, _ := f.db.ListFirewallRules(f.ctx); len(rules) != 1 {
		t.Fatalf("a delete whose table nft refused removed the rule: %+v", rules)
	}
	f.agent.CheckFails = nil

	// The check passes but nft -f does not load: not stored either, and the
	// file is the stored rules' table again, not the one that failed.
	f.agent.ToolHook = func(req agentReq) *agentRes {
		if req.Name == "nft" && len(req.Args) == 2 && req.Args[0] == "-f" {
			return &agentRes{ExitCode: 1, Output: "Error: Could not process rule: No such file or directory"}
		}
		return nil
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "proto": "tcp", "port": "8083", "source": "198.51.100.6"}); code != 502 || !strings.Contains(detail, "nft load failed") {
		t.Fatalf("table that does not load: %d %q", code, detail)
	}
	if rules, _ := f.db.ListFirewallRules(f.ctx); len(rules) != 1 {
		t.Fatalf("a rule whose table did not load was stored: %+v", rules)
	}
	text, _ := f.agent.File(nftRulesPath)
	if strings.Contains(text, "8083") || !strings.Contains(text, "8081") {
		t.Fatalf("the file on disk is not the stored rules' table:\n%s", text)
	}
	f.agent.ToolHook = nil

	var audit []store.AuditEntry
	audit, _ = f.db.ListAudit(f.ctx, store.AuditFilter{Action: "firewall.rule", Limit: 20})
	results := map[string]int{}
	for _, e := range audit {
		results[e.Action+" "+e.Result]++
	}
	if results["firewall.rule ok"] != 1 || results["firewall.rule error"] != 2 || results["firewall.rule.delete error"] != 1 {
		t.Fatalf("audit of the attempts: %v", results)
	}
}

// Rules 0.9.13 and older accepted — a port nft refuses, a reversed range, an
// allow with neither port nor source, an allow from every address of a
// family on every port — are left out of the table instead of keeping it
// from loading or opening every port; the status and the doctor name them,
// and the rest of the table applies.
func TestFirewallSkipsInvalidStoredRules(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	for _, r := range []*store.FirewallRule{
		{Kind: "allow", Proto: "tcp", Port: "70000", Enabled: true},
		{Kind: "allow", Proto: "tcp", Port: "54339-54330", Enabled: true},
		{Kind: "allow", Proto: "tcp", Enabled: true},
		{Kind: "allow", Proto: "tcp", Port: "8081", Source: "198.51.100.4", Enabled: true},
		{Kind: "allow", Proto: "tcp", Source: "0.0.0.0/0", Enabled: true},
		{Kind: "allow", Proto: "any", Source: "::/0", Enabled: true},
		// With a port, every address is the port's allow; a deny of every
		// address is no accept.
		{Kind: "allow", Proto: "tcp", Port: "8082", Source: "0.0.0.0/0", Enabled: true},
	} {
		if err := f.db.CreateFirewallRule(f.ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable with old bad rules: %d %q", code, detail)
	}
	text, _ := f.agent.File(nftRulesPath)
	if strings.Contains(text, "70000") || strings.Contains(text, "54339") || !strings.Contains(text, "ip saddr 198.51.100.4 tcp dport 8081 accept") || !strings.Contains(text, "ip saddr 0.0.0.0/0 tcp dport 8082 accept") {
		t.Fatalf("table:\n%s", text)
	}
	for _, line := range strings.Split(text, "\n") {
		if l := strings.TrimSpace(line); l == "accept" || l == "ip saddr 0.0.0.0/0 accept" || l == "ip6 saddr ::/0 accept" {
			t.Fatalf("a bare accept in the chain:\n%s", text)
		}
	}
	var st struct {
		Skipped []struct {
			ID      int64  `json:"id"`
			Problem string `json:"problem"`
		} `json:"skipped"`
	}
	f.call(http.MethodGet, "/firewall", nil, http.StatusOK, &st)
	problems := map[int64]string{}
	for _, sk := range st.Skipped {
		problems[sk.ID] = sk.Problem
	}
	if len(st.Skipped) != 5 || !strings.Contains(problems[3], "port or a source") || !strings.Contains(problems[5], "0.0.0.0/0 is every address") || !strings.Contains(problems[6], "::/0 is every address") {
		t.Fatalf("skipped = %+v", st.Skipped)
	}
	d := f.s.doctor(f.ctx)
	found := false
	for _, c := range d.Checks {
		if c.Name == "firewall rules" {
			found = c.Status == "warn" && strings.Contains(c.Detail, "#1") && strings.Contains(c.Detail, "#5") && strings.Contains(c.Detail, "#6") && !strings.Contains(c.Detail, "#7") && strings.Contains(c.Detail, "mp firewall rm")
		}
	}
	if !found {
		t.Fatalf("doctor does not name the skipped rules: %+v", d.Checks)
	}
	// They can be deleted while the table applies.
	if code, detail := fwCall(f, http.MethodDelete, "/firewall/rules/1", nil); code != 204 {
		t.Fatalf("delete a skipped rule: %d %q", code, detail)
	}
}

// A ban is a deny rule, and allows with a source are checked first: a ban
// that such an allow takes in whole would list the address as banned while it
// gets in, so it is refused, naming the rule — and so is the same deny added
// by hand; so is loopback, which the chain accepts before any rule. A ban of
// a network around an allow's source (the documented deny of a network with
// an exception) goes ahead, and the status names the exception. A trusted
// address may be banned (trust is fail2ban's).
func TestFirewallBanRefusesWhatCannotBlock(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	if code, _ := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "proto": "tcp", "port": "54322", "source": "198.51.100.0/24"}); code != 201 {
		t.Fatal("allow")
	}
	for _, ip := range []string{"198.51.100.77", "198.51.100.0/25", "198.51.100.9/24"} {
		if code, detail := fwCall(f, http.MethodPost, "/firewall/ban", map[string]any{"ip": ip}); code != 409 || !strings.Contains(detail, "allow rule #1") || !strings.Contains(detail, "54322") || !strings.Contains(detail, "listed as banned") {
			t.Errorf("ban %s under an allow that takes it in: %d %q", ip, code, detail)
		}
	}
	// The same rule by hand, and denies on a port the allow takes in whole.
	for _, rule := range []map[string]any{
		{"kind": "deny", "source": "198.51.100.77"},
		{"kind": "deny", "proto": "tcp", "port": "54322", "source": "198.51.100.77"},
		{"kind": "deny", "proto": "tcp", "port": "54322", "source": "198.51.100.0/24"},
	} {
		if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", rule); code != 409 || !strings.Contains(detail, "allow rule #1") || !strings.Contains(detail, "listed as denied") {
			t.Errorf("deny %v under an allow that takes it in: %d %q", rule, code, detail)
		}
	}
	for _, ip := range []string{"127.0.0.2", "::1", "127.0.0.4/30"} {
		if code, detail := fwCall(f, http.MethodPost, "/firewall/ban", map[string]any{"ip": ip}); code != 422 || !strings.Contains(detail, "loopback") {
			t.Errorf("ban %s: %d %q", ip, code, detail)
		}
	}
	if rules, _ := f.db.ListFirewallRules(f.ctx); len(rules) != 1 {
		t.Fatalf("refused bans left rules: %+v", rules)
	}
	// A network around the allow's source, a deny on another port and one
	// on ports the allow takes in a part of go ahead; the status names the
	// allow for those it lets a part of through, not for the other port.
	var st struct {
		Excepted []struct {
			ID     int64   `json:"id"`
			Allows []int64 `json:"allows"`
		} `json:"excepted"`
		Rules []struct {
			ID     int64  `json:"id"`
			Kind   string `json:"kind"`
			Proto  string `json:"proto"`
			Port   string `json:"port"`
			Source string `json:"source"`
		} `json:"rules"`
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/ban", map[string]any{"ip": "198.51.0.0/16"}); code != 200 {
		t.Fatalf("ban a network around an exception: %d %q", code, detail)
	}
	for _, rule := range []map[string]any{
		{"kind": "deny", "proto": "tcp", "port": "22", "source": "198.51.100.77"},
		{"kind": "deny", "proto": "tcp", "port": "54000-55000", "source": "198.51.100.77"},
	} {
		if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", rule); code != 201 {
			t.Fatalf("deny %v: %d %q", rule, code, detail)
		}
	}
	f.call(http.MethodGet, "/firewall", nil, http.StatusOK, &st)
	excepted := map[int64]string{}
	for _, e := range st.Excepted {
		excepted[e.ID] = fmt.Sprint(e.Allows)
	}
	if len(excepted) != 2 || excepted[2] != "[1]" || excepted[4] != "[1]" {
		t.Fatalf("excepted = %+v (rules %+v)", st.Excepted, st.Rules)
	}
	for _, id := range []int64{2, 3, 4} {
		if code, _ := fwCall(f, http.MethodDelete, "/firewall/rules/"+itoa(id), nil); code != 204 {
			t.Fatalf("delete #%d", id)
		}
	}
	if code, _ := fwCall(f, http.MethodPost, "/firewall/trust", map[string]any{"ip": "203.0.113.78"}); code != 200 {
		t.Fatal("trust")
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/ban", map[string]any{"ip": " 203.0.113.78 "}); code != 200 {
		t.Fatalf("ban a trusted address: %d %q", code, detail)
	}
	// A ban stored the way 0.9.13 did (as typed) is found by unban.
	if err := f.db.CreateFirewallRule(f.ctx, &store.FirewallRule{Kind: "deny", Proto: "any", Source: "203.0.113.9/24", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/unban", map[string]any{"ip": "203.0.113.0/24"}); code != 200 {
		t.Fatalf("unban: %d %q", code, detail)
	}
	if rules, _ := f.db.ListFirewallRules(f.ctx); len(rules) != 2 {
		t.Fatalf("rules after ban and unban: %+v", rules)
	}
	// The status lists the rules in the order the chain checks them, a rule
	// with no port as matching every protocol.
	st.Rules = nil
	f.call(http.MethodGet, "/firewall", nil, http.StatusOK, &st)
	if len(st.Rules) != 2 || st.Rules[0].Kind != "allow" || st.Rules[1].Source != "203.0.113.78" || st.Rules[1].Proto != "any" {
		t.Fatalf("rules not in the order of the chain: %+v", st.Rules)
	}
}

// What an allow with a source lets through of a deny with a source:
// overlapping sources, ports and protocols; whole when it makes the deny no
// block at all.
func TestFirewallDenyLetIn(t *testing.T) {
	allow := func(id int64, proto, port, src string) *store.FirewallRule {
		return &store.FirewallRule{ID: id, Kind: "allow", Proto: proto, Port: port, Source: src, Enabled: true}
	}
	deny := func(proto, port, src string) *store.FirewallRule {
		return &store.FirewallRule{ID: 99, Kind: "deny", Proto: proto, Port: port, Source: src, Enabled: true}
	}
	rules := []*store.FirewallRule{
		allow(1, "tcp", "54322", "198.51.100.0/24"),
		allow(2, "udp", "53", "198.51.100.7"),
		allow(3, "tcp", "", "203.0.113.0/24"), // 0.9.13: no port, stored as tcp, matches all
		allow(4, "tcp", "8000-8100", "2001:db8::/64"),
		allow(5, "tcp", "443", ""), // no source: after the denies
	}
	ids := func(rs []*store.FirewallRule) string {
		out := []string{}
		for _, r := range rs {
			out = append(out, itoa(r.ID))
		}
		return strings.Join(out, ",")
	}
	for _, c := range []struct {
		d           *store.FirewallRule
		some, whole string
	}{
		{deny("any", "", "198.51.100.77"), "1", "1"},
		{deny("any", "", "198.51.100.7"), "1,2", "1,2"},
		{deny("any", "", "198.51.0.0/16"), "1,2", ""},
		{deny("tcp", "22", "198.51.100.77"), "", ""},
		{deny("udp", "54322", "198.51.100.77"), "", ""},
		{deny("tcp", "54000-55000", "198.51.100.77"), "1", ""},
		{deny("any", "54322", "198.51.100.77"), "1", ""},
		{deny("tcp", "54322", "198.51.100.77"), "1", "1"},
		{deny("udp", "22", "203.0.113.5"), "3", "3"},
		{deny("any", "", "203.0.0.0/16"), "3", ""},
		{deny("any", "", "2001:db8::1"), "4", "4"},
		{deny("tcp", "8050", "2001:db8::/48"), "4", ""},
		{deny("tcp", "443", "192.0.2.1"), "", ""},
	} {
		some, whole := denyLetIn(c.d, rules)
		if ids(some) != c.some || ids(whole) != c.whole {
			t.Errorf("%s %s %s: some %s whole %s, want %s and %s", c.d.Proto, c.d.Port, c.d.Source, ids(some), ids(whole), c.some, c.whole)
		}
	}
	// A deny with no port stored by 0.9.13 as udp matches every protocol:
	// the guard sees it shut the caller out of SSH.
	f := newSiteFixture(t)
	caller := []guardedSource{{net: netip.MustParsePrefix("198.51.100.4/32"), kind: guardCaller}}
	if locks := f.s.firewallLocks([]*store.FirewallRule{deny("udp", "", "198.51.100.0/24")}, []int{22}, caller, "198.51.100.4"); len(locks) != 1 || locks[0].Self == nil {
		t.Fatalf("a portless udp deny covering the caller: %v", locks)
	}
}

// Changes of the rules run one at a time, each on the set the one before it
// stored: four allows at once are all stored and all in the table, four
// deletes at once leave neither a rule nor its line, and of two deletes at
// once of the last two exceptions of a deny on SSH one is refused.
func TestFirewallChangesAreSerialized(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	// Each load takes a while, as nft -f does on a host.
	f.agent.SetBefore(func(path string, body []byte) {
		if path == "/v1/tool" && strings.Contains(string(body), `"-f"`) && !strings.Contains(string(body), `"-c"`) {
			time.Sleep(30 * time.Millisecond)
		}
	})
	defer f.agent.SetBefore(nil)
	parallel := func(n int, call func(i int) int) []int {
		codes := make([]int, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			go func() { defer wg.Done(); codes[i] = call(i) }()
		}
		wg.Wait()
		sort.Ints(codes)
		return codes
	}
	codes := parallel(4, func(i int) int {
		code, _ := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "proto": "tcp", "port": itoa(int64(54401 + i)), "source": "198.51.100." + itoa(int64(10+i))})
		return code
	})
	rules, _ := f.db.ListFirewallRules(f.ctx)
	text, _ := f.agent.File(nftRulesPath)
	if fmt.Sprint(codes) != "[201 201 201 201]" || len(rules) != 4 {
		t.Fatalf("parallel allows: %v, stored %+v", codes, rules)
	}
	for _, r := range rules {
		if !strings.Contains(text, ruleLine(r)) {
			t.Fatalf("rule #%d stored but not in the table:\n%s", r.ID, text)
		}
	}
	codes = parallel(4, func(i int) int {
		code, _ := fwCall(f, http.MethodDelete, "/firewall/rules/"+itoa(rules[i].ID), nil)
		return code
	})
	text, _ = f.agent.File(nftRulesPath)
	if left, _ := f.db.ListFirewallRules(f.ctx); fmt.Sprint(codes) != "[204 204 204 204]" || len(left) != 0 || strings.Contains(text, "5440") {
		t.Fatalf("parallel deletes: %v, stored %+v, table:\n%s", codes, left, text)
	}

	for _, src := range []string{"198.51.100.4", "198.51.100.5"} {
		if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "proto": "tcp", "port": "22", "source": src}); code != 201 {
			t.Fatalf("allow ssh from %s: %d %q", src, code, detail)
		}
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "deny", "proto": "tcp", "port": "22"}); code != 201 {
		t.Fatalf("deny ssh: %d %q", code, detail)
	}
	rules, _ = f.db.ListFirewallRules(f.ctx)
	var allows []int64
	for _, r := range rules {
		if r.Kind == "allow" {
			allows = append(allows, r.ID)
		}
	}
	codes = parallel(2, func(i int) int {
		code, _ := fwCall(f, http.MethodDelete, "/firewall/rules/"+itoa(allows[i]), nil)
		return code
	})
	if fmt.Sprint(codes) != "[204 409]" {
		t.Fatalf("parallel deletes of the last two exceptions: %v", codes)
	}
}

// A table that nft -f loaded is in force: when a step after the load fails
// (the unit's enable), the change is stored all the same and the error says
// the table is loaded; the database and the table agree.
func TestFirewallLoadedChangeIsStored(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	f.agent.Fail["/v1/service"] = "Failed to enable unit"
	code, detail := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "proto": "tcp", "port": "8085", "source": "198.51.100.7"})
	delete(f.agent.Fail, "/v1/service")
	if code != 502 || !strings.Contains(detail, "the table is loaded") {
		t.Fatalf("enable failing after the load: %d %q", code, detail)
	}
	rules, _ := f.db.ListFirewallRules(f.ctx)
	text, _ := f.agent.File(nftRulesPath)
	if len(rules) != 1 || rules[0].Port != "8085" || !strings.Contains(text, "ip saddr 198.51.100.7 tcp dport 8085 accept") {
		t.Fatalf("a loaded change was not stored: %+v\n%s", rules, text)
	}
}

// Unban lifts fail2ban's ban whatever becomes of the panel's table, and with
// no panel ban to take away it does not load the table at all.
func TestFirewallUnbanReachesFail2ban(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	unbanned := func(ip string) (unban, load bool) {
		for _, tool := range f.agent.Tools() {
			args := strings.Join(tool.Args, " ")
			unban = unban || (tool.Name == "fail2ban-client" && args == "unban "+ip)
			load = load || (tool.Name == "nft" && args == "-f "+nftRulesPath)
		}
		return unban, load
	}
	f.agent.Reset()
	if code, detail := fwCall(f, http.MethodPost, "/firewall/unban", map[string]any{"ip": "203.0.113.50"}); code != 200 {
		t.Fatalf("unban of fail2ban's alone: %d %q", code, detail)
	}
	if unban, load := unbanned("203.0.113.50"); !unban || load {
		t.Fatalf("unban of fail2ban's alone: fail2ban %v, table loaded %v", unban, load)
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/ban", map[string]any{"ip": "203.0.113.51"}); code != 200 {
		t.Fatalf("ban: %d %q", code, detail)
	}
	f.agent.Reset()
	f.agent.ToolHook = func(req agentReq) *agentRes {
		if req.Name == "nft" && len(req.Args) == 2 && req.Args[0] == "-f" {
			return &agentRes{ExitCode: 1, Output: "Error: Could not process rule"}
		}
		return nil
	}
	code, _ := fwCall(f, http.MethodPost, "/firewall/unban", map[string]any{"ip": "203.0.113.51"})
	f.agent.ToolHook = nil
	if unban, _ := unbanned("203.0.113.51"); code != 502 || !unban {
		t.Fatalf("unban with a table that does not load: %d, fail2ban %v", code, unban)
	}
	if rules, _ := f.db.ListFirewallRules(f.ctx); len(rules) != 1 {
		t.Fatalf("the ban whose table did not load is gone: %+v", rules)
	}
}

// At the start a table file nft refuses — 0.9.13 left one for a rule it
// could not load — is written again from the table loaded then, checked; with
// none loaded, or with the firewall off, nothing is written.
func TestFirewallBootFileRepairedAtStart(t *testing.T) {
	f := newSiteFixture(t)
	live := "table inet monopanel {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport { 22, 80, 443, 8443 } accept\n\t}\n}\n"
	listed := true
	f.agent.ToolHook = func(req agentReq) *agentRes {
		switch strings.Join(req.Args, " ") {
		case "-c -f " + nftRulesPath:
			return &agentRes{ExitCode: 1, Output: "Error: Service out of range"}
		case "list table inet monopanel":
			if listed {
				return &agentRes{Output: live}
			}
			return &agentRes{ExitCode: 1, Output: "Error: No such file or directory"}
		}
		return nil
	}
	f.s.refreshFirewallBootFile(f.ctx)
	if _, ok := f.agent.File(nftRulesPath); ok {
		t.Fatal("written with the firewall off")
	}
	f.db.SetSetting(f.ctx, settingFirewall, "yes") //nolint:errcheck // test
	listed = false
	f.s.refreshFirewallBootFile(f.ctx)
	if _, ok := f.agent.File(nftRulesPath); ok {
		t.Fatal("written with no table loaded")
	}
	listed = true
	f.s.refreshFirewallBootFile(f.ctx)
	text, ok := f.agent.File(nftRulesPath)
	if !ok || !strings.Contains(text, "flush table inet monopanel\n"+live) {
		t.Fatalf("boot file not written from the loaded table:\n%s", text)
	}
	checked := false
	for _, set := range f.agent.ConfigSets() {
		for _, v := range set.Validate {
			checked = checked || strings.Join(v, " ") == "/usr/sbin/nft -c -f "+nftRulesPath
		}
	}
	if !checked {
		t.Fatal("the boot file was written without nft -c")
	}
}

// The status names every port the table opens by itself and, with the
// panel's table off, the firewalld that filters instead.
func TestFirewallStatusServicePortsAndFirewalld(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	f.agent.ToolHook = func(req agentReq) *agentRes {
		if req.Name != "firewall-cmd" || len(req.Args) != 1 {
			return nil
		}
		switch req.Args[0] {
		case "--state":
			return &agentRes{Output: "running\n"}
		case "--get-default-zone":
			return &agentRes{Output: "public\n"}
		case "--list-services":
			return &agentRes{Output: "cockpit dhcpv6-client ssh\n"}
		case "--list-ports":
			return &agentRes{Output: "8443/tcp 80/tcp 443/tcp\n"}
		}
		return nil
	}
	f.s.saveMailConfig(f.ctx, mailConfig{Installed: true, Port25: true, POP3: true, Webmail: "mail.example.com", WebmailPort: 2096}) //nolint:errcheck // test
	var st struct {
		Enabled      bool `json:"enabled"`
		ServicePorts []struct {
			Service string `json:"service"`
			Port    int    `json:"port"`
			Proto   string `json:"proto"`
		} `json:"service_ports"`
		Firewalld *struct {
			Zone     string   `json:"zone"`
			Services []string `json:"services"`
			Ports    []string `json:"ports"`
		} `json:"firewalld"`
	}
	f.call(http.MethodGet, "/firewall", nil, http.StatusOK, &st)
	var got []string
	for _, p := range st.ServicePorts {
		got = append(got, p.Service+" "+itoa(int64(p.Port))+"/"+p.Proto)
	}
	if strings.Join(got, ",") != "mail 25/tcp,mail 110/tcp,mail 143/tcp,mail 465/tcp,mail 587/tcp,mail 993/tcp,mail 995/tcp,mail 4190/tcp,webmail 2096/tcp" {
		t.Fatalf("service ports = %v", got)
	}
	if st.Enabled || st.Firewalld == nil || st.Firewalld.Zone != "public" || strings.Join(st.Firewalld.Services, " ") != "cockpit dhcpv6-client ssh" || len(st.Firewalld.Ports) != 3 {
		t.Fatalf("firewalld = %+v", st.Firewalld)
	}
	// A deny without a source on a mail port gets the same tag as on SSH.
	if err := f.db.CreateFirewallRule(f.ctx, &store.FirewallRule{Kind: "deny", Proto: "tcp", Port: "25", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	var rs struct {
		Restricted []struct {
			Port int `json:"port"`
		} `json:"restricted"`
	}
	f.call(http.MethodGet, "/firewall", nil, http.StatusOK, &rs)
	if len(rs.Restricted) != 1 || rs.Restricted[0].Port != 25 {
		t.Fatalf("restricted = %+v", rs.Restricted)
	}
}
