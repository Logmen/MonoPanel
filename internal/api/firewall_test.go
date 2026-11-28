package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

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
	rules, _ := f.db.ListFirewallRules(f.ctx)
	found := false
	for _, r := range rules {
		found = found || r.Source == "10.0.0.0/8"
	}
	if !found {
		t.Fatalf("source not normalised: %+v", rules)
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
// allow with neither port nor source — are left out of the table instead of
// keeping it from loading or opening every port; the status and the doctor
// name them, and the rest of the table applies.
func TestFirewallSkipsInvalidStoredRules(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	for _, r := range []*store.FirewallRule{
		{Kind: "allow", Proto: "tcp", Port: "70000", Enabled: true},
		{Kind: "allow", Proto: "tcp", Port: "54339-54330", Enabled: true},
		{Kind: "allow", Proto: "tcp", Enabled: true},
		{Kind: "allow", Proto: "tcp", Port: "8081", Source: "198.51.100.4", Enabled: true},
	} {
		if err := f.db.CreateFirewallRule(f.ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable with old bad rules: %d %q", code, detail)
	}
	text, _ := f.agent.File(nftRulesPath)
	if strings.Contains(text, "70000") || strings.Contains(text, "54339") || !strings.Contains(text, "ip saddr 198.51.100.4 tcp dport 8081 accept") {
		t.Fatalf("table:\n%s", text)
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "accept" {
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
	if len(st.Skipped) != 3 || !strings.Contains(st.Skipped[2].Problem, "port or a source") {
		t.Fatalf("skipped = %+v", st.Skipped)
	}
	d := f.s.doctor(f.ctx)
	found := false
	for _, c := range d.Checks {
		if c.Name == "firewall rules" {
			found = c.Status == "warn" && strings.Contains(c.Detail, "#1") && strings.Contains(c.Detail, "mp firewall rm")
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
// such an allow covers would list the address as banned while it gets in,
// so it is refused, naming the rule; so is loopback, which the chain accepts
// before any rule. A trusted address may be banned (trust is fail2ban's).
func TestFirewallBanRefusesWhatCannotBlock(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	if code, _ := fwCall(f, http.MethodPost, "/firewall/rules", map[string]any{"kind": "allow", "proto": "tcp", "port": "54322", "source": "198.51.100.0/24"}); code != 201 {
		t.Fatal("allow")
	}
	for _, ip := range []string{"198.51.100.77", "198.51.100.0/25", "198.51.0.0/16"} {
		if code, detail := fwCall(f, http.MethodPost, "/firewall/ban", map[string]any{"ip": ip}); code != 409 || !strings.Contains(detail, "allow rule #1") || !strings.Contains(detail, "54322") {
			t.Errorf("ban %s under an allow: %d %q", ip, code, detail)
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
	rules, _ := f.db.ListFirewallRules(f.ctx)
	if len(rules) != 2 {
		t.Fatalf("rules after ban and unban: %+v", rules)
	}
	// The status lists the rules in the order the chain checks them.
	var st struct {
		Rules []struct {
			Kind   string `json:"kind"`
			Source string `json:"source"`
		} `json:"rules"`
	}
	f.call(http.MethodGet, "/firewall", nil, http.StatusOK, &st)
	if len(st.Rules) != 2 || st.Rules[0].Kind != "allow" || st.Rules[1].Source != "203.0.113.78" {
		t.Fatalf("rules not in the order of the chain: %+v", st.Rules)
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
