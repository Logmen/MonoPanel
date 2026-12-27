package api

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
)

// fwFrom is fwCall for a caller from an address; "" is the local socket,
// with the address of the SSH session mp runs in when it has one.
func fwFrom(f *siteFixture, remote, session, method, path string, body any) (int, string) {
	f.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body) //nolint:errcheck // test fixtures are encodable
	}
	req := httptest.NewRequest(method, "/api/v1"+path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(f.cookie)
	req.RemoteAddr = "@"
	if remote != "" {
		req.RemoteAddr = net.JoinHostPort(remote, "40000")
	}
	if session != "" {
		req.Header.Set(apitypes.SSHClientHeader, session)
	}
	res := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(res, req)
	var out struct {
		Detail string `json:"detail"`
	}
	json.NewDecoder(res.Body).Decode(&out) //nolint:errcheck // 204 has no body
	return res.Code, out.Detail
}

type fwRuleBody = map[string]any

// A deny or a ban that takes in the caller, a trusted address or the server
// itself is refused, and so is one from every address, in one rule or in
// several that make it up together.
func TestFirewallGuardWideDenies(t *testing.T) {
	const caller = "203.0.113.50"
	deny := func(port, source string) fwRuleBody {
		return fwRuleBody{"kind": "deny", "proto": "tcp", "port": port, "source": source}
	}
	allow := func(port, source string) fwRuleBody {
		return fwRuleBody{"kind": "allow", "proto": "tcp", "port": port, "source": source}
	}
	for _, c := range []struct {
		name    string
		before  []fwRuleBody // accepted one after another
		rule    fwRuleBody
		remote  string // of all of them
		session string
		says    string // "" for a rule that is accepted
	}{
		{"everyone, by the network", nil, deny("", "0.0.0.0/0"), caller, "", "to every IPv4 address"},
		{"everyone over IPv6", nil, deny("8443", "::/0"), caller, "", "to every IPv6 address"},
		{"everyone, one part after the other", []fwRuleBody{deny("8443", "8000::/1"), deny("8443", "4000::/2")}, deny("8443", "::/2"), caller, "", "from ::/2 together would close the panel (port 8443) to every IPv6 address"},
		{"the half that holds the caller", nil, deny("", "128.0.0.0/1"), caller, "", "your current address 203.0.113.50"},
		{"the other half", nil, deny("", "0.0.0.0/2"), caller, "", ""},
		{"the caller's network", nil, deny("22", "203.0.113.0/24"), caller, "", "your current address 203.0.113.50"},
		{"another port of the caller's network", nil, deny("9000", "203.0.113.0/24"), caller, "", ""},
		{"the SSH session mp runs in", nil, deny("", "203.0.113.0/24"), "", caller, "203.0.113.50, which your SSH session comes from"},
		{"mp on the server's console", nil, deny("", "203.0.113.0/24"), "", "", ""},
		{"everyone, from the server's console", nil, deny("", "0.0.0.0/0"), "", "", "to every IPv4 address"},
		{"a header from the network says nothing", nil, deny("", "192.0.2.0/25"), caller, "192.0.2.7", ""},
		{"a network with a trusted address", nil, deny("", "198.51.100.0/24"), caller, "", "198.51.100.7, which is on the trusted list"},
		{"the trusted address by its name", nil, deny("", "198.51.100.7"), caller, "", ""},
		{"a network with this server", nil, deny("", "192.0.2.128/25"), caller, "", "this server's own address 192.0.2.200"},
		{"a network with this server over IPv6", nil, deny("", "2001:db8:aa::/48"), caller, "", "this server's own address 2001:db8:aa::1"},
		{"the caller let in first", []fwRuleBody{allow("22", caller), allow("8443", caller)}, deny("", "203.0.113.0/24"), caller, "", ""},
		{"the caller let in to one port of two", []fwRuleBody{allow("22", caller)}, deny("", "203.0.113.0/24"), caller, "", "the panel (port 8443)"},
		{"everyone, with the caller let in first", []fwRuleBody{allow("22", "203.0.113.0/24"), allow("8443", "203.0.113.0/24"), allow("", "198.51.100.7"), allow("", "192.0.2.200"), allow("", "2001:db8:aa::1")}, deny("", "0.0.0.0/0"), caller, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSiteFixture(t)
			f.login()
			f.s.SetHostIPs(func() []string { return []string{"192.0.2.200"} })
			f.s.SetHostIPv6s(func() []string { return []string{"2001:db8:aa::1"} })
			if err := f.db.SetSetting(f.ctx, settingFail2banTrusted, `["198.51.100.7"]`); err != nil {
				t.Fatal(err)
			}
			for _, r := range c.before {
				if code, detail := fwFrom(f, c.remote, c.session, http.MethodPost, "/firewall/rules", r); code != 201 {
					t.Fatalf("%v: %d %q", r, code, detail)
				}
			}
			code, detail := fwFrom(f, c.remote, c.session, http.MethodPost, "/firewall/rules", c.rule)
			if c.says == "" && code != 201 {
				t.Fatalf("refused: %d %q", code, detail)
			}
			if c.says != "" && (code != 422 || !strings.Contains(detail, c.says)) {
				t.Fatalf("%d %q, want a refusal with %q", code, detail, c.says)
			}
			// A ban of the same addresses is the same deny on every port.
			if source := c.rule["source"].(string); c.says != "" && len(c.before) == 0 {
				if err := f.db.SetSetting(f.ctx, settingFirewall, "yes"); err != nil {
					t.Fatal(err)
				}
				if code, detail := fwFrom(f, c.remote, c.session, http.MethodPost, "/firewall/ban", map[string]any{"ip": source}); code != 422 {
					t.Fatalf("a ban of %s: %d %q", source, code, detail)
				}
			}
		})
	}
}

// Taking away the allow that lets the administrator through a wider deny is
// the same lockout; and a set that locked before the update leaves the guard
// awake for every other lock, and can be untangled.
func TestFirewallGuardDeletesAndOldSets(t *testing.T) {
	const caller = "203.0.113.50"
	f := newSiteFixture(t)
	f.login()
	call := func(method, path string, body any) (int, string) { return fwFrom(f, caller, "", method, path, body) }
	var allow int64
	for _, r := range []fwRuleBody{{"kind": "allow", "source": caller}, {"kind": "deny", "source": "203.0.113.0/24"}} {
		if code, detail := call(http.MethodPost, "/firewall/rules", r); code != 201 {
			t.Fatalf("%v: %d %q", r, code, detail)
		}
	}
	rules, err := f.db.ListFirewallRules(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.Kind == "allow" {
			allow = r.ID
		}
	}
	if code, detail := call(http.MethodDelete, "/firewall/rules/"+itoa(allow), nil); code != 409 || !strings.Contains(detail, "first delete deny #") {
		t.Fatalf("deleting the allow under the deny: %d %q", code, detail)
	}
	// As an earlier version let it be stored: a deny from everywhere.
	g := newSiteFixture(t)
	g.login()
	if _, err := g.db.SQL().ExecContext(g.ctx, `INSERT INTO firewall_rules(kind,proto,port,source,comment,enabled,created_at) VALUES('deny','tcp','8443','0.0.0.0/0','',1,'2026-11-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if code, detail := fwFrom(g, caller, "", http.MethodPost, "/firewall/rules", fwRuleBody{"kind": "deny", "proto": "tcp", "port": "22", "source": "203.0.113.0/24"}); code != 422 || !strings.Contains(detail, "SSH (port 22)") {
		t.Fatalf("a second lock beside an old one: %d %q", code, detail)
	}
	if code, detail := fwFrom(g, caller, "", http.MethodPost, "/firewall/rules", fwRuleBody{"kind": "deny", "proto": "tcp", "port": "9000"}); code != 201 {
		t.Fatalf("a change that locks nothing: %d %q", code, detail)
	}
	rules, err = g.db.ListFirewallRules(g.ctx)
	if err != nil || len(rules) == 0 {
		t.Fatal(rules, err)
	}
	for _, r := range rules {
		if code, detail := fwFrom(g, caller, "", http.MethodDelete, "/firewall/rules/"+itoa(r.ID), nil); code != 204 {
			t.Fatalf("deleting the old deny: %d %q", code, detail)
		}
	}
}

// The status says that a port is closed to one family of addresses only.
func TestFirewallRestrictedFamily(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	for _, r := range []fwRuleBody{
		{"kind": "allow", "proto": "tcp", "port": "8443", "source": "2001:db8::50"},
		{"kind": "deny", "proto": "tcp", "port": "8443", "source": "::/0"},
	} {
		if code, detail := fwFrom(f, "", "", http.MethodPost, "/firewall/rules", r); code != 201 {
			t.Fatalf("%v: %d %q", r, code, detail)
		}
	}
	var st apitypes.FirewallStatus
	f.call(http.MethodGet, "/firewall", nil, http.StatusOK, &st)
	if len(st.Restricted) != 1 || st.Restricted[0].Port != 8443 || st.Restricted[0].Family != "ipv6" {
		t.Fatalf("restricted: %+v", st.Restricted)
	}
}

// The panel does not move to a port that the rules close to the caller or to
// everyone by a network.
func TestPanelMovesToNoClosedPort(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	f.agent.SSHPorts = &agent.SSHPortsResponse{Ports: []int{22}}
	for port, source := range map[string]string{"9443": "0.0.0.0/0", "9444": "::/0"} {
		if code, detail := fwCall(f, http.MethodPost, "/firewall/rules", fwRuleBody{"kind": "deny", "proto": "tcp", "port": port, "source": source}); code != 201 {
			t.Fatalf("deny %s: %d %q", port, code, detail)
		}
	}
	for port, says := range map[int]string{9443: "every IPv4 address", 9444: "every IPv6 address", 9445: ""} {
		err := f.s.panelMoveGuard(f.ctx, port)
		if says == "" && err != nil || says != "" && (err == nil || !strings.Contains(err.Error(), says)) {
			t.Errorf("a move to %d: %v", port, err)
		}
	}
}
