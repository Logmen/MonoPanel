package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/config"
	"monopanel/internal/jobs"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

const (
	settingFirewall = "firewall.enabled"
	settingFail2ban = "stack.fail2ban"
	nftRulesPath    = "/etc/nftables.d/monopanel.nft"
	nftUnit         = "monopanel-firewall.service"
)

var portRe = regexp.MustCompile(`^[0-9]{1,5}(-[0-9]{1,5})?$`)

const firewallUnit = `[Unit]
Description=MonoPanel firewall (nftables table inet monopanel)
After=network-pre.target
Wants=network-pre.target
Before=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/nftables.d/monopanel.nft
ExecStop=-/usr/sbin/nft delete table inet monopanel

[Install]
WantedBy=multi-user.target
`

type firewallOutput struct {
	Body apitypes.FirewallStatus
}

type firewallRuleInput struct {
	Body apitypes.FirewallRuleRequest
}

type firewallRuleOutput struct {
	Status int
	Body   *store.FirewallRule
}

type ruleIDInput struct {
	ID int64 `path:"id" minimum:"1"`
}

type banInput struct {
	Body apitypes.BanRequest
}

// ruleFromRequest checks a rule as it comes in and makes the stored form of
// it: the source written the way nft, the guard and unban compare it. Every
// rule needs a port or a source — an allow with neither was a bare "accept"
// in the chain, which matches every packet on every port and so switched
// policy drop off (toolkit, 13.09.2026); an allow with a source alone stays
// what whitelists an address on every port.
func ruleFromRequest(in apitypes.FirewallRuleRequest) (*store.FirewallRule, error) {
	if in.Kind != "allow" && in.Kind != "deny" {
		return nil, errors.New("kind must be allow or deny")
	}
	proto := in.Proto
	if proto == "" {
		proto = "tcp"
	}
	r := &store.FirewallRule{Kind: in.Kind, Proto: proto, Port: strings.TrimSpace(in.Port), Comment: in.Comment, Enabled: true}
	if src := strings.TrimSpace(in.Source); src != "" {
		n, ok := normalizeSource(src)
		if !ok {
			return nil, errors.New("source must be an IP or CIDR")
		}
		if loopbackOnly(n) {
			return nil, fmt.Errorf("source %s is loopback: the firewall accepts loopback traffic before any rule (iif lo), so the rule would never match", n)
		}
		r.Source = n
	}
	if r.Port == "" && r.Source == "" {
		return nil, errors.New("a rule needs a port or a source: without both it would match every packet — for an allow, the whole firewall would be open")
	}
	if p := ruleProblem(r); p != "" {
		return nil, errors.New(p)
	}
	return r, nil
}

func ruleLine(r *store.FirewallRule) string {
	parts := []string{}
	if r.Source != "" {
		fam := "ip"
		if strings.Contains(r.Source, ":") {
			fam = "ip6"
		}
		parts = append(parts, fam+" saddr "+r.Source)
	}
	if r.Port != "" {
		switch r.Proto {
		case "udp":
			parts = append(parts, "udp dport "+r.Port)
		case "any":
			parts = append(parts, "meta l4proto { tcp, udp } th dport "+r.Port)
		default:
			parts = append(parts, "tcp dport "+r.Port)
		}
	}
	verb := "accept"
	if r.Kind == "deny" {
		verb = "drop"
	}
	return strings.Join(parts, " ") + " " + verb
}

// sshPorts asks sshd for its effective listening ports.
func (s *Server) sshPorts(ctx context.Context) []int {
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "sshd", Args: []string{"-T"}, TimeoutSeconds: 20})
	ports := []int{}
	if err == nil && res.ExitCode == 0 {
		for _, line := range strings.Split(res.Output, "\n") {
			if f := strings.Fields(line); len(f) == 2 && f[0] == "port" {
				if n, err := strconv.Atoi(f[1]); err == nil {
					ports = append(ports, n)
				}
			}
		}
	}
	if len(ports) == 0 {
		ports = []int{22}
	}
	return ports
}

func (s *Server) panelPort() int {
	_, port, _ := net.SplitHostPort(s.cfg.Web.Listen)
	n, err := strconv.Atoi(port)
	if err != nil || n == 0 {
		return 8443
	}
	return n
}

// panelPorts is the panel's port and, while a new web.listen in config.yaml
// waits for monopanel-api to restart, the port it moves to. The firewall
// keeps both open and guards both against a lockout: a rule change in
// between must not close the new port, or the panel is shut out the moment
// it restarts — from the panel, after an update or at the next boot.
func (s *Server) panelPorts() []int {
	ports := []int{s.panelPort()}
	if s.cfg.Path() == "" {
		return ports
	}
	file, err := config.Load(s.cfg.Path())
	if err != nil {
		return ports
	}
	if p := listenPort(file.Web.Listen); p != 0 && p != ports[0] {
		ports = append(ports, p)
	}
	return ports
}

// nftCheckArgv is the agent's check of the table it writes (validators.go):
// a table nft refuses is put back as it was, so neither the next apply nor
// monopanel-firewall.service at boot (nft -f of this file) meets it.
var nftCheckArgv = []string{"/usr/sbin/nft", "-c", "-f", nftRulesPath}

// applyFirewall renders and loads the nftables table of the stored rules.
// extraPorts are opened along with the always-open ones: the port the panel
// moves to after a change of web.listen, before config.yaml says so.
func (s *Server) applyFirewall(ctx context.Context, extraPorts ...int) (*apitypes.FirewallStatus, error) {
	rules, err := s.db.ListFirewallRules(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.loadFirewall(ctx, rules, extraPorts...); err != nil {
		return nil, err
	}
	return s.firewallStatus(ctx)
}

// firewallServicePorts are the ports the panel opens besides SSH, 80, 443
// and its own, each while what needs it is there: the mail server's (a
// closed 25 would silently eat incoming mail), the webmail's, phpMyAdmin's
// (ops_phpmyadmin.go) and udp/443 while a site serves HTTP/3. The table
// opens them, and the status names them, so that what the firewall page
// says is open is what the loaded table lets in.
func (s *Server) firewallServicePorts(ctx context.Context) []apitypes.ServicePort {
	out := []apitypes.ServicePort{}
	c := s.loadMailConfig(ctx)
	mail := mailPortsFor(c)
	sort.Ints(mail)
	for _, p := range mail {
		out = append(out, apitypes.ServicePort{Service: "mail", Port: p, Proto: "tcp"})
	}
	if c.WebmailPort > 0 && c.Webmail != "" {
		out = append(out, apitypes.ServicePort{Service: "webmail", Port: c.WebmailPort, Proto: "tcp"})
	}
	if p := s.pmaPortOpen(ctx); p > 0 {
		out = append(out, apitypes.ServicePort{Service: "phpmyadmin", Port: p, Proto: "tcp"})
	}
	if s.anySiteHTTP3(ctx) {
		out = append(out, apitypes.ServicePort{Service: "http3", Port: 443, Proto: "udp"})
	}
	return out
}

// firewallTable renders the table of a rule set: the always-open ports, the
// service ports, then the rules in the order of planFirewall. http3 says
// whether it opens udp/443.
func (s *Server) firewallTable(ctx context.Context, rules []*store.FirewallRule, extraPorts ...int) (text string, http3 bool, err error) {
	base := map[int]bool{80: true, 443: true}
	for _, p := range append(s.panelPorts(), extraPorts...) {
		base[p] = true
	}
	for _, p := range s.sshPorts(ctx) {
		base[p] = true
	}
	var udp []string
	for _, sp := range s.firewallServicePorts(ctx) {
		if sp.Proto == "udp" {
			udp = append(udp, "udp dport "+strconv.Itoa(sp.Port)+" accept")
			http3 = http3 || sp.Service == "http3"
			continue
		}
		base[sp.Port] = true
	}
	ports := make([]int, 0, len(base))
	for p := range base {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	list := make([]string, 0, len(ports))
	for _, p := range ports {
		list = append(list, strconv.Itoa(p))
	}
	fw := render.Firewall{Policy: "drop", Allow: []string{"tcp dport { " + strings.Join(list, ", ") + " } accept"}}
	fw.Allow = append(fw.Allow, udp...)
	plan := planFirewall(rules)
	for _, r := range plan.skipped {
		s.log.Warn("firewall: a stored rule is left out of the table", "rule", r.ID, "kind", r.Kind, "port", r.Port, "source", r.Source, "problem", ruleProblem(r))
	}
	fw.Except, fw.Deny = plan.except, plan.deny
	fw.Allow = append(fw.Allow, plan.allow...)
	text, err = s.render.Render("nftables/monopanel.nft.tmpl", fw)
	return text, http3, err
}

// writeFirewall writes the table and has the agent check it with nft -c
// before it counts as written: one nft refuses is rolled back, the file on
// disk stays the one that loaded last. Nothing is loaded here.
func (s *Server) writeFirewall(ctx context.Context, text string) error {
	_, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{
		{Path: nftRulesPath, Content: text, Mode: 0o644},
	}, Validate: [][]string{nftCheckArgv}, Origin: "firewall"})
	var ae *agent.Error
	if errors.As(err, &ae) && ae.Status == http.StatusUnprocessableEntity {
		return fmt.Errorf("nft check failed, nothing changed: %s", strings.TrimSpace(ae.Output))
	}
	return err
}

// restoreFirewallFile writes the table of the stored rules again, without
// loading it, after a change that was not stored: the file on disk is what
// monopanel-firewall.service loads at boot, and it must not keep a rule set
// the database (and the loaded table) never took. Best effort.
func (s *Server) restoreFirewallFile(ctx context.Context) {
	rules, err := s.db.ListFirewallRules(ctx)
	if err == nil {
		var text string
		if text, _, err = s.firewallTable(ctx, rules); err == nil {
			err = s.writeFirewall(ctx, text)
		}
	}
	if err != nil {
		s.log.Warn("firewall: cannot write the table of the stored rules back", "err", err)
	}
}

// loadFirewall renders, writes (checked) and loads the table of a rule set.
func (s *Server) loadFirewall(ctx context.Context, rules []*store.FirewallRule, extraPorts ...int) error {
	if err := s.ensurePackages(ctx, nil, "nftables"); err != nil {
		return err
	}
	text, http3, err := s.firewallTable(ctx, rules, extraPorts...)
	if err != nil {
		return err
	}
	if err := s.writeFirewall(ctx, text); err != nil {
		return err
	}
	if _, err := s.agent.ApplyUnit(ctx, &agent.ApplyUnitRequest{Name: nftUnit, Content: firewallUnit, Origin: "firewall"}); err != nil {
		return err
	}
	fail2banStopped, err := s.firewalldRetire(ctx)
	if err != nil {
		return err
	}
	load, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "nft", Args: []string{"-f", nftRulesPath}})
	if err != nil {
		return err
	}
	if load.ExitCode != 0 {
		return fmt.Errorf("nft load failed: %s", strings.TrimSpace(load.Output))
	}
	s.agent.Service(ctx, "", "daemon-reload") //nolint:errcheck // best effort: the state is read back afterwards
	if _, err := s.agent.Service(ctx, nftUnit, "enable"); err != nil {
		return err
	}
	s.agent.Service(ctx, nftUnit, "start") //nolint:errcheck // best effort: the state is read back afterwards
	s.db.SetSetting(ctx, settingFirewall, "yes")
	// What this table opened for HTTP/3 (firewallHTTP3); firewalld is gone.
	if http3 {
		s.db.SetSetting(ctx, settingHTTP3Port, "nft") //nolint:errcheck // a port left open is harmless
	} else {
		s.db.SetSetting(ctx, settingHTTP3Port, "") //nolint:errcheck // a port left open is harmless
	}
	if fail2banStopped {
		// firewalld took fail2ban down with it (PartOf); its bans live in its
		// own nftables table, so it simply starts next to the panel's one.
		if _, err := s.agent.Service(ctx, fail2banService, "start"); err != nil {
			return fmt.Errorf("firewall applied, but fail2ban did not start again after firewalld was stopped: %w", err)
		}
	}
	return nil
}

// changeFirewall makes a change of the rules (commit stores it) the way the
// firewall takes it: with the panel's firewall on, the new set (after) is
// checked and loaded first and stored only once it is, so a set nft refuses
// or that does not load changes nothing — not the database, not the loaded
// table, not the file the next boot loads. A change that loaded but could not
// be stored loads the stored set again. With the firewall off it is only
// stored, for the next enable.
func (s *Server) changeFirewall(ctx context.Context, after []*store.FirewallRule, commit func() error) error {
	if v, _ := s.db.GetSetting(ctx, settingFirewall); v != "yes" {
		return commit()
	}
	if err := s.loadFirewall(ctx, after); err != nil {
		s.restoreFirewallFile(context.WithoutCancel(ctx))
		return err
	}
	if err := commit(); err != nil {
		if rules, lerr := s.db.ListFirewallRules(context.WithoutCancel(ctx)); lerr == nil {
			s.loadFirewall(context.WithoutCancel(ctx), rules) //nolint:errcheck // best effort: the error that counts is the store's
		}
		return err
	}
	return nil
}

// anySiteHTTP3 says whether a site serves HTTP/3 — as nginx does: http3 on,
// a certificate to serve (site.conf.tmpl listens for QUIC only with TLS), not
// suspended (the stub listens on TCP alone), not being removed. The default
// servers' QUIC sockets and the firewall's udp/443 follow it.
func (s *Server) anySiteHTTP3(ctx context.Context) bool {
	sites, _ := s.db.ListSites(ctx, 0)
	for _, site := range sites {
		if site.HTTP3 && site.SSL == "auto" && site.Status != store.SiteSuspended && site.Status != store.SiteDeleting && s.certForSite(ctx, site) != nil {
			return true
		}
	}
	return false
}

func (s *Server) disableFirewall(ctx context.Context) error {
	s.agent.Tool(ctx, &agent.ToolRequest{Name: "nft", Args: []string{"delete", "table", "inet", "monopanel"}}) //nolint:errcheck // best effort: the state is read back afterwards
	s.agent.Service(ctx, nftUnit, "disable")                                                                   //nolint:errcheck // best effort: the state is read back afterwards
	s.db.SetSetting(ctx, settingHTTP3Port, "")                                                                 //nolint:errcheck // the table with its udp/443 is gone
	return s.db.SetSetting(ctx, settingFirewall, "no")
}

func (s *Server) firewallStatus(ctx context.Context) (*apitypes.FirewallStatus, error) {
	st := &apitypes.FirewallStatus{PanelPort: s.panelPort(), Skipped: []apitypes.SkippedRule{}}
	v, _ := s.db.GetSetting(ctx, settingFirewall)
	st.Enabled = v == "yes"
	st.Rules, _ = s.db.ListFirewallRules(ctx)
	if st.Rules == nil {
		st.Rules = []*store.FirewallRule{}
	}
	// In the order the chain checks them: a deny listed above the allow
	// with a source that the chain checks first read as if it won.
	sortByChain(st.Rules)
	for _, r := range st.Rules {
		if p := ruleProblem(r); p != "" && r.Enabled {
			st.Skipped = append(st.Skipped, apitypes.SkippedRule{ID: r.ID, Problem: p})
		}
	}
	actx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	st.SSHPorts = s.sshPorts(actx)
	st.ServicePorts = s.firewallServicePorts(actx)
	protected := append(append(append([]int{}, st.SSHPorts...), 80, 443), s.panelPorts()...)
	for _, sp := range st.ServicePorts {
		if sp.Proto == "tcp" {
			protected = append(protected, sp.Port)
		}
	}
	st.Restricted = firewallRestricted(st.Rules, protected)
	if res, err := s.agent.Tool(actx, &agent.ToolRequest{Name: "nft", Args: []string{"list", "table", "inet", "monopanel"}}); err == nil && res.ExitCode == 0 {
		st.Active = true
	}
	st.Firewalld = s.firewalldStatus(actx)
	// The trusted list is kept while fail2ban is not installed (it goes into
	// ignoreip once it is), so it is shown either way: mp firewall trust must
	// be readable back.
	st.Trusted = s.fail2banTrusted(ctx)
	if f, _ := s.db.GetSetting(ctx, settingFail2ban); f == "installed" {
		st.Fail2ban = &apitypes.Fail2banStatus{Installed: true, Jails: []apitypes.JailStatus{}, Trusted: st.Trusted}
		if res, err := s.agent.Tool(actx, &agent.ToolRequest{Name: "fail2ban-client", Args: []string{"status"}}); err == nil && res.ExitCode == 0 {
			st.Fail2ban.Running = true
			for _, line := range strings.Split(res.Output, "\n") {
				if i := strings.Index(line, "Jail list:"); i >= 0 {
					for _, j := range strings.Split(strings.TrimSpace(line[i+10:]), ",") {
						j = strings.TrimSpace(j)
						if j == "" {
							continue
						}
						js := apitypes.JailStatus{Name: j}
						if r, err := s.agent.Tool(actx, &agent.ToolRequest{Name: "fail2ban-client", Args: []string{"status", j}}); err == nil {
							for _, l := range strings.Split(r.Output, "\n") {
								if i := strings.Index(l, "Currently banned:"); i >= 0 {
									js.Banned, _ = strconv.Atoi(strings.TrimSpace(l[i+17:]))
								}
								if i := strings.Index(l, "Total banned:"); i >= 0 {
									js.Total, _ = strconv.Atoi(strings.TrimSpace(l[i+13:]))
								}
								if i := strings.Index(l, "Banned IP list:"); i >= 0 {
									js.IPs = strings.Fields(l[i+15:])
								}
							}
						}
						st.Fail2ban.Jails = append(st.Fail2ban.Jails, js)
					}
				}
			}
		}
	}
	return st, nil
}

func (s *Server) registerFirewall() {
	huma.Register(s.api, huma.Operation{
		OperationID: "firewall-status", Method: http.MethodGet, Path: "/firewall", Summary: "Firewall and fail2ban status", Tags: []string{"firewall"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, _ *struct{}) (*firewallOutput, error) {
		st, err := s.firewallStatus(ctx)
		if err != nil {
			return nil, err
		}
		return &firewallOutput{Body: *st}, nil
	})

	for _, action := range []string{"apply", "enable", "disable"} {
		action := action
		huma.Register(s.api, huma.Operation{
			OperationID: "firewall-" + action, Method: http.MethodPost, Path: "/firewall/" + action, Summary: strings.ToUpper(action[:1]) + action[1:] + " the firewall", Tags: []string{"firewall"}, Security: secured, Metadata: adminOnly,
		}, func(ctx context.Context, _ *struct{}) (*firewallOutput, error) {
			p := principalFrom(ctx)
			actx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			var st *apitypes.FirewallStatus
			var err error
			if action == "disable" {
				if err = s.disableFirewall(actx); err == nil {
					st, err = s.firewallStatus(actx)
				}
			} else {
				st, err = s.applyFirewall(actx)
			}
			s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "firewall." + action, IP: requestInfo(ctx).IP, Result: resultOf(err)})
			if err != nil {
				return nil, huma.Error502BadGateway(err.Error())
			}
			return &firewallOutput{Body: *st}, nil
		})
	}

	huma.Register(s.api, huma.Operation{
		OperationID: "firewall-rule-add", Method: http.MethodPost, Path: "/firewall/rules", Summary: "Add an allow/deny rule and apply", Tags: []string{"firewall"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *firewallRuleInput) (*firewallRuleOutput, error) {
		p := principalFrom(ctx)
		r, err := ruleFromRequest(in.Body)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		before, _ := s.db.ListFirewallRules(ctx)
		after := append(append([]*store.FirewallRule{}, before...), r)
		if lock := s.firewallGuard(ctx, before, after); lock != nil {
			return nil, huma.Error422UnprocessableEntity(lock.Error())
		}
		err = s.changeFirewall(ctx, after, func() error { return s.db.CreateFirewallRule(ctx, r) })
		entry := store.AuditEntry{Actor: p.Login, Action: "firewall.rule", Target: ruleLine(r), IP: requestInfo(ctx).IP, Result: resultOf(err)}
		if r.ID != 0 {
			entry.Details = map[string]any{"id": r.ID}
		}
		s.db.Audit(ctx, entry)
		if err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
		return &firewallRuleOutput{Status: http.StatusCreated, Body: r}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "firewall-rule-delete", Method: http.MethodDelete, Path: "/firewall/rules/{id}", Summary: "Delete a rule and apply", Tags: []string{"firewall"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, in *ruleIDInput) (*struct{}, error) {
		p := principalFrom(ctx)
		before, _ := s.db.ListFirewallRules(ctx)
		after := make([]*store.FirewallRule, 0, len(before))
		var gone *store.FirewallRule
		for _, r := range before {
			if r.ID == in.ID {
				gone = r
				continue
			}
			after = append(after, r)
		}
		if gone == nil {
			return nil, huma.Error404NotFound("rule not found")
		}
		if lock := s.firewallGuard(ctx, before, after); lock != nil {
			return nil, huma.Error409Conflict(lock.onDelete(in.ID))
		}
		err := s.changeFirewall(ctx, after, func() error { return s.db.DeleteFirewallRule(ctx, in.ID) })
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("rule not found")
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "firewall.rule.delete", Target: strconv.FormatInt(in.ID, 10), IP: requestInfo(ctx).IP, Result: resultOf(err), Details: map[string]any{"rule": ruleLine(gone)}})
		if err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
		return nil, nil
	})

	for _, action := range []string{"trust", "untrust"} {
		action := action
		summary := "Trust an address: fail2ban never bans it (ignoreip)"
		if action == "untrust" {
			summary = "Stop trusting an address"
		}
		huma.Register(s.api, huma.Operation{
			OperationID: "firewall-" + action, Method: http.MethodPost, Path: "/firewall/" + action, Summary: summary, Tags: []string{"firewall"}, Security: secured, Metadata: adminOnly,
		}, func(ctx context.Context, in *banInput) (*firewallOutput, error) {
			p := principalFrom(ctx)
			ip, ok := normalizeSource(in.Body.IP)
			if !ok {
				return nil, huma.Error422UnprocessableEntity("ip must be an address or CIDR")
			}
			list, kept := s.fail2banTrusted(ctx), []string{}
			for _, t := range list {
				if t != ip {
					kept = append(kept, t)
				}
			}
			if action == "trust" {
				kept = append(kept, ip)
			} else if len(kept) == len(list) {
				return nil, huma.Error404NotFound(ip + " is not in the trusted list")
			}
			if err := s.setFail2banTrusted(ctx, kept); err != nil {
				return nil, err
			}
			var err error
			if v, _ := s.db.GetSetting(ctx, settingFail2ban); v == "installed" {
				if err = s.applyFail2ban(ctx, false); err == nil && action == "trust" {
					// A ban it already earned would outlive the trust.
					s.agent.Tool(ctx, &agent.ToolRequest{Name: "fail2ban-client", Args: []string{"unban", ip}}) //nolint:errcheck // best effort
				}
			}
			s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "firewall." + action, Target: ip, IP: requestInfo(ctx).IP, Result: resultOf(err)})
			if err != nil {
				return nil, huma.Error502BadGateway(err.Error())
			}
			st, err := s.firewallStatus(ctx)
			if err != nil {
				return nil, err
			}
			return &firewallOutput{Body: *st}, nil
		})
	}

	for _, action := range []string{"ban", "unban"} {
		action := action
		huma.Register(s.api, huma.Operation{
			OperationID: "firewall-" + action, Method: http.MethodPost, Path: "/firewall/" + action, Summary: strings.ToUpper(action[:1]) + action[1:] + " an address (deny rule)", Tags: []string{"firewall"}, Security: secured, Metadata: adminOnly,
		}, func(ctx context.Context, in *banInput) (*firewallOutput, error) {
			p := principalFrom(ctx)
			ip, ok := normalizeSource(in.Body.IP)
			if !ok {
				return nil, huma.Error422UnprocessableEntity("ip must be an address or CIDR")
			}
			// The panel's firewall is switched on by its own button only: an
			// unban from the fail2ban list once enabled it, which retired
			// firewalld and (PartOf) fail2ban with it.
			enabled := false
			if v, _ := s.db.GetSetting(ctx, settingFirewall); v == "yes" {
				enabled = true
			}
			rules, _ := s.db.ListFirewallRules(ctx)
			// A ban is a deny for the address on every port; unban takes away
			// every such rule, one added by hand too, however its source was
			// written (0.9.13 stored a ban as typed).
			isBan := func(r *store.FirewallRule) bool {
				src, ok := normalizeSource(r.Source)
				return r.Kind == "deny" && r.Port == "" && ok && src == ip
			}
			after := make([]*store.FirewallRule, 0, len(rules)+1)
			var commit func() error
			if action == "ban" {
				if err := s.banRefusal(ctx, ip, enabled, rules); err != nil {
					return nil, err
				}
				exists := false
				for _, r := range rules {
					exists = exists || isBan(r)
				}
				after = append(after, rules...)
				commit = func() error { return nil }
				if !exists {
					ban := &store.FirewallRule{Kind: "deny", Proto: "any", Source: ip, Comment: "banned by " + p.Login, Enabled: true}
					after = append(after, ban)
					commit = func() error { return s.db.CreateFirewallRule(ctx, ban) }
				}
			} else {
				var gone []int64
				for _, r := range rules {
					if isBan(r) {
						gone = append(gone, r.ID)
						continue
					}
					after = append(after, r)
				}
				commit = func() error {
					for _, id := range gone {
						if err := s.db.DeleteFirewallRule(ctx, id); err != nil && !errors.Is(err, store.ErrNotFound) {
							return err
						}
					}
					return nil
				}
			}
			err := s.changeFirewall(ctx, after, commit)
			if err == nil && action == "unban" {
				s.agent.Tool(ctx, &agent.ToolRequest{Name: "fail2ban-client", Args: []string{"unban", ip}}) //nolint:errcheck // best effort: the state is read back afterwards
			}
			s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "firewall." + action, Target: ip, IP: requestInfo(ctx).IP, Result: resultOf(err)})
			if err != nil {
				return nil, huma.Error502BadGateway(err.Error())
			}
			st, err := s.firewallStatus(ctx)
			if err != nil {
				return nil, err
			}
			return &firewallOutput{Body: *st}, nil
		})
	}
}

// banRefusal says why a ban of ip would not do what it says — the address
// would still get in — or would shut the caller out: their own address,
// loopback (accepted before any rule), an allow with a source that covers it
// (allows with a source are checked before every deny, so the address would
// still reach that port while listed as banned), or the firewall being off
// (a ban is a deny rule of its table). nil when the ban may go ahead. A
// trusted address may be banned: trust is fail2ban's ignoreip, not the
// firewall's.
func (s *Server) banRefusal(ctx context.Context, ip string, enabled bool, rules []*store.FirewallRule) error {
	if caller := requestInfo(ctx).IP; sourceHas(ip, caller) {
		return huma.Error422UnprocessableEntity(fmt.Sprintf("you cannot ban your own address: %s includes %s, which you are connected from", ip, caller))
	}
	if loopbackOnly(ip) {
		return huma.Error422UnprocessableEntity(fmt.Sprintf("%s is loopback: the firewall accepts loopback traffic before any rule (iif lo), so a ban would do nothing", ip))
	}
	if !enabled {
		return huma.Error409Conflict("the panel firewall is off: a ban is a deny rule and works only with it; enable the firewall first")
	}
	var allows []string
	for _, r := range liveRules(rules) {
		if r.Kind == "allow" && r.Source != "" && sourcesOverlap(r.Source, ip) {
			allows = append(allows, fmt.Sprintf("#%d (%s)", r.ID, strings.TrimSpace(strings.TrimSuffix(ruleLine(r), " accept"))))
		}
	}
	if len(allows) > 0 {
		which, rule := "allow rule "+allows[0]+" covers it", "that rule"
		if len(allows) > 1 {
			which, rule = "allow rules "+strings.Join(allows, ", ")+" cover it", "those rules"
		}
		return huma.Error409Conflict(fmt.Sprintf("%s would not be blocked: %s, and allows with a source are checked before every deny, so it would still get in there while listed as banned; delete %s first (mp firewall rm), then ban", ip, which, rule))
	}
	return nil
}

// fail2banComponent is fail2ban's row in the stack listing: the page
// «Расширения» shows it in the «Защита» group, and without it an installed
// fail2ban looked missing there and in mp stack list.
func (s *Server) fail2banComponent(ctx context.Context) apitypes.StackComponent {
	c := apitypes.StackComponent{Name: "fail2ban", Kind: "security"}
	_, pkg := s.fail2banPackages()
	if q, err := s.agent.Pkg(ctx, "query", pkg); err == nil {
		if v, ok := q.Installed[pkg]; ok {
			c.Installed, c.Version = true, v
			if st, err := s.agent.Service(ctx, "fail2ban.service", "status"); err == nil {
				c.Service = &st.Status
			}
		}
	}
	return c
}

// installFail2ban installs fail2ban with jails for sshd, nginx and the panel.
func (s *Server) installFail2ban(ctx context.Context, jc *jobs.Context) error {
	jc.Progress(10, "installing fail2ban")
	pkgs, _ := s.fail2banPackages()
	if epel := s.profile.EPELPackage(); epel != "" {
		pkgs = append([]string{epel}, pkgs...)
	}
	res, err := s.agent.Pkg(ctx, "install", pkgs...)
	if err != nil {
		return err
	}
	logTail(jc, res.Output, 2)
	jc.Progress(50, "jails")
	nginx := false
	if q, err := s.agent.Pkg(ctx, "query", "nginx"); err == nil {
		_, nginx = q.Installed["nginx"]
	}
	if err := s.applyFail2ban(ctx, true); err != nil {
		return err
	}
	if access, _ := s.fail2banSiteLogs(ctx); len(access) > 0 {
		jc.Logf("the nginx jails read the logs of %d site(s) besides the shared ones", len(access))
	}
	if _, err := s.agent.Service(ctx, "fail2ban.service", "enable"); err != nil {
		return err
	}
	st, err := s.agent.Service(ctx, "fail2ban.service", "status")
	if err != nil {
		return err
	}
	jc.Logf("fail2ban.service: %s (%s); jails: sshd, monopanel, nginx=%v", st.Status.ActiveState, st.Status.SubState, nginx)
	if st.Status.ActiveState != "active" {
		return fmt.Errorf("fail2ban is %s after install", st.Status.ActiveState)
	}
	s.db.SetSetting(ctx, settingFail2ban, "installed")
	jc.Progress(100, "fail2ban ready")
	return nil
}
