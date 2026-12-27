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

// firewallUnit loads the table at boot, after the distribution's
// nftables.service, whose start and reload empty the whole ruleset, this
// table included: the unit then loads it again, on a reload by itself, after
// a start because the package has nftables.service ask for it
// (nftables.service.d/monopanel.conf, which says why there is no PartOf=).
const firewallUnit = `[Unit]
Description=MonoPanel firewall (nftables table inet monopanel)
After=network-pre.target nftables.service
Wants=network-pre.target
Before=network.target
ReloadPropagatedFrom=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/nftables.d/monopanel.nft
ExecReload=/usr/sbin/nft -f /etc/nftables.d/monopanel.nft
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
	// A rule with a source alone is rendered without a protocol (ruleLine)
	// and matches all of them: it is stored as what it does. tcp is both
	// clients' default and was never more than that; udp asked for less than
	// the rule would do.
	if r.Port == "" && r.Proto == "udp" {
		return nil, errors.New("proto udp needs a port: a rule with a source and no port matches every protocol; give a port (1-65535 for all of them)")
	}
	// The table's own refusals, an allow from every address on every port
	// among them: the bare accept of that family.
	if p := ruleProblem(r); p != "" {
		return nil, errors.New(p)
	}
	if r.Port == "" {
		r.Proto = "any"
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

// applyFirewall renders and loads the nftables table of the stored rules
// after a change of what it opens, while the panel's firewall is on; one that
// is off — switched off since the caller looked — stays off. extraPorts are
// opened along with the always-open ones: the port the panel moves to after a
// change of web.listen, before config.yaml says so.
func (s *Server) applyFirewall(ctx context.Context, extraPorts ...int) error {
	if err := s.loadStoredFirewall(ctx, false, extraPorts...); !errors.Is(err, errFirewallOff) {
		return err
	}
	return nil
}

// loadStoredFirewall loads the table of the stored rules under firewallMu: no
// change of the rules comes between its read of them and their load, and no
// disable between the look at the setting and the load. enable switches the
// firewall on; without it the table is loaded for one that is on already.
func (s *Server) loadStoredFirewall(ctx context.Context, enable bool, extraPorts ...int) error {
	s.firewallMu.Lock()
	defer s.firewallMu.Unlock()
	if v, _ := s.db.GetSetting(ctx, settingFirewall); v != "yes" && !enable {
		return errFirewallOff
	}
	rules, err := s.db.ListFirewallRules(ctx)
	if err != nil {
		return err
	}
	_, err = s.loadFirewall(ctx, rules, extraPorts...)
	return err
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
	// None while mail listens on localhost only (mailOutsidePorts): a
	// switch to it closes the panel's own mail openings with the next load.
	mail := mailOutsidePorts(c)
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

// renderedTable is the panel's nftables table as text, with what the panel
// remembers of it: whether it opens udp/443, and the ports of sshd it opens.
type renderedTable struct {
	text     string
	http3    bool
	sshPorts []int
}

// firewallTable renders the table of a rule set: the always-open ports, the
// service ports, then the rules in the order of planFirewall. Without the
// ports sshd answers on there is none: loaded, it would shut SSH out.
func (s *Server) firewallTable(ctx context.Context, rules []*store.FirewallRule, extraPorts ...int) (*renderedTable, error) {
	base := map[int]bool{80: true, 443: true}
	for _, p := range append(s.panelPorts(), extraPorts...) {
		base[p] = true
	}
	sshPorts, err := s.sshPorts(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w; a table without it would shut SSH out, so nothing is loaded", err)
	}
	for _, p := range sshPorts {
		base[p] = true
	}
	t := &renderedTable{sshPorts: sshPorts}
	var udp []string
	for _, sp := range s.firewallServicePorts(ctx) {
		if sp.Proto == "udp" {
			udp = append(udp, "udp dport "+strconv.Itoa(sp.Port)+" accept")
			t.http3 = t.http3 || sp.Service == "http3"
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
	fw.Except, fw.Deny, fw.Cut = plan.except, plan.deny, plan.cut
	fw.Denied4, fw.Denied6 = deniedSources(liveRules(rules))
	fw.Allow = append(fw.Allow, plan.allow...)
	t.text, err = s.render.Render("nftables/monopanel.nft.tmpl", fw)
	return t, err
}

// writeFirewall writes the table and has the agent check it with nft -c
// before it counts as written: one nft refuses is rolled back, the file on
// disk stays the one that loaded last. Nothing is loaded here.
func (s *Server) writeFirewall(ctx context.Context, text string) error {
	_, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{
		{Path: nftRulesPath, Content: text, Mode: 0o600},
	}, Validate: [][]string{nftCheckArgv}, Origin: "firewall"})
	var ae *agent.Error
	if errors.As(err, &ae) && ae.Status == http.StatusUnprocessableEntity {
		return fmt.Errorf("nft check failed, nothing changed: %s", strings.TrimSpace(ae.Output))
	}
	return err
}

// restoreFirewallFile writes the table of the stored rules again, without
// loading it, after a change whose table did not load: the file on disk is
// what monopanel-firewall.service loads at boot, and it must not keep a rule
// set the database (and the loaded table) never took. Best effort; called
// with firewallMu held (changeFirewall).
func (s *Server) restoreFirewallFile(ctx context.Context) {
	rules, err := s.db.ListFirewallRules(ctx)
	if err == nil {
		var t *renderedTable
		if t, err = s.firewallTable(ctx, rules); err == nil {
			err = s.writeFirewall(ctx, t.text)
		}
	}
	if err != nil {
		s.log.Warn("firewall: cannot write the table of the stored rules back", "err", err)
	}
}

// firewallLoadLimit bounds a load from the write of the table on, whatever
// becomes of the request that asked for it (loadFirewall).
const firewallLoadLimit = 3 * time.Minute

// loadFirewall renders, writes (checked) and loads the table of a rule set;
// the caller holds firewallMu. loaded says whether nft -f took the table:
// from then on it is what filters the host, whatever fails after it (the
// unit's enable, firewalld's stop, fail2ban's start again) — a change must
// then be stored, or the database (and the status, and unban) would not know
// what is loaded. The table is in force before firewalld stops, so the host
// is filtered throughout; and a client that leaves in the middle ends none of
// it — firewalld stopped, fail2ban with it, and nothing in their place.
func (s *Server) loadFirewall(ctx context.Context, rules []*store.FirewallRule, extraPorts ...int) (loaded bool, err error) {
	if err := s.ensurePackages(ctx, nil, "nftables"); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), firewallLoadLimit)
	defer cancel()
	table, err := s.firewallTable(ctx, rules, extraPorts...)
	if err != nil {
		return false, err
	}
	if err := s.writeFirewall(ctx, s.textToLoad(ctx, table)); err != nil {
		return false, err
	}
	if _, err := s.agent.ApplyUnit(ctx, &agent.ApplyUnitRequest{Name: nftUnit, Content: firewallUnit, Origin: "firewall"}); err != nil {
		return false, err
	}
	load, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "nft", Args: []string{"-f", nftRulesPath}})
	if err != nil {
		return false, err
	}
	if load.ExitCode != 0 {
		return false, fmt.Errorf("nft load failed: %s", strings.TrimSpace(load.Output))
	}
	// The table is in force: the settings say so before anything else can
	// fail. What this table opened for HTTP/3 (firewallHTTP3).
	s.db.SetSetting(ctx, settingFirewall, "yes")
	if table.http3 {
		s.db.SetSetting(ctx, settingHTTP3Port, "nft") //nolint:errcheck // a port left open is harmless
	} else {
		s.db.SetSetting(ctx, settingHTTP3Port, "") //nolint:errcheck // a port left open is harmless
	}
	s.recordFirewall(ctx, table)
	fail2banStopped, retireErr := s.firewalldRetire(ctx)
	s.agent.Service(ctx, "", "daemon-reload") //nolint:errcheck // best effort: the state is read back afterwards
	_, enableErr := s.agent.Service(ctx, nftUnit, "enable")
	s.agent.Service(ctx, nftUnit, "start") //nolint:errcheck // best effort: the state is read back afterwards
	var errs []error
	if retireErr != nil {
		errs = append(errs, fmt.Errorf("the table is loaded, but firewalld runs beside it: %w", retireErr))
	}
	if enableErr != nil {
		errs = append(errs, fmt.Errorf("the table is loaded, but %s was not enabled for the next boot: %w", nftUnit, enableErr))
	}
	if fail2banStopped {
		// firewalld took fail2ban down with it (PartOf); its bans live in its
		// own nftables table, so it simply starts next to the panel's one.
		if _, err := s.agent.Service(ctx, fail2banService, "start"); err != nil {
			errs = append(errs, fmt.Errorf("firewall applied, but fail2ban did not start again after firewalld was stopped: %w", err))
		}
	}
	return true, errors.Join(errs...)
}

// firewallChange makes of the stored rules, read under firewallMu, the set
// after a change and the step that stores it (commit). A nil commit is no
// change: nothing is loaded. A refusal — a huma error: the lockout guard, a
// rule that is not there, a ban that would not block — ends the change before
// anything is loaded or stored.
type firewallChange func(before []*store.FirewallRule) (after []*store.FirewallRule, commit func() error, refusal error)

// refusedChange is a change its firewallChange refused: the handler answers
// with the refusal as it is, and there is no attempt to put in the audit log.
type refusedChange struct{ error }

// changeFirewall makes a change of the rules the way the firewall takes it,
// under firewallMu from the read of the rules to the store: the set the
// change is planned on — and its lockout guard checked on — is the stored one
// (a change made meanwhile is not lost from the loaded table, nor stored
// without being loaded). With the panel's firewall on, the new set is checked
// and loaded first and stored only once it is, so a set nft refuses or that
// does not load changes nothing — not the database, not the loaded table, not
// the file the next boot loads. A set that loaded is stored even when a step
// after the load failed (that error is returned): it is the one in force. A
// change that loaded but could not be stored loads the stored set again. With
// the firewall off it is only stored, for the next enable.
func (s *Server) changeFirewall(ctx context.Context, plan firewallChange) error {
	s.firewallMu.Lock()
	defer s.firewallMu.Unlock()
	before, err := s.db.ListFirewallRules(ctx)
	if err != nil {
		return err
	}
	after, commit, refusal := plan(before)
	if refusal != nil {
		return &refusedChange{refusal}
	}
	if commit == nil {
		return nil
	}
	if v, _ := s.db.GetSetting(ctx, settingFirewall); v != "yes" {
		return commit()
	}
	loaded, err := s.loadFirewall(ctx, after)
	if !loaded {
		s.restoreFirewallFile(context.WithoutCancel(ctx))
		return err
	}
	if cerr := commit(); cerr != nil {
		if rules, lerr := s.db.ListFirewallRules(context.WithoutCancel(ctx)); lerr == nil {
			s.loadFirewall(context.WithoutCancel(ctx), rules) //nolint:errcheck // best effort: the error that counts is the store's
		}
		return cerr
	}
	return err
}

// refreshFirewallBootFile mends, at the start of the API, the table file
// monopanel-firewall.service loads at boot when nft refuses it. 0.9.13 wrote
// a rule set with a port nft does not take there before loading it and kept
// it after the load failed; the table loaded before went on filtering, but
// the next reboot would come up with no panel table at all — the host
// unfiltered. The file is written again from the table that is loaded now
// (nft list), which changes nothing that filters; any apply writes it from
// the stored rules later. With no table loaded there is nothing to write it
// from: the log says so, as mp doctor does (config nft).
func (s *Server) refreshFirewallBootFile(ctx context.Context) {
	if v, _ := s.db.GetSetting(ctx, settingFirewall); v != "yes" {
		return
	}
	s.firewallMu.Lock()
	defer s.firewallMu.Unlock()
	check, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "nft", Args: []string{"-c", "-f", nftRulesPath}})
	if err != nil || check.ExitCode == 0 {
		return
	}
	refused := strings.TrimSpace(check.Output)
	live, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "nft", Args: []string{"list", "table", "inet", "monopanel"}})
	if err != nil || live.ExitCode != 0 || !strings.Contains(live.Output, "table inet monopanel") {
		s.log.Error("firewall: nft refuses the table file loaded at boot and no panel table is loaded to write it from: after a reboot the host would be unfiltered; mp firewall apply writes it from the stored rules", "file", nftRulesPath, "nft", refused)
		return
	}
	text := "#!/usr/sbin/nft -f\n" +
		"# Written by MonoPanel at its start from the table loaded then: nft refused the file before it. Any apply writes it from the rules again.\n" +
		"table inet monopanel {}\nflush table inet monopanel\n" + live.Output
	if err := s.writeFirewall(ctx, text); err != nil {
		s.log.Error("firewall: nft refuses the table file loaded at boot, and the loaded table could not be written in its place: after a reboot the host would be unfiltered; mp firewall apply writes it from the stored rules", "file", nftRulesPath, "nft", refused, "err", err)
		return
	}
	s.log.Warn("firewall: nft refused the table file loaded at boot (0.9.13 left it for a rule it could not load); it is written again from the loaded table", "file", nftRulesPath, "nft", refused)
}

// refusalOf is the refusal of a change (changeFirewall), nil for anything
// else.
func refusalOf(err error) error {
	var r *refusedChange
	if errors.As(err, &r) {
		return r.error
	}
	return nil
}

// anySiteHTTP3 says whether a site serves HTTP/3 (servesHTTP3). The default
// servers' QUIC sockets and the firewall's udp/443 follow it.
func (s *Server) anySiteHTTP3(ctx context.Context) bool {
	sites, _ := s.db.ListSites(ctx, 0)
	for _, site := range sites {
		if s.servesHTTP3(ctx, site) {
			return true
		}
	}
	return false
}

// disableFirewall switches the panel's firewall off and leaves the host with
// the filter it had before: a firewalld the panel stopped for its own table
// runs again before the table goes (firewalldReturn). warning says why it
// does not, if it does not: the firewall is off all the same, as asked. The
// unit stops with the table — disabled alone, it stayed "active" until the
// next boot.
func (s *Server) disableFirewall(ctx context.Context) (warning string, err error) {
	s.firewallMu.Lock()
	defer s.firewallMu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), firewallLoadLimit)
	defer cancel()
	back, rerr := s.firewalldReturn(ctx)
	if rerr != nil {
		warning = fmt.Sprintf("firewalld, which filtered this host before the panel's firewall, does not again, and nothing the panel knows of does: %v", rerr)
	}
	s.agent.Service(ctx, nftUnit, "stop") //nolint:errcheck // the table is looked for below
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "nft", Args: []string{"delete", "table", "inet", "monopanel"}})
	if err == nil && res.ExitCode != 0 {
		// Mostly that there is none: the unit's stop deleted it.
		if _, loaded, lerr := s.firewallListing(ctx); lerr == nil && loaded {
			err = fmt.Errorf("the panel's table is loaded still, nft did not delete it: %s", strings.TrimSpace(res.Output))
		}
	}
	if err != nil {
		return warning, err
	}
	s.agent.Service(ctx, nftUnit, "disable")   //nolint:errcheck // best effort: the state is read back afterwards
	s.db.SetSetting(ctx, settingHTTP3Port, "") //nolint:errcheck // the table with its udp/443 is gone
	if err := s.db.SetSetting(ctx, settingFirewall, "no"); err != nil {
		return warning, err
	}
	if err := s.db.DeleteSetting(ctx, settingFirewallLoaded); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Warn("firewall: the record of the table that is gone stays", "err", err)
	}
	if back {
		s.firewalldServices(ctx)
	}
	return warning, nil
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
		// A rule with no port matches every protocol, whatever 0.9.13
		// stored for it (the clients' default, tcp).
		if r.Port == "" {
			r.Proto = "any"
		}
	}
	st.Excepted = firewallExcepted(st.Rules)
	actx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ssh := s.readSSHPorts(actx)
	st.SSHPorts, st.SSHPortsError = ssh.Ports, ssh.Problem
	st.ServicePorts = s.firewallServicePorts(actx)
	protected := append(append(append([]int{}, st.SSHPorts...), 80, 443), s.panelPorts()...)
	for _, sp := range st.ServicePorts {
		if sp.Proto == "tcp" {
			protected = append(protected, sp.Port)
		}
	}
	st.Restricted = firewallRestricted(st.Rules, protected)
	st.Table, st.Active, _ = s.firewallTableState(actx)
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
			var warning string
			var err error
			switch action {
			case "disable":
				warning, err = s.disableFirewall(actx)
			case "enable":
				err = s.loadStoredFirewall(actx, true)
			default:
				// The jails too: both are made for the ports sshd answers on.
				if err = s.loadStoredFirewall(actx, false); err == nil {
					s.refreshFail2ban(actx)
				}
			}
			if err == nil {
				st, err = s.firewallStatus(actx)
			}
			entry := store.AuditEntry{Actor: p.Login, Action: "firewall." + action, IP: requestInfo(ctx).IP, Result: resultOf(err)}
			if warning != "" {
				entry.Details = map[string]any{"warning": warning}
			}
			s.db.Audit(context.WithoutCancel(ctx), entry)
			if err != nil {
				return nil, firewallError(err)
			}
			st.Warning = warning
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
		err = s.changeFirewall(ctx, func(before []*store.FirewallRule) ([]*store.FirewallRule, func() error, error) {
			after := append(append([]*store.FirewallRule{}, before...), r)
			if lock := s.firewallGuard(ctx, before, after); lock != nil {
				return nil, nil, huma.Error422UnprocessableEntity(lock.Error())
			}
			if r.Kind == "deny" && r.Source != "" {
				if err := denyRefusal(r, before, false); err != nil {
					return nil, nil, err
				}
			}
			return after, func() error { return s.db.CreateFirewallRule(ctx, r) }, nil
		})
		if refused := refusalOf(err); refused != nil {
			return nil, refused
		}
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
		var gone *store.FirewallRule
		err := s.changeFirewall(ctx, func(before []*store.FirewallRule) ([]*store.FirewallRule, func() error, error) {
			after := make([]*store.FirewallRule, 0, len(before))
			for _, r := range before {
				if r.ID == in.ID {
					gone = r
					continue
				}
				after = append(after, r)
			}
			if gone == nil {
				return nil, nil, huma.Error404NotFound("rule not found")
			}
			if lock := s.firewallGuard(ctx, before, after); lock != nil {
				return nil, nil, huma.Error409Conflict(lock.onDelete(in.ID))
			}
			return after, func() error { return s.db.DeleteFirewallRule(ctx, in.ID) }, nil
		})
		if refused := refusalOf(err); refused != nil {
			return nil, refused
		}
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("rule not found")
		}
		entry := store.AuditEntry{Actor: p.Login, Action: "firewall.rule.delete", Target: strconv.FormatInt(in.ID, 10), IP: requestInfo(ctx).IP, Result: resultOf(err)}
		if gone != nil { // nil when the rules could not be read
			entry.Details = map[string]any{"rule": ruleLine(gone)}
		}
		s.db.Audit(ctx, entry)
		if err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
		return nil, nil
	})

	for _, action := range []string{"trust", "untrust"} {
		action := action
		summary := "Trust an address: fail2ban never bans it (ignoreip), other people's wrong passwords do not close the sign-in from it"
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
			s.trustedMu.Lock()
			defer s.trustedMu.Unlock()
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
			if err != nil {
				// fail2ban goes on with the list it has, and so does the
				// panel: its sign-in limits read the same one.
				err = fmt.Errorf("the trusted list stays as it was: %w", err)
				if berr := s.setFail2banTrusted(context.WithoutCancel(ctx), list); berr != nil {
					err = fmt.Errorf("the change is stored but not in fail2ban: %w", errors.Join(err, berr))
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
			// A ban is a deny for the address on every port; unban takes away
			// every such rule, one added by hand too, however its source was
			// written (0.9.13 stored a ban as typed).
			isBan := func(r *store.FirewallRule) bool {
				src, ok := normalizeSource(r.Source)
				return r.Kind == "deny" && r.Port == "" && ok && src == ip
			}
			var plan firewallChange
			if action == "ban" {
				plan = func(before []*store.FirewallRule) ([]*store.FirewallRule, func() error, error) {
					// The panel's firewall is switched on by its own button
					// only: an unban from the fail2ban list once enabled it,
					// which retired firewalld and (PartOf) fail2ban with it.
					enabled := false
					if v, _ := s.db.GetSetting(ctx, settingFirewall); v == "yes" {
						enabled = true
					}
					ban := &store.FirewallRule{Kind: "deny", Proto: "any", Source: ip, Comment: "banned by " + p.Login, Enabled: true}
					if err := s.banRefusal(ctx, ban, enabled, before); err != nil {
						return nil, nil, err
					}
					for _, r := range before {
						if isBan(r) {
							// Banned already: the table is loaded again as it
							// is, so the ban is in force whatever happened to it.
							return before, func() error { return nil }, nil
						}
					}
					after := append(append([]*store.FirewallRule{}, before...), ban)
					if lock := s.firewallGuard(ctx, before, after); lock != nil {
						return nil, nil, huma.Error422UnprocessableEntity("a ban is a deny on every port: " + lock.Error())
					}
					return after, func() error { return s.db.CreateFirewallRule(ctx, ban) }, nil
				}
			} else {
				plan = func(before []*store.FirewallRule) ([]*store.FirewallRule, func() error, error) {
					after := make([]*store.FirewallRule, 0, len(before))
					var gone []int64
					for _, r := range before {
						if isBan(r) {
							gone = append(gone, r.ID)
							continue
						}
						after = append(after, r)
					}
					if len(gone) == 0 {
						// A ban of fail2ban's alone: the table has nothing to lose.
						return nil, nil, nil
					}
					return after, func() error {
						for _, id := range gone {
							if err := s.db.DeleteFirewallRule(ctx, id); err != nil && !errors.Is(err, store.ErrNotFound) {
								return err
							}
						}
						return nil
					}, nil
				}
			}
			err := s.changeFirewall(ctx, plan)
			if refused := refusalOf(err); refused != nil {
				return nil, refused
			}
			if action == "unban" {
				// fail2ban's ban lives in fail2ban's own table: it is lifted
				// whatever became of the panel's, which may not have loaded.
				s.agent.Tool(context.WithoutCancel(ctx), &agent.ToolRequest{Name: "fail2ban-client", Args: []string{"unban", ip}}) //nolint:errcheck // best effort: the state is read back afterwards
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

// banRefusal says why a ban (a deny for an address on every port) would not
// do what it says — the address would still get in — or would shut the
// caller out: their own address, loopback (accepted before any rule), an
// allow with a source that takes in all of it (denyRefusal), or the firewall
// being off (a ban is a deny rule of its table). nil when the ban may go
// ahead, as far as the guard lets it (firewallGuard: a network with the
// caller, the server or a trusted address in it). A trusted address may be
// banned by its name: trust is fail2ban's ignoreip, not the firewall's.
func (s *Server) banRefusal(ctx context.Context, ban *store.FirewallRule, enabled bool, rules []*store.FirewallRule) error {
	ip := ban.Source
	if p, ok := sourcePrefix(ip); ok && p.Bits() == 0 {
		return huma.Error422UnprocessableEntity(ip + " is every address of its family, not one to ban: the ban would close every port and every site to it; mp firewall deny --port N closes a port")
	}
	if caller := requestInfo(ctx).address(); sourceHas(ip, caller) {
		return huma.Error422UnprocessableEntity(fmt.Sprintf("you cannot ban your own address: %s includes %s, which you are connected from", ip, caller))
	}
	if loopbackOnly(ip) {
		return huma.Error422UnprocessableEntity(fmt.Sprintf("%s is loopback: the firewall accepts loopback traffic before any rule (iif lo), so a ban would do nothing", ip))
	}
	if !enabled {
		return huma.Error409Conflict("the panel firewall is off: a ban is a deny rule and works only with it; enable the firewall first")
	}
	return denyRefusal(ban, rules, true)
}

// denyRefusal refuses a deny with a source — a ban, or a deny rule added by
// hand — that allows with a source, which the chain checks before every
// deny, make no block of what it names (denyLetIn's whole): the address
// would be listed as banned or denied and still get in there. An allow that
// lets in only a part of it — a deny of a network around an explicit
// exception, the documented order — is no refusal; the status names it
// (excepted).
func denyRefusal(d *store.FirewallRule, rules []*store.FirewallRule, ban bool) error {
	_, whole := denyLetIn(d, liveRules(rules))
	if len(whole) == 0 {
		return nil
	}
	refs := make([]string, 0, len(whole))
	for _, r := range whole {
		refs = append(refs, fmt.Sprintf("#%d (%s)", r.ID, strings.TrimSuffix(ruleLine(r), " accept")))
	}
	which, rule := "allow rule "+refs[0]+" takes in all of it", "that rule"
	if len(refs) > 1 {
		which, rule = "allow rules "+strings.Join(refs, ", ")+" take in all of it", "those rules"
	}
	what, listed, then := d.Source, "banned", "ban"
	if !ban {
		listed, then = "denied", "add the deny"
		if d.Port != "" {
			what += " on " + ruleProto(d) + " " + d.Port
		}
	}
	return huma.Error409Conflict(fmt.Sprintf("%s would not be blocked: %s, and allows with a source are checked before every deny, so it would still get in there while listed as %s; delete %s first (mp firewall rm), then %s", what, which, listed, rule, then))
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

// installFail2ban installs fail2ban with jails for sshd, nginx, mail and the
// panel.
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
	if access := s.fail2banSiteLogs(ctx); len(access) > 0 {
		jc.Logf("the nginx jails read the logs of %d site(s) besides the shared ones", len(access))
	}
	if _, err := s.agent.Service(ctx, "fail2ban.service", "enable"); err != nil {
		return err
	}
	st, err := s.agent.Service(ctx, "fail2ban.service", "status")
	if err != nil {
		return err
	}
	mail, _ := s.fail2banMail(ctx)
	jc.Logf("fail2ban.service: %s (%s); jails: sshd, monopanel, nginx=%v, mail=%v", st.Status.ActiveState, st.Status.SubState, nginx, mail)
	if st.Status.ActiveState != "active" {
		return fmt.Errorf("fail2ban is %s after install", st.Status.ActiveState)
	}
	s.db.SetSetting(ctx, settingFail2ban, "installed")
	jc.Progress(100, "fail2ban ready")
	return nil
}
