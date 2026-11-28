package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// Порядок правил в цепочке — то, на чём администратор запирает сам себя:
// «deny 8443» и три «allow 8443 с VPN» выглядят как «панель только с VPN»,
// но если deny стоит раньше, allow не срабатывают никогда. Поэтому правила
// раскладываются по трём полкам: allow с источником (исключения) — первыми,
// затем все deny, затем открытые порты и allow без источника. Deny на порт
// без источника при таком порядке закрывает порт для всех, кроме явно
// разрешённых адресов, — именно это от него и ждут.

type firewallPlan struct {
	except []string // allow с источником
	deny   []string
	allow  []string // allow без источника
	// skipped are the stored rules the table leaves out (ruleProblem).
	skipped []*store.FirewallRule
}

// errPortRange is the refusal of a port nft would not take.
var errPortRange = errors.New("port must be 1-65535 (N or N-M with N<=M)")

// portRange reads a rule's port spec: "N" or "N-M" with 1 <= N <= M <= 65535.
// nft refuses a port above 65535 ("Service out of range") and a reversed
// range ("Range has zero or negative size") — and with either the whole
// table, every other rule included. Port 0 is no port a service listens on.
func portRange(spec string) (lo, hi int, ok bool) {
	if !portRe.MatchString(spec) {
		return 0, 0, false
	}
	a, b, isRange := strings.Cut(spec, "-")
	lo, _ = strconv.Atoi(a)
	hi = lo
	if isRange {
		hi, _ = strconv.Atoi(b)
	}
	return lo, hi, lo >= 1 && hi <= 65535 && lo <= hi
}

// ruleProblem says why a stored rule cannot go into the table as it is ("" if
// it can). Rules that 0.9.13 and older accepted may be like that: a port nft
// refuses, which kept every later apply from loading, or neither a port nor a
// source — a bare "accept" that matches every packet and so switches policy
// drop off — or an allow from every address of a family (0.0.0.0/0, ::/0)
// on every port, the same bare accept for that family, checked before every
// deny and ban. The table leaves such rules out rather than reading something
// into them; the status (skipped) and mp doctor name them.
func ruleProblem(r *store.FirewallRule) string {
	switch {
	case r.Kind != "allow" && r.Kind != "deny":
		return "kind must be allow or deny"
	case r.Proto != "" && r.Proto != "tcp" && r.Proto != "udp" && r.Proto != "any":
		return "proto must be tcp, udp or any"
	case r.Port == "" && r.Source == "":
		return "a rule needs a port or a source: with neither it matches every packet"
	}
	if r.Port != "" {
		if _, _, ok := portRange(r.Port); !ok {
			return errPortRange.Error()
		}
	}
	if r.Source != "" {
		if _, ok := normalizeSource(r.Source); !ok {
			return "source must be an IP or CIDR"
		}
		if p, ok := sourcePrefix(r.Source); ok && p.Bits() == 0 && r.Kind == "allow" && r.Port == "" {
			return fmt.Sprintf("source %s is every address: an allow from it on every port matches every packet of that family and would open the whole firewall to everyone; give a port", r.Source)
		}
	}
	return ""
}

// liveRules are the rules the table holds: enabled ones nft can take.
func liveRules(rules []*store.FirewallRule) []*store.FirewallRule {
	out := make([]*store.FirewallRule, 0, len(rules))
	for _, r := range rules {
		if r.Enabled && ruleProblem(r) == "" {
			out = append(out, r)
		}
	}
	return out
}

func planFirewall(rules []*store.FirewallRule) firewallPlan {
	var p firewallPlan
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if ruleProblem(r) != "" {
			p.skipped = append(p.skipped, r)
			continue
		}
		switch {
		case r.Kind == "deny":
			p.deny = append(p.deny, ruleLine(r))
		case r.Source != "":
			p.except = append(p.except, ruleLine(r))
		default:
			p.allow = append(p.allow, ruleLine(r))
		}
	}
	return p
}

// portCovers reports whether a rule's port spec ("", "N" or "N-M") includes p.
func portCovers(spec string, p int) bool {
	if spec == "" {
		return true
	}
	lo, hi, ok := strings.Cut(spec, "-")
	a, err := strconv.Atoi(lo)
	if err != nil {
		return false
	}
	if !ok {
		return a == p
	}
	b, err := strconv.Atoi(hi)
	if err != nil {
		return false
	}
	return a <= p && p <= b
}

func protoTCP(proto string) bool { return proto == "" || proto == "tcp" || proto == "any" }

// ruleProto is the protocol a rule matches: one with no port is rendered
// without a protocol (ruleLine) and matches all of them, whatever was stored
// for it (0.9.13 stored the clients' default, tcp).
func ruleProto(r *store.FirewallRule) string {
	switch {
	case r.Port == "":
		return "any"
	case r.Proto == "":
		return "tcp"
	}
	return r.Proto
}

// portsOverlap reports whether two port specs ("" every port, "N", "N-M")
// share a port; portsCover whether a takes in every port of b.
func portsOverlap(a, b string) bool {
	if a == "" || b == "" {
		return true
	}
	alo, ahi, okA := portRange(a)
	blo, bhi, okB := portRange(b)
	return okA && okB && alo <= bhi && blo <= ahi
}

func portsCover(a, b string) bool {
	switch {
	case a == "":
		return true
	case b == "":
		return false
	}
	alo, ahi, okA := portRange(a)
	blo, bhi, okB := portRange(b)
	return okA && okB && alo <= blo && bhi <= ahi
}

// sourceContains reports whether source a takes in every address of b.
func sourceContains(a, b string) bool {
	pa, okA := sourcePrefix(a)
	pb, okB := sourcePrefix(b)
	return okA && okB && pa.Addr().BitLen() == pb.Addr().BitLen() && pa.Bits() <= pb.Bits() && pa.Contains(pb.Addr())
}

// denyLetIn lists the allows with a source among rules (the live ones) that
// the chain checks before d, a deny with a source, and that let in a part of
// what d denies: their sources, ports and protocols overlap. whole are those
// of them that make d no block at all: for a ban — a deny on every port, what
// the panel lists as banned — an allow whose source takes in all of the
// ban's (the address still gets in on the allow's ports), for a deny on
// ports one that takes in all of its ports and protocols as well.
func denyLetIn(d *store.FirewallRule, rules []*store.FirewallRule) (some, whole []*store.FirewallRule) {
	dp := ruleProto(d)
	for _, a := range rules {
		if a.Kind != "allow" || a.Source == "" {
			continue
		}
		ap := ruleProto(a)
		if !sourcesOverlap(a.Source, d.Source) || !portsOverlap(a.Port, d.Port) || (ap != "any" && dp != "any" && ap != dp) {
			continue
		}
		some = append(some, a)
		if sourceContains(a.Source, d.Source) && (d.Port == "" || (portsCover(a.Port, d.Port) && (ap == "any" || ap == dp))) {
			whole = append(whole, a)
		}
	}
	return some, whole
}

// firewallExcepted lists the live denies with a source that allows with a
// source, checked before them, let a part of through — the documented deny
// of a network around an explicit exception, or a ban that an allow added
// later took the edge off — so that a deny or a ban the status lists is not
// read as one that blocks everything it names.
func firewallExcepted(rules []*store.FirewallRule) []apitypes.ExceptedDeny {
	out := []apitypes.ExceptedDeny{}
	live := liveRules(rules)
	for _, d := range live {
		if d.Kind != "deny" || d.Source == "" {
			continue
		}
		some, _ := denyLetIn(d, live)
		if len(some) == 0 {
			continue
		}
		e := apitypes.ExceptedDeny{ID: d.ID, Allows: make([]int64, 0, len(some))}
		for _, a := range some {
			e.Allows = append(e.Allows, a.ID)
		}
		out = append(out, e)
	}
	return out
}

// sourceHas reports whether an IP or CIDR source contains ip.
func sourceHas(source, ip string) bool {
	addr := net.ParseIP(ip)
	if addr == nil {
		return false
	}
	if _, cidr, err := net.ParseCIDR(source); err == nil {
		return cidr.Contains(addr)
	}
	return net.ParseIP(source) != nil && net.ParseIP(source).Equal(addr)
}

// sourcePrefix reads an IP or CIDR source as a network (an address is a
// network of one).
func sourcePrefix(src string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(src); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(src); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// sourcesOverlap reports whether two IP or CIDR sources share an address.
func sourcesOverlap(a, b string) bool {
	pa, okA := sourcePrefix(a)
	pb, okB := sourcePrefix(b)
	return okA && okB && pa.Overlaps(pb)
}

var (
	loopback4 = netip.MustParsePrefix("127.0.0.0/8")
	loopback6 = netip.MustParsePrefix("::1/128")
)

// loopbackOnly reports whether every address of a source is a loopback one:
// the chain accepts what comes in on lo before any rule (iif "lo" accept),
// so a rule or a ban for it would never match.
func loopbackOnly(src string) bool {
	p, ok := sourcePrefix(src)
	if !ok {
		return false
	}
	for _, l := range []netip.Prefix{loopback4, loopback6} {
		if p.Bits() >= l.Bits() && l.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// ruleTier is where a rule sits in the chain (planFirewall): allows with a
// source, then denies, then allows without a source.
func ruleTier(r *store.FirewallRule) int {
	switch {
	case r.Kind == "allow" && r.Source != "":
		return 0
	case r.Kind == "deny":
		return 1
	}
	return 2
}

// sortByChain orders rules as the chain checks them (ruleTier, then by
// number), so a listing reads in the order that decides.
func sortByChain(rules []*store.FirewallRule) {
	sort.SliceStable(rules, func(i, j int) bool {
		if a, b := ruleTier(rules[i]), ruleTier(rules[j]); a != b {
			return a < b
		}
		return rules[i].ID < rules[j].ID
	})
}

// firewallRestricted lists the protected ports a source-less deny has closed,
// each with the sources that still get in.
func firewallRestricted(rules []*store.FirewallRule, protected []int) []apitypes.RestrictedPort {
	var out []apitypes.RestrictedPort
	rules = liveRules(rules)
	for _, port := range protected {
		closed := false
		var sources []string
		for _, r := range rules {
			if !protoTCP(ruleProto(r)) || !portCovers(r.Port, port) {
				continue
			}
			switch {
			case r.Kind == "deny" && r.Source == "":
				closed = true
			case r.Kind == "allow" && r.Source != "":
				sources = append(sources, r.Source)
			}
		}
		if closed {
			if sources == nil {
				sources = []string{}
			}
			out = append(out, apitypes.RestrictedPort{Port: port, Sources: sources})
		}
	}
	return out
}

// firewallProtected are the ports the administrator reaches the server by:
// SSH and the panel (also the port it moves to at its next restart). Closing
// them to everyone is the lockout the guard refuses; 80/443 are open by
// default too, but closing them costs sites, not access.
func (s *Server) firewallProtected(ctx context.Context) []int {
	ports := append([]int{}, s.sshPorts(ctx)...)
	ports = append(ports, s.panelPorts()...)
	sort.Ints(ports)
	return ports
}

func (s *Server) portName(port int) string {
	for _, p := range s.panelPorts() {
		if port == p {
			return fmt.Sprintf("the panel (port %d)", port)
		}
	}
	return fmt.Sprintf("SSH (port %d)", port)
}

// lockoutError says why a rule set would lock the administrator out: a
// source-less deny on a protected port with no per-source allow to get
// through it (Deny set), or a deny that covers the caller's own address (Self).
type lockoutError struct {
	Port     string              // "the panel (port 8443)"
	Deny     *store.FirewallRule // the source-less deny that closes the port
	Self     *store.FirewallRule // the deny covering the caller
	CallerIP string
}

func (e *lockoutError) Error() string {
	if e.Self != nil {
		return fmt.Sprintf("deny%s closes %s to your current address %s", ruleRef(e.Self), e.Port, e.CallerIP)
	}
	hint := "with a source"
	if net.ParseIP(e.CallerIP) != nil {
		hint = fmt.Sprintf("with a source (such as your address %s)", e.CallerIP)
	}
	return fmt.Sprintf("deny%s without a source would close %s to everyone, including you; first add an allow for this port %s", ruleRef(e.Deny), e.Port, hint)
}

// onDelete words the same lockout for removing the rule that prevented it.
func (e *lockoutError) onDelete(id int64) string {
	if e.Self != nil {
		return e.Error()
	}
	return fmt.Sprintf("rule #%d is the last allow with a source for %s: without it, deny%s would close that port to everyone, including you; first delete deny%s", id, e.Port, ruleRef(e.Deny), ruleRef(e.Deny))
}

func (s *Server) firewallLockout(rules []*store.FirewallRule, protected []int, callerIP string) *lockoutError {
	// What the table leaves out locks nobody out (and lets nobody in).
	rules = liveRules(rules)
	for _, port := range protected {
		var closedBy *store.FirewallRule
		allows := 0
		for _, r := range rules {
			if !protoTCP(ruleProto(r)) || !portCovers(r.Port, port) {
				continue
			}
			switch {
			case r.Kind == "deny" && r.Source == "":
				if closedBy == nil {
					closedBy = r
				}
			case r.Kind == "allow" && r.Source != "":
				allows++
			case r.Kind == "deny" && sourceHas(r.Source, callerIP):
				return &lockoutError{Port: s.portName(port), Self: r, CallerIP: callerIP}
			}
		}
		if closedBy != nil && allows == 0 {
			return &lockoutError{Port: s.portName(port), Deny: closedBy, CallerIP: callerIP}
		}
	}
	return nil
}

// ruleRef names a stored rule by number; a rule that is only being proposed
// has no number yet.
func ruleRef(r *store.FirewallRule) string {
	if r.ID == 0 {
		return ""
	}
	return fmt.Sprintf(" #%d", r.ID)
}

// firewallGuard refuses a change that turns a reachable server into an
// unreachable one; a set that was already locked (say, by root over the
// local socket) is left for the administrator to untangle.
func (s *Server) firewallGuard(ctx context.Context, before, after []*store.FirewallRule) *lockoutError {
	protected := s.firewallProtected(ctx)
	ip := requestInfo(ctx).IP
	if s.firewallLockout(before, protected, ip) != nil {
		return nil //nolint:nilerr // уже запертый набор (root через локальный сокет) — не вина этого изменения
	}
	return s.firewallLockout(after, protected, ip)
}

// firewallRulesCheck is the doctor's line on the stored rules: those the
// table leaves out (ruleProblem) — rules older versions accepted, which
// kept every apply from loading or opened every port.
func (s *Server) firewallRulesCheck(ctx context.Context) apitypes.Check {
	rules, err := s.db.ListFirewallRules(ctx)
	if err != nil {
		return check("firewall rules", "warn", err.Error())
	}
	var skipped []string
	for _, r := range rules {
		if p := ruleProblem(r); p != "" && r.Enabled {
			skipped = append(skipped, fmt.Sprintf("#%d (%s %s port %q source %q): %s", r.ID, r.Kind, r.Proto, r.Port, r.Source, p))
		}
	}
	if len(skipped) > 0 {
		return check("firewall rules", "warn", fmt.Sprintf("left out of the table: %s; delete them (mp firewall rm <id>) and add what was meant again", strings.Join(skipped, "; ")))
	}
	return check("firewall rules", "ok", fmt.Sprintf("%d rule(s)", len(rules)))
}
