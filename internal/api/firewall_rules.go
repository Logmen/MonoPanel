package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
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
	cut    []string // те из deny, что рвут и открытые соединения (cutsConnections)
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
			if cutsConnections(r) {
				p.cut = append(p.cut, ruleLine(r))
			}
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

// portRules are the live rules that decide who reaches a tcp port: the allows
// with a source, checked before every deny, and the denies.
type portRules struct {
	allows []*store.FirewallRule
	denies []*store.FirewallRule
}

func rulesOn(live []*store.FirewallRule, port int) portRules {
	var p portRules
	for _, r := range live {
		if !protoTCP(ruleProto(r)) || !portCovers(r.Port, port) {
			continue
		}
		switch {
		case r.Kind == "deny":
			p.denies = append(p.denies, r)
		case r.Source != "":
			p.allows = append(p.allows, r)
		}
	}
	return p
}

// closedBy are the denies that close the port to every address of a family:
// one without a source or from all of it (0.0.0.0/0, ::/0), or several
// networks that leave no address out together, as 0.0.0.0/1 and 128.0.0.0/1
// do. nil while an address is left.
func (p portRules) closedBy(v6 bool) []*store.FirewallRule {
	var part []*store.FirewallRule
	var nets []netip.Prefix
	for _, d := range p.denies {
		if d.Source == "" {
			return []*store.FirewallRule{d}
		}
		n, ok := sourcePrefix(d.Source)
		if !ok || n.Addr().Is6() != v6 {
			continue
		}
		if n.Bits() == 0 {
			return []*store.FirewallRule{d}
		}
		part, nets = append(part, d), append(nets, n)
	}
	if !coveredBy(anyAddress(v6), nets) {
		return nil
	}
	return part
}

// letsIn reports whether an allow with a source takes in all of a network.
func (p portRules) letsIn(n netip.Prefix) bool {
	for _, a := range p.allows {
		if s, ok := sourcePrefix(a.Source); ok && prefixContains(s, n) {
			return true
		}
	}
	return false
}

// anyAddress is every address of a family.
func anyAddress(v6 bool) netip.Prefix {
	if v6 {
		return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	}
	return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
}

// prefixContains reports whether network a takes in all of network b.
func prefixContains(a, b netip.Prefix) bool {
	return a.Addr().BitLen() == b.Addr().BitLen() && a.Bits() <= b.Bits() && a.Contains(b.Addr())
}

// coveredBy reports whether the networks together leave no address of p out.
func coveredBy(p netip.Prefix, nets []netip.Prefix) bool {
	var inside []netip.Prefix
	for _, n := range nets {
		if prefixContains(n, p) {
			return true
		}
		if prefixContains(p, n) {
			inside = append(inside, n)
		}
	}
	if len(inside) < 2 {
		return false // one network smaller than p leaves some of it out
	}
	lo := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	addr := p.Addr().AsSlice()
	addr[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	half, _ := netip.AddrFromSlice(addr)
	return coveredBy(lo, inside) && coveredBy(netip.PrefixFrom(half, p.Bits()+1), inside)
}

// firewallRestricted lists the protected ports the denies have closed to
// everyone, each with the sources that still get in; to every address of one
// family alone where the other is left open.
func firewallRestricted(rules []*store.FirewallRule, protected []int) []apitypes.RestrictedPort {
	var out []apitypes.RestrictedPort
	live := liveRules(rules)
	for _, port := range protected {
		on := rulesOn(live, port)
		closed4, closed6 := on.closedBy(false) != nil, on.closedBy(true) != nil
		if !closed4 && !closed6 {
			continue
		}
		r := apitypes.RestrictedPort{Port: port, Sources: []string{}}
		if !closed6 {
			r.Family = "ipv4"
		} else if !closed4 {
			r.Family = "ipv6"
		}
		for _, a := range on.allows {
			r.Sources = append(r.Sources, a.Source)
		}
		out = append(out, r)
	}
	return out
}

// firewallProtected are the ports the administrator reaches the server by:
// SSH and the panel (also the port it moves to at its next restart). Closing
// them to everyone is the lockout the guard refuses; 80/443 are open by
// default too, but closing them costs sites, not access. The error is that
// nobody can tell which port SSH is on.
func (s *Server) firewallProtected(ctx context.Context) ([]int, error) {
	ssh, err := s.sshPorts(ctx)
	if err != nil {
		return nil, err
	}
	ports := append(append([]int{}, ssh...), s.panelPorts()...)
	sort.Ints(ports)
	return slices.Compact(ports), nil
}

// What a guarded address is to the administrator (guardedSource).
const (
	guardCaller  = "caller"
	guardSession = "session"
	guardTrusted = "trusted"
	guardOwn     = "own"
)

// guardedSource is an address a deny must not shut out of SSH and the panel
// by the way: where the request comes from, the SSH session mp runs in, an
// address or a network on the trusted list, or the server's own.
type guardedSource struct {
	net  netip.Prefix
	kind string
}

// heldBy reports whether a deny from the network shuts the address out. A
// trusted one may be denied by its own name, or a part of a trusted network
// by the part's: trust is fail2ban's list, and that is said in so many words.
// A wider network takes it in unnoticed.
func (g guardedSource) heldBy(n netip.Prefix) bool {
	if g.kind == guardTrusted {
		return prefixContains(n, g.net) && n.Bits() < g.net.Bits()
	}
	return prefixContains(n, g.net)
}

func (g guardedSource) name() string {
	if g.net.IsSingleIP() {
		return g.net.Addr().String()
	}
	return g.net.String()
}

// words say whose address it is.
func (g guardedSource) words() string {
	switch g.kind {
	case guardSession:
		return g.name() + ", which your SSH session comes from"
	case guardTrusted:
		return g.name() + ", which is on the trusted list"
	case guardOwn:
		return "this server's own address " + g.name()
	}
	return "your current address " + g.name()
}

// guardedSources are the addresses the guard looks after for this request.
func (s *Server) guardedSources(ctx context.Context) []guardedSource {
	var out []guardedSource
	add := func(kind, src string) {
		if n, ok := sourcePrefix(src); ok && n.Bits() > 0 {
			out = append(out, guardedSource{net: n, kind: kind})
		}
	}
	info := requestInfo(ctx)
	if !loopbackOnly(info.IP) { // accepted before any rule
		add(guardCaller, info.IP)
	}
	add(guardSession, info.SSHClient)
	for _, t := range s.fail2banTrusted(ctx) {
		add(guardTrusted, t)
	}
	for _, a := range s.ownAddresses() {
		add(guardOwn, a)
	}
	return out
}

func (s *Server) portName(port int) string {
	for _, p := range s.panelPorts() {
		if port == p {
			return fmt.Sprintf("the panel (port %d)", port)
		}
	}
	return fmt.Sprintf("SSH (port %d)", port)
}

// lockoutError says why a rule set would lock the administrator out: denies
// that close a protected port to every address, of both families or of one,
// with no per-source allow to get through them (Denies), or a deny that takes
// in an address the guard looks after (Self and Who).
type lockoutError struct {
	Port     string                // "the panel (port 8443)"
	Denies   []*store.FirewallRule // the denies that close the port, one or several together
	Family   string                // "IPv4" or "IPv6" when the other one stays open
	Self     *store.FirewallRule   // the deny covering Who
	Who      guardedSource
	CallerIP string
	// Unknown is that the port of SSH cannot be told: nothing is judged.
	Unknown error
}

// key tells one lock from another: a port and whom it is closed to.
func (e *lockoutError) key() string { return e.Port + " " + e.whom() }

func (e *lockoutError) whom() string {
	if e.Self != nil {
		return e.Who.kind + " " + e.Who.name()
	}
	return "everyone " + e.Family
}

func (e *lockoutError) Error() string {
	if e.Unknown != nil {
		return fmt.Sprintf("%v; whether this change would shut you out of SSH cannot be told, so it is refused", e.Unknown)
	}
	if e.Self != nil {
		way := "first add an allow for this port with that source"
		if e.Who.kind == guardTrusted {
			way += ", or take it off the list (mp firewall untrust)"
		}
		src := ""
		if e.Self.Source != e.Who.name() {
			src = " from " + e.Self.Source
		}
		return fmt.Sprintf("deny%s%s closes %s to %s; %s", ruleRef(e.Self), src, e.Port, e.Who.words(), way)
	}
	hint := "with a source"
	if net.ParseIP(e.CallerIP) != nil {
		hint = fmt.Sprintf("with a source (such as your address %s)", e.CallerIP)
	}
	whom := "everyone, including you"
	if e.Family != "" {
		whom = "every " + e.Family + " address"
	}
	return fmt.Sprintf("%s would close %s to %s; first add an allow for this port %s", e.denies(), e.Port, whom, hint)
}

// denies names the rules that close the port to everyone.
func (e *lockoutError) denies() string {
	if len(e.Denies) == 1 {
		if d := e.Denies[0]; d.Source != "" {
			return fmt.Sprintf("deny%s from %s", ruleRef(d), d.Source)
		}
		return fmt.Sprintf("deny%s without a source", ruleRef(e.Denies[0]))
	}
	names := make([]string, 0, len(e.Denies))
	for _, d := range e.Denies {
		names = append(names, "deny"+ruleRef(d)+" from "+d.Source)
	}
	return strings.Join(names, " and ") + " together"
}

// onDelete words the same lockout for removing the rule that prevented it.
func (e *lockoutError) onDelete(id int64) string {
	if e.Self != nil {
		return fmt.Sprintf("rule #%d lets %s in to %s: without it, deny%s from %s would close that port to it; first delete deny%s", id, e.Who.name(), e.Port, ruleRef(e.Self), e.Self.Source, ruleRef(e.Self))
	}
	if e.Unknown != nil {
		return e.Error()
	}
	refs := make([]string, 0, len(e.Denies))
	for _, d := range e.Denies {
		refs = append(refs, "deny"+ruleRef(d))
	}
	which, whom := strings.Join(refs, " and "), "everyone, including you"
	if e.Family != "" {
		whom = "every " + e.Family + " address"
	}
	return fmt.Sprintf("rule #%d is the last allow with a source for %s: without it, %s would close that port to %s; first delete %s", id, e.Port, which, whom, which)
}

// firewallLocks lists every way the rules shut the administrator out of the
// protected ports. The documented order stands: a deny without a source (or
// from every address) is no lock once an allow with a source gets through it,
// whoever that is for.
func (s *Server) firewallLocks(rules []*store.FirewallRule, protected []int, who []guardedSource, callerIP string) []*lockoutError {
	// What the table leaves out locks nobody out (and lets nobody in).
	live := liveRules(rules)
	var out []*lockoutError
	for _, port := range protected {
		on := rulesOn(live, port)
		name := s.portName(port)
		if len(on.allows) == 0 {
			by4, by6 := on.closedBy(false), on.closedBy(true)
			switch {
			case by4 != nil && by6 != nil && by4[0] == by6[0]:
				out = append(out, &lockoutError{Port: name, Denies: by4, CallerIP: callerIP})
			case by4 != nil || by6 != nil:
				if by4 != nil {
					out = append(out, &lockoutError{Port: name, Denies: by4, Family: "IPv4", CallerIP: callerIP})
				}
				if by6 != nil {
					out = append(out, &lockoutError{Port: name, Denies: by6, Family: "IPv6", CallerIP: callerIP})
				}
			}
		}
		for _, g := range who {
			if on.letsIn(g.net) {
				continue
			}
			for _, d := range on.denies {
				if n, ok := sourcePrefix(d.Source); ok && n.Bits() > 0 && g.heldBy(n) {
					out = append(out, &lockoutError{Port: name, Self: d, Who: g, CallerIP: callerIP})
					break
				}
			}
		}
	}
	return out
}

// ruleRef names a stored rule by number; a rule that is only being proposed
// has no number yet.
func ruleRef(r *store.FirewallRule) string {
	if r.ID == 0 {
		return ""
	}
	return fmt.Sprintf(" #%d", r.ID)
}

// takesAccess reports whether a change of the rules can shut anybody out: a
// deny more, or an allow less.
func takesAccess(before, after []*store.FirewallRule) bool {
	for _, r := range after {
		if r.Kind == "deny" && !slices.Contains(before, r) {
			return true
		}
	}
	for _, r := range before {
		if r.Kind == "allow" && !slices.Contains(after, r) {
			return true
		}
	}
	return false
}

// firewallGuard refuses a change that turns a reachable server into an
// unreachable one. What was locked before — an older version guarded less —
// is left for the administrator to untangle, and hides no new lock.
func (s *Server) firewallGuard(ctx context.Context, before, after []*store.FirewallRule) *lockoutError {
	if !takesAccess(before, after) {
		return nil
	}
	protected, err := s.firewallProtected(ctx)
	if err != nil {
		return &lockoutError{Unknown: err}
	}
	who, ip := s.guardedSources(ctx), requestInfo(ctx).address()
	had := map[string]bool{}
	for _, l := range s.firewallLocks(before, protected, who, ip) {
		had[l.key()] = true
	}
	for _, l := range s.firewallLocks(after, protected, who, ip) {
		if !had[l.key()] {
			return l
		}
	}
	return nil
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
