package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// settingFirewallLoaded records the table the panel loaded last
// (firewallRecord). monopanel-firewall.service says "active" from the load
// on, whatever becomes of the table: nft flush ruleset or a stop of
// nftables.service takes it away, and a rule put in by hand changes it. So the
// status and the doctor compare what the kernel holds with this record.
const settingFirewallLoaded = "firewall.loaded"

// firewallRecord is the table loaded last: the digests of the text the panel
// rendered and of nft's listing of it right after the load, the version of
// the nftables package that printed it (another version may print the same
// rules in other words), and the ports of sshd it was made for.
type firewallRecord struct {
	Text     string `json:"text"`
	Listing  string `json:"listing"`
	Nft      string `json:"nft,omitempty"`
	SSHPorts []int  `json:"ssh_ports"`
}

func (s *Server) firewallRecord(ctx context.Context) (firewallRecord, bool) {
	var rec firewallRecord
	raw, err := s.db.GetSetting(ctx, settingFirewallLoaded)
	if err != nil || json.Unmarshal([]byte(raw), &rec) != nil || rec.Text == "" {
		return firewallRecord{}, false
	}
	return rec, true
}

// recordFirewall records the table that has just been loaded. One whose
// listing cannot be read is recorded by its text alone.
func (s *Server) recordFirewall(ctx context.Context, t *renderedTable) {
	rec := firewallRecord{Text: digest(t.text), SSHPorts: append([]int{}, t.sshPorts...)}
	if listing, loaded, err := s.firewallListing(ctx); err == nil && loaded {
		rec.Listing, rec.Nft = digest(rulesOf(listing)), s.nftVersion(ctx)
	}
	b, err := json.Marshal(rec)
	if err == nil {
		err = s.db.SetSetting(ctx, settingFirewallLoaded, string(b))
	}
	if err != nil {
		s.log.Warn("firewall: the loaded table is not recorded; mp doctor will call it outdated", "err", err)
	}
}

func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// nftCountsRe finds what a counter counted, in nft's words.
var nftCountsRe = regexp.MustCompile(`packets [0-9]+ bytes [0-9]+`)

// rulesOf is nft's listing of the table in a form that changes with its rules
// alone. nft lists sets and chains in the order they were made: those an
// update adds to the loaded table come last, until the next boot makes all of
// them in the order of the file. And a counter, which a template of the
// administrator's may have, counts on.
func rulesOf(listing string) string {
	var parts []string
	var part strings.Builder
	for line := range strings.Lines(nftCountsRe.ReplaceAllString(listing, "packets 0 bytes 0")) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		part.WriteString(line)
		// The first and the last line of the table, or the end of a set or a
		// chain in it.
		if !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, " ") || strings.TrimRight(line, "\n") == "\t}" {
			parts = append(parts, part.String())
			part.Reset()
		}
	}
	parts = append(parts, part.String())
	slices.Sort(parts)
	return strings.Join(parts, "")
}

// nftChainRe finds the chains of a table, in the panel's text and in nft's
// listing.
var nftChainRe = regexp.MustCompile(`(?m)^\s+chain (\S+) \{`)

// textToLoad is the text of a table as it goes over the one that is loaded.
// The text begins with a flush, which swaps the rules in one go under the
// chains that are there. A chain somebody added to the table by hand outlives
// that, emptied but hooked and with its policy: one with "policy drop" would
// drop all it sees from then on, the administrator's connection too. Over
// such a table nft makes the panel's anew, in one transaction as well. Only
// there: new chains get their policy an instant after the old ones are gone.
func (s *Server) textToLoad(ctx context.Context, t *renderedTable) string {
	listing, loaded, err := s.firewallListing(ctx)
	if err != nil || !loaded {
		return t.text
	}
	own := map[string]bool{}
	for _, m := range nftChainRe.FindAllStringSubmatch(t.text, -1) {
		own[m[1]] = true
	}
	for _, m := range nftChainRe.FindAllStringSubmatch(listing, -1) {
		if !own[m[1]] {
			return strings.Replace(t.text, "\nflush table inet monopanel\n", "\ndelete table inet monopanel\n", 1)
		}
	}
	return t.text
}

// firewallListing is the panel's table as the kernel holds it, in nft's
// words. loaded is false when there is none; an error is nft's or the
// agent's, and says nothing about the table.
func (s *Server) firewallListing(ctx context.Context) (listing string, loaded bool, err error) {
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "nft", Args: []string{"list", "table", "inet", "monopanel"}})
	switch {
	case err != nil:
		return "", false, err
	case res.ExitCode == 0:
		return res.Output, strings.Contains(res.Output, "table inet monopanel"), nil
	case strings.Contains(res.Output, "No such file or directory"):
		return "", false, nil
	}
	return "", false, fmt.Errorf("nft: %s", strings.TrimSpace(res.Output))
}

// nftVersion is the version of the nftables package, "" when it is not told.
func (s *Server) nftVersion(ctx context.Context) string {
	res, err := s.agent.Pkg(ctx, "query", "nftables")
	if err != nil {
		return ""
	}
	return res.Installed["nftables"]
}

// firewallTableState tells how the loaded table compares with the one the
// panel would load now (apitypes.FirewallStatus.Table). detail is the error
// of an unknown one. active says whether a table of the panel's is there at
// all, also while its firewall is off.
func (s *Server) firewallTableState(ctx context.Context) (state string, active bool, detail string) {
	enabled := false
	if v, _ := s.db.GetSetting(ctx, settingFirewall); v == "yes" {
		enabled = true
	}
	listing, loaded, err := s.firewallListing(ctx)
	switch {
	case !enabled:
		return apitypes.FirewallTableOff, loaded, ""
	case err != nil:
		return apitypes.FirewallTableUnknown, false, err.Error()
	case !loaded:
		return apitypes.FirewallTableMissing, false, ""
	}
	rec, ok := s.firewallRecord(ctx)
	if !ok {
		// Loaded by a version that kept no record.
		return apitypes.FirewallTableOutdated, true, ""
	}
	if rec.Listing != "" && rec.Listing != digest(rulesOf(listing)) && rec.Nft == s.nftVersion(ctx) {
		return apitypes.FirewallTableChanged, true, ""
	}
	var t *renderedTable
	rules, err := s.db.ListFirewallRules(ctx)
	if err == nil {
		t, err = s.firewallTable(ctx, rules)
	}
	switch {
	case err != nil:
		return apitypes.FirewallTableUnknown, true, err.Error()
	case rec.Text != digest(t.text):
		return apitypes.FirewallTableOutdated, true, ""
	}
	return apitypes.FirewallTableLoaded, true, ""
}

// refreshFirewallTable loads the panel's table at the start of the API when
// it is gone or was made by other rules, ports or another version than now:
// a host whose table a stop of nftables.service took away is filtered
// again, and an update brings what its table has new. A table changed by
// hand stays, for the doctor to name; and beside a running firewalld nothing
// is loaded, as a load stops it — that is the administrator's call.
func (s *Server) refreshFirewallTable(ctx context.Context) {
	if v, _ := s.db.GetSetting(ctx, settingFirewall); v != "yes" {
		return
	}
	state, _, detail := s.firewallTableState(ctx)
	switch state {
	case apitypes.FirewallTableMissing, apitypes.FirewallTableOutdated:
	case apitypes.FirewallTableUnknown:
		s.log.Warn("firewall: cannot tell whether the panel's table is loaded and up to date", "err", detail)
		return
	default:
		return
	}
	if s.firewalldRunning(ctx) {
		s.log.Warn("firewall: the panel's table is not loaded or not up to date, and firewalld runs: mp firewall apply loads the table and stops firewalld, mp firewall disable leaves the host to firewalld", "table", state)
		return
	}
	if err := s.applyFirewall(ctx); err != nil {
		s.log.Error("firewall: the panel's table is not loaded or not up to date, and it did not load; mp firewall apply tries again", "table", state, "err", err)
		return
	}
	s.log.Info("firewall: the panel's table is loaded again", "was", state)
}

// firewallTableCheck is the doctor's line on what filters the host.
func (s *Server) firewallTableCheck(ctx context.Context) apitypes.Check {
	const name = "firewall table"
	state, active, detail := s.firewallTableState(ctx)
	firewalld := s.firewalldRunning(ctx)
	switch state {
	case apitypes.FirewallTableOff:
		switch {
		case active:
			return check(name, "warn", "the panel's firewall is off, but its table (inet monopanel) is loaded and filters the host; mp firewall disable takes it away, mp firewall enable keeps it")
		case firewalld:
			return check(name, "ok", "the panel's firewall is off; firewalld filters the host")
		}
		return check(name, "ok", "the panel's firewall is off, and firewalld does not run: the panel knows of nothing that filters this host (mp firewall enable)")
	case apitypes.FirewallTableMissing:
		if firewalld {
			return check(name, "warn", "the panel's firewall is on, but its table (inet monopanel) is not loaded, and firewalld filters the host instead; mp firewall apply loads the table and stops firewalld, mp firewall disable leaves the host to firewalld")
		}
		return check(name, "fail", nftUnit+" is active, but its table (inet monopanel) is not loaded: something emptied nft's rules after it (nft flush ruleset, a stop of nftables.service), and the host is not filtered; mp firewall apply loads it again")
	case apitypes.FirewallTableChanged:
		return check(name, "warn", "the loaded table (inet monopanel) is not the one the panel loaded: its rules were changed by hand; mp firewall apply puts the panel's back, rules of your own belong in mp firewall allow and deny")
	case apitypes.FirewallTableOutdated:
		return check(name, "warn", "the loaded table (inet monopanel) was made by other rules, ports or an older version than now; mp firewall apply loads the current one")
	case apitypes.FirewallTableUnknown:
		return check(name, "warn", "cannot tell whether the panel's table is loaded and up to date: "+detail)
	}
	if firewalld {
		return check(name, "warn", "loaded, but firewalld runs beside it, and both filter the host: what one of them lets in the other may still refuse; mp firewall apply stops firewalld")
	}
	return check(name, "ok", "loaded, as the panel wrote it")
}

// deniedSources are the networks the live denies with a source name, those
// of IPv4 and of IPv6 apart and none inside another: an interval set takes
// no element twice. Every address of a family is left out: such a deny
// closes a port, as one without a source does, and leaves the connections
// that are open — the administrator's own among them.
func deniedSources(rules []*store.FirewallRule) (v4, v6 []string) {
	var nets []netip.Prefix
	for _, r := range rules {
		if p, ok := sourcePrefix(r.Source); ok && cutsConnections(r) {
			nets = append(nets, p)
		}
	}
	slices.SortFunc(nets, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	var last netip.Prefix
	for _, p := range nets {
		if last.IsValid() && last.Overlaps(p) {
			continue // sorted: the wider one came first
		}
		last = p
		name := p.String()
		if p.IsSingleIP() {
			name = p.Addr().String()
		}
		if p.Addr().Is4() {
			v4 = append(v4, name)
		} else {
			v6 = append(v6, name)
		}
	}
	return v4, v6
}

// cutsConnections tells a deny that names an address or a network: it holds
// for the connections that are open too.
func cutsConnections(r *store.FirewallRule) bool {
	p, ok := sourcePrefix(r.Source)
	return r.Kind == "deny" && ok && p.Bits() > 0
}

// errFirewallOff is the refusal of an apply while the panel's firewall is
// off. An apply once switched it on, which stopped firewalld as well.
var errFirewallOff = errors.New("the panel's firewall is off, and an apply does not switch it on: mp firewall enable does, and stops firewalld where it runs; stored rules are kept for it")

// firewallError is the answer to a firewall action that failed.
func firewallError(err error) error {
	if errors.Is(err, errFirewallOff) {
		return huma.Error409Conflict(err.Error())
	}
	return huma.Error502BadGateway(err.Error())
}
