// Package localguard decides which local users may connect to the services
// the hosting accounts of a server share, and to other hosts' port 25.
//
// memcached and Sphinx are one instance each, on a loopback port, and
// neither asks who is there: whoever connects reads, changes and empties
// what every site keeps in it. A table of the panel's own in nftables tells
// the local users apart by the uid of the process that connects, as the mail
// guard of EL does for the milters (mailpolicy.GuardRuleset). It is there
// whatever else filters the host, and whether or not the panel's firewall is
// on.
//
// The agent keeps what is wanted in a file of root's (State), and
// monopanel-guard.service loads the table from it: at boot before the
// network and the accounts' processes, and again with nftables.service,
// which empties every table.
package localguard

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"monopanel/internal/nft"
)

const (
	// Table is the guard's nftables table, of the inet family.
	Table = "monopanel_guard"
	// Unit loads it.
	Unit = "monopanel-guard.service"
	// StateFile is the state's name in the agent's own directory.
	StateFile = "local-guard.json"

	// Memcached and Sphinx are the services the accounts share.
	Memcached = "memcached"
	Sphinx    = "sphinx"
	// SMTP is the name of the port 25 rule among the services' in Status.
	SMTP = "smtp"
)

// service is what the guard knows of a shared one: its loopback ports.
type service struct{ tcp, udp []int }

// services are the ports the panel's templates give memcached and Sphinx.
// memcached answers on UDP only where a template of the administrator's
// turns that on.
var services = map[string]service{
	Memcached: {tcp: []int{11211}, udp: []int{11211}},
	Sphinx:    {tcp: []int{9306, 9312}},
}

// Services are the names State.Services may hold, in order.
func Services() []string { return []string{Memcached, Sphinx} }

// Ports are the TCP ports of a shared service.
func Ports(name string) []int { return slices.Clone(services[name].tcp) }

// State is what the guard is to let through.
type State struct {
	// Homes is the directory the hosting accounts' homes lie in: a local
	// user whose home is below it is an account, but for People.
	Homes string `json:"homes"`
	// People are the local users with a home there whom the panel does not
	// know (Host.People): an administrator made them by hand, and no list
	// could name them. They are written down one by one, so that an account
	// made since is not taken for one of them.
	People []string `json:"people,omitempty"`
	// Services maps a shared service to the logins of the accounts that may
	// connect to it. One that is not named is not guarded.
	Services map[string][]string `json:"services,omitempty"`
	// SMTP leaves port 25 of other hosts to root and postfix.
	SMTP bool `json:"smtp,omitempty"`
}

// Empty tells whether there is nothing to guard.
func (s State) Empty() bool { return len(s.Services) == 0 && !s.SMTP }

// loginRe is a login of a hosting account, as useradd takes them.
var loginRe = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

// Check refuses a state the guard cannot hold.
func (s State) Check() error {
	if !filepath.IsAbs(s.Homes) || filepath.Clean(s.Homes) == "/" {
		return fmt.Errorf("the accounts' directory %q is not an absolute path below /", s.Homes)
	}
	for name, logins := range s.Services {
		if _, ok := services[name]; !ok {
			return fmt.Errorf("%q is not a service the accounts share", name)
		}
		for _, l := range logins {
			if !loginRe.MatchString(l) {
				return fmt.Errorf("%q is not a login", l)
			}
		}
	}
	return nil
}

// Read is the state in a file; none is an empty state.
func Read(path string) (State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, fmt.Errorf("%s: %w", path, err)
	}
	if s.Empty() {
		return s, nil
	}
	if err := s.Check(); err != nil {
		return State{}, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// Write keeps the state in a file only root reads, whole or not at all.
func Write(path string, s State) error {
	if err := s.Check(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// user is a line of /etc/passwd.
type user struct {
	login string
	uid   int
	home  string
}

// Host is what the guard reads of the server: its local users, and the uids
// useradd gives ordinary ones.
type Host struct {
	users          []user
	uidMin, uidMax int
}

// The ids systemd gives the users it makes up for a service while it runs
// (DynamicUser=), and nobody above them.
const (
	dynamicUIDMin = 61184
	nobodyUID     = 65534
)

// ReadHost reads /etc/passwd and /etc/login.defs below root ("/" but in
// tests): the files, since a directory service does not answer yet when the
// guard loads at boot.
func ReadHost(root string) (Host, error) {
	h := Host{uidMin: 1000, uidMax: 60000}
	b, err := os.ReadFile(filepath.Join(root, "etc/passwd"))
	if err != nil {
		return h, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil || uid < 0 {
			continue
		}
		h.users = append(h.users, user{login: f[0], uid: uid, home: f[5]})
	}
	if len(h.users) == 0 {
		return h, errors.New("/etc/passwd names no user")
	}
	defs, _ := os.ReadFile(filepath.Join(root, "etc/login.defs"))
	for _, line := range strings.Split(string(defs), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		n, err := strconv.Atoi(f[1])
		if err != nil || n <= 0 {
			continue
		}
		switch f[0] {
		case "UID_MIN":
			h.uidMin = n
		case "UID_MAX":
			h.uidMax = n
		}
	}
	return h, nil
}

// uidRange is a run of uids, both ends in it.
type uidRange struct{ lo, hi int }

// below tells whether a user's home lies in a directory.
func (u user) below(homes string) bool {
	return strings.HasPrefix(filepath.Clean(u.home), filepath.Clean(homes)+"/")
}

// People are the local users with a home among the accounts' that are none of
// the panel's: accounts are all the logins it has.
func (h Host) People(homes string, accounts []string) []string {
	var out []string
	for _, u := range h.users {
		if u.below(homes) && !slices.Contains(accounts, u.login) {
			out = append(out, u.login)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// passing are the uids that may connect to a service with these accounts on
// its list: root and the system's own users (the service, the panel, a
// monitoring agent), the users an administrator made — whose home is not
// among the accounts', or who are known to be no accounts (people) — and the
// accounts on the list. Any other uid is refused, one that no line of
// /etc/passwd explains too: an account made a moment ago, or the subordinate
// uids an account's own user namespace runs its processes under.
func (h Host) passing(homes string, people, logins []string) []uidRange {
	refused := map[int]bool{}
	ranges := []uidRange{{0, h.uidMin - 1}}
	if lo := max(dynamicUIDMin, h.uidMax+1); lo <= nobodyUID {
		ranges = append(ranges, uidRange{lo, nobodyUID})
	}
	for _, u := range h.users {
		account := u.below(homes) && !slices.Contains(people, u.login)
		if account && !slices.Contains(logins, u.login) {
			if u.uid != 0 {
				refused[u.uid] = true
			}
			continue
		}
		ranges = append(ranges, uidRange{u.uid, u.uid})
	}
	return merge(ranges, refused)
}

// merge is the uids of ranges without the refused ones, in order, no two
// ranges touching: nft takes no overlapping intervals in a set.
func merge(ranges []uidRange, refused map[int]bool) []uidRange {
	var cut []uidRange
	for _, r := range ranges {
		for lo := r.lo; lo <= r.hi; {
			hi := r.hi
			for uid := range refused {
				if uid >= lo && uid <= hi {
					hi = uid - 1
				}
			}
			if hi >= lo {
				cut = append(cut, uidRange{lo, hi})
			}
			lo = hi + 2 // past the refused uid
		}
	}
	slices.SortFunc(cut, func(a, b uidRange) int { return cmp.Or(cmp.Compare(a.lo, b.lo), cmp.Compare(a.hi, b.hi)) })
	var out []uidRange
	for _, r := range cut {
		if n := len(out); n > 0 && r.lo <= out[n-1].hi+1 {
			out[n-1].hi = max(out[n-1].hi, r.hi)
			continue
		}
		out = append(out, r)
	}
	return out
}

func uidSet(ranges []uidRange) string {
	parts := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if r.lo == r.hi {
			parts = append(parts, strconv.Itoa(r.lo))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", r.lo, r.hi))
		}
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

func portSet(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// Ruleset is what `nft -f -` loads for a state on this host, "" for an empty
// one. Every packet is looked at, not only a connection's first: whoever is
// taken off a list loses the connection it holds. Loaded again, the ruleset
// replaces itself in one transaction. The empty chain names the rules it
// came with, so that a table made for other accounts can be told from the
// one wanted now (Look): nft lists rules in words of its own.
func Ruleset(s State, h Host) string {
	if s.Empty() {
		return ""
	}
	var rules strings.Builder
	for _, name := range Services() {
		logins, guarded := s.Services[name]
		if !guarded {
			continue
		}
		uids := uidSet(h.passing(s.Homes, s.People, logins))
		p := services[name]
		fmt.Fprintf(&rules, "\t\toifname \"lo\" tcp dport %s meta skuid != %s counter reject with tcp reset comment %q\n", portSet(p.tcp), uids, name)
		if len(p.udp) > 0 {
			fmt.Fprintf(&rules, "\t\toifname \"lo\" udp dport %s meta skuid != %s counter reject comment %q\n", portSet(p.udp), uids, name)
		}
	}
	if s.SMTP {
		uids := []uidRange{{0, 0}}
		for _, u := range h.users {
			if u.login == "postfix" {
				uids = append(uids, uidRange{u.uid, u.uid})
			}
		}
		fmt.Fprintf(&rules, "\t\toifname != \"lo\" tcp dport 25 meta skuid != %s counter reject with tcp reset comment %q\n", uidSet(merge(uids, nil)), SMTP)
	}
	return fmt.Sprintf(`table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
	chain %[2]s {
	}
	chain output {
		type filter hook output priority 0; policy accept;
%[3]s	}
}
`, Table, mark(rules.String()), rules.String())
}

// mark is the name of the empty chain that stands for these rules.
func mark(rules string) string {
	sum := sha256.Sum256([]byte(rules))
	return "rules_" + hex.EncodeToString(sum[:8])
}

// Load loads the table for the state in a file, or takes it away when
// nothing is guarded.
func Load(ctx context.Context, stateFile, root string) (State, error) {
	s, err := Read(stateFile)
	if err != nil {
		return s, err
	}
	if s.Empty() {
		return s, nft.Delete(ctx, Table)
	}
	h, err := ReadHost(root)
	if err != nil {
		return s, err
	}
	return s, nft.Load(ctx, Ruleset(s, h))
}

// What became of the table.
const (
	TableLoaded   = "loaded"
	TableMissing  = "missing"
	TableOutdated = "outdated"
)

// Status is the table as it is loaded.
type Status struct {
	// Table is one of the Table constants, "" when nothing is guarded.
	Table string
	// Refused counts what each rule turned away since the table was loaded.
	Refused map[string]int64
}

// refusedRe finds a rule's counter and its name in nft's listing.
var refusedRe = regexp.MustCompile(`counter packets (\d+) bytes \d+ reject.* comment "([a-z]+)"`)

// Look compares the loaded table with the one the state asks for now.
func Look(ctx context.Context, s State, root string) (Status, error) {
	if s.Empty() {
		return Status{}, nil
	}
	h, err := ReadHost(root)
	if err != nil {
		return Status{}, err
	}
	listing, ok, err := nft.Table(ctx, Table)
	if err != nil {
		return Status{}, err
	}
	if !ok {
		return Status{Table: TableMissing}, nil
	}
	st := Status{Table: TableOutdated, Refused: map[string]int64{}}
	want := markRe.FindString(Ruleset(s, h))
	if strings.Contains(listing, "chain "+want+" {") {
		st.Table = TableLoaded
	}
	for _, m := range refusedRe.FindAllStringSubmatch(listing, -1) {
		n, _ := strconv.ParseInt(m[1], 10, 64)
		st.Refused[m[2]] += n
	}
	return st, nil
}

var markRe = regexp.MustCompile(`rules_[0-9a-f]{16}`)
