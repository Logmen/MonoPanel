package localguard

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/nft"
)

const passwd = `root:x:0:0:root:/root:/bin/bash
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
memcache:x:106:110:Memcached,,,:/nonexistent:/bin/false
postfix:x:107:111::/var/spool/postfix:/usr/sbin/nologin
monopanel:x:998:998::/var/lib/monopanel:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
admin:x:1000:1000:the administrator:/home/admin:/bin/bash
alex:x:1001:1001:MonoPanel user:/var/www/alex:/bin/bash
bob:x:1002:1002:MonoPanel user:/var/www/bob:/usr/sbin/nologin
bitrix:x:600:600::/var/www/bitrix:/bin/bash
carol:x:1003:1003::/var/www/../www/carol/:/bin/bash
shop:x:1005:1005:made by hand:/var/www/shop:/bin/bash
broken line
`

// host is a server with these files.
func host(t *testing.T, passwd, defs string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"passwd": passwd, "login.defs": defs} {
		if content == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(root, "etc", name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// passes tells whether a uid is in the set of a rule: "{ 0-999, 1001 }".
func passes(t *testing.T, ruleset, rule string, uid int) bool {
	t.Helper()
	for _, line := range strings.Split(ruleset, "\n") {
		if !strings.Contains(line, rule) {
			continue
		}
		_, set, ok := strings.Cut(line, "meta skuid != { ")
		set, _, ok2 := strings.Cut(set, " }")
		if !ok || !ok2 {
			t.Fatalf("no set of uids in %q", line)
		}
		for _, part := range strings.Split(set, ", ") {
			var lo, hi int
			if n, _ := fmt.Sscanf(part, "%d-%d", &lo, &hi); n == 1 {
				hi = lo
			}
			if uid >= lo && uid <= hi {
				return true
			}
		}
		return false
	}
	t.Fatalf("no rule %q in\n%s", rule, ruleset)
	return false
}

func TestRulesetLetsThroughTheListAndTheSystem(t *testing.T) {
	h, err := ReadHost(host(t, passwd, "UID_MIN 1000\nUID_MAX 60000\n"))
	if err != nil {
		t.Fatal(err)
	}
	people := h.People("/var/www", []string{"admin", "alex", "bob", "bitrix", "carol", "gone"})
	if !slices.Equal(people, []string{"shop"}) {
		t.Errorf("no accounts of the panel's: %v", people)
	}
	rs := Ruleset(State{Homes: "/var/www", People: people, Services: map[string][]string{Memcached: {"alex", "gone"}, Sphinx: {}}}, h)
	for _, c := range []struct {
		uid               int
		who               string
		memcached, sphinx bool
	}{
		{0, "root", true, true},
		{33, "the web server", true, true},
		{106, "memcached's own user", true, true},
		{998, "the panel", true, true},
		{1000, "the administrator's own user", true, true},
		{1001, "an account on memcached's list", true, false},
		{1002, "an account on no list", false, false},
		{600, "an account with a system uid", false, false},
		{1003, "an account whose home is written another way", false, false},
		{1005, "a user an administrator made among the accounts", true, true},
		{1004, "an account made a moment ago", false, false},
		{61184, "a user systemd made up for a service", true, true},
		{65534, "nobody", true, true},
		{65535, "no user at all", false, false},
		{100000, "a subordinate uid of an account", false, false},
	} {
		if got := passes(t, rs, "tcp dport { 11211 }", c.uid); got != c.memcached {
			t.Errorf("memcached, %s (uid %d): passes = %v", c.who, c.uid, got)
		}
		if got := passes(t, rs, "udp dport { 11211 }", c.uid); got != c.memcached {
			t.Errorf("memcached over udp, %s (uid %d): passes = %v", c.who, c.uid, got)
		}
		if got := passes(t, rs, "tcp dport { 9306, 9312 }", c.uid); got != c.sphinx {
			t.Errorf("sphinx, %s (uid %d): passes = %v", c.who, c.uid, got)
		}
	}
	if strings.Contains(rs, "dport 25") {
		t.Errorf("port 25 is closed without being asked:\n%s", rs)
	}
	// The table replaces itself: what stood there before goes in the same
	// transaction.
	if !strings.HasPrefix(rs, "table inet monopanel_guard\ndelete table inet monopanel_guard\ntable inet monopanel_guard {") {
		t.Errorf("the ruleset does not replace the table:\n%s", rs)
	}
}

// A service nobody asked to guard has no rule, and one without accounts has
// one that lets no account through.
func TestRulesetOfOneService(t *testing.T) {
	h, _ := ReadHost(host(t, passwd, ""))
	rs := Ruleset(State{Homes: "/var/www", Services: map[string][]string{Sphinx: nil}}, h)
	if strings.Contains(rs, "11211") {
		t.Errorf("memcached is guarded without being asked:\n%s", rs)
	}
	if passes(t, rs, "9306", 1001) {
		t.Error("an account passes an empty list")
	}
	if Ruleset(State{Homes: "/var/www"}, h) != "" {
		t.Error("an empty state has a ruleset")
	}
}

func TestRulesetPort25(t *testing.T) {
	h, _ := ReadHost(host(t, passwd, ""))
	rs := Ruleset(State{Homes: "/var/www", SMTP: true}, h)
	const rule = `oifname != "lo" tcp dport 25 `
	for uid, want := range map[int]bool{0: true, 107: true, 33: false, 998: false, 1000: false, 1001: false} {
		if got := passes(t, rs, rule, uid); got != want {
			t.Errorf("port 25, uid %d: passes = %v", uid, got)
		}
	}
	// A server whose postfix is gone keeps the rule, with root alone.
	h, _ = ReadHost(host(t, "root:x:0:0:root:/root:/bin/bash\n", ""))
	if rs := Ruleset(State{Homes: "/var/www", SMTP: true}, h); !passes(t, rs, rule, 0) || passes(t, rs, rule, 107) {
		t.Errorf("without postfix's user:\n%s", rs)
	}
}

func TestMergeLeavesNoOverlap(t *testing.T) {
	got := merge([]uidRange{{0, 999}, {5, 5}, {1001, 1001}, {1000, 1000}, {2000, 2000}, {1990, 2010}}, map[int]bool{0: true, 600: true, 601: true, 999: true, 2010: true, 7000: true})
	want := []uidRange{{1, 599}, {602, 998}, {1000, 1001}, {1990, 2009}}
	if !slices.Equal(got, want) {
		t.Errorf("merge = %v, want %v", got, want)
	}
}

func TestStateKeepsAndRefuses(t *testing.T) {
	file := filepath.Join(t.TempDir(), StateFile)
	if s, err := Read(file); err != nil || !s.Empty() {
		t.Fatalf("no file: %+v %v", s, err)
	}
	want := State{Homes: "/var/www", Services: map[string][]string{Memcached: {"alex"}}, SMTP: true}
	if err := Write(file, want); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	got, err := Read(file)
	if err != nil || got.Homes != want.Homes || !got.SMTP || !slices.Equal(got.Services[Memcached], []string{"alex"}) {
		t.Fatalf("%+v %v", got, err)
	}
	for name, s := range map[string]State{
		"a relative directory": {Homes: "www"},
		"the root directory":   {Homes: "/"},
		"an unknown service":   {Homes: "/var/www", Services: map[string][]string{"mysql": {"alex"}}},
		"no login":             {Homes: "/var/www", Services: map[string][]string{Sphinx: {"a } accept"}}},
	} {
		if err := Write(file, s); err == nil {
			t.Errorf("%s is kept", name)
		}
	}
	if err := os.WriteFile(file, []byte(`{"homes":"/var/www","services":{"x":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(file); err == nil {
		t.Error("a state with an unknown service is read")
	}
}

// fakeNft answers as nft does, from files in dir: table is the loaded one.
func fakeNft(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	script := filepath.Join(dir, "nft")
	if err := os.WriteFile(script, []byte(`#!/bin/sh
case "$1" in
-f) cat > "`+dir+`/table" ;;
list) cat "`+dir+`/table" 2>/dev/null || { echo "Error: No such file or directory" >&2; exit 1; } ;;
delete) rm "`+dir+`/table" 2>/dev/null || { echo "Error: No such file or directory" >&2; exit 1; } ;;
esac
`), 0o755); err != nil {
		t.Fatal(err)
	}
	was := nft.Command
	nft.Command = func() string { return script }
	t.Cleanup(func() { nft.Command = was })
	return dir
}

func TestLoadAndLook(t *testing.T) {
	ctx := context.Background()
	dir := fakeNft(t)
	root := host(t, passwd, "")
	file := filepath.Join(dir, StateFile)
	s := State{Homes: "/var/www", Services: map[string][]string{Memcached: {"alex"}}}
	look := func(s State) Status {
		t.Helper()
		st, err := Look(ctx, s, root)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := look(s); st.Table != TableMissing {
		t.Errorf("before the load: %+v", st)
	}
	if err := Write(file, s); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(ctx, file, root); err != nil {
		t.Fatal(err)
	}
	if st := look(s); st.Table != TableLoaded {
		t.Errorf("after the load: %+v", st)
	}
	// Another list, or another user on the host, asks for another table.
	if st := look(State{Homes: "/var/www", Services: map[string][]string{Memcached: {"alex", "bob"}}}); st.Table != TableOutdated {
		t.Errorf("another list: %+v", st)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/passwd"), []byte(passwd+"dave:x:1010:1010::/home/dave:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if st := look(s); st.Table != TableOutdated {
		t.Errorf("another user: %+v", st)
	}
	// nft lists the rules with their counters.
	b, _ := os.ReadFile(filepath.Join(dir, "table"))
	listing := strings.Replace(string(b), "counter reject with tcp reset", "counter packets 7 bytes 420 reject with tcp reset", 1)
	listing = strings.Replace(listing, "counter reject comment", "counter packets 2 bytes 80 reject comment", 1)
	if err := os.WriteFile(filepath.Join(dir, "table"), []byte(listing), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := look(s); st.Refused[Memcached] != 9 {
		t.Errorf("refused: %+v", st)
	}
	// Nothing to guard: no table, and none is missed.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := Load(ctx, file, root); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "table")); err == nil {
		t.Error("the table stays with nothing to guard")
	}
	if st := look(State{}); st.Table != "" {
		t.Errorf("nothing guarded: %+v", st)
	}
}
