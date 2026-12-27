package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The labels of the policy the tests have.
const (
	webLabel   = "system_u:object_r:httpd_sys_content_t:s0"
	sshLabel   = "system_u:object_r:ssh_home_t:s0"
	otherLabel = "system_u:object_r:etc_t:s0"
)

// withLabels has the agent label files as on SELinux: a program in the place
// of matchpathcon that knows two rules, one for .ssh and one for the rest, and
// an attribute the tests may set in the place of the kernel's. first is shell
// the program begins with. It returns what was looked up, "kind path" each.
func withLabels(t *testing.T, first string) (calls func() []string) {
	t.Helper()
	dir := t.TempDir()
	// Only root may give a label, and its own namespace's tmpfs takes one;
	// elsewhere a user attribute stands for it, which links and sockets do
	// not have.
	attr, special := "security.selinux", webLabel
	probe := filepath.Join(dir, "probe")
	if err := os.Symlink("nowhere", probe); err != nil {
		t.Fatal(err)
	}
	if err := unix.Lsetxattr(probe, attr, []byte(otherLabel), 0); err != nil {
		attr, special = "user.monopanel.test", noLabel
		if err := unix.Setxattr(dir, attr, []byte("x"), 0); err != nil {
			t.Skipf("no attributes here: %v", err)
		}
	}
	log, bin := filepath.Join(dir, "calls"), filepath.Join(dir, "matchpathcon")
	script := `#!/bin/sh
[ "$1 $2 $3 $5" = "-N -n -m --" ] || { echo "called with $*" >&2; exit 64; }
kind=$4
shift 5
` + first + `
echo run >> '` + log + `.runs'
for p; do
	echo "$kind $p" >> '` + log + `'
	case "$kind:$p" in
	file:*/.ssh/*|dir:*/.ssh) echo '` + sshLabel + `' ;;
	*/no-rule/*) echo '` + noLabel + `' ;;
	file:*|dir:*) echo '` + webLabel + `' ;;
	*) echo '` + special + `' ;;
	esac
done
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	fs := filepath.Join(dir, "enforce")
	if err := os.WriteFile(fs, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"etc/config":                               "# SELINUXTYPE= names the policy\nSELINUX=enforcing\nSELINUXTYPE=mine\n",
		"etc/mine/contexts/customizable_types":     "container_file_t\nhome_bin_t\n",
		"etc/targeted/contexts/customizable_types": "etc_t\n",
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldBin, oldAttr, oldFS, oldEtc := matchpathconBin, labelXattr, selinuxFS, selinuxEtc
	matchpathconBin, labelXattr, selinuxFS, selinuxEtc = bin, attr, fs, filepath.Join(dir, "etc")
	t.Cleanup(func() { matchpathconBin, labelXattr, selinuxFS, selinuxEtc = oldBin, oldAttr, oldFS, oldEtc })
	return func() []string {
		b, err := os.ReadFile(log)
		if err != nil {
			return nil
		}
		return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	}
}

// labelOf is the label of p itself, "" for none.
func labelOf(t *testing.T, p string) string {
	t.Helper()
	b := make([]byte, 256)
	n, err := unix.Lgetxattr(p, labelXattr, b)
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.EPERM) {
		return ""
	}
	if err != nil {
		t.Fatalf("label of %s: %v", p, err)
	}
	return strings.TrimRight(string(b[:n]), "\x00")
}

// labelTree makes files (a name ending in / is a directory), labelled as
// something else.
func labelTree(t *testing.T, root string, names ...string) {
	t.Helper()
	for _, n := range names {
		p := filepath.Join(root, n)
		dir := p
		if !strings.HasSuffix(n, "/") {
			dir = filepath.Dir(p)
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if dir != p {
			if err := os.WriteFile(p, []byte(n), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := unix.Setxattr(p, labelXattr, []byte(otherLabel), 0); err != nil {
			t.Fatal(err)
		}
	}
}

// relabelTool runs restorecon as the panel asks for it.
func relabelTool(t *testing.T, s *Server, args ...string) (code int, out string) {
	t.Helper()
	call := tc(modeTool, "restorecon", args...)
	plan, err := s.planTool(&call)
	if err != nil {
		t.Fatalf("restorecon %q: %v", args, err)
	}
	t.Cleanup(plan.close)
	if plan.native == nil {
		t.Fatal("restorecon goes by names: the agent has to label the files itself")
	}
	var b bytes.Buffer
	code = plan.native(t.Context(), nil, &b)
	return code, b.String()
}

func wantLabels(t *testing.T, root string, want map[string]string) {
	t.Helper()
	for n, l := range want {
		if got := labelOf(t, filepath.Join(root, n)); got != l {
			t.Errorf("%s has the label %q, not %q", n, got, l)
		}
	}
}

// Everything below the directory gets its label; a symbolic link leads
// nowhere, neither in the tree nor on the way to it.
func TestRelabelStaysInTheTree(t *testing.T) {
	asRoot(t) // nor does one that root made there, from an archive say
	calls := withLabels(t, "")
	s := policyServer(t, alma9)
	home, outside := filepath.Join(s.cfg.WWWRoot, "alice"), t.TempDir()
	labelTree(t, home, "data/", "data/www/", "data/www/index.php", "data/www/a b\nc", "data/no-rule/", "data/no-rule/x", ".ssh/", ".ssh/authorized_keys")
	labelTree(t, outside, "f", "sub/", "sub/g")
	for link, to := range map[string]string{"data/out": outside, "data/www/f": filepath.Join(outside, "f")} {
		if err := os.Symlink(to, filepath.Join(home, link)); err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("unix", filepath.Join(home, "data", "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	if code, out := relabelTool(t, s, "-F", "-R", home+"/data"); code != 0 || out != "" {
		t.Errorf("relabel: %d %s", code, out)
	}
	wantLabels(t, home, map[string]string{
		"data": webLabel, "data/www": webLabel, "data/www/index.php": webLabel, "data/www/a b\nc": webLabel,
		"data/no-rule/x": otherLabel, ".ssh": otherLabel, ".ssh/authorized_keys": otherLabel,
	})
	if labelXattr == "security.selinux" {
		wantLabels(t, home, map[string]string{"data/out": webLabel, "data/www/f": webLabel, "data/s": webLabel})
	}
	for _, c := range []string{"lnk_file " + home + "/data/out", "sock_file " + home + "/data/s", "dir " + home + "/data/www"} {
		if !slices.Contains(calls(), c) {
			t.Errorf("not looked up as its kind: %s", c)
		}
	}
	untouched := map[string]string{"f": otherLabel, "sub": otherLabel, "sub/g": otherLabel}
	wantLabels(t, outside, untouched)

	// The keys, as their own rule has them.
	if code, out := relabelTool(t, s, "-R", "-i", home+"/.ssh", s.cfg.WWWRoot+"/bob/.ssh"); code != 0 || out != "" {
		t.Errorf("relabel .ssh: %d %s", code, out)
	}
	wantLabels(t, home, map[string]string{".ssh": sshLabel, ".ssh/authorized_keys": sshLabel})

	// A link on the way, and one as the directory itself.
	if code, out := relabelTool(t, s, "-F", "-R", home+"/data/out/sub"); code != 1 || !strings.Contains(out, home+"/data/out/sub: ") {
		t.Errorf("through a link: %d %s", code, out)
	}
	if code, out := relabelTool(t, s, "-F", "-R", home+"/data/out"); code != 0 {
		t.Errorf("a link itself: %d %s", code, out)
	}
	wantLabels(t, outside, untouched)
	for _, c := range calls() {
		if strings.Contains(c, outside) || strings.Contains(c, "/out/") {
			t.Errorf("looked up beyond the link: %s", c)
		}
	}
}

// The system's own links on the way are root's to follow: a web root that an
// administrator moved elsewhere has the labels of the place it is in.
func TestRelabelFollowsTheSystemsLinks(t *testing.T) {
	asRoot(t)
	calls := withLabels(t, "")
	s := policyServer(t, alma9)
	real, link := s.cfg.WWWRoot, s.cfg.WWWRoot+"-link"
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	s.cfg.WWWRoot = link
	labelTree(t, real, "alice/data/", "alice/data/f")
	if code, out := relabelTool(t, s, "-RF", link+"/alice/data"); code != 0 {
		t.Errorf("relabel: %d %s", code, out)
	}
	wantLabels(t, real, map[string]string{"alice/data": webLabel, "alice/data/f": webLabel})
	if want := []string{"dir " + real + "/alice/data", "file " + real + "/alice/data/f"}; !slices.Equal(slices.Sorted(slices.Values(calls())), want) {
		t.Errorf("looked up: %q", calls())
	}
}

// A directory that is swapped for a link once it was walked: what was in it
// gets the label, what the link leads to keeps its own.
func TestRelabelHoldsWhatItOpened(t *testing.T) {
	outside, marker := t.TempDir(), filepath.Join(t.TempDir(), "swap")
	s := policyServer(t, alma9)
	data := filepath.Join(s.cfg.WWWRoot, "alice", "data")
	withLabels(t, `[ -e '`+marker+`' ] || { mv '`+data+`/d' '`+data+`/moved'; ln -s '`+outside+`' '`+data+`/d'; : > '`+marker+`'; }`)
	labelTree(t, data, "d/", "d/f")
	labelTree(t, outside, "f")
	if code, out := relabelTool(t, s, "-RF", data); code != 0 {
		t.Errorf("relabel: %d %s", code, out)
	}
	if to, err := os.Readlink(data + "/d"); err != nil || to != outside {
		t.Fatalf("not swapped: %q %v", to, err)
	}
	wantLabels(t, data, map[string]string{"moved": webLabel, "moved/f": webLabel})
	wantLabels(t, outside, map[string]string{"f": otherLabel})
}

// A second name of somebody else's file keeps its label; an account's own
// files may have as many names as it likes.
func TestRelabelLeavesOthersFilesAlone(t *testing.T) {
	withLabels(t, "")
	dir := t.TempDir()
	labelTree(t, dir, "one", "two")
	for _, n := range []string{"one", "two"} {
		if err := os.Link(filepath.Join(dir, n), filepath.Join(dir, n+"-again")); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd) //nolint:errcheck // a directory opened for reading
	r := &labelRun{ctx: t.Context(), force: true}
	own, others := unix.Stat_t{Uid: uint32(os.Getuid())}, unix.Stat_t{Uid: uint32(os.Getuid()) + 1}
	if err := errors.Join(r.entry(fd, &own, "one", dir+"/one"), r.entry(fd, &others, "two", dir+"/two")); err != nil {
		t.Fatal(err)
	}
	r.flush()
	if r.failed != 0 || r.skipped != 1 {
		t.Errorf("failed %d (%v), skipped %d", r.failed, r.errs, r.skipped)
	}
	wantLabels(t, dir, map[string]string{"one": webLabel, "one-again": webLabel, "two": otherLabel, "two-again": otherLabel})
}

// Without -F only the type of a label changes, and without -i a path that is
// not there is a failure.
func TestRelabelFlags(t *testing.T) {
	withLabels(t, "")
	s := policyServer(t, alma9)
	data := filepath.Join(s.cfg.WWWRoot, "alice", "data")
	labelTree(t, data, "typed", "right", "none", "chosen", "sub/", "sub/f")
	set := func(n, l string) {
		if err := unix.Setxattr(filepath.Join(data, n), labelXattr, []byte(l), 0); err != nil {
			t.Fatal(err)
		}
	}
	set("typed", "unconfined_u:object_r:etc_t:s0:c1,c2")
	set("right", "unconfined_u:object_r:httpd_sys_content_t:s0")
	set("chosen", "system_u:object_r:container_file_t:s0:c1,c2")
	if err := unix.Removexattr(filepath.Join(data, "none"), labelXattr); err != nil {
		t.Fatal(err)
	}
	if code, out := relabelTool(t, s, "-R", data); code != 0 {
		t.Errorf("types: %d %s", code, out)
	}
	wantLabels(t, data, map[string]string{
		"typed": "unconfined_u:object_r:httpd_sys_content_t:s0:c1,c2",
		"right": "unconfined_u:object_r:httpd_sys_content_t:s0",
		"none":  webLabel, "sub/f": webLabel,
		"chosen": "system_u:object_r:container_file_t:s0:c1,c2",
	})
	set("sub", otherLabel)
	set("sub/f", otherLabel)
	if code, out := relabelTool(t, s, "-F", data+"/typed", data+"/right", data+"/chosen", data+"/sub"); code != 0 {
		t.Errorf("whole labels: %d %s", code, out)
	}
	wantLabels(t, data, map[string]string{"typed": webLabel, "right": webLabel, "chosen": webLabel, "sub": webLabel, "sub/f": otherLabel})

	if code, out := relabelTool(t, s, "-F", data+"/gone", data+"/sub/f"); code != 1 || !strings.Contains(out, data+"/gone: ") {
		t.Errorf("a missing path: %d %s", code, out)
	}
	wantLabels(t, data, map[string]string{"sub/f": webLabel})
	if code, out := relabelTool(t, s, "-F", "-i", data+"/gone", data+"/no/such"); code != 0 || out != "" {
		t.Errorf("a missing path with -i: %d %s", code, out)
	}
}

// A big tree is done in parts, none of which is left out; a path the policy
// has trouble with costs only its own label.
func TestRelabelGoesOnInParts(t *testing.T) {
	calls := withLabels(t, `for p; do case "$p" in */bad) echo "matchpathcon($p) failed" >&2; exit 1 ;; esac; done`)
	s := policyServer(t, alma9)
	data := filepath.Join(s.cfg.WWWRoot, "alice", "data")
	files := []string{"bad"}
	for i := range 2 * labelBatch {
		files = append(files, fmt.Sprintf("d%d/f%d", i%7, i))
	}
	labelTree(t, data, files...)
	code, out := relabelTool(t, s, "-RF", data)
	if code != 1 || !strings.Contains(out, data+"/bad: matchpathcon: exit status 1 matchpathcon("+data+"/bad) failed") || strings.Count(out, "\n") != 1 {
		t.Errorf("relabel: %d %s", code, out)
	}
	for _, f := range files[1:] {
		if got := labelOf(t, filepath.Join(data, f)); got != webLabel {
			t.Fatalf("%s has the label %q", f, got)
		}
	}
	wantLabels(t, data, map[string]string{"bad": otherLabel})
	runs, err := os.ReadFile(filepath.Join(filepath.Dir(matchpathconBin), "calls.runs"))
	if n := strings.Count(string(runs), "\n"); err != nil || n > 40 {
		t.Errorf("%d runs for %d paths (%v)", n, len(calls()), err)
	}

	matchpathconBin = filepath.Join(t.TempDir(), "matchpathcon")
	if code, out := relabelTool(t, s, "-RF", data); code != 1 || !strings.Contains(out, "no such file") {
		t.Errorf("without the program: %d %s", code, out)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.relabel(&labelRun{ctx: ctx, recursive: true}, data); !errors.Is(err, context.Canceled) {
		t.Errorf("given up: %v", err)
	}
}

// Without SELinux nothing is looked up and nothing is wrong.
func TestRelabelWithoutSELinux(t *testing.T) {
	calls := withLabels(t, "")
	s := policyServer(t, alma9)
	data := filepath.Join(s.cfg.WWWRoot, "alice", "data")
	labelTree(t, data, "f")
	selinuxFS = filepath.Join(t.TempDir(), "enforce")
	if code, out := relabelTool(t, s, "-RF", data, data+"/gone"); code != 0 || out != "" {
		t.Errorf("relabel: %d %s", code, out)
	}
	s.restorecon(t.Context(), data+"/f")
	s.relabelTrees(t.Context(), []string{data}, io.Discard)
	if got := calls(); len(got) != 0 {
		t.Errorf("looked up: %q", got)
	}
	wantLabels(t, data, map[string]string{"f": otherLabel})
}

// What a restore put in place gets its labels the same way.
func TestRestoredTreesAreRelabelled(t *testing.T) {
	withLabels(t, "")
	s := policyServer(t, alma9)
	data, outside := filepath.Join(s.cfg.WWWRoot, "alice", "data"), t.TempDir()
	labelTree(t, data, "www/", "www/f")
	labelTree(t, outside, "g")
	if err := os.Symlink(outside, data+"/www/out"); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	s.relabelTrees(t.Context(), []string{data + "/www", data + "/gone", data + "/www/out/g"}, &out)
	wantLabels(t, data, map[string]string{"www": webLabel, "www/f": webLabel})
	wantLabels(t, outside, map[string]string{"g": otherLabel})
	if !strings.HasPrefix(out.String(), "in place: SELinux labels: "+data+"/www/out/g: ") || strings.Count(out.String(), "\n") != 1 {
		t.Errorf("told: %q", out.String())
	}
}
