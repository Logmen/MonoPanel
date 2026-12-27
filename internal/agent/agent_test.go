package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"monopanel/internal/agent/confcheck"
	"monopanel/internal/config"
	"monopanel/internal/osprofile"
	"monopanel/internal/peercred"
)

func testServer(t *testing.T, allowed string) (*Server, *Client) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(t.TempDir(), "data")
	cfg.Agent.StateDir = filepath.Join(t.TempDir(), "agent")
	cfg.Agent.ExtraWritePrefixes = []string{allowed + "/"}
	rel, _ := osprofile.ParseOSRelease(strings.NewReader("ID=debian\nVERSION_ID=13\n"))
	p, _ := osprofile.FromRelease(rel)
	s := NewServer(cfg, p, nil)
	// Nothing a test does reaches the host's systemd.
	s.unitDir = filepath.Join(t.TempDir(), "system")
	s.lookupIP = testLookup(nil)
	s.daemonReload = func(context.Context) error { return nil }
	sock := filepath.Join(t.TempDir(), "a.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s.Handler(), ConnContext: peercred.ConnContext}
	go srv.Serve(&peercred.Listener{Listener: ln})
	t.Cleanup(func() { srv.Close() })
	return s, NewClient(sock)
}

func TestApplyConfigSetAndRollback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, cl := testServer(t, dir)
	truePath, _ := exec.LookPath("true")
	falsePath, _ := exec.LookPath("false")
	if truePath == "" || falsePath == "" {
		t.Skip("true/false not found")
	}
	existing := filepath.Join(dir, "sites", "a.conf")
	os.MkdirAll(filepath.Dir(existing), 0o755)
	os.WriteFile(existing, []byte("old"), 0o600)
	fresh := filepath.Join(dir, "sites", "b.conf")

	resp, err := cl.ApplyConfigSet(ctx, &ApplyConfigSetRequest{
		Files:    []FileSpec{{Path: existing, Content: "new", Mode: 0o644}, {Path: fresh, Content: "b"}},
		Validate: [][]string{{truePath}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Written) != 2 || resp.Validated != 1 {
		t.Fatalf("resp %+v", resp)
	}
	if b, _ := os.ReadFile(existing); string(b) != "new" {
		t.Fatalf("content %q", b)
	}
	if st, _ := os.Stat(existing); st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", st.Mode())
	}
	hist := filepath.Join(s.cfg.ConfHistoryDir(), strings.TrimPrefix(existing, "/"))
	if entries, _ := os.ReadDir(hist); len(entries) != 1 {
		t.Fatalf("history entries: %d in %s", len(entries), hist)
	}

	// unchanged content is reported, not rewritten
	resp, _ = cl.ApplyConfigSet(ctx, &ApplyConfigSetRequest{Files: []FileSpec{{Path: existing, Content: "new", Mode: 0o644}}})
	if len(resp.Unchanged) != 1 || len(resp.Written) != 0 {
		t.Fatalf("unchanged detection: %+v", resp)
	}

	// failing validator rolls back both files — the old one with its times:
	// a refused mp db config set used to leave MySQL's file with the time
	// of the refusal, and mp doctor then said a restart was due
	then := time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC)
	if err := os.Chtimes(existing, then, then); err != nil {
		t.Fatal(err)
	}
	third := filepath.Join(dir, "sites", "c.conf")
	_, err = cl.ApplyConfigSet(ctx, &ApplyConfigSetRequest{
		Files:    []FileSpec{{Path: existing, Content: "broken"}, {Path: third, Content: "c"}},
		Validate: [][]string{{falsePath}},
	})
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 validation error, got %v", err)
	}
	if b, _ := os.ReadFile(existing); string(b) != "new" {
		t.Fatalf("rollback failed: %q", b)
	}
	if st, err := os.Stat(existing); err != nil || !st.ModTime().Equal(then) || st.Mode().Perm() != 0o644 {
		t.Fatalf("the rolled-back file must keep its time and mode: %v %v", st.ModTime(), err)
	}
	if _, err := os.Stat(third); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("new file must be removed on rollback")
	}

	// outside the allow-list
	_, err = cl.ApplyConfigSet(ctx, &ApplyConfigSetRequest{Files: []FileSpec{{Path: "/etc/passwd", Content: "x"}}})
	if !errors.As(err, &ae) || ae.Status != http.StatusForbidden {
		t.Fatalf("expected 403, got %v", err)
	}

	// symlinks are never followed
	link := filepath.Join(dir, "sites", "link.conf")
	os.Symlink("/etc/hostname", link)
	_, err = cl.ApplyConfigSet(ctx, &ApplyConfigSetRequest{Files: []FileSpec{{Path: link, Content: "x"}}})
	if err == nil || !strings.Contains(err.Error(), "non-regular") {
		t.Fatalf("symlink must be refused, got %v", err)
	}
}

func TestPingAndInfo(t *testing.T) {
	ctx := context.Background()
	_, cl := testServer(t, t.TempDir())
	p, err := cl.Ping(ctx)
	if err != nil || !p.OK || p.PeerUID != os.Getuid() {
		t.Fatalf("ping %+v %v", p, err)
	}
	info, err := cl.SystemInfo(ctx)
	if err != nil || info.CPUs == 0 || info.Family != "debian" {
		t.Fatalf("info %+v %v", info, err)
	}
}

func TestValidationErrors(t *testing.T) {
	ctx := context.Background()
	_, cl := testServer(t, t.TempDir())
	var ae *Error
	if _, err := cl.EnsureGroup(ctx, &EnsureGroupRequest{Name: "Bad Name"}); !errors.As(err, &ae) || ae.Status != 400 {
		t.Fatalf("group name validation: %v", err)
	}
	if _, err := cl.EnsureUnixUser(ctx, &EnsureUnixUserRequest{Login: "../root"}); !errors.As(err, &ae) || ae.Status != 400 {
		t.Fatalf("login validation: %v", err)
	}
	if _, err := cl.Pkg(ctx, "install", "nginx; rm -rf /"); !errors.As(err, &ae) || ae.Status != 400 {
		t.Fatalf("package validation: %v", err)
	}
	if _, err := cl.Service(ctx, "nginx", "explode"); !errors.As(err, &ae) || ae.Status != 400 {
		t.Fatalf("action validation: %v", err)
	}
}

func TestPathAllowed(t *testing.T) {
	cfg := config.Default()
	s := &Server{cfg: cfg}
	for p, want := range map[string]bool{
		"/etc/nginx/nginx.conf":             true,
		"/etc/nginx/monopanel/sites/a.conf": true,
		"/etc/nginx/conf.d/custom.conf":     false,
		"/etc/passwd":                       false,
		"/etc/monopanel/../shadow":          false,
		// The aliases run commands and write files for the mail they get:
		// a missing /etc/aliases is the agent's to make, with content of its
		// own (newaliases, aliasesRun), never config/apply's.
		"/etc/aliases":    false,
		"/etc/aliases.db": false,
		// The API's own data directory: it writes there itself.
		"/var/lib/monopanel/certs/x/fullchain.pem": false,
		// Units go through /v1/units/*, never config/apply.
		"/etc/systemd/system/monopanel-app-alex-bot.service": false,
		"/etc/systemd/system/nginx.service.d/monopanel.conf": false,
		// The apps' variables and the panel's SELinux module, but not its trust
		// anchor, not the key of its secrets, and no override of a template:
		// those are an administrator's (mp config templates).
		"/etc/monopanel/apps/monopanel-app-alex-bot.env": true,
		"/etc/monopanel/selinux/monopanel.cil":           true,
		"/etc/monopanel/templates/nginx/site.conf.tmpl":  false,
		"/etc/monopanel/templates":                       false,
		"/etc/monopanel/config.yaml":                     false,
		"/etc/monopanel/secret.key":                      false,
		"/etc/monopanel/templates/../config.yaml":        false,
	} {
		if got := s.pathAllowed(filepath.Clean(p)); got != want {
			t.Errorf("%s: got %v want %v", p, got, want)
		}
	}
}

// ppa:ondrej/php as panels up to 0.8.19 set it up on Ubuntu: the API moves
// such a host to packages.sury.org and removes the PPA's source and keyring
// with paths/remove, which goes by the write allow-list (root's symlinks
// followed above the apt directories only), while config/apply refuses to
// write either of them again (confcheck).
func TestOndrejPPARemovableNotWritable(t *testing.T) {
	s := &Server{cfg: config.Default()}
	files := map[string]string{
		"/etc/apt/sources.list.d/ondrej-php.list": "deb [signed-by=/etc/apt/keyrings/ondrej-php.asc] https://ppa.launchpadcontent.net/ondrej/php/ubuntu noble main\n",
		"/etc/apt/keyrings/ondrej-php.asc":        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxsFNBFt...\n-----END PGP PUBLIC KEY BLOCK-----\n",
	}
	for p, content := range files {
		if !s.pathAllowed(p) || s.coversProtected(p) || s.inRootTree(p) {
			t.Errorf("%s: paths/remove refuses it", p)
		}
		if got := s.managedDepth(p); got != 3 {
			t.Errorf("%s: root's symlinks followed in %d components, want 3 (/etc/apt/<dir>)", p, got)
		}
		if err := confcheck.Check(p, []byte(content)); err == nil {
			t.Errorf("%s: config/apply writes it", p)
		}
	}
}

// The panel lists only the directories it manages; the default servers are
// among them (stale ones are removed after the host's address changed), and
// a mail domain's DKIM keys (those of its old selectors are removed).
func TestListDirAllowed(t *testing.T) {
	s := &Server{cfg: config.Default()}
	for p, want := range map[string]bool{
		"/etc/nginx/monopanel/http.d":    true,
		"/etc/php/8.4/cli/conf.d":        true,
		"/etc/nginx/monopanel":           false,
		"/etc/nginx/monopanel/http.d/..": false,
		"/root":                          false,
		"/etc/opendkim/keys/example.com": true,
		"/etc/opendkim/keys":             false,
		"/etc/opendkim/keys/a.com/..":    false,
		"/etc/opendkim/keys/a.com/x":     false,
		"/etc/opendkim/keys/../../root":  false,
	} {
		_, err := s.listDir(context.Background(), &ListDirRequest{Path: p})
		if (err == nil) != want {
			t.Errorf("%s: err %v, want allowed=%v", p, err, want)
		}
	}
}

func TestUnusedHTTPTest(t *testing.T) {
	// keep httptest imported for future handler-level tests
	_ = httptest.NewRecorder()
}

func TestHomeFileOps(t *testing.T) {
	ctx := context.Background()
	www := t.TempDir()
	s, cl := testServer(t, t.TempDir())
	s.cfg.WWWRoot = www
	me := currentUserName(t)
	home := filepath.Join(www, "alex", "data", "www", "example.com")
	os.MkdirAll(home, 0o755)
	res, err := cl.EnsureFile(ctx, &EnsureFileRequest{Path: filepath.Join(home, "index.php"), Content: "<?php", Owner: me})
	if err != nil || !res.Written {
		t.Fatalf("ensure file: %+v %v", res, err)
	}
	res, _ = cl.EnsureFile(ctx, &EnsureFileRequest{Path: filepath.Join(home, "index.php"), Content: "changed", Owner: me, OnlyIfMissing: true})
	if res.Written {
		t.Fatal("only-if-missing must not overwrite")
	}
	// symlinked directory component is refused
	os.Symlink("/etc", filepath.Join(www, "alex", "data", "www", "evil"))
	if _, err := cl.EnsureFile(ctx, &EnsureFileRequest{Path: filepath.Join(www, "alex", "data", "www", "evil", "passwd"), Content: "x", Owner: me}); err == nil {
		t.Fatal("symlink component must be refused")
	}
	if _, err := cl.EnsureFile(ctx, &EnsureFileRequest{Path: "/tmp/outside", Content: "x", Owner: me}); err == nil {
		t.Fatal("outside www root must be refused")
	}
	link := filepath.Join(www, "alex", "data", "bin-php")
	if res, err := cl.EnsureSymlink(ctx, &EnsureSymlinkRequest{Path: link, Target: "/usr/bin/php8.4", Owner: me}); err != nil || !res.Changed || res.Was != "" {
		t.Fatalf("new link: %+v %v", res, err)
	}
	if target, _ := os.Readlink(link); target != "/usr/bin/php8.4" {
		t.Fatalf("symlink target %q", target)
	}
	// Every site apply ensures the link again: the same target changes
	// nothing, another replaces it in one rename and says what it was; a
	// link in a directory above it is refused.
	if res, err := cl.EnsureSymlink(ctx, &EnsureSymlinkRequest{Path: link, Target: "/usr/bin/php8.4", Owner: me}); err != nil || res.Changed {
		t.Fatalf("existing link: %+v %v", res, err)
	}
	if res, err := cl.EnsureSymlink(ctx, &EnsureSymlinkRequest{Path: link, Target: "/usr/bin/php8.5", Owner: me}); err != nil || !res.Changed || res.Was != "/usr/bin/php8.4" {
		t.Fatalf("replaced link: %+v %v", res, err)
	}
	if target, _ := os.Readlink(link); target != "/usr/bin/php8.5" {
		t.Fatalf("replaced symlink target %q", target)
	}
	if _, err := os.Lstat(filepath.Join(www, "alex", "data", ".bin-php.mp-new")); !os.IsNotExist(err) {
		t.Fatalf("temporary link left behind: %v", err)
	}
	if st, err := cl.Stat(ctx, link); err != nil || st.Entries[0].Link != "/usr/bin/php8.5" {
		t.Fatalf("stat of the link: %+v %v", st, err)
	}
	if _, err := cl.EnsureSymlink(ctx, &EnsureSymlinkRequest{Path: filepath.Join(www, "alex", "data", "www", "evil", "x"), Target: "/usr/bin/php8.4", Owner: me}); err == nil {
		t.Fatal("a link through a symlinked directory must be refused")
	}
	if _, err := cl.RemovePaths(ctx, &RemovePathsRequest{Paths: []string{filepath.Join(www, "alex", "data")}, Recursive: true}); err == nil {
		t.Fatal("data dir itself must not be removable")
	}
	rr, err := cl.RemovePaths(ctx, &RemovePathsRequest{Paths: []string{home, filepath.Join(www, "alex", "data", "www", "missing")}, Recursive: true})
	if err != nil || len(rr.Removed) != 1 {
		t.Fatalf("remove: %+v %v", rr, err)
	}
	if _, err := os.Stat(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("tree not removed")
	}
	if err := cl.SetACL(ctx, &SetACLRequest{Path: home, Entries: []string{"g:web:rX; rm -rf /"}}); err == nil {
		t.Fatal("bad ACL entry must be refused")
	}
}

func currentUserName(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Skip("no current user")
	}
	return u.Username
}

func TestToolAllowList(t *testing.T) {
	ctx := context.Background()
	s, cl := testServer(t, t.TempDir())
	s.cfg.WWWRoot = t.TempDir()
	home := filepath.Join(s.cfg.WWWRoot, "alex")
	os.MkdirAll(home, 0o755)
	if _, err := cl.Tool(ctx, &ToolRequest{Name: "bash", Args: []string{"-c", "id"}}); err == nil {
		t.Fatal("bash must not be allowed")
	}
	// the shape the migration uses (ops_migrate.go duBytes)
	res, err := cl.Tool(ctx, &ToolRequest{Name: "du", Args: []string{"-sb", home}})
	if err != nil {
		t.Skipf("du not available: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Output, "\t") {
		t.Fatalf("du: %+v", res)
	}
	// du gets the directory the agent opened and measures it: a file of
	// 4096 bytes in it counts
	if err := os.WriteFile(filepath.Join(home, "f"), make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	if res, err := cl.Tool(ctx, &ToolRequest{Name: "du", Args: []string{"-sb", home}}); err != nil || len(strings.Fields(res.Output)) == 0 {
		t.Fatalf("du: %+v %v", res, err)
	} else if n, _ := strconv.Atoi(strings.Fields(res.Output)[0]); n < 4096 {
		t.Fatalf("du measured %d bytes: %q", n, res.Output)
	}
	// a directory below it du cannot read: the exit status comes back
	if os.Geteuid() != 0 {
		locked := filepath.Join(home, "locked")
		os.MkdirAll(filepath.Join(locked, "x"), 0o755)
		os.Chmod(locked, 0)
		t.Cleanup(func() { os.Chmod(locked, 0o755) })
		res, _ = cl.Tool(ctx, &ToolRequest{Name: "du", Args: []string{"-sb", home}})
		if res == nil || res.ExitCode == 0 {
			t.Fatalf("exit code must be reported: %+v", res)
		}
	}
	// a directory that is not there is not measured
	var ae *Error
	if _, err := cl.Tool(ctx, &ToolRequest{Name: "du", Args: []string{"-sb", filepath.Join(s.cfg.WWWRoot, "missing")}}); !errors.As(err, &ae) || ae.Status != http.StatusNotFound {
		t.Fatalf("du of a missing directory: %v", err)
	}
	// any other shape is refused before anything runs
	if _, err := cl.Tool(ctx, &ToolRequest{Name: "du", Args: []string{"-sh", "/root"}}); !errors.As(err, &ae) || ae.Status != http.StatusForbidden {
		t.Fatalf("du of /root: %v", err)
	}
}

// A log the web server created as root is handed to the account with a mode
// of the panel's choosing, through the file itself: a log name that the
// account swapped for a symlink is refused, and its target keeps its mode.
func TestChownModeGoesThroughTheFile(t *testing.T) {
	ctx := context.Background()
	www := t.TempDir()
	s, cl := testServer(t, t.TempDir())
	s.cfg.WWWRoot = www
	me := withMeAsClient(t, s)
	logs := filepath.Join(www, "alex", "data", "logs")
	os.MkdirAll(logs, 0o750)
	log := filepath.Join(logs, "example.com.access.log")
	os.WriteFile(log, []byte("GET /\n"), 0o644)
	res, err := cl.Chown(ctx, &ChownRequest{Path: log, Owner: me, Mode: 0o660})
	if err != nil || res.Changed != 1 {
		t.Fatalf("chown with mode: %+v %v", res, err)
	}
	if st, _ := os.Stat(log); st.Mode().Perm() != 0o660 {
		t.Fatalf("mode %v, want 0660", st.Mode().Perm())
	}
	if res, _ := cl.Chown(ctx, &ChownRequest{Path: log, Owner: me, Mode: 0o660}); res.Changed != 0 {
		t.Fatal("an unchanged file counts as changed")
	}

	target := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(target, []byte("x"), 0o600)
	swapped := filepath.Join(logs, "example.com.error.log")
	os.Symlink(target, swapped)
	if _, err := cl.Chown(ctx, &ChownRequest{Path: swapped, Owner: me, Mode: 0o666}); err == nil {
		t.Fatal("a symlink in place of a log must be refused")
	}
	if st, _ := os.Stat(target); st.Mode().Perm() != 0o600 {
		t.Fatalf("the symlink target changed to %v", st.Mode().Perm())
	}
}
