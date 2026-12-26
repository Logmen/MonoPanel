package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/systemd"
)

const percona = "repo.percona.com"

// downloadFromServers is the real measureRepoServers.
var downloadFromServers = measureRepoServers

func init() {
	// No test downloads from the vendor's servers.
	measureRepoServers = func(context.Context, string, regionalRepo) ([]measured, string) { return nil, "" }
}

// withRepoServers has the servers measured as the test says, and counts how
// often they are.
func withRepoServers(t *testing.T, given string, all ...measured) *int {
	t.Helper()
	old := measureRepoServers
	n := 0
	measureRepoServers = func(_ context.Context, host string, _ regionalRepo) ([]measured, string) {
		if host != percona {
			t.Errorf("the servers of %s measured", host)
		}
		n++
		return all, given
	}
	t.Cleanup(func() { measureRepoServers = old })
	return &n
}

// withHosts gives the host a file of names of the test's.
func withHosts(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	old := hostsFile
	hostsFile = p
	t.Cleanup(func() { hostsFile = old })
	return p
}

var (
	euServer   = measured{name: "eu.r53.percona.com", addr: netip.MustParseAddr("192.0.2.1"), speed: 6 << 20}
	usServer   = measured{name: "us.r53.percona.com", addr: netip.MustParseAddr("192.0.2.2"), speed: 2 << 20}
	apacServer = measured{name: "apac.r53.percona.com", addr: netip.MustParseAddr("2001:db8::3"), speed: 7 << 10}
)

// The fastest server is taken instead of the one DNS gives where it is
// clearly faster or DNS's does not answer; of two that are both fast DNS's
// stays. The job's log is told which and why.
func TestPickRepoServer(t *testing.T) {
	dead := func(m measured, why string) measured {
		m.speed, m.err = 0, errors.New(why)
		return m
	}
	near := usServer
	near.speed = 5 << 20
	for _, c := range []struct {
		name  string
		all   []measured
		given string
		addr  netip.Addr
		note  string
	}{
		{"DNS's is slow", []measured{euServer, usServer, apacServer}, apacServer.name, euServer.addr,
			"repo.percona.com: the packages come from eu.r53.percona.com (6.0 MB/s in a test download), not from apac.r53.percona.com, which DNS gives this host (7 KB/s)"},
		{"DNS's is the fastest", []measured{euServer, usServer, apacServer}, euServer.name, netip.Addr{},
			"repo.percona.com: the packages come from eu.r53.percona.com, the server DNS gives this host (6.0 MB/s in a test download)"},
		{"DNS's is nearly as fast", []measured{euServer, near, apacServer}, usServer.name, netip.Addr{},
			"repo.percona.com: the packages come from us.r53.percona.com, the server DNS gives this host (5.0 MB/s in a test download)"},
		{"DNS's does not answer", []measured{dead(euServer, "connection refused"), usServer, apacServer}, euServer.name, usServer.addr,
			"repo.percona.com: the packages come from us.r53.percona.com (2.0 MB/s in a test download); the server DNS gives this host, eu.r53.percona.com, does not answer: connection refused"},
		{"none answers", []measured{dead(euServer, "a"), dead(usServer, "b")}, euServer.name, netip.Addr{}, ""},
		{"nothing measured", nil, "", netip.Addr{}, ""},
	} {
		addr, note := pickRepoServer(percona, c.all, c.given)
		if addr != c.addr || note != c.note {
			t.Errorf("%s: %v %q", c.name, addr, note)
		}
	}
}

// The servers are measured for an install or an upgrade of Percona's
// packages only, once for the runs of an hour; the administrator's own line
// in /etc/hosts and a proxy settle the matter without it.
func TestChooseRepoServer(t *testing.T) {
	ctx := context.Background()
	hosts := withHosts(t, "127.0.0.1 localhost # repo.percona.com\n")
	n := withRepoServers(t, apacServer.name, euServer, apacServer)
	deb, el := policyServer(t, debian13), policyServer(t, alma9)
	for _, c := range []struct {
		s      *Server
		action string
		pkgs   []string
	}{
		{deb, "install", []string{"nginx", "php8.4-fpm"}},
		{deb, "update-index", nil},
		{deb, "remove", []string{"percona-server-server"}},
		{deb, "query", []string{"percona-server-server"}},
		{deb, "candidates", []string{"percona-server-server"}},
		{deb, "install", []string{"/tmp/percona.deb"}},
		{deb, "install", []string{"https://evil.example.com/percona-release.deb"}},
		{el, "install", []string{"https://rpms.remirepo.net/enterprise/remi-release-9.rpm"}},
	} {
		if note := c.s.chooseRepoServer(ctx, c.action, c.pkgs); note != "" || *n != 0 {
			t.Fatalf("%s %v: measured %d times, %q", c.action, c.pkgs, *n, note)
		}
	}
	for i, c := range []struct {
		s      *Server
		action string
		pkg    string
	}{
		{deb, "install", PerconaReleaseDebURL},
		{el, "install", "https://repo.percona.com/yum/percona-release-latest.noarch.rpm"},
		{policyServer(t, debian13), "install", "percona-server-server"},
		{policyServer(t, debian13), "upgrade", "libperconaserverclient24"},
	} {
		if note := c.s.chooseRepoServer(ctx, c.action, []string{"nginx", c.pkg}); !strings.Contains(note, "come from eu.r53.percona.com") || *n != i+1 {
			t.Fatalf("%s %s: measured %d times, %q", c.action, c.pkg, *n, note)
		}
		// The next runs go by it.
		if note := c.s.chooseRepoServer(ctx, "install", []string{"percona-server-server"}); note != "" || *n != i+1 {
			t.Fatalf("%s %s: measured again: %q", c.action, c.pkg, note)
		}
		if got := c.s.repoServers.lines(); !slices.Equal(got, []string{"192.0.2.1 repo.percona.com"}) {
			t.Fatalf("%s %s: lines %q", c.action, c.pkg, got)
		}
	}
	// An hour later the choice no longer holds.
	c := deb.repoServers.chosen[percona]
	c.until = time.Now().Add(-time.Second)
	deb.repoServers.chosen[percona] = c
	if got := deb.repoServers.lines(); len(got) != 0 {
		t.Fatalf("a choice past its time: %q", got)
	}
	*n = 0
	if note := deb.chooseRepoServer(ctx, "upgrade", []string{"percona-server-server"}); note == "" || *n != 1 {
		t.Fatalf("not measured after the hour: %d, %q", *n, note)
	}

	// No server answered: nothing is chosen, nothing is remembered.
	quiet := withRepoServers(t, percona, measured{name: euServer.name, err: errors.New("refused")})
	s := policyServer(t, debian13)
	var logs bytes.Buffer
	s.log = slog.New(slog.NewTextHandler(&logs, nil))
	for i := 1; i < 3; i++ {
		if note := s.chooseRepoServer(ctx, "install", []string{"percona-server-server"}); note != "" || *quiet != i || len(s.repoServers.lines()) != 0 {
			t.Fatalf("no server answers: %d, %q %q", *quiet, note, s.repoServers.lines())
		}
	}
	if !strings.Contains(logs.String(), "eu.r53.percona.com=refused") {
		t.Errorf("what the servers said is not logged: %s", logs.String())
	}

	// A proxy, and then the administrator's own line.
	*n = 0
	withRepoServers(t, apacServer.name, euServer, apacServer)
	oldProxy := repoProxy
	t.Cleanup(func() { repoProxy = oldProxy })
	repoProxy = func(r *http.Request) (*url.URL, error) {
		if r.URL.String() != "https://repo.percona.com" {
			t.Errorf("the proxy for %s", r.URL)
		}
		return url.Parse("http://proxy:3128")
	}
	if note := s.chooseRepoServer(ctx, "install", []string{"percona-server-server"}); note != "" || *n != 0 || len(s.repoServers.lines()) != 0 {
		t.Fatalf("behind a proxy: %d, %q", *n, note)
	}
	repoProxy = oldProxy
	if err := os.WriteFile(hosts, []byte("127.0.0.1 localhost\n192.0.2.9\tmirror Repo.Percona.com # ours\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s = policyServer(t, debian13)
	if note := s.chooseRepoServer(ctx, "install", []string{"percona-server-server"}); note != "" || *n != 0 || len(s.repoServers.lines()) != 0 {
		t.Fatalf("with the administrator's own line: %d, %q %q", *n, note, s.repoServers.lines())
	}
}

// Each server is asked over TLS for what the repository has, whatever the
// server's own name: a slow one counts for what it sent in the time, one
// that is not the vendor's or does not answer for nothing.
func TestMeasureRepoServers(t *testing.T) {
	repo := regionalRepos[percona]
	big := "pool/main/p/percona-server/percona-server-server_8.4.13-13-1.noble_amd64.deb"
	index := "Package: percona-server-client\nFilename: pool/main/p/percona-server/percona-server-client_8.4.13-13-1.noble_amd64.deb\n\n" +
		"Package: percona-server-server\nFilename: " + big + "\nSize: 137100234\n"
	asked := make(chan string, 16)
	good, pool := repoCert(t, percona)
	other, otherPool := repoCert(t, "mirror.example.com")
	roots := x509.NewCertPool()
	for _, c := range append(pool, otherPool...) {
		roots.AddCert(c)
	}
	fast := func(w http.ResponseWriter, r *http.Request) {
		if r.Host != percona {
			t.Errorf("asked as %s", r.Host)
		}
		asked <- r.URL.Path + " " + r.Header.Get("Range")
		if strings.HasSuffix(r.URL.Path, "/Packages") {
			_, _ = io.WriteString(w, index)
			return
		}
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(make([]byte, 3<<20))
	}
	slow := func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			if _, err := w.Write(make([]byte, 100)); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
		}
	}
	gone := func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusNotFound) }
	at := map[string]string{
		"eu.r53.percona.com":   repoTLSServer(t, good, fast),
		"us.r53.percona.com":   repoTLSServer(t, good, slow),
		"apac.r53.percona.com": repoTLSServer(t, other, fast),
		percona:                repoTLSServer(t, good, gone),
	}
	oldDial, oldTLS, oldWindow := dialRepoServer, repoServerTLS, repoServerWindow
	t.Cleanup(func() { dialRepoServer, repoServerTLS, repoServerWindow = oldDial, oldTLS, oldWindow })
	dialRepoServer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		name, port, _ := net.SplitHostPort(addr)
		if port != "443" || at[name] == "" {
			return nil, fmt.Errorf("dialled %s", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, at[name])
	}
	repoServerTLS = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	repoServerWindow = 700 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), repoServerWindow)
	defer cancel()
	start := time.Now()
	by := map[string]measured{}
	results := make(chan measured, 4)
	for name := range at {
		go func() { results <- measureRepoServer(ctx, percona, name, repo) }()
	}
	for range at {
		m := <-results
		by[m.name] = m
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the choice took %s", took)
	}
	eu, us, apac, own := by["eu.r53.percona.com"], by["us.r53.percona.com"], by["apac.r53.percona.com"], by[percona]
	if eu.err != nil || eu.speed < 1<<20 || eu.addr.String() != "127.0.0.1" {
		t.Errorf("the fast server: %+v", eu)
	}
	if us.err != nil || us.speed <= 0 || us.speed > 64<<10 || !us.addr.IsValid() {
		t.Errorf("the slow server: %+v", us)
	}
	if apac.err == nil || !strings.Contains(apac.err.Error(), "mirror.example.com, not repo.percona.com") || apac.addr.IsValid() {
		t.Errorf("a server without the vendor's certificate: %+v", apac)
	}
	if own.err == nil || own.err.Error() != "404 Not Found" {
		t.Errorf("a server without the list: %+v", own)
	}
	if got := []string{<-asked, <-asked}; got[0] != "/ps-84-lts/apt/dists/noble/main/binary-amd64/Packages " || got[1] != "/ps-84-lts/apt/"+big+" bytes=0-8388607" {
		t.Errorf("asked for %q", got)
	}

	// Of the server DNS gives the measurement is told by the addresses; one
	// that is none of the known ones is measured too, under the
	// repository's own name.
	fake := regionalRepo{servers: []string{"localhost"}, base: repo.base, index: repo.index, sample: repo.sample}
	at["localhost"] = at["eu.r53.percona.com"]
	if all, given := downloadFromServers(context.Background(), "localhost", fake); given != "localhost" || len(all) != 1 {
		t.Errorf("DNS gives a known server: %v %q", all, given)
	}
	at["127.0.0.9"] = at[percona]
	if all, given := downloadFromServers(context.Background(), "127.0.0.9", fake); given != "127.0.0.9" || len(all) != 2 || all[1].name != "127.0.0.9" {
		t.Errorf("DNS gives another server: %v %q", all, given)
	}
}

// repoTLSServer serves h with cert and returns its address.
func repoTLSServer(t *testing.T, cert tls.Certificate, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	srv.StartTLS()
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	return srv.Listener.Addr().String()
}

// repoCert is a self-signed certificate for name, and what to trust for it.
func repoCert(t *testing.T, name string) (tls.Certificate, []*x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, []*x509.Certificate{c}
}

// The runs after a choice see the host's names with the chosen server after
// them in place of /etc/hosts, which itself stays as it is; the file is gone
// once the run is over. The runs go on without it where systemd cannot give
// it to them, and the output says so.
func TestRunSeesTheChosenServer(t *testing.T) {
	const own = "127.0.0.1 localhost\n192.0.2.7 db"
	hosts := withHosts(t, own)
	withRepoServers(t, apacServer.name, euServer, apacServer)
	s := withTrees(t, policyServer(t, debian13))
	units := withUnits(t, s)
	var seen []string
	units.play = func(o systemd.Oneshot) (string, string, systemd.Exit) {
		seen = append(seen, runHostsOf(t, o, hosts))
		return "installed\n", "done", systemd.Exit{Code: 1, Result: "success"}
	}
	ctx := context.Background()
	res, err := s.pkg(ctx, &PkgRequest{Action: "install", Packages: []string{"nginx"}})
	if err != nil || res.From != "" {
		t.Fatalf("a run before any choice: %v %+v", err, res)
	}
	res, err = s.pkg(ctx, &PkgRequest{Action: "install", Packages: []string{"percona-server-server"}})
	if err != nil || !strings.Contains(res.From, "come from eu.r53.percona.com") || res.Output != "installed\n" {
		t.Fatalf("the run that makes the choice: %v %+v", err, res)
	}
	if res, err = s.pkg(ctx, &PkgRequest{Action: "update-index"}); err != nil || res.From != "" {
		t.Fatalf("the run after it: %v %+v", err, res)
	}
	with := own + "\n# MonoPanel: the fastest servers of the package repositories, for this run\n192.0.2.1 repo.percona.com\n 644"
	if !slices.Equal(seen, []string{"", with, with}) {
		t.Fatalf("the runs saw %q", seen)
	}
	// percona-release runs the package manager itself: the same way.
	plan, err := s.planTool(&toolCall{name: "percona-release", args: []string{"setup", "ps-84-lts"}, mode: modeTool, run: testRun})
	if err != nil || plan.wrap == nil {
		t.Fatalf("percona-release: %v", err)
	}
	var out bytes.Buffer
	if code, err := plan.wrap(ctx, nil, &out); err != nil || code != 0 || out.String() != "installed\n" || len(seen) != 4 || seen[3] != with {
		t.Fatalf("percona-release: %d %v %q, saw %q", code, err, out.String(), seen)
	}
	if o := units.started[3]; o.Unit != pkgUnit(testRun) || o.Path != "/usr/bin/percona-release" || !slices.Equal(o.Argv, []string{"percona-release", "setup", "ps-84-lts"}) {
		t.Fatalf("percona-release ran as %+v", o)
	}
	if _, err := s.planTool(&toolCall{name: "percona-release", args: []string{"setup", "ps-84-lts"}, mode: modeTool, run: "x"}); err == nil {
		t.Error("percona-release took a run that is none")
	}

	// A container without mount namespaces.
	units.play = func(o systemd.Oneshot) (string, string, systemd.Exit) {
		seen = append(seen, runHostsOf(t, o, hosts))
		if seen[len(seen)-1] != "" {
			return "", "failed", systemd.Exit{Code: 1, Status: exitNamespace, Result: "exit-code"}
		}
		return "installed\n", "done", systemd.Exit{Code: 1, Result: "success"}
	}
	seen = nil
	res, err = s.pkg(ctx, &PkgRequest{Action: "upgrade", Packages: []string{"percona-server-server"}})
	if err == nil {
		t.Fatalf("an upgrade of a package that is not installed: %+v", res)
	}
	res, err = s.pkg(ctx, &PkgRequest{Action: "install", Packages: []string{"percona-server-server"}})
	if err != nil || !slices.Equal(seen, []string{with, ""}) || !strings.HasPrefix(res.Output, "installed\n[monopanel-pkg-") || !strings.Contains(res.Output, "the server DNS gives") {
		t.Fatalf("without mount namespaces: %v %+v, saw %q", err, res, seen)
	}
	if res, err = s.pkg(ctx, &PkgRequest{Action: "install", Packages: []string{"percona-server-server"}}); err != nil || res.Output != "installed\n" || len(seen) != 3 || seen[2] != "" {
		t.Fatalf("the next run: %v %+v, saw %q", err, res, seen)
	}

	if b, err := os.ReadFile(hosts); err != nil || string(b) != own {
		t.Errorf("the host's own file: %q %v", b, err)
	}
	if left, _ := os.ReadDir(s.pkgDir()); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// runHostsOf is what a unit sees in place of hosts, with the file's mode, ""
// when it sees the host's own.
func runHostsOf(t *testing.T, o systemd.Oneshot, hosts string) string {
	t.Helper()
	if len(o.Settings) < len(pkgFences) {
		t.Errorf("a run without its fences: %+v", o.Settings)
	}
	got := ""
	for _, set := range o.Settings[len(pkgFences):] {
		binds, ok := set.Value.([]systemd.BindPath)
		if set.Name != "BindReadOnlyPaths" || !ok || len(binds) != 1 || binds[0].Destination != hosts || binds[0].IgnoreMissing || binds[0].Flags != 0 {
			t.Errorf("an unexpected setting: %+v", set)
			continue
		}
		b, err := os.ReadFile(binds[0].Source)
		st, serr := os.Stat(binds[0].Source)
		if err != nil || serr != nil {
			t.Errorf("the run's file of names: %v %v", err, serr)
			continue
		}
		got = fmt.Sprintf("%s %o", b, st.Mode().Perm())
	}
	return got
}

// The file of names of a run the agent did not see end goes with the run's
// output.
func TestLeftHostsAreRemoved(t *testing.T) {
	s := policyServer(t, debian13)
	withUnits(t, s)
	dfd, err := s.openPkgDir()
	if err != nil {
		t.Fatal(err)
	}
	_ = os.NewFile(uintptr(dfd), "pkg").Close()
	for _, n := range []string{testRun + pkgOutputSuffix, testRun + runHostsSuffix} {
		if err := os.WriteFile(filepath.Join(s.pkgDir(), n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s.reapPkgRuns(context.Background())
	if left, _ := os.ReadDir(s.pkgDir()); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}
