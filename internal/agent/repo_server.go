package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// Which of a repository's servers the package manager downloads from.
//
// Percona runs repo.percona.com on servers of its own in Europe, America and
// Asia, all with the same content, and its DNS sends every host to the one
// of its region. That one is not always one the host can download from: the
// server for Asia, which Kazakhstan is sent to, gave 7 KB/s there while the
// one in Germany gave 10 MB/s — and percona-server-server is a package of
// 137 MB, five hours and more, past the limit of a run (pkgRunLimit). So
// before an install or an upgrade of packages from there the agent downloads
// a few megabytes from each server, and sends the package manager to the
// fastest.
//
// It does so in the run's unit alone: the unit gets the host's /etc/hosts
// with a line for the repository after it in place of the host's own
// (BindReadOnlyPaths). Nothing on the host changes, so nothing is left
// behind that could go stale: cloud-init writes /etc/hosts anew at every
// boot on many a server, and a line of the panel's that outlived the server
// it names would fail every update of the database server from then on.
// apt-get or dnf run outside the panel go where DNS sends them, as ever.

// regionalRepo is a repository whose vendor runs servers per region.
type regionalRepo struct {
	// servers are the names under which DNS gives each server's address
	// wherever it is asked from.
	servers []string
	// base is a directory of the repository, index a list of packages in it
	// and sample the path, below base, of a package in that list that takes
	// a moment to download. The list says which version is there now; which
	// OS it is of does not matter, the servers carry them all.
	base, index string
	sample      *regexp.Regexp
}

var regionalRepos = map[string]regionalRepo{
	"repo.percona.com": {
		servers: []string{"eu.r53.percona.com", "us.r53.percona.com", "apac.r53.percona.com"},
		base:    "/ps-84-lts/apt/",
		index:   "dists/noble/main/binary-amd64/Packages",
		sample:  regexp.MustCompile(`(?m)^Filename: (pool/[A-Za-z0-9/._+~-]*/percona-server-server_[A-Za-z0-9._+~-]+\.deb)$`),
	},
}

// repoServerWindow is how long each server is downloaded from at most — all
// of them at once, so it is how long the choice takes. Tests shorten it.
var repoServerWindow = 5 * time.Second

const (
	// repoServerSample is how much of the sample is asked of each server.
	repoServerSample = 8 << 20
	// repoServerGain is how many times faster than the server DNS gives
	// another one must be to be taken instead: two that are both fast differ
	// by the moment, and DNS's own choice then stays.
	repoServerGain = 1.5
	// repoServerTTL is how long a choice holds: the runs of one install
	// (the release package, the index, the server) go by one measurement.
	repoServerTTL = time.Hour
)

// hostsFile is the host's file of names, and repoProxy the proxy the agent's
// environment names for a request. Tests replace them.
var (
	hostsFile = "/etc/hosts"
	repoProxy = http.ProxyFromEnvironment
)

// repoServer is the choice for a repository.
type repoServer struct {
	// addr is where the repository's name leads in the runs; the zero Addr
	// leaves it to DNS.
	addr  netip.Addr
	until time.Time
}

// repoServers are the choices made, by the repository's host name.
type repoServers struct {
	mu     sync.Mutex
	chosen map[string]repoServer
}

// fresh is the choice for host that still holds.
func (r *repoServers) fresh(host string) (repoServer, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.chosen[host]
	return c, ok && time.Now().Before(c.until)
}

func (r *repoServers) set(host string, addr netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.chosen == nil {
		r.chosen = map[string]repoServer{}
	}
	r.chosen[host] = repoServer{addr: addr, until: time.Now().Add(repoServerTTL)}
}

// leaveToDNS takes the addresses out of the choices, which hold on: this
// host cannot be led to them.
func (r *repoServers) leaveToDNS() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for host, c := range r.chosen {
		c.addr = netip.Addr{}
		r.chosen[host] = c
	}
}

// lines are the lines of a hosts file for the choices that hold.
func (r *repoServers) lines() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for host, c := range r.chosen {
		if c.addr.IsValid() && time.Now().Before(c.until) {
			out = append(out, c.addr.String()+" "+host)
		}
	}
	slices.Sort(out)
	return out
}

// regionalHost is the regional repository that packages of a request come
// from, "" when there is none: Percona's packages, which all have its name in
// theirs, and its release package by its URL.
func (s *Server) regionalHost(pkgs []string) string {
	for _, p := range pkgs {
		if _, release := s.releasePackages()[p]; release {
			if u, err := url.Parse(p); err == nil {
				if _, ok := regionalRepos[u.Hostname()]; ok {
					return u.Hostname()
				}
			}
			continue
		}
		if validPkgName(p) && strings.Contains(p, "percona") {
			return "repo.percona.com"
		}
	}
	return ""
}

// chooseRepoServer finds, for a request that installs or upgrades packages
// of a regional repository, the server they are downloaded from, unless a
// choice made a moment before still holds. It returns what the job's log is
// to say about it, "" when nothing was measured or no server answered. It
// never fails the request: without a choice the package manager goes where
// DNS sends it.
func (s *Server) chooseRepoServer(ctx context.Context, action string, pkgs []string) string {
	if action != "install" && action != "upgrade" {
		return ""
	}
	host := s.regionalHost(pkgs)
	if host == "" {
		return ""
	}
	if _, ok := s.repoServers.fresh(host); ok {
		return ""
	}
	if named, err := hostsFileNames(host); err != nil || named {
		// The administrator's own line for the repository is their choice.
		s.repoServers.set(host, netip.Addr{})
		return ""
	}
	if p, err := repoProxy(&http.Request{URL: &url.URL{Scheme: "https", Host: host}}); err != nil || p != nil {
		// The proxy looks the name up, not this host.
		s.repoServers.set(host, netip.Addr{})
		return ""
	}
	all, given := measureRepoServers(ctx, host, regionalRepos[host])
	best, note := pickRepoServer(host, all, given)
	attrs := []any{"repository", host}
	for _, m := range all {
		attrs = append(attrs, m.name, m.String())
	}
	if note == "" {
		// None answered: the run goes to DNS's server and says what is
		// wrong itself. Nothing is remembered, so the next one asks again.
		s.log.Warn("no server of the package repository answered a test download", attrs...)
		return ""
	}
	s.repoServers.set(host, best)
	s.log.Info("the package repository's server is chosen", append(attrs, "dns", given, "address", best)...)
	return note
}

// measured is what a test download from a server came to.
type measured struct {
	name string
	addr netip.Addr
	// speed is in bytes a second, the connection included: how a server far
	// away or slow to answer is felt.
	speed float64
	err   error
}

func (m measured) String() string {
	if m.err != nil {
		return m.err.Error()
	}
	return speedText(m.speed)
}

func speedText(bps float64) string {
	if bps >= 1<<20 {
		return fmt.Sprintf("%.1f MB/s", bps/(1<<20))
	}
	return fmt.Sprintf("%.0f KB/s", bps/1024)
}

// pickRepoServer takes the fastest of the servers measured: the address the
// repository's name is to lead to, the zero Addr where DNS's own answer
// (given, the name of a server in all) is as good, and what to say about it;
// "" when no server answered.
func pickRepoServer(host string, all []measured, given string) (netip.Addr, string) {
	var best, dns *measured
	for i := range all {
		m := &all[i]
		if m.name == given {
			dns = m
		}
		if m.err == nil && (best == nil || m.speed > best.speed) {
			best = m
		}
	}
	switch {
	case best == nil:
		return netip.Addr{}, ""
	case dns == nil || dns.err != nil:
		why := ""
		if dns != nil {
			why = ": " + dns.err.Error()
		}
		return best.addr, fmt.Sprintf("%s: the packages come from %s (%s in a test download); the server DNS gives this host, %s, does not answer%s", host, best.name, speedText(best.speed), given, why)
	case best.speed < dns.speed*repoServerGain:
		return netip.Addr{}, fmt.Sprintf("%s: the packages come from %s, the server DNS gives this host (%s in a test download)", host, given, speedText(dns.speed))
	}
	return best.addr, fmt.Sprintf("%s: the packages come from %s (%s in a test download), not from %s, which DNS gives this host (%s)", host, best.name, speedText(best.speed), given, speedText(dns.speed))
}

// measureRepoServers downloads from every server of the repository at once,
// each for repoServerWindow at most, and tells which of them DNS gives this
// host: the repository's own name, measured as well, when it is none of
// them. Tests replace it.
var measureRepoServers = func(ctx context.Context, host string, repo regionalRepo) (all []measured, given string) {
	ctx, cancel := context.WithTimeout(ctx, repoServerWindow)
	defer cancel()
	names := slices.Clone(repo.servers)
	if given = regionalServerOf(ctx, host, repo.servers); given == "" {
		given = host
		names = append(names, host)
	}
	all = make([]measured, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() { all[i] = measureRepoServer(ctx, host, name, repo) })
	}
	wg.Wait()
	return all, given
}

// regionalServerOf is the server whose addresses DNS gives for host, "" when
// it gives others.
func regionalServerOf(ctx context.Context, host string, servers []string) string {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return ""
	}
	for _, name := range servers {
		theirs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		if err == nil && slices.ContainsFunc(theirs, func(a netip.Addr) bool { return slices.Contains(addrs, a) }) {
			return name
		}
	}
	return ""
}

// repoServerTLS is how the servers' certificates are checked: nil, by the
// system's authorities. Tests replace it.
var repoServerTLS *tls.Config

// measureRepoServer downloads from the server called name what the
// repository's own name has: over TLS, with the certificate checked for
// host, so that only a server of the vendor's is ever chosen, whatever DNS
// says. The time ctx gives ends the download, not the measurement: what came
// until then is what counts.
func measureRepoServer(ctx context.Context, host, name string, repo regionalRepo) measured {
	m := measured{name: name}
	start := time.Now()
	var addr atomic.Pointer[netip.Addr] // a connection may still be under way when the time is up
	client := repoServerClient(name, func(a netip.Addr) { addr.Store(&a) })
	defer client.CloseIdleConnections()
	var got int64
	index, n, err := repoServerGet(ctx, client, "https://"+host+repo.base+repo.index, 4<<20, true)
	got += n
	if err == nil {
		if f := repo.sample.FindSubmatch(index); f != nil {
			// A server that has the list but not the package counts for
			// what it did send.
			_, n, _ = repoServerGet(ctx, client, "https://"+host+repo.base+string(f[1]), repoServerSample, false)
			got += n
		}
	}
	switch a := addr.Load(); {
	case got > 0 && a != nil:
		m.addr, m.speed = *a, float64(got)/time.Since(start).Seconds()
	case err == nil:
		m.err = errors.New("nothing came")
	case errors.Is(err, context.DeadlineExceeded):
		m.err = fmt.Errorf("nothing came in %s", repoServerWindow)
	default:
		m.err = err
	}
	return m
}

// repoClient is the HTTP client for the agent's own download of the release
// package at u: to the chosen server when its repository has one.
func (s *Server) repoClient(u string) *http.Client {
	if p, err := url.Parse(u); err == nil {
		if c, ok := s.repoServers.fresh(p.Hostname()); ok && c.addr.IsValid() {
			return repoServerClient(c.addr.String(), nil)
		}
	}
	return http.DefaultClient
}

// repoServerClient is an HTTP client all of whose connections go to the
// server at (a name or an address), whatever host its requests name; peer,
// when not nil, is told the address of each connection.
func repoServerClient(at string, peer func(netip.Addr)) *http.Client {
	tr := &http.Transport{
		TLSClientConfig: repoServerTLS.Clone(),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			conn, err := dialRepoServer(ctx, network, net.JoinHostPort(at, port))
			if err != nil {
				return nil, err
			}
			if peer != nil {
				if a, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil {
					peer(a.Addr().Unmap())
				}
			}
			return conn, nil
		},
	}
	return &http.Client{Transport: tr}
}

// dialRepoServer connects to a server. Tests replace it.
var dialRepoServer = (&net.Dialer{}).DialContext

// repoServerGet downloads u, max bytes of it at most, and returns how much
// came, and with keep what: also when the download was cut short, with the
// error that cut it.
func repoServerGet(ctx context.Context, client *http.Client, u string, max int64, keep bool) ([]byte, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	if !keep {
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", max-1))
	}
	res, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL names the repository, not the server
		}
		return nil, 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusPartialContent {
		return nil, 0, errors.New(res.Status)
	}
	body := io.LimitReader(res.Body, max)
	if keep {
		b, err := io.ReadAll(body)
		return b, int64(len(b)), err
	}
	n, err := io.Copy(io.Discard, body)
	return nil, n, err
}

// hostsFileNames tells whether the host's file of names has an address for
// host.
func hostsFileNames(host string) (bool, error) {
	b, err := os.ReadFile(hostsFile)
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if f := strings.Fields(line); len(f) > 1 && slices.ContainsFunc(f[1:], func(n string) bool { return strings.EqualFold(n, host) }) {
			return true, nil
		}
	}
	return false, nil
}

// runHostsSuffix ends the name of a run's file of names, <run>.hosts.
const runHostsSuffix = ".hosts"

// createRunHosts writes the file of names of a run into pkgDir, opened as
// dfd: the host's own and the chosen servers after it. It returns its name
// there, "" when every repository is left to DNS.
func (s *Server) createRunHosts(dfd int, run string) (string, error) {
	lines := s.repoServers.lines()
	if len(lines) == 0 {
		return "", nil
	}
	own, err := os.ReadFile(hostsFile)
	if err != nil {
		return "", err
	}
	content := strings.TrimRight(string(own), "\n") + "\n# MonoPanel: the fastest servers of the package repositories, for this run\n" + strings.Join(lines, "\n") + "\n"
	name := run + runHostsSuffix
	fd, err := unix.Openat(dfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), name)
	_, err = f.WriteString(content)
	// apt's downloads run as _apt, not as root.
	if err == nil {
		err = f.Chmod(0o644)
	}
	// The label of the file it stands in for, where there is one: a
	// confined program a package's script starts may read the names.
	var label [256]byte
	if n, lerr := unix.Getxattr(hostsFile, "security.selinux", label[:]); err == nil && lerr == nil {
		_ = unix.Fsetxattr(fd, "security.selinux", label[:n], 0)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = unix.Unlinkat(dfd, name, 0)
		return "", err
	}
	return name, nil
}
