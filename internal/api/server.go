// Package api is the unprivileged HTTP process: REST API (OpenAPI 3.1 via
// huma), SSE, the embedded Web UI and the local CLI socket.
package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-systemd/v22/activation"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"monopanel/internal/acme"
	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/buildinfo"
	"monopanel/internal/config"
	"monopanel/internal/jobs"
	"monopanel/internal/osprofile"
	"monopanel/internal/render"
	"monopanel/internal/secrets"
	"monopanel/internal/store"
)

// Server wires the API together.
type Server struct {
	// listenAddr is the address the HTTPS listener is bound to once Serve
	// has it (a net.Addr): the console reaches the API there, an address no
	// other process can hold at the same time. listenV6Only says that it is
	// the IPv6 wildcard without IPv4, listenVia where the listener came from
	// (viaSocket, viaSelf).
	listenAddr   atomic.Value
	listenV6Only atomic.Bool
	listenVia    atomic.Int32
	// activation takes the listening sockets systemd passed the process
	// (monopanel-api.socket); tests pass their own. stopAPISocket stops
	// that socket through the agent when it keeps the port of web.listen
	// on another address (httpsListener).
	activation    func() ([]net.Listener, error)
	stopAPISocket func(ctx context.Context) error
	// keepPort makes Serve leave its copy of the HTTPS socket (keptPort) open
	// for the exit of the process to close (KeepPortUntilExit).
	keepPort atomic.Bool
	keptPort atomic.Pointer[os.File]

	cfg     config.Config
	db      *store.DB
	agent   *agent.Client
	jobs    *jobs.Runner
	profile osprofile.Profile
	render  *render.Renderer
	log     *slog.Logger
	api     huma.API
	router  chi.Router
	started time.Time
	// limiter holds back a client's sign-ins, accountLimit the wrong
	// passwords of an account from places it is not known from,
	// strangerLimit those of logins there is no account for — apart, so that
	// made-up logins do not push an account's count out — and againLimit
	// those of whoever is signed in (confirmPassword).
	limiter, accountLimit, strangerLimit, againLimit *loginLimiter
	// refusalNotes bounds what refusals that cost the caller nothing write
	// into the audit log: calls of an account's sites to the local socket,
	// changes sent without the current password.
	refusalNotes *loginLimiter
	// passwords runs argon2, a few at a time.
	passwords *auth.Checker
	// denials is where the lines fail2ban reads go (logDenied): stderr, the
	// journal of the unit.
	denials io.Writer
	// mailProofLimit bounds the DNS lookups an account may ask for by adding
	// mail domains (proveMailDomain).
	mailProofLimit *loginLimiter
	// poolChanges bounds how often an account may have the php-fpm the
	// accounts share reloaded (php_reload_limit.go).
	poolChanges *poolChangeLimit
	tls         *certHolder
	// defaultWith is what the default servers nginx has were last written
	// with, nil while not known (syncDefaultServers).
	defaultWith atomic.Pointer[defaultInputs]
	// backupsQueued is what scheduledBackups last queued, by target.
	backupsQueued backupsQueued
	// doctorCheckLimit is how long one configuration check of the doctor
	// may take (doctor).
	doctorCheckLimit time.Duration
	acme             *acme.Manager
	secrets          *secrets.Box
	// Readiness waits after a reload: systemd returns before php-fpm opens the
	// pool socket and nginx drains its old workers. Zero skips the wait, which
	// is what tests with a fake agent want.
	poolSocketWait time.Duration
	nginxWait      time.Duration
	// shareWait is how long the request for a shared folder without PHP
	// waits for the job that mounts it (shareApplyWait).
	shareWait time.Duration
	// cmsRetry is the pause between two tries to empty a docroot
	// (cmsRetryEvery).
	cmsRetry time.Duration
	// homeLook is how long an apply waits for an account to look at files of
	// its own (homeLookTime).
	homeLook time.Duration
	// fpmReexecMargin is how long past its process_control_timeout a
	// reloaded php-fpm's master may take to execute its new binary and
	// start on it, fpmReexecCap the longest the stack upgrade waits for
	// that, and fpmReexecSettle how long the master has to stay up on the
	// binary in place before its reload counts as taken (settleFPM). Zero
	// margin and settle skip those waits, as tests with a fake agent want.
	fpmReexecMargin, fpmReexecCap, fpmReexecSettle time.Duration
	// poolReleaseWait is how long an apply waits for another master to let
	// go of a site's pool socket (freePoolSocket); zero in tests, which set
	// their own.
	poolReleaseWait time.Duration
	// poolListens tells whether a php-fpm master listens on a pool's socket
	// (unixListening); tests have no php-fpm.
	poolListens func(path string) bool
	// poolSocketUID is the owner of a pool's socket (socketUID).
	poolSocketUID func(path string) (uid int, ok bool)
	// fpmFirst lets one first reload of a branch since the panel wrote its
	// process_control_timeout run at a time, by version (lockFPMFirst;
	// fpmFirstMu guards the map). That reload waits fpmFirstWait at most
	// (fpmControlWait) for the requests countPoolRequests counts
	// (poolRequests); tests have no php-fpm, and set their own.
	fpmFirstMu        sync.Mutex
	fpmFirst          map[string]*sync.Mutex
	fpmFirstWait      time.Duration
	countPoolRequests func(dir string) int
	// transferPatience is how long a file transfer waits for each piece of
	// transferStep bytes the client sends or takes (pace).
	transferPatience time.Duration
	// dumpTimes is how long a backup waits for the dumps of the databases.
	dumpTimes dumpTimes
	// apacheWait is how long an account's Apache that has just started may
	// take to answer on its address before nginx is sent there; apacheDial
	// connects to it (tests answer elsewhere).
	apacheWait time.Duration
	apacheDial func(ctx context.Context, network, addr string) (net.Conn, error)
	// apacheLocks holds a *sync.Mutex per login (lockApache): the jobs of
	// two sites of one account run side by side.
	apacheLocks sync.Map
	// fpmLocks holds a *sync.Mutex per login (lockFPM), for the php-fpm the
	// account has of its own; countSocketRequests counts the requests a pool
	// runs, by its socket (socketRequests).
	fpmLocks            sync.Map
	countSocketRequests func(sock string) int
	// siteLocks holds a *sync.Mutex per site ID (lockSite): applySite runs
	// in the site's own jobs and, inline, in the move of the sites to their
	// accounts' Apaches, and jobs under other keys change the site too (its
	// removal with the account, sites.move-ip, the webmail).
	siteLocks sync.Map
	// cmsGate lets one request at a time look for an install of a CMS under
	// way and queue its own; cmsDBGate one install at a time pick a name for
	// its database and make it (cmsDatabase).
	cmsGate, cmsDBGate sync.Mutex
	// movesMu orders the changes of the site moves (settingSiteMoves): the
	// start-up refresh queues them, every site.apply that succeeds takes
	// its site out.
	movesMu sync.Mutex
	// siteLogsRuleMu lets one call at a time add the SELinux label rule of
	// the site log tree (selinuxSiteLogsRule): the start-up refresh, the
	// hourly retry and every site.apply on a host where it is missing.
	siteLogsRuleMu sync.Mutex
	// quicPortOK is set once SELinux is known to let nginx bind udp/443 for
	// HTTP/3 (ensureQUICPort); quicPortMu lets one call at a time look and
	// label: the start-up refresh, and every apply of a site with HTTP/3
	// until then.
	quicPortOK atomic.Bool
	quicPortMu sync.Mutex
	// webmailMu orders what names the webmail's site — the mail settings'
	// Webmail, set by the webmail job and taken away with the site
	// (forgetWebmail) — with the server block that publishes it on its port
	// (applyWebmailPort): a mail change that read the setting before the
	// site's removal does not write the block back after it. Every other
	// change of the mail settings takes it too (changeMailConfig), so that
	// none saves the Webmail it read before the removal took it out. Held
	// for short steps only, never across the webmail job's work in the
	// site's tree nor an install.
	webmailMu sync.Mutex
	// realIPMu lets one change of the trusted proxies run at a time, from
	// its read of 10-real-ip.conf — what goes back when nginx does not take
	// the change — to the setting saved.
	realIPMu sync.Mutex
	// pmaServerMu lets one write of phpMyAdmin's server block run at a time
	// (pmaWriteServer): the install's and the sweep's.
	pmaServerMu sync.Mutex
	// pmaMu orders the changes of the list of phpMyAdmin's temporary
	// accounts (ops_phpmyadmin.go).
	pmaMu sync.Mutex
	// pmaGate is held for reading by a press of phpMyAdmin's button, from
	// its check that phpMyAdmin is installed to its account made; the
	// sweep, the removal's first step and the drop of a deleted database's
	// accounts hold it alone, so that they see every account a press makes.
	pmaGate sync.RWMutex
	// mailRenderMu lets one mail render run at a time (applyMailConfig),
	// from its read of the settings and the mail data to its last write: a
	// render that read them before a change and wrote after the change's
	// own render would put the files back as they were — the message size,
	// the webmail's block on a port switched off — until the next mail
	// change. Taken before webmailMu, never under it nor under a site's
	// lock; a render takes seconds (the agent's checks and reloads).
	mailRenderMu sync.Mutex
	// mailListenMu holds a switch of mail to localhost only together, from
	// its check that nothing receives mail here (mailLocalBlockers) to the
	// setting saved, and the change that would receive mail — a domain not
	// send-only, a mailbox, an alias — from its check of the setting to its
	// row (whileMailReceives): neither slips in between the other's check
	// and write. Taken before webmailMu, held for a read and a write of the
	// database only.
	mailListenMu sync.Mutex
	// mailListenMoveMu lets one switch of listen past its render — the
	// restarts, firewalld, the end of ListenPending — run at a time
	// (mailListenMoved). Taken under no other mail lock; it holds agent
	// calls of seconds.
	mailListenMoveMu sync.Mutex
	// fpmKeptMu holds the record of the PHP branches a run of the package
	// manager keeps running (settingFPMKept) across its read and write,
	// and across settleKeptFPM's reloads: a run that keeps one of them is
	// not recorded, and so does not start, in the middle of its reload.
	fpmKeptMu sync.Mutex
	// fpmKeptHeld are the recorded runs this process has not finished
	// with yet (fpmKeptBegin): settleKeptFPM leaves every branch alone
	// while one is. fpmKeptHeldMu guards it alone, taken under fpmKeptMu
	// or under no lock: a caller that lets its run go does not wait for a
	// settle's reloads.
	fpmKeptHeldMu sync.Mutex
	fpmKeptHeld   map[string]bool
	// firewallMu lets one load of the panel's firewall table run at a time,
	// from its read of the stored rules to its last step: a rule change
	// holds it across its lockout guard, the load of the set it makes and
	// its store (changeFirewall); every other load (applyFirewall — the
	// firewall's buttons, mail, phpMyAdmin, HTTP/3, the panel's port), the
	// disable and the start-up repair of the boot file hold it too. Without
	// it two changes at once each loaded the set they had read before the
	// other's store: four parallel allows stored four rules and loaded one,
	// four parallel deletes emptied the list and left three loaded, and two
	// deletes of the last two exceptions of a deny each saw the other's
	// left and shut SSH. A leaf: nothing else is taken under it. A load
	// takes seconds (packages, the agent's nft -c and nft -f).
	firewallMu sync.Mutex
	// firewalldPortsMu lets one change of the ports the panel has open in
	// firewalld run at a time (settingFirewalldPorts). firewalldComing are
	// ports the panel is about to move to, opened before config.yaml names
	// them: nothing closes them meanwhile (holdPanelPort).
	firewalldPortsMu sync.Mutex
	// trustedMu has one change of the trusted addresses at a time: each
	// reads the list, writes another and may put the first back.
	trustedMu       sync.Mutex
	firewalldComing map[string]int
	// guardMu lets one change of who connects to the shared services reach
	// the agent at a time (applyLocalGuard).
	guardMu sync.Mutex
	// mailSizes keeps the measurings of the Maildirs for the lists of
	// mailboxes (refreshMailboxSizes).
	mailSizes mailboxSizes
	// siteSizes keeps the measurings of the sites' trees (site_sizes.go).
	siteSizes siteSizes
	// restoreMu keeps an in-place restore and the removal of the home or
	// the tree it writes into from both going ahead: the removal of an
	// account or a site holds it from its look for such restores to its
	// status mark (markRemoval), a restore's request across its check of
	// the removals under way and its queueing (enqueueRestore), the
	// restore's job across that check as it starts (jobBackupRestore).
	// Whichever comes second finds the other — the mark, which nothing but
	// the removal itself takes away (a removal broken off by a shutdown
	// keeps it and runs again after the start), or the cancel of a removal
	// that has not started (cancelJob, under this lock too), or the restore
	// queued or running — and is refused. Held for those database steps alone, never across restic
	// nor an agent call; no other lock here is taken under it, nor is it
	// taken under one.
	restoreMu sync.Mutex
	// queueing counts, per account, the requests that are about to queue a
	// job (queueLimit); under queueMu, a leaf.
	queueMu  sync.Mutex
	queueing map[string]int
	// mailPolicyMu lets one write of the mail policy's file at a time
	// render and write it (writeMailPolicy): the last written is the newest.
	mailPolicyMu sync.Mutex
	// mailPolicyWait is the pause between two asks whether the mail policy
	// answers after its unit started (startMailPolicy).
	mailPolicyWait time.Duration
	// mailPolicyErr is why the last write of the policy's file failed, ""
	// once one went through (a string; the doctor says it).
	mailPolicyErr atomic.Value
	// mailPolicyAwaitsUpdate: the move waits for the updater's verdict on
	// this version (moveMailPolicyAfterUpdate), every mailPolicyUpdateStep.
	mailPolicyAwaitsUpdate atomic.Bool
	mailPolicyUpdateStep   time.Duration
	// selfExe is the link to the file this process runs (updateUnconfirmed);
	// tests point it elsewhere.
	selfExe string
	// dbRebuildTried: this process tried to write the database anew
	// (rebuildDB). The keeper's own goroutine alone reads and sets it.
	dbRebuildTried bool
	// strayShares holds why the start-up refresh could not unbind a shared
	// folder the agent keeps that no share names (an error by mount point,
	// unbindStrayShares), for the doctor.
	strayShares sync.Map
	// apacheLegacy is the directory of the shared Apache's configuration of
	// 0.8.19 and older (/etc/apache2/monopanel), whose files the upgrade
	// carries over and removes (the agent reads them); tests point it
	// elsewhere.
	apacheLegacy string
	// agentWaitStep is the first pause between two pings of an agent that
	// does not answer yet (waitForAgent), doubled up to agentWaitStepMax;
	// jobsAgentWait is how long the job workers wait for it at start.
	// Tests shorten them.
	agentWaitStep time.Duration
	jobsAgentWait time.Duration
	// refreshed is set once the start-up refresh ran: from then on the
	// hourly tick queues again the moves that did not finish.
	refreshed atomic.Bool
	// portStart answers net.ipv4.ip_unprivileged_port_start; tests and the
	// demo, whose Apache binds nothing, answer themselves.
	portStart func() int
	// socketWritten answers when the address of the panel's socket was last
	// written (its drop-in), zero without one; tests answer themselves.
	socketWritten func() time.Time
	// probe answers whether a local port has a listener. Mail installs verify
	// their own listeners this way; tests with a fake agent replace it.
	probe func(port int, banner bool) (bool, string)
	// reach answers whether a port accepts connections on one of the host's
	// own outside addresses: a daemon bound to 127.0.0.1 answers the probe
	// above and still serves nobody. Tests replace it with the probe.
	reach func(ip string, port int) bool
	// hostIPs lists the host's IPv4 addresses, hostIPv6s its global IPv6
	// ones; tests move the host.
	hostIPs   func() []string
	hostIPv6s func() []string
	// loopback6 says whether the host can bind ::1 (hasLoopback6): dovecot
	// listens there too when mail listens on localhost only. Tests answer
	// themselves.
	loopback6 func() bool
	// ipv6 says whether the host can use IPv6 at all (hostIPv6): the sites,
	// dovecot and postfix are rendered without it where it is off
	// (host_ipv6.go). Tests and the demo answer themselves.
	ipv6 func() bool
	// ipv6Addrs is what the start-up refresh's last step waits for once
	// IPv6 came back (followIPv6Addrs); the refresh alone reads and writes
	// it.
	ipv6Addrs *ipv6AddrsWanted
	// fail2banOwn are the host's own addresses the jails were last written
	// with (followFail2banAddrs).
	fail2banOwn atomic.Pointer[[]string]
	// unixAccount finds a unix user of the host and says whether the host
	// has a user or a group of the name (loginTaken); nil asks the host. The
	// demo answers itself.
	unixAccount func(name string) (u *user.User, taken bool)
	// fail2banSSH is the port of the [sshd] jail as it was last written
	// (followSSHPorts).
	fail2banSSH atomic.Pointer[string]
	// lookup resolves a name in public DNS; tests answer themselves.
	lookup func(ctx context.Context, name string) ([]string, error)
	// acmeProbe, acmeIssue and acmeRegister are the ACME client's HTTP-01
	// check, its order and its account made with a subscription's keys
	// (s.acme's); tests answer themselves.
	acmeProbe    func(ctx context.Context, name, localIP string) error
	acmeIssue    func(ctx context.Context, req acme.IssueRequest) (*acme.Result, error)
	acmeRegister func(directory, email string, eab acme.EAB) (account string, err error)
	// caMu serialises the changes of the certificate authorities: a CA is
	// asked between the look at the ones there are and the record.
	caMu sync.Mutex
	// recordLookup asks public DNS for the records of a name by type (MX,
	// TXT, PTR…): the mail DNS check. Tests and the demo answer themselves.
	recordLookup func(ctx context.Context, name string, qtype uint16) ([]string, error)
	// localLookup resolves a name the way this host does (/etc/hosts, its
	// own DNS servers): the doctor tells an internal panel name from a
	// missing record with it. Tests answer themselves.
	localLookup func(ctx context.Context, name string) ([]string, error)
	// machineName is the host's own name (os.Hostname); tests answer
	// themselves.
	machineName func() (string, error)
	// resolvConf is the host's resolver configuration: nginx's resolver in
	// the TLS snippet comes from its name servers (sslSnippet). Tests point
	// it at a file of their own.
	resolvConf string
	// hostRoot is where the vendor sources and keyrings are read below —
	// "/" on a host: they are 0644, and the API reads them itself (the
	// repository keys of repokeys.go). Tests point it at a directory.
	hostRoot string
	// restoresRead, set by a test, runs after each read of the in-place
	// restores the removal of an account or a site looks for
	// (inPlaceRestoreInto), restoreMu held: the test moves a restore on
	// between the reads, or asks for one before the removal's mark.
	restoresRead func()
	// beforeChangeWrite, set by a test, runs in a request that changes a
	// site or an account between its read of the row and its write
	// (writeSiteChange, PATCH /users, PUT /sites/{domain}/nginx): the test
	// asks for a removal meanwhile.
	beforeChangeWrite func()
	// beforeSession, set by a test, runs in a sign-in between its check of
	// the password and the one-time code and the session it makes, and in the
	// console before the token of a command: the test changes the account or
	// signs it out meanwhile.
	beforeSession func()
	// jobsPing is how often a job's event stream sends a ping and looks
	// whether its reader is still signed in, consoleCheck how often a
	// running console command does the latter. Tests shorten them.
	jobsPing, consoleCheck time.Duration
	// beforeMailRender, set by a test, runs in a request that changed the
	// mail data or settings before it waits for its turn to render them
	// (applyMailRequest): the test's client leaves there.
	beforeMailRender func()
	// restartDelay is how long a restart of monopanel-api that a request
	// asked for waits after the answer; tests need no wait.
	restartDelay time.Duration
	// kernel is where the doctor's kernel modules check looks (zero: this
	// host's; SetKernelSources).
	kernel kernelSources

	// appSettle is how long after a start the panel watches an app before
	// it reports the state, appSettlePoll how often it looks meanwhile
	// (settledApp); tests shorten them.
	appSettle, appSettlePoll time.Duration

	// tlsPQ is the switch of hybrid post-quantum key exchange
	// (tls.post_quantum) as the panel's own HTTPS port follows it: set at
	// start and by the tls.apply job, so turning it off needs no restart.
	tlsPQ atomic.Bool
	// fipsFile, cryptoPolicyState and cryptoPolicySSH are the host files
	// tlsCaps reads (the kernel's FIPS mode, EL's crypto policy by name — a
	// container cannot turn the kernel's on but runs the FIPS policy — and
	// its list for sshd); tests point them elsewhere.
	fipsFile, cryptoPolicyState, cryptoPolicySSH string
	// mailTLSProbe checks that dovecot still answers TLS after a reload
	// that changed its group list (doveconf -n cannot tell); tests answer
	// themselves.
	mailTLSProbe func(ctx context.Context) error
	// signInsSettle is how long after a change of dovecot's users file it
	// may still sign in by the one before (untilNextSecond); tests need no
	// wait.
	signInsSettle func(now time.Time) time.Duration
	// tlsProbe dials a TLS endpoint for the doctor and says which group it
	// negotiated; tests answer themselves.
	tlsProbe func(ctx context.Context, ep tlsProbeTarget) (string, error)
	// tlsProbes are the doctor's last measurements (cachedTLSProbe).
	tlsProbesMu sync.Mutex
	tlsProbes   map[tlsProbeTarget]tlsProbeResult
}

// SetReadinessWaits overrides the post-reload waits: for php-fpm's socket,
// and for nginx and an account's Apache to answer. Intended for tests.
func (s *Server) SetReadinessWaits(poolSocket, nginx time.Duration) {
	s.poolSocketWait, s.nginxWait, s.apacheWait = poolSocket, nginx, nginx
	s.poolReleaseWait = min(s.poolReleaseWait, poolSocket)
	s.fpmReexecMargin, s.fpmReexecSettle = min(s.fpmReexecMargin, poolSocket), min(s.fpmReexecSettle, poolSocket)
	s.mailPolicyWait = min(s.mailPolicyWait, nginx)
}

// SetUnprivilegedPortStart overrides the reading of
// net.ipv4.ip_unprivileged_port_start. Intended for tests and the demo,
// whose pretend Apache binds nothing.
func (s *Server) SetUnprivilegedPortStart(fn func() int) { s.portStart = fn }

// SetHostIPs overrides the host's addresses. Intended for tests.
func (s *Server) SetHostIPs(fn func() []string) { s.hostIPs = fn }

// KeepPortUntilExit makes Serve leave a copy of the HTTPS socket open for the
// end of the process to close, for monopanel api: after Serve it waits for the
// jobs in flight, and a port closed before that would be anybody's while the
// socket moves to a new address, or wherever there is no socket. In a
// process that runs the server again (the demo, tests) Serve closes it.
func (s *Server) KeepPortUntilExit() { s.keepPort.Store(true) }

// SetHostIPv6s replaces the host's IPv6 address list (tests, the demo).
func (s *Server) SetHostIPv6s(fn func() []string) { s.hostIPv6s = fn }

// SetIPv6 replaces whether the host can use IPv6 at all (tests, the demo,
// whose pretend server has it whatever the container has).
func (s *Server) SetIPv6(fn func() bool) { s.ipv6 = fn }

// SetUnixAccounts overrides the lookup of the host's unix users and groups a
// new account's login must not be one of. Intended for the demo, whose
// pretend server has accounts of its own.
func (s *Server) SetUnixAccounts(fn func(name string) (u *user.User, taken bool)) { s.unixAccount = fn }

// SetLookup overrides the public DNS lookup. Intended for tests.
func (s *Server) SetLookup(fn func(ctx context.Context, name string) ([]string, error)) {
	s.lookup = fn
}

// SetRecordLookup overrides the public DNS lookup of records by type (qtype
// is a miekg/dns type: dns.TypeMX…), which the mail DNS check uses. Intended
// for tests and the demo, which asks no outside resolver.
func (s *Server) SetRecordLookup(fn func(ctx context.Context, name string, qtype uint16) ([]string, error)) {
	s.recordLookup = fn
}

// SetPortProbe overrides how the panel checks a local listener. Intended for
// tests, where no daemon actually binds anything.
func (s *Server) SetPortProbe(fn func(port int, banner bool) (bool, string)) {
	s.probe = fn
	s.reach = func(_ string, port int) bool { open, _ := fn(port, false); return open }
}

// SetReach overrides the check on the host's outside address. Intended for
// tests.
func (s *Server) SetReach(fn func(ip string, port int) bool) { s.reach = fn }

// SetMachineName replaces the host's own name (os.Hostname) — the demo's
// pretend server has one of its own, which its snapshots carry.
func (s *Server) SetMachineName(fn func() (string, error)) { s.machineName = fn }

// outbound is what SetOutbound set: nil on a server, where every client
// connects by itself.
var outbound http.RoundTripper

// SetOutbound routes every request the panel makes to another machine — its
// downloads, the probe of packages.sury.org, the certificate authorities, its
// own updates, the source of a migration — through rt, and refuses what is not
// HTTP (a source reached over ssh). Intended for the demo, which has no
// internet access: call it before New, it affects every Server in the process.
func SetOutbound(rt http.RoundTripper) {
	outbound = rt
	fetchClient = &http.Client{Transport: rt}
	repoProbeClient = &http.Client{Transport: rt, Timeout: 20 * time.Second}
}

// outboundClient is the HTTP client of a package that makes its own unless it
// is given one: nil on a server.
func outboundClient() *http.Client {
	if outbound == nil {
		return nil
	}
	return &http.Client{Transport: outbound}
}

var secured = []map[string][]string{{"bearer": {}}, {"session": {}}}

// New builds the server and registers every route and job handler.
func New(cfg config.Config, db *store.DB, ag *agent.Client, runner *jobs.Runner, profile osprofile.Profile, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{cfg: cfg, db: db, agent: ag, jobs: runner, profile: profile, render: render.New(cfg.TemplatesDir), log: log, started: time.Now(), mailProofLimit: newLoginLimiter(mailProofTries, time.Minute), poolChanges: newPoolChangeLimit(), doctorCheckLimit: 20 * time.Second,
		limiter: newLoginLimiter(clientTries, clientWindow), accountLimit: newLoginLimiter(accountTries, accountWindow), strangerLimit: newLoginLimiter(accountTries, accountWindow), againLimit: newLoginLimiter(againTries, accountWindow),
		refusalNotes: newLoginLimiter(10, time.Minute), passwords: auth.NewChecker(passwordSlots, passwordCrowd, passwordWait), denials: os.Stderr,
		appSettle: 1500 * time.Millisecond, appSettlePoll: 250 * time.Millisecond}
	if cfg.Log.AuditFile != "" {
		db.SetAuditSink(s.auditFile(cfg.Log.AuditFile))
	}
	s.tlsPQ.Store(true)
	s.fipsFile, s.cryptoPolicyState, s.cryptoPolicySSH = fipsEnabledFile, cryptoPolicyStateFile, cryptoPolicySSHFile
	s.mailTLSProbe, s.tlsProbe = s.dovecotTLSProbe, s.cachedTLSProbe
	s.signInsSettle = untilNextSecond
	// A reload of php-fpm lets the requests that run finish first, for
	// process_control_timeout (30 s, php_pools.go): only then do the new
	// pools listen and the removed ones stop.
	s.poolSocketWait, s.nginxWait, s.apacheWait = 40*time.Second, 15*time.Second, apacheWaitDefault
	s.shareWait, s.cmsRetry, s.homeLook = shareApplyWait, cmsRetryEvery, homeLookTime
	s.poolReleaseWait = poolReleaseWaitDefault
	s.transferPatience, s.dumpTimes = transferPatienceDefault, dumpTimesDefault
	s.fpmReexecMargin, s.fpmReexecCap, s.fpmReexecSettle = fpmReexecMarginDefault, fpmReexecCapDefault, fpmReexecSettleDefault
	s.poolListens, s.poolSocketUID = unixListening, socketUID
	s.fpmFirstWait, s.countPoolRequests = fpmControlWait, poolRequests
	s.countSocketRequests = socketRequests
	s.mailPolicyWait, s.mailPolicyUpdateStep = 200*time.Millisecond, 5*time.Second
	s.mailSizes.fresh, s.mailSizes.wait = mailboxSizeFresh, mailboxSizeWait
	s.siteSizes.fresh, s.siteSizes.wait = siteSizeFresh, siteSizeWait
	s.apacheDial = (&net.Dialer{Timeout: time.Second}).DialContext
	s.apacheLegacy = path.Join(profile.Web().ApacheConfDir, "monopanel")
	s.agentWaitStep, s.jobsAgentWait = agentWaitStepFirst, jobsAgentWaitDefault
	// Every job acts through the agent: the workers claim none before it
	// answers, or before jobsAgentWait has passed (waitForAgent).
	runner.Hold(func(ctx context.Context) {
		if !s.waitForAgent(ctx, "jobs", s.jobsAgentWait) && ctx.Err() == nil {
			s.log.Warn("jobs: the workers start without the agent; jobs fail on it until it answers")
		}
	})
	s.jobsPing, s.consoleCheck = 15*time.Second, time.Second
	s.queueing = map[string]int{}
	s.selfExe = "/proc/self/exe"
	s.portStart = unprivilegedPortStart
	s.socketWritten = func() time.Time {
		st, err := os.Stat(agent.APISocketDropIn(s.cfg))
		if err != nil {
			return time.Time{}
		}
		return st.ModTime()
	}
	s.restartDelay = 500 * time.Millisecond
	s.activation = activation.Listeners
	s.stopAPISocket = func(ctx context.Context) error {
		if s.agent == nil {
			return errors.New("no agent")
		}
		_, err := s.agent.Service(ctx, s.cfg.APISocketUnit(), "stop")
		return err
	}
	s.probe = probePort
	s.reach = reachPort
	s.hostIPs = localIPv4s
	s.hostIPv6s = localIPv6s
	s.loopback6 = hasLoopback6
	s.ipv6 = hostIPv6
	s.lookup = publicLookup
	s.recordLookup = publicRecords
	s.localLookup = net.DefaultResolver.LookupHost
	s.machineName = os.Hostname
	s.resolvConf = "/etc/resolv.conf"
	s.hostRoot = "/"
	s.tls = newCertHolder(cfg, log)
	s.tls.find = s.panelCoverFiles
	if box, err := secrets.Open(cfg.SecretKeyFile); err == nil {
		s.secrets = box
		db.UseKey(box)
	} else {
		log.Warn("secret key unavailable; encrypted settings (backups, DNS tokens) are disabled", "err", err)
	}
	s.acme = acme.New(filepath.Join(cfg.DataDir, "acme"), filepath.Join(cfg.DataDir, "acme", "webroot"), filepath.Join(cfg.DataDir, "certs"), "monopanel/"+buildinfo.Version, log)
	s.acme.Transport = outbound
	s.acmeProbe, s.acmeIssue, s.acmeRegister = s.acme.Probe, s.acme.Issue, s.acme.Register
	r := chi.NewRouter()
	r.Use(middleware.RequestID, middleware.Recoverer, requestInfoMiddleware, securityHeaders(uiCSPFromEmbed()), s.accessLog)

	hcfg := huma.DefaultConfig("MonoPanel API", buildinfo.Version)
	hcfg.Info.Description = "Web server management: users, sites, PHP, databases, TLS, backups. The web UI, the CLI and the TUI use this same API."
	hcfg.Servers = []*huma.Server{{URL: "/api/v1"}}
	hcfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		"bearer":  {Type: "http", Scheme: "bearer", Description: "API token: mp token create"},
		"session": {Type: "apiKey", In: "cookie", Name: sessionCookieSecureName, Description: "Browser session (" + sessionCookieName + " where the panel answers plain HTTP)"},
	}
	// Страница документации своя: huma тянет её скрипт с unpkg.com, а она
	// живёт на origin панели, рядом с сессией администратора.
	hcfg.DocsPath = ""
	hcfg.Transformers = append(hcfg.Transformers, withoutRequestValues)
	r.Route("/api/v1", func(sub chi.Router) {
		sub.Use(s.docsGate("/api/v1"))
		mountDocs(sub, "/api/v1")
		s.api = humachi.New(sub, hcfg)
		s.api.UseMiddleware(s.authMiddleware, s.queueLimit)
		s.registerSystem()
		s.registerSELinux()
		s.registerCMS()
		s.registerConsole()
		s.registerAuth()
		s.registerUsers()
		s.registerJobs()
		s.registerAudit()
		s.registerTokens()
		s.registerServices()
		s.registerStack()
		s.registerStackUpgrade()
		s.registerCerts()
		s.registerPHP()
		s.registerSites()
		s.registerSiteIP()
		s.registerSiteSizes()
		s.registerDB()
		s.registerDBAccounts()
		s.registerDBSite()
		s.registerCron()
		s.registerFirewall()
		s.registerMetrics()
		s.registerBackups()
		s.registerSnapshotBrowse()
		s.registerTOTP()
		s.registerWebhooks()
		s.registerFiles()
		s.registerUserUpdate()
		s.registerDNS()
		s.registerApps()
		s.registerValkey()
		s.registerShares()
		s.registerRealIP()
		s.registerCertImport()
		s.registerPanelTLS()
		s.registerSSLCA()
		s.registerTLSPolicy()
		s.registerTools()
		s.registerServiceAccess()
		s.registerUserDelete()
		s.registerSiteNginx()
		s.registerPresets()
		s.registerPHPExtensions()
		s.registerPHPGlobal()
		s.registerDBConfig()
		s.registerUpdate()
		s.registerPanelConfig()
		s.registerMail()
		s.registerPHPMyAdmin()
		s.registerMigrateSource()
		s.registerMigrateImport()
	})
	r.Handle("/*", s.uiHandler())
	s.router = r

	s.jobs.Register("user.provision", s.withMailPolicy(s.jobUserProvision))
	s.jobs.Register("user.delete", s.withMailPolicy(s.jobUserDelete))
	s.jobs.Register("stack.install", s.jobStackInstall)
	s.jobs.Register("apache.migrate", s.jobApacheMigrate)
	s.jobs.Register("apache.backend", s.jobApacheBackend)
	s.jobs.Register("stack.remove", s.jobStackRemove)
	s.jobs.Register("stack.upgrade", s.jobStackUpgrade)
	s.jobs.Register("cert.issue", s.jobCertIssue)
	s.jobs.Register("tls.apply", s.jobTLSApply)
	s.jobs.Register("php.install", s.jobPHPInstall)
	s.jobs.Register("php.remove", s.jobPHPRemove)
	s.jobs.Register("site.apply", s.withMailPolicy(s.jobSiteApply))
	s.jobs.Register("site.fix", s.jobSiteFix)
	s.jobs.Register("site.cms", s.jobSiteCMS)
	s.jobs.Register("site.delete", s.withMailPolicy(s.jobSiteDelete))
	s.jobs.Register("sites.move-ip", s.jobSitesMoveIP)
	s.jobs.Register("sites.refresh", s.withMailPolicy(s.jobSitesRefresh))
	s.jobs.Register("backup.run", s.jobBackupRun)
	s.jobs.Register("backup.restore", s.jobBackupRestore)
	s.jobs.Register("panel.update", s.jobPanelUpdate)
	s.jobs.Register("mail.install", s.jobMailInstall)
	s.jobs.Register("mail.apply", s.jobMailApply)
	s.jobs.Register("mail.webmail", s.jobWebmailInstall)
	s.jobs.Register("phpmyadmin.install", s.jobPMAInstall)
	s.jobs.Register("phpmyadmin.remove", s.jobPMARemove)
	s.jobs.Register("migrate.run", s.withMailPolicy(s.jobMigrateRun))
	// A backup, a restore and a migration may run for hours (jobLimits).
	for typ, d := range jobLimits {
		s.jobs.SetLimit(typ, d)
	}
	// The daily upgrade of nginx, PHP and Apache and the panel's own update
	// come on their own, by night, and both run the package manager — and
	// the update ends in restarting the agent and the API. Neither starts
	// while the other runs, in either order: it waits in the queue instead
	// of meeting the other's dpkg lock or restarts. Their lock keys stay as
	// they are: the upgrade still waits for the other stack jobs, nothing
	// else waits for the update. The update's install, which goes on in
	// monopanel-update.service after its job, and the package manager's runs
	// keep apart in the agent (pkg_unit.go).
	s.jobs.Exclusive("stack.upgrade", "panel.update")
	return s
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler { return s.router }

// API exposes the huma API (tests, OpenAPI export).
func (s *Server) API() huma.API { return s.api }

type reqInfo struct {
	IP string
	// SSHClient is the address of the SSH session a local client says it
	// runs in, "" from anywhere but the local socket.
	SSHClient string
	UA        string
	Host      string
	Origin    string
	TLS       bool

	mu    sync.Mutex
	after []func()
}

// localCaller is the caller's address over the local socket.
const localCaller = "local"

// address is the address the caller comes from: over the local socket that
// of the SSH session mp runs in, where it told.
func (i *reqInfo) address() string {
	if i.IP == localCaller && i.SSHClient != "" {
		return i.SSHClient
	}
	return i.IP
}

type reqInfoKey struct{}

func requestInfoMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || ip == "" {
			ip = localCaller
		}
		info := &reqInfo{IP: ip, UA: r.UserAgent(), Host: r.Host, Origin: r.Header.Get("Origin"), TLS: r.TLS != nil}
		if ip == localCaller {
			// It is the client's own word, and it can only have the
			// firewall refuse more (guardedSources): a session's address
			// that a deny would shut out.
			if a, err := netip.ParseAddr(r.Header.Get(apitypes.SSHClientHeader)); err == nil && !a.Unmap().IsLoopback() {
				info.SSHClient = a.Unmap().WithZone("").String()
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), reqInfoKey{}, info)))
		info.mu.Lock()
		after := info.after
		info.after = nil
		info.mu.Unlock()
		if len(after) > 0 {
			go func() {
				for _, fn := range after {
					fn()
				}
			}()
		}
	})
}

// afterResponse runs fn once the handler of the current request has written
// its answer. Restarting monopanel-api from inside the request that asked for
// it would kill the process before the client hears back; started from here,
// the restart finds the request finished, and the graceful shutdown on
// SIGTERM lets the answer leave. Outside an HTTP request fn just runs in the
// background.
func afterResponse(ctx context.Context, fn func()) {
	if info, ok := ctx.Value(reqInfoKey{}).(*reqInfo); ok {
		info.mu.Lock()
		info.after = append(info.after, fn)
		info.mu.Unlock()
		return
	}
	go fn()
}

func requestInfo(ctx context.Context) *reqInfo {
	if i, ok := ctx.Value(reqInfoKey{}).(*reqInfo); ok {
		return i
	}
	return &reqInfo{IP: "unknown"}
}

func securityHeaders(csp string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Referrer-Policy", "same-origin")
			if r.TLS != nil {
				h.Set("Strict-Transport-Security", "max-age=31536000")
			}
			if !strings.HasPrefix(r.URL.Path, "/api/") {
				h.Set("Content-Security-Policy", csp)
			} else {
				// Files, settings and names of whoever is signed in: not
				// for the browser's disk, nor for a cache on the way. What
				// may be kept says so itself (the API reference's assets).
				h.Set("Cache-Control", "no-store")
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			s.log.Debug("http", "method", r.Method, "path", r.URL.Path, "status", ww.Status(), "ms", time.Since(start).Milliseconds(), "ip", requestInfo(r.Context()).IP)
		}
	})
}
