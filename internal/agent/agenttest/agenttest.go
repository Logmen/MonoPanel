// Package agenttest is an in-process stand-in for the privileged agent.
//
// The panel reaches the agent over a unix socket with a small typed protocol,
// so tests can point a real agent.Client at a fake that answers successfully,
// records every request and lets a test inspect what the panel would have
// written to disk (nginx server blocks, php-fpm pools, systemd units) without
// root, systemd or a real host.
package agenttest

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/agent/confcheck"
	"monopanel/internal/config"
	"monopanel/internal/mailpolicy"
	"monopanel/internal/osprofile"
	"monopanel/internal/phpmyadmin"
	"monopanel/internal/systemd"
)

// Call is one recorded agent request: the endpoint path and the raw body.
type Call struct {
	Path string
	Body []byte
}

// Agent is a fake agent listening on a unix socket.
type Agent struct {
	Socket string

	mu      sync.Mutex
	calls   []Call
	files   map[string]agent.FileSpec // last written content per path
	removed []string
	// aptRead are the lines of apt's sources ("<uri> <suite>/<component>")
	// an index update read: apt-cache policy lists a source only then, and
	// lists of a source apt fetched once stay until an update that failed
	// nowhere (aptPolicy, aptUpdated).
	aptRead map[string]bool
	units   map[string]string // unit -> last action
	// actions are the /v1/service actions, "<unit> <action>" in the order
	// they came (status left out).
	actions []string
	// instances are the states of the template instances the panel acts on
	// (an account's Apache, monopanel-apache@<login>.service): one nothing
	// started is inactive and disabled, and one whose httpd.conf the panel
	// did not write does not start (ConditionPathExists).
	instances map[string]*instanceState
	// apacheCtls are the /v1/apache/ctl calls the fake ran.
	apacheCtls []agent.ApacheCtlRequest
	// before runs ahead of every answer (SetBefore).
	before func(path string, body []byte)
	dirs   []string
	// dirSpecs is how dirs/ensure was last told to make a directory (an
	// empty owner keeps the one before), symlinks what symlink/ensure made:
	// the fake judges the way to a shared folder's mount point by them, as
	// the real agent judges the directories themselves.
	dirSpecs map[string]agent.DirSpec
	symlinks map[string]string
	// mounted and enabled are the state of the mounts by their units' names
	// (as systemd shows a mount); mountedAt is where one is mounted (the
	// unit of an older panel may be gone meanwhile), busy the folders in
	// use: an unbind fails, and so does the removal of their mount point, as
	// umount and rmdir do. shares are the agent's records of the folders it
	// bound, mount point → folder (sharebind.go).
	mounted   map[string]bool
	enabled   map[string]bool
	mountedAt map[string]string
	busy      map[string]bool
	shares    map[string]string
	tools     []agent.ToolRequest
	sets      []agent.ApplyConfigSetRequest
	pma       []agent.PhpMyAdminRequest
	runas     []agent.RunAsUserRequest
	panel     []agent.PanelConfigRequest
	// siteLogs are the site logs the panel had the agent prepare, by login;
	// siteLogsGone the logins whose log directory it removed.
	siteLogs     map[string]map[string]bool
	siteLogsGone []string
	// unixUsers are the unix users user/ensure made and user/remove has not
	// removed since.
	unixUsers map[string]bool

	// PMALogouts are the sign-out marks of phpMyAdmin's temporary accounts
	// the next /v1/phpmyadmin sweep answers (and takes away).
	PMALogouts []string
	// PMAOldTickets are the tickets (file names) the next sweep finds past
	// their time, nobody having signed in with them: it removes those still
	// there and answers their paths, as the agent does twice a ticket's
	// life after it was written.
	PMAOldTickets []string

	// Fail makes the endpoint at the given path answer with an error; the
	// message is returned to the panel as the agent's failure output.
	Fail map[string]string
	// FailStatus is the HTTP status of a Fail answer (default 502), e.g. 422
	// for a configuration a validator refused.
	FailStatus map[string]int
	// Config is the configuration of the server under test, for what depends
	// on its directories: the paths agent.Stat answers for. The default one
	// unless a test sets it, before the first call.
	Config config.Config
	// Stat answers agent.Stat for these paths as existing files; a path with
	// a trailing "/" is reported as a directory. Unknown paths do not exist.
	Stat map[string]bool
	// StatLinks answers agent.Stat for these paths as symlinks to the given
	// targets (the agent's Stat does not follow them).
	StatLinks map[string]string
	// StatUID is the owner agent.Stat answers for these paths; root for the
	// rest.
	StatUID map[string]int
	// StatWritten makes agent.Stat also find what config/apply wrote and
	// paths/remove has not taken away since, as the real agent finds it on
	// disk: code that asks whether it wrote a file before.
	StatWritten bool
	// ReadFile answers agent.ReadFile for these paths.
	ReadFile map[string]string
	// KeptHomes are homes kept by the removal of an earlier account without
	// --purge, still as it left them: the user ensured with one is answered
	// HomeKept, made by the call or not, until the layout (dirs/ensure)
	// gives the home its owner, as the real agent judges by the home itself.
	KeptHomes map[string]bool
	// ModTime answers agent.Stat for these paths as regular files, last
	// written then, of the size of their ReadFile content.
	ModTime map[string]time.Time
	// ToolOutput answers agent.Tool by tool name.
	ToolOutput map[string]string
	// StreamOutput answers agent.StreamOut by tool name; at first a whole,
	// empty archive for tar and a whole, empty dump for mysqldump.
	StreamOutput map[string]string
	// StreamHook, when set, answers a stream out itself: it writes the tool's
	// output to w and returns how the tool ended; nil leaves the call to
	// StreamOutput. It runs without the double's lock, so it may wait: ctx is
	// the request's.
	StreamHook func(ctx context.Context, req agent.StreamRequest, w io.Writer) *agent.StreamResponse
	// StreamExit is how a tool that streams out ends after its output, by
	// tool name: the exit code and stderr the agent puts in the trailer (0
	// for the rest).
	StreamExit map[string]agent.StreamResponse
	// StreamQuits has a tool that streams in give up at once, by tool name:
	// exit code 1 with this output, while the stream is still on its way.
	StreamQuits map[string]string
	// MissingPackages are absent from every repository: "available" leaves
	// them out and "query" reports them as not installed.
	MissingPackages map[string]bool
	// NotInstalled are packages the repositories carry that the host does
	// not have yet: "query" reports them as not installed until an
	// "install" names them (a fresh install of the mail server).
	NotInstalled map[string]bool
	// InstallFails makes "install" fail with the given output when the
	// request names the package: a dependency no enabled repository carries.
	InstallFails map[string]string
	// PackageFiles are the files a package brings: an "install" that names
	// it makes Stat find them (a PHP extension's module).
	PackageFiles map[string][]string
	// PkgFails makes these actions of the package manager fail with the
	// given output ("update-index": a repository apt cannot read), as the
	// agent fails a run: its message names the run, apt's text is the
	// output. PkgOutput is what the others answer with by action (default
	// "ok"; for "available" what apt-cache policy prints of the sources an
	// index update read, see aptPolicy). On two sources of one repository
	// whose Signed-By differ, update-index fails as apt does unless PkgFails
	// says otherwise, and so does available unless PkgOutput does
	// (aptConflict).
	PkgFails  map[string]string
	PkgOutput map[string]string
	// PackageVersions overrides the version "query" and "available" report
	// (default 1.0-test).
	PackageVersions map[string]string
	// Upgrades are the newer versions the repositories offer of installed
	// packages, for "candidates"; "upgrade" installs them (PackageVersions
	// follows, the entry goes) and refuses, as the agent does, a package of
	// none of the panel's sets or one that is not installed. UpgradeFails
	// makes "upgrade" fail with the given output when it names the package.
	Upgrades     map[string]osprofile.Candidate
	UpgradeFails map[string]string
	// HeldPackages are held back by the administrator (apt-mark hold):
	// "candidates" reports their updates apart, "upgrade" leaves them.
	HeldPackages map[string]bool
	// BinaryReplaced marks the units whose running binary an upgrade
	// replaced (status says so) until they restart — or, for php-fpm, are
	// reloaded: its master executes its binary anew on SIGUSR2, the new
	// file, unless ReloadKeepsBinary names the unit (a reload that does
	// not, which the panel has to restart instead).
	BinaryReplaced    map[string]bool
	ReloadKeepsBinary map[string]bool
	// CheckFails makes a config/apply whose checks include the validator
	// (argv[0]) fail with the output, as a refused configuration does (422);
	// NewBinaryRefuses the same once "upgrade" upgraded the refusal's
	// package: a configuration the old binary took and the new one refuses.
	CheckFails       map[string]string
	NewBinaryRefuses map[string]Refusal
	// RestartFails makes a config/apply whose checks passed fail when it
	// reloads or restarts one of these units, with the output, as the agent
	// does ("files applied but restart failed", 500): the files are in
	// place, as the agent commits them before the reload, and the unit is
	// down from then on (status reports it failed, an account's Apache
	// inactive). A paths/remove that reloads one fails the same way after
	// the removal ("paths removed but reload of <unit> failed").
	RestartFails map[string]string
	// MailPolicyGone is the mail policy's listener after apt-get purge
	// postfix: the socket went with /var/spool/postfix while systemd keeps
	// its unit active. The probe finds nothing listening (NoListener) until
	// the socket unit restarts — which, as systemd, the fake refuses while
	// the policy's service runs.
	MailPolicyGone bool
	// MailPolicyStaysGone keeps MailPolicyGone past a restart of the
	// socket unit: one that does not mend it.
	MailPolicyStaysGone bool
	// MailGuardGone is EL's mail guard after something emptied nft's
	// rules: its unit is active and its table gone, until the unit is
	// reloaded or restarted — a start does nothing to an active oneshot.
	MailGuardGone bool
	// LocalGuard is the guard of the services the accounts share as the
	// agent keeps it, nil while nothing is guarded: guard/apply sets it and
	// loads its table. A test empties LocalGuard.Table's rules by setting it
	// to "missing", and has nft not answer with LocalGuardError.
	LocalGuard      *agent.LocalGuardStatus
	LocalGuardError string
	// ServiceFails makes a service call fail with the output (502), keyed
	// by unit and action as ServiceActions lists them ("dovecot.service
	// restart"): one daemon that does not start again while the rest of
	// the calls go on.
	ServiceFails map[string]string
	// LibSSLDeleted answers the status of nginx with the OpenSSL library its
	// master has loaded from a file an upgrade replaced (agent.Status).
	LibSSLDeleted map[string]string
	// ReloadRefused answers the status of nginx with the reload its master
	// refused last (agent.Status).
	ReloadRefused map[string]time.Time
	// SSHPorts answers which ports sshd is on; nil is an sshd on 22.
	SSHPorts *agent.SSHPortsResponse
	// NftTable is the panel's nftables table as nft lists it: nft -f loads
	// the file the panel wrote, nft delete takes it away. A test puts in it
	// what somebody else made of the table, or empties it.
	NftTable string
	// ToolHook, when set, may answer a tool call itself (nil = default).
	ToolHook func(req agent.ToolRequest) *agent.ToolResponse
	// ToolRefuses, when set, holds a tool call to the agent's rules: what it
	// says is the refusal (403), "" lets the call through.
	ToolRefuses func(req agent.ToolRequest) string
	// MissingTools are not installed: a tool call answers as the agent does
	// ("tool not installed: <name>", 400) until a package of the tool's
	// name is installed.
	MissingTools map[string]bool
	// Sandbox is what ping says of restic's sandbox (nil: nothing, as an
	// agent before it did).
	Sandbox *agent.SandboxInfo
	// WriteThrough, when set, says which applied files also land on disk —
	// for code that reads a file back from the filesystem after the agent
	// wrote it (only ever temp paths in tests).
	WriteThrough func(path string) bool
	// RunAsHook answers a run-as-user call (fsop) itself; nil means exit 0
	// with no output.
	RunAsHook func(req agent.RunAsUserRequest) *agent.RunAsUserResponse
	// FileReadHook answers a file's download (/v1/files/read): its content
	// and its size, or the agent's refusal. A content shorter than its size
	// breaks off, as the agent's does. nil: every file is there and empty.
	FileReadHook func(req agent.FileTransferRequest) (content io.Reader, size int64, refusal *agent.Error)
	// FileWriteHook takes the content of an upload (/v1/files/write), or
	// refuses it, before it was sent when it reads none of it. nil: all of
	// it is read and dropped.
	FileWriteHook func(req agent.FileTransferRequest, content io.Reader) (n int64, refusal *agent.Error)
	// Dirs answers agent.ListDir: directory path -> names inside it.
	DirEntries map[string][]string
	// Kept answers agent.KeptFiles: what the web root holds that no
	// account owns (none by default).
	Kept []agent.KeptFile
	// Hostname is the host's name agent.SystemInfo reports ("test-host" by
	// default).
	Hostname string
	// MemTotalBytes is the RAM agent.SystemInfo reports (0 by default),
	// Container the container it says it runs in ("" for none).
	MemTotalBytes uint64
	Container     string
	// Shadow answers agent.UnixShadow: login -> password hash.
	Shadow map[string]string
	// Streams records the streaming calls (tar, mysqldump) with the bytes that
	// went through them: перенос аккаунта — это два потока, и тест должен
	// видеть, что они были и куда шли.
	streams []Stream
	// UnitHost is what the fake checks units against with the real agent's
	// rules (agent.CheckUnit): by default every valid login is a panel
	// account with its home in /var/www, and the layouts are the
	// distributions' own. A unit the real agent would refuse fails here too.
	UnitHost *agent.UnitHost
	// LoadState answers the load state of these units ("not-found": a unit
	// the host does not have); every other unit is "loaded".
	LoadState map[string]string
	// ActiveState and UnitFileState answer the status of these units (not a
	// template's instances, whose state the fake keeps); every other unit
	// is active and enabled.
	ActiveState   map[string]string
	UnitFileState map[string]string
	// ActiveSince answers when these units entered their active state
	// (zero for the rest).
	ActiveSince map[string]time.Time
	// Dormant units report inactive until something starts, restarts or
	// reloads them (a package's service the install has not started yet).
	Dormant map[string]bool
	// ApacheLegacySites is the shared Apache's directory of 0.8.19 that
	// /v1/apache/legacy reads with the real agent's code (empty: none).
	ApacheLegacySites string

	// upgraded are the package lists of the "upgrade" calls (Upgraded).
	upgraded [][]string

	srv *httptest.Server
}

// unitDir is where the fake keeps the units it was given, as the real agent
// writes them.
const unitDir = "/etc/systemd/system"

// refused names what the real agent never writes, removes or makes for the
// API through config/apply, paths/remove or dirs/ensure: systemd's trees (the
// units go through /v1/units/*), systemd-tmpfiles' configuration (the
// php-fpm socket directory comes with the package), the API's own data
// directory (it writes there itself), the agent's own directory and the
// overrides of the configuration templates (mp config templates). The fake
// refuses them too, so that a call site still using them fails its test.
func refused(p string) bool {
	p = filepath.Clean(p)
	for _, t := range []string{"/etc/systemd", "/run/systemd", "/usr/lib/systemd", "/lib/systemd", "/etc/tmpfiles.d", config.Default().DataDir, config.DefaultAgentStateDir, config.Default().TemplatesDir} {
		if p == t || strings.HasPrefix(p, t+"/") {
			return true
		}
	}
	return false
}

func refusal(p string) *agent.Error {
	return &agent.Error{Status: http.StatusForbidden, Message: "path not allowed: " + p}
}

// DefaultUnitHost answers the unit checks for a test host: any login is a
// panel account (home /var/www/<login>, primary group of the same name), the
// Sphinx unit is EL's, nginx is nginx.service.
func DefaultUnitHost() *agent.UnitHost {
	rel, _ := osprofile.ParseOSRelease(strings.NewReader("ID=almalinux\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.6\n"))
	el, err := osprofile.FromRelease(rel)
	h := &agent.UnitHost{
		WWWRoot:        config.Default().WWWRoot,
		NginxService:   "nginx.service",
		ValkeyBinaries: []string{"/usr/bin/valkey-server", "/usr/bin/redis-server"},
		Account: func(login string) (*agent.UnitAccount, error) {
			return &agent.UnitAccount{Login: login, Home: filepath.Join(config.Default().WWWRoot, login), Group: login}, nil
		},
	}
	if err == nil {
		h.Sphinx = osprofile.Sphinx(el)
	}
	return h
}

// Start launches a fake agent on a unix socket inside a temporary directory
// and stops it when the test ends.
func Start(t *testing.T) *Agent {
	t.Helper()
	// The socket path has to stay short: unix sockets are capped near 100
	// bytes, and t.TempDir() with a long test name can overflow that.
	dir, err := os.MkdirTemp("", "mpagent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	a := &Agent{
		Socket:       filepath.Join(dir, "agent.sock"),
		files:        map[string]agent.FileSpec{},
		aptRead:      map[string]bool{},
		units:        map[string]string{},
		instances:    map[string]*instanceState{},
		dirSpecs:     map[string]agent.DirSpec{},
		symlinks:     map[string]string{},
		mounted:      map[string]bool{},
		enabled:      map[string]bool{},
		mountedAt:    map[string]string{},
		busy:         map[string]bool{},
		shares:       map[string]string{},
		siteLogs:     map[string]map[string]bool{},
		unixUsers:    map[string]bool{},
		Fail:         map[string]string{},
		ServiceFails: map[string]string{},
		Config:       config.Default(),
		Stat:         map[string]bool{},
		StatLinks:    map[string]string{},
		ReadFile:     map[string]string{},
		KeptHomes:    map[string]bool{},
		ToolOutput:   map[string]string{},
		StreamOutput: map[string]string{"tar": EmptyTar, "mysqldump": "-- MySQL dump 10.13  Distrib 8.4.11-11\n\n" + DumpEnd},
		StreamExit:   map[string]agent.StreamResponse{},
		StreamQuits:  map[string]string{},
		DirEntries:   map[string][]string{},
		Shadow:       map[string]string{},
		UnitHost:     DefaultUnitHost(),
	}
	ln, err := net.Listen("unix", a.Socket)
	if err != nil {
		t.Fatalf("listen on %s: %v", a.Socket, err)
	}
	a.srv = &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(a.handle)}}
	a.srv.Start()
	t.Cleanup(a.srv.Close)
	return a
}

// nft answers the panel's calls of nft: the table it loads from the file the
// panel wrote is the one it lists, until it is deleted. Called under mu.
func (a *Agent) nft(args []string) agent.ToolResponse {
	switch cmd := strings.Join(args, " "); {
	case len(args) == 2 && args[0] == "-f":
		text := a.files[args[1]].Content
		// The listing is the table alone, without what goes before it.
		if i := strings.LastIndex(text, "\ntable inet monopanel {"); i >= 0 {
			text = text[i+1:]
		}
		a.NftTable = text
	case cmd == "list table inet monopanel" && a.NftTable == "", cmd == "delete table inet monopanel" && a.NftTable == "":
		return agent.ToolResponse{ExitCode: 1, Output: "Error: No such file or directory\n" + cmd + "\n"}
	case cmd == "list table inet monopanel":
		return agent.ToolResponse{Output: a.NftTable}
	case cmd == "delete table inet monopanel":
		a.NftTable = ""
	}
	return agent.ToolResponse{}
}

// SetNftTable is NftTable set while requests run.
func (a *Agent) SetNftTable(listing string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.NftTable = listing
}

// EmptyTar is what GNU tar writes for no members: the two zero blocks that
// end an archive, filled up to a record.
var EmptyTar = strings.Repeat("\x00", 10240)

// DumpEnd is the last line mysqldump writes, only when it dumped everything.
const DumpEnd = "-- Dump completed on 2026-12-22 14:28:23\n"

// Stream is one recorded streaming call.
type Stream struct {
	Direction string // out | in
	Name      string
	Args      []string
	Bytes     int
	// Head is the start of what came in (streamHeadMax bytes at most): a
	// test reads the archive the panel unpacked from it.
	Head []byte
}

// streamHeadMax bounds what a recorded incoming stream keeps.
const streamHeadMax = 1 << 20

// Streams returns the recorded streaming calls.
func (a *Agent) Streams() []Stream {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Stream{}, a.streams...)
}

// limitedWriter keeps the first left bytes and swallows the rest.
type limitedWriter struct {
	w    io.Writer
	left int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if keep := min(len(p), l.left); keep > 0 {
		l.w.Write(p[:keep]) //nolint:errcheck // a bytes.Buffer
		l.left -= keep
	}
	return len(p), nil
}

// Client returns an agent client wired to this fake.
func (a *Agent) Client() *agent.Client { return agent.NewClient(a.Socket) }

func (a *Agent) handle(w http.ResponseWriter, r *http.Request) {
	// Потоки не JSON: у /v1/stream/out тело ответа — данные, у /v1/stream/in
	// данные приходят телом запроса.
	switch r.URL.Path {
	case "/v1/stream/out":
		var req agent.StreamRequest
		body, _ := readAll(r)
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		a.mu.Lock()
		a.calls = append(a.calls, Call{Path: r.URL.Path, Body: body})
		a.streams = append(a.streams, Stream{Direction: "out", Name: req.Name, Args: req.Args})
		out, end, hook := a.StreamOutput[req.Name], a.StreamExit[req.Name], a.StreamHook
		a.mu.Unlock()
		w.Header().Set("Trailer", "X-Exit-Code, X-Error")
		w.Header().Set("Content-Type", "application/octet-stream")
		if hook != nil {
			if res := hook(r.Context(), req, w); res != nil {
				out, end = "", *res
			}
		}
		w.Write([]byte(out)) //nolint:errcheck // test double
		w.Header().Set("X-Exit-Code", strconv.Itoa(end.ExitCode))
		if end.ExitCode != 0 {
			w.Header().Set("X-Error", strings.ReplaceAll(end.Output, "\n", " "))
		}
		return
	case "/v1/stream/in":
		spec, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Stream-Spec"))
		var req agent.StreamRequest
		json.Unmarshal(spec, &req) //nolint:errcheck // test double
		a.mu.Lock()
		why, quits := a.StreamQuits[req.Name]
		a.mu.Unlock()
		if quits {
			http.NewResponseController(w).EnableFullDuplex() //nolint:errcheck // HTTP/1 has it
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(agent.StreamResponse{ExitCode: 1, Output: why}) //nolint:errcheck // test double
			return
		}
		var head bytes.Buffer
		n, _ := io.Copy(io.Discard, io.TeeReader(r.Body, &limitedWriter{w: &head, left: streamHeadMax}))
		a.mu.Lock()
		a.calls = append(a.calls, Call{Path: r.URL.Path, Body: spec})
		a.streams = append(a.streams, Stream{Direction: "in", Name: req.Name, Args: req.Args, Bytes: int(n), Head: head.Bytes()})
		// A failing tool answers as the agent does: the stream was read,
		// the tool's exit code and output come back.
		msg, failing := a.Fail[r.URL.Path]
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if failing {
			json.NewEncoder(w).Encode(agent.StreamResponse{ExitCode: 2, Output: msg}) //nolint:errcheck // test double
			return
		}
		json.NewEncoder(w).Encode(agent.StreamResponse{}) //nolint:errcheck // test double
		return
	case "/v1/files/read", "/v1/files/write":
		a.transfer(w, r)
		return
	}
	body, _ := readAll(r)
	a.mu.Lock()
	before := a.before
	a.mu.Unlock()
	if before != nil {
		before(r.URL.Path, body)
	}
	a.mu.Lock()
	a.calls = append(a.calls, Call{Path: r.URL.Path, Body: body})
	msg, failing := a.Fail[r.URL.Path]
	status := a.FailStatus[r.URL.Path]
	// run is the agent's message for a run of the package manager that
	// failed (pkgFailed), its output msg.
	run := ""
	if r.URL.Path == "/v1/pkg" && !failing {
		var req agent.PkgRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		msg, failing = a.PkgFails[req.Action]
		if failing {
			run = pkgFailed(req.Action)
		}
		for _, p := range req.Packages {
			if out, ok := a.InstallFails[p]; ok && req.Action == "install" {
				msg, failing = out, true
			}
			if out, ok := a.UpgradeFails[p]; ok && req.Action == "upgrade" {
				msg, failing = out, true
			}
		}
		if req.Action == "update-index" {
			if conflict := a.aptConflict(); failing {
				a.aptUpdated(msg, false)
			} else if conflict != "" {
				msg, failing, run = conflict, true, pkgFailed(req.Action)
			}
		}
	}
	restartFailed := ""
	if r.URL.Path == "/v1/config/apply" && !failing {
		if out, ok := a.refusedCheck(body); ok {
			msg, failing, status = out, true, http.StatusUnprocessableEntity
		} else {
			restartFailed = a.failedRestart(body)
		}
	}
	a.mu.Unlock()

	if restartFailed != "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(agent.Error{Status: http.StatusInternalServerError, Message: "files applied but restart failed", Output: restartFailed}) //nolint:errcheck // test double
		return
	}

	if failing {
		if status == 0 {
			status = http.StatusBadGateway
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		message := msg
		if run != "" {
			message = run
		}
		json.NewEncoder(w).Encode(agent.Error{Status: status, Message: message, Output: msg}) //nolint:errcheck // test double
		return
	}

	resp := a.respond(r.URL.Path, body)
	w.Header().Set("Content-Type", "application/json")
	if e, ok := resp.(*agent.Error); ok {
		w.WriteHeader(e.Status)
		json.NewEncoder(w).Encode(e) //nolint:errcheck // test double
		return
	}
	if resp == nil {
		w.Write([]byte("{}")) //nolint:errcheck // test double
		return
	}
	json.NewEncoder(w).Encode(resp) //nolint:errcheck // test double
}

// respond builds a plausible success answer and records the side effects a
// real agent would have performed.
// transfer answers a file transfer as agent.Transfers does.
func (a *Agent) transfer(w http.ResponseWriter, r *http.Request) {
	spec, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Stream-Spec"))
	if r.URL.Path == "/v1/files/read" {
		spec, _ = readAll(r)
	}
	var req agent.FileTransferRequest
	json.Unmarshal(spec, &req) //nolint:errcheck // test double
	a.mu.Lock()
	a.calls = append(a.calls, Call{Path: r.URL.Path, Body: spec})
	read, write := a.FileReadHook, a.FileWriteHook
	a.mu.Unlock()
	refuse := func(e *agent.Error) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(e.Status)
		json.NewEncoder(w).Encode(e) //nolint:errcheck // test double
	}
	if r.URL.Path == "/v1/files/write" {
		if write == nil {
			write = func(_ agent.FileTransferRequest, content io.Reader) (int64, *agent.Error) {
				n, err := io.Copy(io.Discard, content)
				if err != nil {
					return 0, &agent.Error{Status: http.StatusBadRequest, Message: "the upload broke off", Output: err.Error()}
				}
				return n, nil
			}
		}
		n, refusal := write(req, r.Body)
		if refusal != nil {
			refuse(refusal)
			return
		}
		json.NewEncoder(w).Encode(agent.FileWriteResponse{Bytes: n}) //nolint:errcheck // test double
		return
	}
	content, size := io.Reader(strings.NewReader("")), int64(0)
	if read != nil {
		var refusal *agent.Error
		if content, size, refusal = read(req); refusal != nil {
			refuse(refusal)
			return
		}
	}
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	if n, _ := io.CopyN(w, content, size); n < size {
		panic(http.ErrAbortHandler)
	}
}

func (a *Agent) respond(path string, body []byte) any {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch path {
	case "/v1/ping":
		return agent.PingResponse{OK: true, Version: "test", Hostname: "test-host", Sandbox: a.Sandbox}

	case "/v1/mailpolicy/probe":
		// The policy answers while its unit is not stopped (Fail makes it
		// fail outright), at the listener main.cf names — a socket where
		// main.cf names none —, and main.cf has postfix ask it when its
		// milter lists begin with it, as the agent reads them.
		resp := agent.MailPolicyProbeResponse{Listener: mailpolicy.SocketPath, ConfigError: "main.cf names no mail policy"}
		main := a.files[mailpolicy.MainCFFile].Content
		for _, debian := range []bool{true, false} {
			l := mailpolicy.ListenerFor(debian)
			if ok, _ := mailpolicy.MainCFAsks(main, l); ok {
				resp.Listener, resp.Configured, resp.ConfigError = l.Address, true, ""
			}
		}
		if resp.Listener == mailpolicy.TCPAddress {
			resp.Guard = agent.GuardLoaded
			if a.MailGuardGone {
				resp.Guard = agent.GuardMissing
			}
		}
		if a.MailPolicyGone {
			l := mailpolicy.ListenerFor(resp.Listener == mailpolicy.SocketPath)
			resp.Error, resp.NoListener = "no socket at "+l.Address+" (systemctl status "+l.Socket+"): lstat "+l.Address+": no such file or directory", true
			if l.Network == "tcp" {
				resp.Error = "nothing listens on " + l.Address + " (systemctl status " + l.Socket + ")"
			}
			return resp
		}
		if a.units[mailpolicy.Unit] == "stop" {
			resp.Error = "milter: session create: connection refused"
			return resp
		}
		resp.OK = true
		return resp

	case "/v1/config/apply":
		var req agent.ApplyConfigSetRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		a.sets = append(a.sets, req)
		// Like the agent: the units to reload or restart pass the service
		// policy before anything is written.
		if err := agent.CheckReloads(req.Reload, req.Restart, req.TryReload); err != nil {
			return err
		}
		if err := agent.CheckRestore(req.Restore); err != nil {
			return err
		}
		for _, f := range req.Files {
			if refused(f.Path) {
				return refusal(f.Path)
			}
		}
		// Like the agent: a file it already wrote just so stays as it is,
		// and a set that changed nothing reloads nothing unless forced.
		written, unchanged := make([]string, 0, len(req.Files)), []string{}
		var ended []string // dovecot's sign-ins a new users file ends
		for _, f := range req.Files {
			if old, ok := a.files[f.Path]; ok && sameFileSpec(old, f) {
				unchanged = append(unchanged, f.Path)
				continue
			}
			if f.Path == "/etc/dovecot/monopanel/users" {
				ended = agent.EndedSignIns(a.files[f.Path].Content, f.Content)
			}
			a.files[f.Path] = f
			if a.WriteThrough != nil && a.WriteThrough(f.Path) {
				os.WriteFile(f.Path, []byte(f.Content), 0o644) //nolint:errcheck // test double
			}
			written = append(written, f.Path)
		}
		if len(written) == 0 && !req.Force {
			return agent.ApplyConfigSetResponse{Written: written, Unchanged: unchanged, Validated: len(req.Validate), Reloaded: []string{}}
		}
		for _, u := range req.Reload {
			a.units[u] = "reload"
			a.startInstance(u)
			a.restarted(u, "reload")
			a.followed(u, "reload")
		}
		for _, u := range req.Restart {
			a.units[u] = "restart"
			a.startInstance(u)
			a.restarted(u, "restart")
			a.followed(u, "restart")
		}
		// Like the agent: the units restarted are among those it names as
		// reloaded; a try-reload leaves a unit that does not run as it is.
		reloaded := append(slices.Clone(req.Reload), req.Restart...)
		for _, u := range req.TryReload {
			if st, ok := a.ActiveState[systemd.UnitName(u)]; ok && st != "active" {
				continue
			}
			a.units[u] = "reload"
			reloaded = append(reloaded, u)
		}
		return agent.ApplyConfigSetResponse{Written: written, Unchanged: unchanged, Validated: len(req.Validate), Reloaded: reloaded, SignInsEnded: ended}

	case "/v1/units/apply":
		// Checked with the real agent's rules, kept where the real agent
		// writes it: tests read units back with File.
		var req agent.ApplyUnitRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if err := agent.CheckUnit(req.Name, []byte(req.Content), a.UnitHost); err != nil {
			return &agent.Error{Status: http.StatusForbidden, Message: "unit " + req.Name + " is not allowed: " + err.Error()}
		}
		if strings.HasSuffix(req.Name, ".mount") {
			if err := a.mountPointRefusal(unitWhere(req.Content)); err != nil {
				return err
			}
		}
		p := filepath.Join(unitDir, req.Name)
		old, had := a.files[p]
		a.files[p] = agent.FileSpec{Path: p, Content: req.Content, Mode: 0o644, Owner: "root", Group: "root"}
		return agent.ApplyUnitResponse{Path: p, Changed: !had || old.Content != req.Content}

	case "/v1/shares/bind":
		// Checked with the real agent's rules of the text; the folder is
		// reached without a symlink the fake made, the mount point only
		// below directories that are root's alone, as the agent checks
		// them on disk.
		var req agent.ShareBindRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if err := agent.CheckShareBind(req.What, req.Where, a.UnitHost); err != nil {
			return &agent.Error{Status: http.StatusForbidden, Message: "binding " + req.What + " at " + req.Where + " is not allowed: " + err.Error()}
		}
		if l := a.symlinkOnWay(req.What); l != "" {
			return &agent.Error{Status: http.StatusForbidden, Message: "the shared folder " + req.What + " is refused: " + l + " is a symlink or no directory"}
		}
		if err := a.mountPointRefusal(req.Where); err != nil {
			return err
		}
		unit := agent.MountUnitName(req.Where)
		changed := !a.mounted[unit]
		a.shares[req.Where] = req.What
		a.mounted[unit], a.mountedAt[unit] = true, req.Where
		return agent.ShareBindResponse{Mounted: true, Changed: changed}

	case "/v1/shares/unbind":
		// Checked with the real agent's rules — the account checks only
		// where it knows no folder (a record, a unit of an older panel's) —
		// then a unit an older panel wrote goes first, then the mount — not
		// one in use — and the record.
		var req agent.ShareUnbindRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		unit := agent.MountUnitName(req.Where)
		_, recorded := a.shares[req.Where]
		if err := agent.CheckShareUnbind(req.Where, recorded || a.hasFile(filepath.Join(unitDir, unit)), a.UnitHost); err != nil {
			return &agent.Error{Status: http.StatusForbidden, Message: "unbinding " + req.Where + " is not allowed: " + err.Error()}
		}
		var resp agent.ShareUnbindResponse
		if p := filepath.Join(unitDir, unit); a.hasFile(p) {
			delete(a.files, p)
			a.removed = append(a.removed, p)
			a.enabled[unit] = false
			resp.UnitRemoved = true
		}
		if a.mounted[unit] && a.busy[unit] {
			return &agent.Error{Status: http.StatusConflict, Message: "unmounting the shared folder at " + req.Where + ": it is in use"}
		}
		resp.Unmounted = a.mounted[unit]
		a.mounted[unit] = false
		delete(a.mountedAt, unit)
		delete(a.shares, req.Where)
		return resp

	case "/v1/shares/status":
		var req agent.ShareStatusRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		resp := agent.ShareStatusResponse{Entries: []agent.ShareMountState{}}
		for _, p := range req.Paths {
			unit := agent.MountUnitName(p)
			_, recorded := a.shares[p]
			resp.Entries = append(resp.Entries, agent.ShareMountState{Where: p, Mounted: a.mounted[unit] && a.mountedAt[unit] == p, Recorded: recorded, Unit: a.hasFile(filepath.Join(unitDir, unit))})
		}
		return resp

	case "/v1/shares/records":
		// The records, by mount point, as the agent lists them.
		resp := agent.ShareRecordsResponse{Records: []agent.ShareRecordState{}}
		for where, what := range a.shares {
			unit := agent.MountUnitName(where)
			resp.Records = append(resp.Records, agent.ShareRecordState{Where: where, What: what, Mounted: a.mounted[unit] && a.mountedAt[unit] == where})
		}
		sort.Slice(resp.Records, func(i, j int) bool { return resp.Records[i].Where < resp.Records[j].Where })
		return resp

	case "/v1/units/remove":
		var req agent.RemoveUnitRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if err := agent.CheckUnitName(req.Name, a.UnitHost); err != nil {
			return &agent.Error{Status: http.StatusForbidden, Message: "unit " + req.Name + " is not allowed: " + err.Error()}
		}
		p := filepath.Join(unitDir, req.Name)
		a.removed = append(a.removed, p)
		_, had := a.files[p]
		delete(a.files, p)
		return agent.RemoveUnitResponse{Path: p, Removed: had}

	case "/v1/file/ensure":
		var req agent.EnsureFileRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		a.files[req.Path] = agent.FileSpec{Path: req.Path, Content: req.Content, Mode: req.Mode, Owner: req.Owner}
		return agent.EnsureFileResponse{Written: true}

	case "/v1/sitelogs/ensure":
		// The real agent works in its own log_dir; the fake answers with the
		// default one and remembers the names.
		var req agent.SiteLogsRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		dir := filepath.Join(config.Default().LogDir, "sites", req.Login)
		if a.siteLogs[req.Login] == nil {
			a.siteLogs[req.Login] = map[string]bool{}
		}
		created := []string{}
		for _, n := range req.Files {
			if !a.siteLogs[req.Login][n] {
				a.siteLogs[req.Login][n] = true
				created = append(created, filepath.Join(dir, n))
			}
		}
		return agent.SiteLogsResponse{Dir: dir, Created: created}

	case "/v1/sitelogs/remove":
		var req agent.RemoveSiteLogsRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if req.Domain != "" {
			a.siteLogsGone = append(a.siteLogsGone, req.Login+"/"+req.Domain)
			return agent.RemoveSiteLogsResponse{Removed: true, Files: []string{req.Domain + ".access.log", req.Domain + ".error.log"}}
		}
		a.siteLogsGone = append(a.siteLogsGone, req.Login)
		_, had := a.siteLogs[req.Login]
		delete(a.siteLogs, req.Login)
		return agent.RemoveSiteLogsResponse{Removed: had}

	case "/v1/dirs/ensure":
		var req agent.EnsureDirsRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		for _, d := range req.Dirs {
			if refused(d.Path) {
				return refusal(d.Path)
			}
			// Like the agent: no symlink on the way below the web root, and
			// the way to a shared folder's mount point stays root's.
			if l := a.symlinkOnWay(d.Path); l != "" {
				return &agent.Error{Status: http.StatusForbidden, Message: "a symlink or a file in the path: refusing " + l}
			}
			prev, had := a.dirSpecs[d.Path]
			next := d
			if next.Owner == "" && had {
				next.Owner = prev.Owner
			}
			if a.belowWebRoot(d.Path) && !rootsAlone(next) && !(had && prev.Owner == next.Owner && prev.Mode == next.Mode) {
				if m, ok := a.mountAtOrBelow(d.Path); ok {
					return shareRefusal("making "+d.Path+" "+next.Owner+"'s", m)
				}
			}
		}
		created := make([]string, 0, len(req.Dirs))
		for _, d := range req.Dirs {
			a.dirs = append(a.dirs, d.Path)
			if prev, had := a.dirSpecs[d.Path]; had && d.Owner == "" {
				d.Owner = prev.Owner
			}
			a.dirSpecs[d.Path] = d
			created = append(created, d.Path)
			if d.Owner != "" {
				delete(a.KeptHomes, filepath.Clean(d.Path)) // the home is its account's now
			}
		}
		return agent.EnsureDirsResponse{Created: created}

	case "/v1/paths/remove":
		var req agent.RemovePathsRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if err := agent.CheckReloads(req.Reload); err != nil {
			return err
		}
		for _, p := range req.Paths {
			if refused(p) {
				return refusal(p)
			}
			if a.belowWebRoot(p) {
				if m, ok := a.mountAtOrBelow(p); ok {
					return shareRefusal("removing "+p, m)
				}
				// rmdir of a directory something is mounted on
				if a.mountedOn(filepath.Clean(p)) {
					return &agent.Error{Status: http.StatusInternalServerError, Message: "remove " + p, Output: "device or resource busy"}
				}
			}
		}
		a.removed = append(a.removed, req.Paths...)
		for _, p := range req.Paths {
			delete(a.dirSpecs, p)
			delete(a.symlinks, p)
		}
		// A real agent reports only what existed, and the panel acts on that
		// (a removed pool means the old php-fpm has to be reloaded). The fake
		// knows what it wrote, so it answers the same way; a directory
		// removed with recursive takes what the fake wrote in it along.
		gone := []string{}
		for _, p := range req.Paths {
			had := false
			if _, ok := a.files[p]; ok {
				delete(a.files, p)
				had = true
			}
			if req.Recursive {
				for f := range a.files {
					if strings.HasPrefix(f, filepath.Clean(p)+"/") {
						delete(a.files, f)
						had = true
					}
				}
			}
			if had {
				gone = append(gone, p)
			}
		}
		// Like the agent: the units reload only when something went; one
		// RestartFails names fails after the removal, as the agent says.
		if len(gone) > 0 {
			for _, u := range req.Reload {
				if out, ok := a.RestartFails[systemd.UnitName(u)]; ok {
					a.unitFailed(systemd.UnitName(u))
					return &agent.Error{Status: http.StatusInternalServerError, Message: "paths removed but reload of " + u + " failed", Output: out}
				}
				a.startInstance(u)
			}
		}
		return agent.RemovePathsResponse{Removed: gone}

	case "/v1/group/ensure":
		return agent.EnsureGroupResponse{GID: 3000, Created: true}

	case "/v1/user/ensure":
		var req agent.EnsureUnixUserRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		home := req.Home
		if home == "" {
			home = "/var/www/" + req.Login
		}
		// Like the agent: the user is made once, and made again only after
		// its removal.
		created := !a.unixUsers[req.Login]
		a.unixUsers[req.Login] = true
		return agent.EnsureUnixUserResponse{UID: 1500, GID: 1500, Home: home, Created: created, HomeKept: req.CreateHome && !req.System && a.KeptHomes[home]}

	case "/v1/user/remove":
		// Like the agent: what a removal without the purge keeps is root's.
		var req agent.RemoveUnixUserRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		delete(a.unixUsers, req.Login)
		if !req.RemoveHome {
			return agent.RemoveUnixUserResponse{Removed: true, HomeRetired: true, LogsRetired: true}
		}
		return agent.RemoveUnixUserResponse{Removed: true, HomeRemoved: true}

	case "/v1/service":
		var req agent.ServiceRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		unit := systemd.UnitName(req.Unit)
		// Like the agent: templates' instances, targets and root shells
		// only report their state.
		if err := agent.CheckService(unit, req.Action); err != nil {
			return err
		}
		if out, ok := a.ServiceFails[unit+" "+req.Action]; ok {
			return &agent.Error{Status: http.StatusBadGateway, Message: out, Output: out}
		}
		if strings.HasSuffix(unit, ".mount") {
			return a.mountService(unit, req.Action)
		}
		if strings.Contains(unit, "@") {
			return a.instanceService(unit, req.Action)
		}
		// Like systemd: a run of the package manager's transient unit is
		// gone once it ended, unless a test says it still goes on
		// (ActiveState).
		if strings.HasPrefix(unit, agent.PkgUnitPrefix) {
			st := systemd.Status{Unit: unit, LoadState: "not-found", ActiveState: "inactive", SubState: "dead"}
			if v, ok := a.ActiveState[unit]; ok {
				st.LoadState, st.ActiveState, st.SubState = "loaded", v, "start"
			}
			return agent.ServiceResponse{Status: st}
		}
		if (unit == mailpolicy.SocketUnitUnix || unit == mailpolicy.SocketUnitInet) && a.MailPolicyGone {
			switch {
			case req.Action == "restart" && a.units[mailpolicy.Unit] != "stop":
				return &agent.Error{Status: http.StatusBadGateway, Message: "restart " + unit + " failed", Output: "Socket service " + mailpolicy.Unit + " already active, refusing."}
			case req.Action == "restart":
				a.MailPolicyGone = a.MailPolicyStaysGone // bound anew
			}
		}
		if unit == mailpolicy.GuardUnit && (req.Action == "reload" || req.Action == "restart" || req.Action == "reload-or-restart") {
			a.MailGuardGone = false
		}
		if unit != "" && req.Action != "" && req.Action != "status" {
			a.units[unit] = req.Action
			a.actions = append(a.actions, unit+" "+req.Action)
		}
		state := "active"
		if req.Action == "stop" || req.Action == "disable" {
			state = "inactive"
		}
		if v, ok := a.ActiveState[unit]; ok && (req.Action == "" || req.Action == "status") {
			state = v
		} else if a.Dormant[unit] && a.units[unit] == "" {
			state = "inactive"
		}
		fileState := "enabled"
		if v, ok := a.UnitFileState[unit]; ok {
			fileState = v
		}
		load := "loaded"
		if l, ok := a.LoadState[unit]; ok {
			load = l
		}
		a.restarted(unit, req.Action)
		a.followed(unit, req.Action)
		return agent.ServiceResponse{Status: systemd.Status{Unit: unit, LoadState: load, ActiveState: state, SubState: "running", UnitFileState: fileState, BinaryReplaced: a.BinaryReplaced[unit] && state == "active", ActiveSince: a.ActiveSince[unit], LibSSLDeleted: a.LibSSLDeleted[unit], ReloadRefused: a.ReloadRefused[unit]}}

	case "/v1/pkg":
		var req agent.PkgRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		switch req.Action {
		case "candidates":
			return a.candidates(req.Packages)
		case "upgrade":
			return a.upgrade(req.Packages)
		}
		versions := map[string]string{}
		for _, p := range req.Packages {
			if !a.MissingPackages[p] && (req.Action != "query" || !a.NotInstalled[p]) {
				versions[p] = "1.0-test"
				if v, ok := a.PackageVersions[p]; ok {
					versions[p] = v
				}
			}
		}
		if req.Action == "install" {
			for _, p := range req.Packages {
				delete(a.MissingTools, p)
				delete(a.NotInstalled, p)
				for _, f := range a.PackageFiles[p] {
					a.Stat[f] = false
				}
			}
		}
		out, ok := a.PkgOutput[req.Action]
		if req.Action == "available" {
			if !ok {
				if conflict := a.aptConflict(); conflict != "" {
					// apt-cache policy reads the sources as apt-get update does
					return agent.PkgResponse{Available: map[string]string{}, Output: conflict + "\n"}
				}
				out = a.aptPolicy(req.Packages, versions)
			}
			return agent.PkgResponse{Available: versions, Output: out}
		}
		if !ok {
			out = "ok"
		}
		if req.Action == "update-index" {
			a.aptUpdated(out, true)
		}
		return agent.PkgResponse{Installed: versions, Output: out}

	case "/v1/users/kept":
		return agent.KeptFilesResponse{Entries: append([]agent.KeptFile{}, a.Kept...)}

	case "/v1/dir/list":
		var req agent.ListDirRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if err := agent.CheckListDir(req.Path); err != nil {
			return err
		}
		out := agent.ListDirResponse{Entries: []agent.ListDirEntry{}}
		for _, name := range a.DirEntries[req.Path] {
			out.Entries = append(out.Entries, agent.ListDirEntry{Name: name})
		}
		if len(out.Entries) == 0 && strings.Contains(req.Path+"/", "/fpm/monopanel/") {
			for _, name := range a.filesIn(filepath.Clean(req.Path)) {
				out.Entries = append(out.Entries, agent.ListDirEntry{Name: name, IsDir: !strings.Contains(name, ".")})
			}
		}
		return out

	case "/v1/panel/install":
		var req agent.InstallPanelRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		return agent.InstallPanelResponse{Unit: "monopanel-update.service", Started: true, Signed: req.Sig != ""}

	case "/v1/panel/config":
		// Like the real agent: the panel keys only, edited in the file the
		// panel names (a temporary config.yaml in tests), the rest untouched.
		var req agent.PanelConfigRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		a.panel = append(a.panel, req)
		for k := range req.Set {
			if !config.IsPanelKey(k) {
				return &agent.Error{Status: http.StatusForbidden, Message: k + " cannot be changed through the agent"}
			}
		}
		resp := agent.PanelConfigResponse{Path: req.Path, Changed: []string{}}
		if req.Path == "" {
			return resp
		}
		old, err := os.ReadFile(req.Path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return &agent.Error{Status: http.StatusInternalServerError, Message: err.Error()}
		}
		out, changed, err := config.EditPanelKeys(old, req.Set)
		if err != nil {
			return &agent.Error{Status: http.StatusUnprocessableEntity, Message: err.Error()}
		}
		if len(changed) > 0 {
			if err := os.WriteFile(req.Path, out, 0o640); err != nil {
				return &agent.Error{Status: http.StatusInternalServerError, Message: err.Error()}
			}
			resp.Changed = changed
		}
		return resp

	case "/v1/runas":
		var req agent.RunAsUserRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		a.runas = append(a.runas, req)
		if a.RunAsHook != nil {
			if res := a.RunAsHook(req); res != nil {
				return *res
			}
		}
		if len(req.Args) > 0 && req.Args[0] == "htaccess" {
			return agent.RunAsUserResponse{StdoutBase64: base64.StdEncoding.EncodeToString([]byte("{}"))} // no folder is closed
		}
		return agent.RunAsUserResponse{}

	case "/v1/phpmyadmin":
		// The agent's checks of the request; the files and tickets go
		// where the agent puts them (internal/phpmyadmin), with its owners.
		var req agent.PhpMyAdminRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if err := agent.CheckPhpMyAdminRequest(&req); err != nil {
			var ae *agent.Error
			if errors.As(err, &ae) {
				return ae
			}
			return &agent.Error{Status: http.StatusBadRequest, Message: err.Error()}
		}
		a.pma = append(a.pma, req)
		resp := agent.PhpMyAdminResponse{}
		switch req.Action {
		case "files":
			tree := phpmyadmin.Tree(req.Version)
			a.files[tree+"/"+phpmyadmin.ConfigFile] = agent.FileSpec{Path: tree + "/" + phpmyadmin.ConfigFile, Content: req.Config, Mode: 0o640, Owner: "root", Group: phpmyadmin.User}
			a.files[tree+"/"+phpmyadmin.SignonScript] = agent.FileSpec{Path: tree + "/" + phpmyadmin.SignonScript, Content: req.Signon, Mode: 0o644, Owner: "root", Group: "root"}
			resp.Written = []string{tree + "/" + phpmyadmin.ConfigFile, tree + "/" + phpmyadmin.SignonScript}
		case "ticket":
			p := phpmyadmin.TicketDir() + "/" + req.Name
			a.files[p] = agent.FileSpec{Path: p, Content: req.Content, Mode: 0o400, Owner: phpmyadmin.User, Group: phpmyadmin.User}
			resp.Written = []string{p}
		case "sweep":
			resp.Logouts, a.PMALogouts = a.PMALogouts, nil
			for _, n := range a.PMAOldTickets {
				if p := phpmyadmin.TicketDir() + "/" + n; a.hasFile(p) {
					delete(a.files, p)
					resp.Removed = append(resp.Removed, p)
				}
			}
			a.PMAOldTickets = nil
		}
		return resp

	case "/v1/tool":
		var req agent.ToolRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		a.tools = append(a.tools, req)
		if a.ToolRefuses != nil {
			if why := a.ToolRefuses(req); why != "" {
				return &agent.Error{Status: http.StatusForbidden, Message: why}
			}
		}
		if req.Check {
			return agent.ToolResponse{}
		}
		if a.MissingTools[req.Name] {
			return &agent.Error{Status: http.StatusBadRequest, Message: "tool not installed: " + req.Name}
		}
		if a.ToolHook != nil {
			if res := a.ToolHook(req); res != nil {
				return *res
			}
		}
		if out, ok := a.ToolOutput[req.Name]; req.Name == "nft" && !ok {
			return a.nft(req.Args)
		} else {
			return agent.ToolResponse{ExitCode: 0, Output: out}
		}

	case "/v1/guard/apply":
		var req agent.LocalGuardRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if len(req.Services) == 0 && !req.SMTP {
			a.LocalGuard = nil
			return agent.LocalGuardStatus{}
		}
		was := a.LocalGuard
		a.LocalGuard = &agent.LocalGuardStatus{Services: req.Services, SMTP: req.SMTP, Table: "loaded", Enabled: true}
		// A unit an administrator disabled stays so but for a request.
		if was != nil && !was.Enabled && !req.Enable {
			a.LocalGuard.Table, a.LocalGuard.Enabled = was.Table, false
		}
		return *a.LocalGuard

	case "/v1/guard/status":
		if a.LocalGuard == nil {
			return agent.LocalGuardStatus{}
		}
		st := *a.LocalGuard
		if a.LocalGuardError != "" {
			st.Table, st.Error = "", a.LocalGuardError
		}
		return st

	case "/v1/ssh/ports":
		if a.SSHPorts != nil {
			return *a.SSHPorts
		}
		return agent.SSHPortsResponse{Ports: []int{22}}

	case "/v1/stat":
		var req agent.StatRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		// Like the agent: it answers for the panel's trees alone.
		if err := agent.CheckStat(a.Config, req.Paths...); err != nil {
			return err
		}
		entries := make([]agent.StatEntry, 0, len(req.Paths))
		for _, p := range req.Paths {
			if t, ok := a.ModTime[p]; ok {
				entries = append(entries, agent.StatEntry{Path: p, Exists: true, Size: int64(len(a.ReadFile[p])), Mode: "-rw-r-----", ModTime: t.UTC().Format(time.RFC3339)})
				continue
			}
			if link := a.linkOnWay(p); link != "" {
				entries = append(entries, agent.StatEntry{Path: p, Blocked: "a symlink is in the way: refusing " + link})
				continue
			}
			if t, ok := a.StatLinks[p]; ok {
				entries = append(entries, agent.StatEntry{Path: p, Exists: true, Mode: "Lrwxrwxrwx", UID: a.StatUID[p], Link: t})
				continue
			}
			isDir, exists := a.Stat[p]
			if !exists {
				isDir, exists = a.Stat[p+"/"]
			}
			if _, wrote := a.files[filepath.Clean(p)]; !exists && wrote && a.StatWritten {
				exists = true
			}
			e := agent.StatEntry{Path: p, Exists: exists, IsDir: isDir, Mode: "0644", UID: a.StatUID[p]}
			if spec, wrote := a.files[filepath.Clean(p)]; wrote && a.StatWritten {
				e.Mode = os.FileMode(spec.Mode).String()
			}
			// What the fake made below the web root itself: a directory is
			// root's when dirs/ensure made it so, and one with a folder
			// mounted on it shows the folder, an account's.
			if !exists && a.belowWebRoot(p) {
				if d, ok := a.dirSpecs[filepath.Clean(p)]; ok {
					e.Exists, e.IsDir, e.Mode = true, true, "drwxr-xr-x"
					if !rootsAlone(agent.DirSpec{Owner: d.Owner}) || a.mountedOn(filepath.Clean(p)) {
						e.UID, e.GID = 1500, 1500
					}
				} else if t, ok := a.symlinks[filepath.Clean(p)]; ok {
					e.Exists, e.Mode, e.UID, e.GID, e.Link = true, "Lrwxrwxrwx", 1500, 1500, t
				}
			}
			entries = append(entries, e)
		}
		return agent.StatResponse{Entries: entries}

	case "/v1/file/read":
		var req agent.ReadFileRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if err := agent.CheckRead(a.Config, req.Path); err != nil {
			return err
		}
		c, ok := a.ReadFile[req.Path]
		if f, wrote := a.files[req.Path]; wrote {
			c, ok = f.Content, true
		}
		// Like the agent: a file that is not there is missing, not empty.
		return agent.ReadFileResponse{Content: c, Size: int64(len(c)), Missing: !ok}

	case "/v1/chown":
		var req agent.ChownRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if a.belowWebRoot(req.Path) {
			if m, ok := a.mountAtOrBelow(filepath.Clean(req.Path)); ok {
				return shareRefusal("handing "+req.Path+" to "+req.Owner, m)
			}
		}
		return agent.ChownResponse{Changed: 1}

	case "/v1/symlink/ensure":
		var req agent.EnsureSymlinkRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		p := filepath.Clean(req.Path)
		if a.belowWebRoot(p) {
			if m, ok := a.mountAtOrBelow(p); ok {
				return shareRefusal("a symlink at "+p, m)
			}
		}
		if _, dir := a.dirSpecs[p]; dir {
			return &agent.Error{Status: http.StatusForbidden, Message: "exists and is not a symlink: " + p}
		}
		was, had := a.symlinks[p]
		if had && was == req.Target {
			return agent.EnsureSymlinkResponse{}
		}
		a.symlinks[p] = req.Target
		return agent.EnsureSymlinkResponse{Changed: true, Was: was}

	case "/v1/user/password":
		// A hash set with chpasswd -e is what UnixShadow reads back later.
		var req agent.SetUnixPasswordRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if err := agent.CheckUnixPassword(req.Password); err != nil {
			return &agent.Error{Status: http.StatusBadRequest, Message: err.Error()}
		}
		if req.Encrypted {
			a.Shadow[req.Login] = req.Password
		}
		return map[string]any{}

	case "/v1/user/shadow":
		var req agent.UnixShadowRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if h, ok := a.Shadow[req.Login]; ok {
			return agent.UnixShadowResponse{Hash: h}
		}
		return agent.UnixShadowResponse{}

	case "/v1/system/info":
		return map[string]any{"hostname": cmp.Or(a.Hostname, "test-host"), "cpus": 2, "mem_total_bytes": a.MemTotalBytes, "container": a.Container}

	case "/v1/apache/ctl":
		// Like the agent: switching something of the distribution's Apache
		// on is refused.
		var req agent.ApacheCtlRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if _, err := agent.CheckApacheCtl(req.Action, req.Name); err != nil {
			var ae *agent.Error
			if errors.As(err, &ae) {
				return ae
			}
			return &agent.Error{Status: http.StatusForbidden, Message: err.Error()}
		}
		a.apacheCtls = append(a.apacheCtls, req)
		return agent.ApacheCtlResponse{Output: req.Action + " " + req.Name + ": done\n"}

	case "/v1/apache/legacy":
		// The real agent's reading, of the directory a test points it at:
		// on a host it is root's /etc/apache2/monopanel/sites.
		var req agent.ApacheLegacyRequest
		json.Unmarshal(body, &req) //nolint:errcheck // test double
		if a.ApacheLegacySites == "" {
			return agent.ApacheLegacyResponse{}
		}
		dir, err := filepath.EvalSymlinks(a.ApacheLegacySites)
		if err != nil {
			return agent.ApacheLegacyResponse{}
		}
		res, err := agent.ReadApacheLegacy(dir, req.Domain)
		if err != nil {
			var ae *agent.Error
			if errors.As(err, &ae) {
				return ae
			}
			return &agent.Error{Status: http.StatusInternalServerError, Message: err.Error()}
		}
		return res
	}
	return map[string]any{}
}

// instanceState is what the fake knows of a template instance.
type instanceState struct{ active, enabled bool }

// instanceConfigured tells whether the unit has what it needs to start: an
// account's Apache its httpd.conf, its own php-fpm its php-fpm.conf and a
// pool. The caller holds mu.
func (a *Agent) instanceConfigured(unit string) bool {
	if login, ok := confcheck.ApacheInstanceLoginOf(unit); ok {
		_, has := a.files[confcheck.ApacheInstanceConf(login)]
		return has
	}
	if v, login, ok := osprofile.FPMAccountOf(unit); ok {
		dir := fpmAccountsDir(v) + "/" + login
		_, has := a.files[dir+"/php-fpm.conf"]
		return has && len(a.filesIn(dir+"/pool.d")) > 0
	}
	return true
}

// fpmAccountsDir holds the accounts' own php-fpm of a branch.
func fpmAccountsDir(version string) string { return "/etc/php/" + version + "/fpm/monopanel" }

// filesIn names what the fake wrote right below dir, directories included.
// The caller holds mu.
func (a *Agent) filesIn(dir string) []string {
	names := map[string]bool{}
	for p := range a.files {
		if rest, ok := strings.CutPrefix(p, dir+"/"); ok {
			name, _, _ := strings.Cut(rest, "/")
			names[name] = true
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// followed has the accounts' own php-fpm of a branch follow what happened to
// the branch's unit, as their unit has systemd do it (PartOf,
// ReloadPropagatedFrom, WantedBy; packaging/systemd). The caller holds mu.
func (a *Agent) followed(unit, action string) {
	rest, ok := strings.CutPrefix(systemd.UnitName(unit), "php")
	version, ok2 := strings.CutSuffix(rest, "-fpm.service")
	if !ok || !ok2 {
		return
	}
	for u, st := range a.instances {
		if v, _, ok := osprofile.FPMAccountOf(u); !ok || v != version {
			continue
		}
		switch action {
		case "stop":
			st.active = false
		case "start":
			st.active = st.active || st.enabled && a.instanceConfigured(u)
		case "restart", "reload", "reload-or-restart", "try-reload-or-restart", "try-restart":
			if st.active {
				st.active = a.instanceConfigured(u)
			}
		default:
			continue
		}
		a.restarted(u, action)
	}
}

// startInstance starts a template instance that config/apply or
// paths/remove reloads (reload-or-restart starts a stopped unit). The caller
// holds mu.
func (a *Agent) startInstance(unit string) {
	if !strings.Contains(unit, "@") {
		return
	}
	unit = systemd.UnitName(unit)
	st := a.instance(unit)
	st.active = a.instanceConfigured(unit)
}

// instance is the state of a template instance, inactive and disabled until
// the panel acts on it. The caller holds mu.
func (a *Agent) instance(unit string) *instanceState {
	st, ok := a.instances[unit]
	if !ok {
		st = &instanceState{}
		a.instances[unit] = st
	}
	return st
}

// instanceService is /v1/service for a template instance. The caller holds
// mu.
func (a *Agent) instanceService(unit, action string) any {
	st := a.instance(unit)
	switch action {
	case "start", "restart", "reload-or-restart":
		st.active = a.instanceConfigured(unit)
	case "reload":
		if !st.active {
			return &agent.Error{Status: http.StatusBadGateway, Message: "reload " + unit + " failed", Output: "Unit " + unit + " is not active."}
		}
	case "stop":
		st.active = false
	case "enable":
		st.enabled = true
	case "disable":
		st.enabled = false
	}
	if action != "" && action != "status" {
		a.units[unit] = action
		a.actions = append(a.actions, unit+" "+action)
	}
	a.restarted(unit, action)
	status := systemd.Status{Unit: unit, LoadState: "loaded", ActiveState: "inactive", SubState: "dead", UnitFileState: "disabled"}
	if l, ok := a.LoadState[unit]; ok {
		status.LoadState = l
	}
	if st.active {
		status.ActiveState, status.SubState = "active", "running"
		status.BinaryReplaced = a.BinaryReplaced[unit]
	}
	if st.enabled {
		status.UnitFileState = "enabled"
	}
	return agent.ServiceResponse{Status: status}
}

// InstanceState tells whether a template instance runs and is enabled.
func (a *Agent) InstanceState(unit string) (active, enabled bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if st, ok := a.instances[unit]; ok {
		return st.active, st.enabled
	}
	return false, false
}

// SetInstance puts a template instance in a state: the one a host was left
// in.
func (a *Agent) SetInstance(unit string, active, enabled bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.instances[unit] = &instanceState{active: active, enabled: enabled}
}

// SetFail has every call of path fail with message from now on ("" forgets
// it): from a SetBefore hook, the call it was asked about too.
func (a *Agent) SetFail(path, message string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if message == "" {
		delete(a.Fail, path)
		return
	}
	a.Fail[path] = message
}

// SetBefore has fn run ahead of every call the fake answers (path and body
// as they came), outside its lock: a test can hold one call back while
// others go on. nil removes it.
func (a *Agent) SetBefore(fn func(path string, body []byte)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.before = fn
}

// ApacheCtls returns the /v1/apache/ctl calls the fake ran.
func (a *Agent) ApacheCtls() []agent.ApacheCtlRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]agent.ApacheCtlRequest{}, a.apacheCtls...)
}

// Calls returns the recorded requests.
func (a *Agent) Calls() []Call {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Call{}, a.calls...)
}

// Called reports whether the endpoint was called at least once.
func (a *Agent) Called(path string) bool {
	for _, c := range a.Calls() {
		if c.Path == path {
			return true
		}
	}
	return false
}

// LastCall returns the most recent request to an endpoint.
func (a *Agent) LastCall(path string) (Call, bool) {
	calls := a.Calls()
	for i := len(calls) - 1; i >= 0; i-- {
		if calls[i].Path == path {
			return calls[i], true
		}
	}
	return Call{}, false
}

// File returns the content last written to a path, and whether it was written.
func (a *Agent) File(path string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, ok := a.files[path]
	if ok && f.Content == "" && f.ContentBase64 != "" {
		if raw, err := base64.StdEncoding.DecodeString(f.ContentBase64); err == nil {
			return string(raw), true
		}
	}
	return f.Content, ok
}

// FileSpec returns how a path was last written (content, mode, owner), and
// whether it was.
func (a *Agent) FileSpec(path string) (agent.FileSpec, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, ok := a.files[path]
	return f, ok
}

// Chmod gives a written file another mode, as another version of the panel
// or an administrator would.
func (a *Agent) Chmod(path string, mode uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if f, ok := a.files[path]; ok {
		f.Mode = mode
		a.files[path] = f
	}
}

// FileContaining returns the content of the first written file whose path
// contains the substring; handy when the exact layout is not the point.
func (a *Agent) FileContaining(substr string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for p, f := range a.files {
		if strings.Contains(p, substr) {
			return f.Content, true
		}
	}
	return "", false
}

// Files returns every written path.
func (a *Agent) Files() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, 0, len(a.files))
	for p := range a.files {
		out = append(out, p)
	}
	return out
}

// Removed returns every path the panel asked to remove.
func (a *Agent) Removed() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string{}, a.removed...)
}

// UnitAction returns the last action requested for a systemd unit.
func (a *Agent) UnitAction(unit string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.units[unit]
}

// ServiceActions returns the actions asked of /v1/service, "<unit> <action>"
// in the order they came; status queries are left out.
func (a *Agent) ServiceActions() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string{}, a.actions...)
}

// RunAs returns the recorded run-as-user (fsop) invocations.
func (a *Agent) RunAs() []agent.RunAsUserRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]agent.RunAsUserRequest{}, a.runas...)
}

// PanelConfigs returns the recorded changes of config.yaml (/v1/panel/config).
func (a *Agent) PanelConfigs() []agent.PanelConfigRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]agent.PanelConfigRequest{}, a.panel...)
}

// SiteLogs returns the names of the site logs the panel had the agent
// prepare for an account, sorted.
func (a *Agent) SiteLogs(login string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []string{}
	for n := range a.siteLogs[login] {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// SiteLogsRemoved returns the logins whose log directory the panel had the
// agent remove, and "<login>/<domain>" for one site's logs.
func (a *Agent) SiteLogsRemoved() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string{}, a.siteLogsGone...)
}

// PhpMyAdmin returns the /v1/phpmyadmin requests in the order they came.
func (a *Agent) PhpMyAdmin() []agent.PhpMyAdminRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]agent.PhpMyAdminRequest{}, a.pma...)
}

// ConfigSets are the configuration sets applied so far, in order.
func (a *Agent) ConfigSets() []agent.ApplyConfigSetRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]agent.ApplyConfigSetRequest{}, a.sets...)
}

// Tools returns the recorded tool invocations.
func (a *Agent) Tools() []agent.ToolRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]agent.ToolRequest{}, a.tools...)
}

// Reset clears the recorded calls, keeping the configured behaviour.
func (a *Agent) Reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = nil
	a.files = map[string]agent.FileSpec{}
	a.aptRead = map[string]bool{}
	a.removed = nil
	a.units = map[string]string{}
	a.actions = nil
	a.instances = map[string]*instanceState{}
	a.apacheCtls = nil
	a.dirs = nil
	a.dirSpecs = map[string]agent.DirSpec{}
	a.symlinks = map[string]string{}
	a.mounted = map[string]bool{}
	a.enabled = map[string]bool{}
	a.mountedAt = map[string]string{}
	a.busy = map[string]bool{}
	a.shares = map[string]string{}
	a.tools = nil
	a.upgraded = nil
	a.panel = nil
	a.siteLogs = map[string]map[string]bool{}
	a.siteLogsGone = nil
}

// DirSpec returns how dirs/ensure was last told to make a directory (an
// empty owner keeps the one told before), and whether it was.
func (a *Agent) DirSpec(path string) (agent.DirSpec, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	d, ok := a.dirSpecs[path]
	return d, ok
}

// Symlink returns the target of a symlink symlink/ensure made (and paths/remove
// did not take away since), and whether there is one.
func (a *Agent) Symlink(path string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.symlinks[path]
	return t, ok
}

// Mounted reports whether a folder is mounted by the name of its unit.
func (a *Agent) Mounted(unit string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.mounted[unit]
}

// SetUnit puts a unit file where the agent keeps the panel's units, enabled
// and, for a mount unit, mounted when asked: the state an older panel left.
func (a *Agent) SetUnit(name, content string, mounted bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := filepath.Join(unitDir, name)
	a.files[p] = agent.FileSpec{Path: p, Content: content, Mode: 0o644, Owner: "root", Group: "root"}
	a.enabled[name] = true
	a.mounted[name] = mounted
	if mounted {
		a.mountedAt[name] = unitWhere(content)
	}
}

// SetShare is what the agent keeps of a shared folder it bound — or took
// over from an older panel's unit as it started: its record, the folder
// mounted when asked (not after a reboot).
func (a *Agent) SetShare(where, what string, mounted bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	unit := agent.MountUnitName(where)
	a.shares[where] = what
	a.mounted[unit] = mounted
	if mounted {
		a.mountedAt[unit] = where
	} else {
		delete(a.mountedAt, unit)
	}
}

// Share returns the folder the agent recorded at the mount point where, and
// whether it did.
func (a *Agent) Share(where string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	what, ok := a.shares[where]
	return what, ok
}

// SetAccount replaces the lookup of the panel accounts the fake checks units
// and shared folders against (UnitHost.Account): a login it refuses is one
// the real agent no longer counts as a panel account (a member of a group
// of the system's, say).
func (a *Agent) SetAccount(account func(login string) (*agent.UnitAccount, error)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.UnitHost.Account = account
}

// SetBusy marks the folder mounted by the name unit as in use (a session
// with its working directory inside): unmounting it fails, and so does
// removing its mount point, until SetBusy(unit, false).
func (a *Agent) SetBusy(unit string, busy bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.busy[unit] = busy
}

// Unmount takes a mount away without its unit, as a reboot does with a
// mount whose unit is gone.
func (a *Agent) Unmount(unit string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.mounted[unit] = false
	delete(a.mountedAt, unit)
}

// mountedOn tells whether a started mount unit is mounted at p. The caller
// holds mu.
func (a *Agent) mountedOn(p string) bool {
	for unit, where := range a.mountedAt {
		if a.mounted[unit] && where == p {
			return true
		}
	}
	return false
}

// SetSymlink puts a symlink at p, as an account may in its own tree: the
// fake refuses to go through it below the web root, as the agent does.
func (a *Agent) SetSymlink(p, target string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.symlinks[filepath.Clean(p)] = target
}

// SetDir records a directory as dirs/ensure would have made it: the state an
// older panel left.
func (a *Agent) SetDir(d agent.DirSpec) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.dirSpecs[d.Path] = d
}

// mountService is /v1/service for a mount unit: one below the web root is
// never started, restarted, reloaded or enabled — the agent binds the shared
// folders itself — another needs its unit file; status says not-found for a
// unit that is neither written nor mounted, as systemd does, and loaded for
// a mount systemd found in the mount table. The caller holds mu.
func (a *Agent) mountService(unit, action string) any {
	f, has := a.files[filepath.Join(unitDir, unit)]
	switch action {
	case "start", "restart", "reload", "reload-or-restart", "enable":
		if strings.HasPrefix(unit, strings.TrimSuffix(agent.MountUnitName(a.UnitHost.WWWRoot), ".mount")+"-") {
			return &agent.Error{Status: http.StatusForbidden, Message: action + " of " + unit + " is not allowed: the agent binds the shared folders itself"}
		}
		if !has {
			return &agent.Error{Status: http.StatusBadGateway, Message: action + " " + unit + " failed", Output: "Unit " + unit + " not found."}
		}
		if action == "enable" {
			a.enabled[unit] = true
		} else {
			a.mounted[unit] = true
			a.mountedAt[unit] = unitWhere(f.Content)
		}
	case "stop":
		if a.mounted[unit] && a.busy[unit] {
			return &agent.Error{Status: http.StatusBadGateway, Message: "stop " + unit + " failed", Output: "umount: target is busy"}
		}
		a.mounted[unit] = false
		delete(a.mountedAt, unit)
	case "disable":
		a.enabled[unit] = false
	}
	if action != "" && action != "status" {
		a.units[unit] = action
	}
	st := systemd.Status{Unit: unit, LoadState: "not-found", ActiveState: "inactive", SubState: "dead"}
	if has {
		st.LoadState, st.UnitFileState = "loaded", "disabled"
		if a.enabled[unit] {
			st.UnitFileState = "enabled"
		}
	}
	if a.mounted[unit] {
		st.LoadState, st.ActiveState, st.SubState = "loaded", "active", "mounted"
	}
	return agent.ServiceResponse{Status: st}
}

// hasFile tells whether the fake keeps a file at p. The caller holds mu.
func (a *Agent) hasFile(p string) bool {
	_, ok := a.files[p]
	return ok
}

// mountPointRefusal is the agent's answer to a mount point whose way the
// panel made someone else's than root's, writable by others or a symlink;
// nil when it did not. The caller holds mu.
func (a *Agent) mountPointRefusal(where string) *agent.Error {
	root := filepath.Clean(a.UnitHost.WWWRoot)
	for p := filepath.Clean(where); strings.HasPrefix(p, root+"/"); p = filepath.Dir(p) {
		if _, link := a.symlinks[p]; link {
			return &agent.Error{Status: http.StatusForbidden, Message: "the mount point " + where + " is refused: " + p + " is a symlink"}
		}
		if d, ok := a.dirSpecs[p]; ok && !rootsAlone(d) {
			return &agent.Error{Status: http.StatusForbidden, Message: "the mount point " + where + " is refused: " + p + " is not root's alone"}
		}
	}
	return nil
}

// mountAtOrBelow returns a mount point at or below p the agent knows of: a
// shared folder it recorded, or a mount unit the fake keeps. The caller holds
// mu.
func (a *Agent) mountAtOrBelow(p string) (string, bool) {
	p = filepath.Clean(p)
	for w := range a.shares {
		if w == p || strings.HasPrefix(w, p+"/") {
			return w, true
		}
	}
	for path, f := range a.files {
		if filepath.Dir(path) != unitDir || !strings.HasSuffix(path, ".mount") {
			continue
		}
		if w := unitWhere(f.Content); w != "" && (w == p || strings.HasPrefix(w, p+"/")) {
			return w, true
		}
	}
	return "", false
}

// symlinkOnWay names a symlink the fake made at p or on the way to it. The
// caller holds mu.
func (a *Agent) symlinkOnWay(p string) string {
	for q := filepath.Clean(p); q != "/" && q != "."; q = filepath.Dir(q) {
		if _, ok := a.symlinks[q]; ok {
			return q
		}
	}
	return ""
}

func (a *Agent) belowWebRoot(p string) bool {
	return strings.HasPrefix(filepath.Clean(p), filepath.Clean(a.UnitHost.WWWRoot)+"/")
}

// linkOnWay is the symlink on the way to p, below the web root or in place of
// the mail store, which the agent does not go through, "" when there is none.
func (a *Agent) linkOnWay(p string) string {
	link := ""
	for d := filepath.Dir(filepath.Clean(p)); a.belowWebRoot(d) || strings.HasPrefix(d, "/var/mail/"); d = filepath.Dir(d) {
		_, there := a.StatLinks[d]
		_, made := a.symlinks[d]
		if there || made {
			link = d
		}
	}
	return link
}

// rootsAlone tells a directory spec that leaves it root's and writable by
// nobody else (an empty owner is taken for root's).
func rootsAlone(d agent.DirSpec) bool {
	return (d.Owner == "" || d.Owner == "root") && (d.Mode&0o1000 != 0 || d.Mode&0o022 == 0)
}

// shareRefusal is the agent's 409 for a change on the way to a mount point.
func shareRefusal(what, mount string) *agent.Error {
	return &agent.Error{Status: http.StatusConflict, Message: what + " is not allowed: the shared folder mounted at " + mount + " lies there; remove or move the shared folders first"}
}

// unitWhere is the Where= of a mount unit's text.
func unitWhere(content string) string {
	for _, line := range strings.Split(content, "\n") {
		if w, ok := strings.CutPrefix(strings.TrimSpace(line), "Where="); ok {
			return strings.TrimSpace(w)
		}
	}
	return ""
}

func readAll(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 4096)
	for {
		n, err := r.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			return buf, nil
		}
	}
}

// sameFileSpec tells whether writing b where a was written changes nothing:
// the same content, mode (0 is 0644, as the agent takes it) and owner.
func sameFileSpec(a, b agent.FileSpec) bool {
	mode := func(m uint32) uint32 {
		if m == 0 {
			return 0o644
		}
		return m
	}
	return a.Content == b.Content && a.ContentBase64 == b.ContentBase64 && mode(a.Mode) == mode(b.Mode) && a.Owner == b.Owner && a.Group == b.Group
}
