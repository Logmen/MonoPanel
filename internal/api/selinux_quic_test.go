package api

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/store"
)

// el9PortList is the part of EL9's `semanage port -l` that matters for
// udp/443: http_port_t on TCP only, the reserved range around it.
const el9PortList = `SELinux Port Type              Proto    Port Number

dns_port_t                     udp      53, 853
http_port_t                    tcp      80, 81, 443, 488, 8008, 8009, 8443, 9000
reserved_port_t                sctp     1-511
reserved_port_t                tcp      1-511
reserved_port_t                udp      1-511
unreserved_port_t              udp      1024-32767, 32768-60999, 61000-65535
`

// fakeSemanage answers `semanage port` as a host's policy store does for
// udp/443: listed with its type (the range of reserved_port_t, or its own
// entry once labelled), added once, modified once defined.
type fakeSemanage struct {
	mu sync.Mutex
	// typ is udp/443's own entry, "" while only the reserved range covers
	// it; base says that entry is the policy's own (EL10's http_port_t, or
	// another type), which an add finds "already defined".
	typ  string
	base bool
	// fail is the output of an add or a modify that fails.
	fail  string
	calls []string
}

func (fs *fakeSemanage) hook(req agentReq) *agentRes {
	if req.Name != "semanage" || len(req.Args) == 0 || req.Args[0] != "port" {
		return nil
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.calls = append(fs.calls, strings.Join(req.Args, " "))
	switch strings.Join(req.Args, " ") {
	case "port -l":
		list := el9PortList
		if fs.typ != "" {
			list += fs.typ + strings.Repeat(" ", 31-len(fs.typ)) + "udp      443\n"
		}
		return &agentRes{Output: list}
	case "port -a -t http_port_t -p udp 443":
		if fs.fail != "" {
			return &agentRes{ExitCode: 1, Output: fs.fail}
		}
		if fs.typ != "" {
			return &agentRes{ExitCode: 1, Output: "ValueError: Port udp/443 already defined\n"}
		}
		fs.typ = "http_port_t"
		return &agentRes{}
	case "port -m -t http_port_t -p udp 443":
		if fs.fail != "" {
			return &agentRes{ExitCode: 1, Output: fs.fail}
		}
		if fs.typ == "" {
			return &agentRes{ExitCode: 1, Output: "ValueError: Port udp/443 is not defined\n"}
		}
		fs.typ = "http_port_t"
		return &agentRes{}
	}
	return nil
}

// changes are the calls that add or modify a port's label.
func (fs *fakeSemanage) changes() []string {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	var out []string
	for _, c := range fs.calls {
		if !strings.HasPrefix(c, "port -l") {
			out = append(out, c)
		}
	}
	return out
}

func (fs *fakeSemanage) all() []string {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return append([]string{}, fs.calls...)
}

// label is udp/443's own entry now.
func (fs *fakeSemanage) label() string {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.typ
}

func (fs *fakeSemanage) set(f func(*fakeSemanage)) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	f(fs)
}

// withSELinux has the fixture's panel see SELinux in the mode ("1"
// enforcing, "0" permissive, "" not there at all) on an EL host.
func withSELinux(t *testing.T, mode string) {
	t.Helper()
	withOSRelease(t, elRelease)
	enforce := filepath.Join(t.TempDir(), "enforce")
	if mode != "" {
		if err := os.WriteFile(enforce, []byte(mode+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prev := selinuxEnforcePath
	selinuxEnforcePath = enforce
	t.Cleanup(func() { selinuxEnforcePath = prev })
}

// setEnforce switches the mode the panel sees ("" for no SELinux).
func setEnforce(t *testing.T, mode string) {
	t.Helper()
	if mode == "" {
		os.Remove(selinuxEnforcePath)
		return
	}
	if err := os.WriteFile(selinuxEnforcePath, []byte(mode+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// callIndex is the index of the first agent call to path whose body holds
// all of parts, -1 when none.
func callIndex(f *siteFixture, path string, parts ...string) int {
	for i, c := range f.agent.Calls() {
		if c.Path != path {
			continue
		}
		ok := true
		for _, p := range parts {
			ok = ok && strings.Contains(string(c.Body), p)
		}
		if ok {
			return i
		}
	}
	return -1
}

func siteStatus(t *testing.T, f *siteFixture, domain string) (string, string) {
	t.Helper()
	site, err := f.db.GetSiteByDomain(f.ctx, domain)
	if err != nil {
		t.Fatal(err)
	}
	return site.Status, site.LastError
}

// EL9's policy has udp/443 as reserved_port_t: before nginx gets its first
// QUIC listen the panel labels it http_port_t, and only then writes the
// site's server block; the next applies ask nothing again. The doctor's
// http3 line is content.
func TestHTTP3LabelsUDP443BeforeNginxListens(t *testing.T) {
	withSELinux(t, "1")
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	fs := &fakeSemanage{}
	f.agent.ToolHook = fs.hook
	http3Site(t, f, true)
	if st, why := siteStatus(t, f, "h3.example.com"); st != store.SiteActive {
		t.Fatalf("site %s: %s", st, why)
	}
	// One look at the policy, one label: the default servers synced right
	// after know it.
	if got := fs.all(); len(got) != 2 || got[0] != "port -l" || got[1] != "port -a -t http_port_t -p udp 443" {
		t.Fatalf("calls: %v", got)
	}
	label := callIndex(f, "/v1/tool", `"semanage"`, `"udp"`, `"-a"`)
	quic := callIndex(f, "/v1/config/apply", "443 quic")
	if label < 0 || quic < 0 || label > quic {
		t.Fatalf("the label (call %d) must come before nginx's first QUIC listen (call %d)", label, quic)
	}
	if log := f.lastJobLog("site.apply"); !strings.Contains(log, "selinux: udp/443 labelled http_port_t") {
		t.Errorf("job log:\n%s", log)
	}
	if !f.defaultQuic() {
		t.Error("the default servers hold no QUIC socket")
	}
	// Known from now on: an apply asks semanage nothing.
	n := len(fs.all())
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/sites/h3.example.com/apply", nil, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobDone {
		t.Fatalf("apply: %s", job.Error)
	}
	if got := fs.all()[n:]; len(got) != 0 {
		t.Errorf("asked again: %v", got)
	}
	if c := f.s.http3Check(f.ctx); c == nil || c.Status != "ok" {
		t.Errorf("doctor: %+v", c)
	}
}

// A site without HTTP/3, a host without SELinux, Debian: no semanage at all.
func TestHTTP3LabelOnlyWhereNeeded(t *testing.T) {
	withSELinux(t, "1")
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	fs := &fakeSemanage{}
	f.agent.ToolHook = fs.hook
	http3Site(t, f, false)
	if got := fs.all(); len(got) != 0 {
		t.Errorf("a site without HTTP/3 asked: %v", got)
	}

	// HTTP/3 on, but no certificate yet: the site listens on TCP alone and
	// nothing is labelled — until the certificate comes, whose apply gives
	// nginx the QUIC listen, the label first.
	c := newSiteFixture(t)
	c.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	cs := &fakeSemanage{}
	c.agent.ToolHook = cs.hook
	c.createSite(map[string]any{"domain": "h3.example.com", "user": "alex", "php_version": "8.4", "ssl": "auto", "http3": true})
	if got := cs.all(); len(got) != 0 {
		t.Errorf("a site without a certificate asked: %v", got)
	}
	if conf, _ := c.agent.File(c.s.siteNginxConf("h3.example.com")); conf == "" || strings.Contains(conf, " quic") {
		t.Fatalf("the site's server block without a certificate:\n%s", conf)
	}
	cert, key := testCert(t, "h3.example.com")
	c.call(http.MethodPost, "/certificates/import", map[string]any{"certificate": cert, "private_key": key}, http.StatusCreated, nil)
	c.settle()
	if conf, _ := c.agent.File(c.s.siteNginxConf("h3.example.com")); !strings.Contains(conf, "443 quic") {
		t.Fatalf("no QUIC listen once the certificate came:\n%s", conf)
	}
	label, quic := callIndex(c, "/v1/tool", `"semanage"`, `"udp"`, `"-a"`), callIndex(c, "/v1/config/apply", "443 quic")
	if label < 0 || label > quic {
		t.Errorf("the label (call %d) must come before nginx's first QUIC listen (call %d)", label, quic)
	}

	withSELinux(t, "")
	g := newSiteFixture(t)
	g.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	gs := &fakeSemanage{}
	g.agent.ToolHook = gs.hook
	http3Site(t, g, true)
	if got := gs.all(); len(got) != 0 {
		t.Errorf("SELinux off: %v", got)
	}

	withOSRelease(t, "ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n")
	setEnforce(t, "1")
	d := newSiteFixture(t)
	d.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	ds := &fakeSemanage{}
	d.agent.ToolHook = ds.hook
	http3Site(t, d, true)
	if got := ds.all(); len(got) != 0 {
		t.Errorf("Debian: %v", got)
	}
}

// EL10's policy has udp/443 as http_port_t: nothing is added.
func TestHTTP3LeavesAPolicyThatAllowsUDP443(t *testing.T) {
	withSELinux(t, "1")
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	fs := &fakeSemanage{typ: "http_port_t", base: true}
	f.agent.ToolHook = fs.hook
	http3Site(t, f, true)
	if st, why := siteStatus(t, f, "h3.example.com"); st != store.SiteActive {
		t.Fatalf("site %s: %s", st, why)
	}
	if got := fs.changes(); len(got) != 0 {
		t.Fatalf("added to a policy that has it: %v", got)
	}
	if got := fs.all(); len(got) != 1 {
		t.Errorf("looked up more than once: %v", got)
	}
	if log := f.lastJobLog("site.apply"); strings.Contains(log, "udp/443") {
		t.Errorf("job log:\n%s", log)
	}
	// Nothing fixed: the doctor's selinux line counts from midnight still.
	if v, _ := f.db.GetSetting(f.ctx, settingSELinuxRelabeledAt); v != "" {
		t.Errorf("the doctor counts from %s, though nothing was labelled", v)
	}
}

// udp/443 defined in the policy as something else: the add says "already
// defined", and the panel modifies it.
func TestHTTP3ModifiesADefinedUDP443(t *testing.T) {
	withSELinux(t, "1")
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	fs := &fakeSemanage{typ: "reserved_port_t", base: true}
	f.agent.ToolHook = fs.hook
	http3Site(t, f, true)
	if st, why := siteStatus(t, f, "h3.example.com"); st != store.SiteActive {
		t.Fatalf("site %s: %s", st, why)
	}
	if got := fs.changes(); len(got) != 2 || got[1] != "port -m -t http_port_t -p udp 443" {
		t.Fatalf("calls: %v", fs.all())
	}
}

// The label cannot be added on an enforcing host: the site's apply fails
// before anything is written, naming the cause and the command, and no
// QUIC listen reaches nginx — not the default servers either, when another
// site's apply syncs them. Once semanage works, the next apply goes through.
func TestHTTP3WithoutTheLabelAppliesNothing(t *testing.T) {
	withSELinux(t, "1")
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	fs := &fakeSemanage{fail: "libsemanage.semanage_commit_sandbox: Error while renaming /var/lib/selinux/targeted/active\n"}
	f.agent.ToolHook = fs.hook
	cert, key := testCert(t, "h3.example.com")
	f.call(http.MethodPost, "/certificates/import", map[string]any{"certificate": cert, "private_key": key}, http.StatusCreated, nil)
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/sites", map[string]any{"domain": "h3.example.com", "user": "alex", "php_version": "8.4", "ssl": "auto", "http3": true}, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobFailed {
		t.Fatalf("job %s", job.Status)
	}
	st, why := siteStatus(t, f, "h3.example.com")
	if st != store.SiteError || !strings.Contains(why, "udp/443") || !strings.Contains(why, "reserved_port_t") || !strings.Contains(why, quicPortFix) || !strings.Contains(why, "renaming") {
		t.Fatalf("site %s: %s", st, why)
	}
	if _, ok := f.agent.File(f.s.siteNginxConf("h3.example.com")); ok {
		t.Fatal("the site's server block was written")
	}
	f.createSite(map[string]any{"domain": "plain.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	for _, path := range f.agent.Files() {
		if conf, _ := f.agent.File(path); strings.Contains(conf, " quic") {
			t.Fatalf("a QUIC listen reached nginx in %s:\n%s", path, conf)
		}
	}
	if c := f.s.http3Check(f.ctx); c == nil || c.Status != "fail" || !strings.Contains(c.Detail, quicPortFix) || !strings.Contains(c.Detail, "reserved_port_t") {
		t.Fatalf("doctor: %+v", c)
	}

	fs.set(func(fs *fakeSemanage) { fs.fail = "" })
	f.call(http.MethodPost, "/sites/h3.example.com/apply", nil, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobDone {
		t.Fatalf("apply: %s", job.Error)
	}
	if st, why := siteStatus(t, f, "h3.example.com"); st != store.SiteActive {
		t.Fatalf("site %s: %s", st, why)
	}
	if !f.defaultQuic() {
		t.Error("the default servers hold no QUIC socket")
	}
}

// A permissive host denies nothing: a label that fails is a warning, the
// site applies, and the doctor warns before a switch to enforcing breaks
// nginx's reloads.
func TestHTTP3LabelFailsOnAPermissiveHost(t *testing.T) {
	withSELinux(t, "0")
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	fs := &fakeSemanage{fail: "ValueError: SELinux policy is not managed or store cannot be accessed.\n"}
	f.agent.ToolHook = fs.hook
	http3Site(t, f, true)
	if st, why := siteStatus(t, f, "h3.example.com"); st != store.SiteActive {
		t.Fatalf("site %s: %s", st, why)
	}
	if log := f.lastJobLog("site.apply"); !strings.Contains(log, "warning: SELinux lets nginx bind udp/443") || !strings.Contains(log, "permissive") {
		t.Errorf("job log:\n%s", log)
	}
	if c := f.s.http3Check(f.ctx); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "permissive") || !strings.Contains(c.Detail, quicPortFix) {
		t.Fatalf("doctor: %+v", c)
	}
	// Labelled on a permissive host as on an enforcing one.
	fs.set(func(fs *fakeSemanage) { fs.fail = "" })
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/sites/h3.example.com/apply", nil, http.StatusAccepted, &out)
	f.waitJob(out.JobID)
	if fs.label() != "http_port_t" {
		t.Fatalf("not labelled: %v", fs.all())
	}
}

// The doctor finds the label gone (semanage port -d by hand): it fails with
// the fix, and the next apply of a site with HTTP/3 labels it again.
func TestHTTP3DoctorFindsTheLabelGone(t *testing.T) {
	withSELinux(t, "1")
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	fs := &fakeSemanage{}
	f.agent.ToolHook = fs.hook
	http3Site(t, f, true)
	fs.set(func(fs *fakeSemanage) { fs.typ = "" })
	c := f.s.http3Check(f.ctx)
	if c == nil || c.Status != "fail" || !strings.Contains(c.Detail, "reserved_port_t") || !strings.Contains(c.Detail, "mp site apply") {
		t.Fatalf("doctor: %+v", c)
	}
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/sites/h3.example.com/apply", nil, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobDone {
		t.Fatalf("apply: %s", job.Error)
	}
	if got := fs.changes(); len(got) != 2 {
		t.Fatalf("not labelled again: %v", fs.all())
	}
	if c := f.s.http3Check(f.ctx); c == nil || c.Status != "ok" {
		t.Errorf("doctor: %+v", c)
	}
}

// A host an older panel left with HTTP/3 and no label: the start labels
// udp/443, reloads nginx so that it takes the files on disk, and applies
// again the sites whose apply failed as nginx kept its configuration — and
// only those. The next start finds the label and does nothing; nor does a
// start on a host without HTTP/3.
func TestSELinuxQUICRepairAtStart(t *testing.T) {
	withSELinux(t, "")
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	fs := &fakeSemanage{}
	f.agent.ToolHook = fs.hook
	http3Site(t, f, true)
	f.createSite(map[string]any{"domain": "other.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.createSite(map[string]any{"domain": "own.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	kept := "files applied but reload failed: " + agent.NginxKeptConfig + ": no new worker within 15s of the reload; nginx's error log says why"
	for domain, why := range map[string]string{"h3.example.com": kept, "other.example.com": kept, "own.example.com": "owner has no unix account yet"} {
		site, _ := f.db.GetSiteByDomain(f.ctx, domain)
		if err := f.db.SetSiteStatus(f.ctx, site.ID, store.SiteError, why); err != nil {
			t.Fatal(err)
		}
	}
	setEnforce(t, "1")
	f.agent.Reset()
	f.agent.ToolHook = fs.hook
	f.s.refreshSELinuxQUIC(f.ctx)
	f.settle()
	if got := fs.changes(); len(got) != 1 {
		t.Fatalf("label: %v", fs.all())
	}
	reloaded := false
	for _, set := range f.agent.ConfigSets() {
		if set.Origin == "selinux:quic" && len(set.TryReload) == 1 && set.TryReload[0] == "nginx.service" && set.Force {
			reloaded = true
		}
	}
	if !reloaded {
		t.Errorf("nginx not reloaded: %+v", f.agent.ConfigSets())
	}
	for domain, want := range map[string]string{"h3.example.com": store.SiteActive, "other.example.com": store.SiteActive, "own.example.com": store.SiteError} {
		if st, why := siteStatus(t, f, domain); st != want {
			t.Errorf("%s: %s (%s), want %s", domain, st, why, want)
		}
	}

	// The next start: the label is there.
	f.s.quicPortOK.Store(false)
	n := len(f.agent.ConfigSets())
	f.s.refreshSELinuxQUIC(f.ctx)
	if got := fs.changes(); len(got) != 1 {
		t.Errorf("labelled again: %v", fs.all())
	}
	if len(f.agent.ConfigSets()) != n {
		t.Errorf("reloaded again: %+v", f.agent.ConfigSets()[n:])
	}

	// nginx failed at boot on the QUIC listen: it starts; one an
	// administrator stopped stays stopped.
	for state, want := range map[string]string{"failed": "start", "inactive": ""} {
		g := newSiteFixture(t)
		g.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
		gs := &fakeSemanage{}
		g.agent.ToolHook = gs.hook
		setEnforce(t, "")
		http3Site(t, g, true)
		setEnforce(t, "1")
		g.agent.Reset()
		g.agent.ToolHook = gs.hook
		g.agent.SetActiveState("nginx.service", state)
		g.s.refreshSELinuxQUIC(g.ctx)
		if got := g.agent.UnitAction("nginx.service"); got != want || len(gs.changes()) != 1 {
			t.Errorf("nginx %s: %q, want %q (%v)", state, got, want, gs.all())
		}
	}

	// No site with HTTP/3: nothing asked.
	h := newSiteFixture(t)
	h.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	hs := &fakeSemanage{}
	h.agent.ToolHook = hs.hook
	h.createSite(map[string]any{"domain": "plain.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	h.s.refreshSELinuxQUIC(h.ctx)
	if got := hs.all(); len(got) != 0 {
		t.Errorf("without HTTP/3: %v", got)
	}
}

// selinuxPortType reads `semanage port -l` as the policy matches ports: the
// narrowest entry that covers the port, a local one where two are as narrow.
func TestSELinuxPortType(t *testing.T) {
	local := el9PortList + "http_port_t                    udp      443\n"
	for _, c := range []struct {
		name, list, proto string
		port              int
		want              string
	}{
		{"EL9", el9PortList, "udp", 443, "reserved_port_t"},
		{"labelled", local, "udp", 443, "http_port_t"},
		{"EL10", strings.Replace(el9PortList, "http_port_t                    tcp      80,", "http_port_t                    udp      80, 443\nhttp_port_t                    tcp      80,", 1), "udp", 443, "http_port_t"},
		{"modified over the policy's own", "dns_port_t udp 443\nhttp_port_t udp 443\n", "udp", 443, "http_port_t"},
		{"modified, local first", "http_port_t udp 443\ndns_port_t udp 443\n", "udp", 443, "http_port_t"},
		{"narrower than the range", "http_port_t udp 400-500\nfoo_port_t udp 443\n", "udp", 443, "foo_port_t"},
		{"in a range of the list", "http_port_t udp 80, 440-450\n", "udp", 443, "http_port_t"},
		{"tcp is not udp", el9PortList, "tcp", 443, "http_port_t"},
		{"another port", local, "udp", 444, "reserved_port_t"},
		{"nothing covers it", "http_port_t tcp 443\n", "udp", 443, ""},
		{"empty", "", "udp", 443, ""},
		{"garbage", "http_port_t udp x-y, 443x\n", "udp", 443, ""},
	} {
		if got := selinuxPortType(c.list, c.proto, c.port); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// At start the label comes first, before the steps that reload nginx with
// the default servers' QUIC sockets: those would label it themselves on
// the way, and the sites left in error would not be applied again.
func TestSELinuxQUICRepairIsTheFirstStep(t *testing.T) {
	withSELinux(t, "")
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	fs := &fakeSemanage{}
	f.agent.ToolHook = fs.hook
	http3Site(t, f, true)
	site, _ := f.db.GetSiteByDomain(f.ctx, "h3.example.com")
	if err := f.db.SetSiteStatus(f.ctx, site.ID, store.SiteError, "files applied but reload failed: "+agent.NginxKeptConfig+": no new worker within 15s of the reload"); err != nil {
		t.Fatal(err)
	}
	// The logs moved long ago: no move applies the site.
	f.listUnmoved()
	setEnforce(t, "1")
	f.s.defaultWith.Store(nil)
	sets := len(f.agent.ConfigSets())
	f.s.startupRefresh(f.ctx)
	f.settle()
	if st, why := siteStatus(t, f, "h3.example.com"); st != store.SiteActive {
		t.Fatalf("site %s: %s", st, why)
	}
	if got := fs.changes(); len(got) != 1 {
		t.Fatalf("label: %v", fs.all())
	}
	// nginx takes the label first: the default servers' check comes after.
	if all := f.agent.ConfigSets()[sets:]; len(all) == 0 || all[0].Origin != "selinux:quic" {
		origins := []string{}
		for _, c := range all {
			origins = append(origins, c.Origin)
		}
		t.Errorf("the start's first nginx change is not the reload with udp/443 labelled: %v", origins)
	}
}

// A host whose semanage went (policycoreutils-python-utils removed) gets it
// again from the apply of a site with HTTP/3 before it reads the policy; the
// doctor only reads, and says nothing it cannot tell.
func TestHTTP3InstallsSemanageForTheLabel(t *testing.T) {
	withSELinux(t, "1")
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	// The rule of the site log tree was added before semanage went.
	if err := f.db.SetSetting(f.ctx, settingSELinuxSiteLogs, f.s.selinuxSiteLogsContext()[0]); err != nil {
		t.Fatal(err)
	}
	f.agent.MissingTools = map[string]bool{"semanage": true}
	if c := f.s.quicPortCheck(f.ctx); c != nil {
		t.Errorf("doctor without semanage: %+v", c)
	}
	if i := callIndex(f, "/v1/pkg", "policycoreutils-python-utils"); i >= 0 {
		t.Fatal("the doctor installed semanage")
	}
	http3Site(t, f, true)
	if callIndex(f, "/v1/pkg", `"install"`, "policycoreutils-python-utils") < 0 {
		t.Fatal("semanage was not installed for the label")
	}
	// The fake's semanage stays missing: the apply fails on the second
	// look, naming the cause, and writes nothing.
	st, why := siteStatus(t, f, "h3.example.com")
	if st != store.SiteError || !strings.Contains(why, "tool not installed: semanage") || !strings.Contains(why, quicPortFix) {
		t.Fatalf("site %s: %s", st, why)
	}
	if _, ok := f.agent.File(f.s.siteNginxConf("h3.example.com")); ok {
		t.Fatal("the site's server block was written")
	}
}

// fakeAusearch answers `ausearch -m AVC -ts <since> --raw` from the records
// it holds, each at its time: "today" gets them all, a date and a time the
// ones from then on.
type fakeAusearch struct {
	mu      sync.Mutex
	records map[time.Time]string
}

func (fa *fakeAusearch) add(at time.Time, record string) {
	fa.mu.Lock()
	defer fa.mu.Unlock()
	fa.records[at] = record
}

func (fa *fakeAusearch) hook(req agentReq) *agentRes {
	if req.Name != "ausearch" || len(req.Args) < 4 || req.Args[2] != "-ts" {
		return nil
	}
	fa.mu.Lock()
	defer fa.mu.Unlock()
	var since time.Time
	if req.Args[3] != "today" {
		t, err := time.ParseInLocation("01/02/06 15:04:05", req.Args[3]+" "+req.Args[4], time.Local)
		if err != nil {
			return &agentRes{ExitCode: 1, Output: "Invalid start date (" + req.Args[3] + ")\n"}
		}
		since = t
	}
	var out []string
	for at, r := range fa.records {
		if !at.Before(since) {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return &agentRes{ExitCode: 1}
	}
	return &agentRes{Output: strings.Join(out, "\n") + "\n"}
}

// nameBindAVC is nginx's refusal of udp/443 at at, as the audit log holds it.
func nameBindAVC(at time.Time) string {
	return fmt.Sprintf(`type=AVC msg=audit(%d.100:300): avc:  denied  { name_bind } for  pid=1200 comm="nginx" src=443 scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:reserved_port_t:s0 tclass=udp_socket permissive=0`, at.Unix())
}

// The label fixes nginx's name_bind refusals: once it is added — at the
// start's repair, or by an apply — the doctor's selinux line counts the web
// server's denials from then on, as after a relabel, not the refusals of
// the reloads before it until midnight. A denial after the label is still
// reported.
func TestSELinuxQUICLabelMovesTheDoctorsCount(t *testing.T) {
	withSELinux(t, "")
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	fs := &fakeSemanage{}
	fa := &fakeAusearch{records: map[time.Time]string{}}
	hook := func(req agentReq) *agentRes {
		if r := fa.hook(req); r != nil {
			return r
		}
		return fs.hook(req)
	}
	f.agent.ToolHook = hook
	http3Site(t, f, true)
	setEnforce(t, "1")
	// Today's reloads were refused before the upgrade (a second back, so
	// that the label's own second, the doctor's start, comes after).
	before := time.Now().Truncate(time.Second).Add(-time.Second)
	fa.add(before, nameBindAVC(before))
	if c := f.s.selinuxCheck(f.ctx); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "1 denial") || !strings.Contains(c.Detail, "udp_socket, reserved_port_t") {
		t.Fatalf("the refusal before the label: %+v", c)
	}
	f.s.refreshSELinuxQUIC(f.ctx)
	f.settle()
	if got := fs.changes(); len(got) != 1 {
		t.Fatalf("label: %v", fs.all())
	}
	c := f.s.selinuxCheck(f.ctx)
	if c == nil || c.Status != "ok" || !strings.Contains(c.Detail, "no denials for the web server since the fix at") {
		t.Fatalf("the refusals the label fixed are still reported: %+v", c)
	}
	after := time.Now().Add(time.Second)
	fa.add(after, nameBindAVC(after))
	if c := f.s.selinuxCheck(f.ctx); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "1 denial") || !strings.Contains(c.Detail, "since the fix at") {
		t.Fatalf("a denial after the label: %+v", c)
	}

	// The apply of a site with HTTP/3 that labels the port moves it too.
	g := newSiteFixture(t)
	g.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	gs := &fakeSemanage{}
	g.agent.ToolHook = gs.hook
	http3Site(t, g, true)
	v, _ := g.db.GetSetting(g.ctx, settingSELinuxRelabeledAt)
	if at, err := time.Parse(time.RFC3339, v); err != nil || time.Since(at) > time.Minute {
		t.Fatalf("the apply's label does not move the doctor's count: %q", v)
	}
}
