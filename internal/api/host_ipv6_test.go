package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/config"
	"monopanel/internal/jobs"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
)

// fakeProcIPv6 is a /proc of the kernel's IPv6: if_inet6 where the kernel
// has the family (ifInet6), and each interface's disable_ipv6 ("" leaves
// the interface's directory without the file).
func fakeProcIPv6(t *testing.T, ifInet6 bool, disable map[string]string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	inet6, conf := filepath.Join(dir, "if_inet6"), filepath.Join(dir, "conf")
	if ifInet6 {
		if err := os.WriteFile(inet6, []byte("00000000000000000000000000000001 01 80 10 80       lo\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for iface, v := range disable {
		if err := os.MkdirAll(filepath.Join(conf, iface), 0o755); err != nil {
			t.Fatal(err)
		}
		if v == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(conf, iface, "disable_ipv6"), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return inet6, conf
}

// IPv6 is off where the kernel has no such family (ipv6.disable=1: no
// if_inet6, no conf) and where every interface has it switched off; on
// where one interface has it on — a network manager turns it on again for
// its interfaces whatever all and default say —, and where nothing can be
// told.
func TestIPv6UsableReadsTheKernelAndEveryInterface(t *testing.T) {
	for _, c := range []struct {
		name    string
		ifInet6 bool
		disable map[string]string
		want    bool
	}{
		{"ipv6.disable=1", false, nil, false},
		{"disable_ipv6 on every interface", true, map[string]string{"all": "1", "default": "1", "lo": "1", "eth0": "1"}, false},
		{"a network manager turned eth0 on again", true, map[string]string{"all": "1", "default": "1", "lo": "1", "eth0": "0"}, true},
		{"on for lo alone", true, map[string]string{"all": "1", "default": "1", "lo": "0", "eth0": "1"}, true},
		{"on, the global address not there yet", true, map[string]string{"all": "0", "default": "0", "lo": "0", "eth0": "0"}, true},
		{"all and default alone say off", true, map[string]string{"all": "1", "default": "1"}, true},
		{"an interface's setting unreadable", true, map[string]string{"lo": "1", "eth0": ""}, true},
		{"no conf to read", true, nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			inet6, conf := fakeProcIPv6(t, c.ifInet6, c.disable)
			if got := ipv6Usable(inet6, conf); got != c.want {
				t.Errorf("ipv6Usable = %v, want %v", got, c.want)
			}
		})
	}
}

// ipv6Host is a host with the mail server and four sites: one live on
// 2001:db8::10, one there whose last apply failed, one on IPv4 alone, and a
// suspended one on 2001:db8::11 — whose stub listens on IPv4 alone.
func ipv6Host(t *testing.T) *siteFixture {
	t.Helper()
	f := newMailFixtureOn(t, nil, func(f *siteFixture) {
		f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
		f.s.SetHostIPv6s(func() []string { return []string{"2001:db8::10", "2001:db8::11"} })
	})
	for _, d := range []string{"live.example.com", "broken.example.com"} {
		if site := f.createSite(map[string]any{"domain": d, "user": "alex", "php_version": "8.4", "ssl": "none"}); site.IPv6 != "2001:db8::10" {
			t.Fatalf("%s: ipv6 %q", d, site.IPv6)
		}
	}
	f.createSite(map[string]any{"domain": "four.example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "ipv6": "none"})
	f.createSite(map[string]any{"domain": "paused.example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "ipv6": "2001:db8::11"})
	f.siteAction("paused.example.com", "suspend")
	f.s.SetHostIPv6s(func() []string { return []string{"2001:db8::10"} })
	broken, err := f.db.GetSiteByDomain(f.ctx, "broken.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetSiteStatus(f.ctx, broken.ID, store.SiteError, "boom"); err != nil {
		t.Fatal(err)
	}
	return f
}

// justBootedFor has the host up for the uptime (/proc/uptime's first field).
func justBootedFor(t *testing.T, uptime string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "uptime")
	if err := os.WriteFile(p, []byte(uptime+" 1.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := uptimePath
	uptimePath = p
	t.Cleanup(func() { uptimePath = prev })
}

func siteConf(f *siteFixture, domain string) string {
	c, _ := f.agent.File("/etc/nginx/monopanel/sites/" + domain + ".conf")
	return c
}

// setsOf are the config/apply sets of an origin from the n-th on.
func setsOf(f *siteFixture, n int, origin string) []agent.ApplyConfigSetRequest {
	var out []agent.ApplyConfigSetRequest
	for _, s := range f.agent.ConfigSets()[n:] {
		if s.Origin == origin {
			out = append(out, s)
		}
	}
	return out
}

// A host with IPv6 that was rendered for it — every host before this version
// — renders nothing again at a start: no file, no reload, no restart, and
// no state is written.
func TestIPv6FollowLeavesAnUnchangedHostAlone(t *testing.T) {
	f := ipv6Host(t)
	sets, acts := len(f.agent.ConfigSets()), len(f.agent.ServiceActions())
	f.s.followIPv6(f.ctx)
	if got := f.agent.ConfigSets()[sets:]; len(got) > 0 {
		t.Errorf("an unchanged host got files written: %+v", got)
	}
	if got := f.agent.ServiceActions()[acts:]; len(got) > 0 {
		t.Errorf("an unchanged host got services acted on: %v", got)
	}
	if _, err := f.db.GetSetting(f.ctx, settingIPv6Rendered); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the state was written on an unchanged host: %v", err)
	}
	// Off, rendered for off: nothing either.
	if err := f.db.SetSetting(f.ctx, settingIPv6Rendered, "off"); err != nil {
		t.Fatal(err)
	}
	f.s.SetIPv6(func() bool { return false })
	f.s.followIPv6(f.ctx)
	if got := f.agent.ConfigSets()[sets:]; len(got) > 0 {
		t.Errorf("a host off and rendered for off got files written: %+v", got)
	}
}

// A reboot with IPv6 off: at its start the panel takes the IPv6 listens out
// of every site's block in one set with one check of nginx — the live
// site's and the failed one's alike —, removes the default servers of IPv6
// addresses even right after boot, starts the nginx that failed, renders
// dovecot on * and postfix on IPv4 and starts them again, and remembers the
// state; the sites keep their addresses. A reboot with IPv6 back puts the
// live site's listens and the mail server back as they were, byte for byte,
// with the default server of its address — not there yet right after boot.
func TestIPv6FollowOffAndBack(t *testing.T) {
	f := ipv6Host(t)
	liveBefore, fourBefore := siteConf(f, "live.example.com"), siteConf(f, "four.example.com")
	mainBefore, _ := f.agent.File("/etc/postfix/main.cf")
	doveBefore, _ := f.agent.File("/etc/dovecot/dovecot.conf")
	if !strings.Contains(liveBefore, "listen [2001:db8::10]:80;") || !strings.Contains(siteConf(f, "broken.example.com"), "listen [2001:db8::10]:80;") {
		t.Fatalf("the sites do not listen on IPv6 to begin with:\n%s", liveBefore)
	}

	dir := f.s.defaultServersDir()
	f.agent.DirEntries = map[string][]string{dir: {"ip-203.0.113.10.conf", "ip-2001:db8::10.conf", "README"}}
	justBootedFor(t, "12.50")
	f.s.SetIPv6(func() bool { return false })
	f.s.SetHostIPv6s(func() []string { return nil })
	f.agent.SetActiveState("nginx.service", "failed")
	sets, acts := len(f.agent.ConfigSets()), len(f.agent.ServiceActions())
	f.s.followIPv6(f.ctx)

	for _, d := range []string{"live.example.com", "broken.example.com"} {
		c := siteConf(f, d)
		if strings.Contains(c, "listen [") || !strings.Contains(c, "listen 203.0.113.10:80;") {
			t.Errorf("%s with IPv6 off:\n%s", d, c)
		}
		if site, _ := f.db.GetSiteByDomain(f.ctx, d); site == nil || site.IPv6 != "2001:db8::10" {
			t.Errorf("%s lost its IPv6 address: %+v", d, site)
		}
	}
	if siteConf(f, "four.example.com") != fourBefore {
		t.Error("the IPv4-only site was rewritten")
	}
	got := setsOf(f, sets, "host:ipv6")
	// Reloaded while it runs alone: a reload-or-restart would start a nginx
	// an administrator stopped.
	if len(got) != 1 || len(got[0].Files) != 2 || len(got[0].Validate) != 1 || got[0].Validate[0][0] != "/usr/sbin/nginx" || !slices.Equal(got[0].TryReload, []string{"nginx.service"}) || len(got[0].Reload) > 0 {
		t.Fatalf("the blocks are not one set checked by nginx and reloaded while it runs: %+v", got)
	}
	if !slices.ContainsFunc(f.agent.Removed(), func(p string) bool { return strings.HasSuffix(p, "/ip-2001:db8::10.conf") }) {
		t.Errorf("the default server of the IPv6 address stays 12 s after a boot without IPv6: %v", f.agent.Removed())
	}
	if !slices.Contains(f.agent.ServiceActions()[acts:], "nginx.service start") {
		t.Errorf("the nginx that failed at boot was not started: %v", f.agent.ServiceActions()[acts:])
	}
	main, _ := f.agent.File("/etc/postfix/main.cf")
	dove, _ := f.agent.File("/etc/dovecot/dovecot.conf")
	if !strings.Contains(main, "\ninet_protocols = ipv4\n") || !strings.Contains(dove, "\nlisten = *\n") {
		t.Errorf("the mail server with IPv6 off:\n%s\n%s", main, dove)
	}
	if !restarted(f, acts, postfixService) || !restarted(f, acts, dovecotService) {
		t.Errorf("postfix and dovecot did not start again: %v", f.agent.ServiceActions()[acts:])
	}
	if v, _ := f.db.GetSetting(f.ctx, settingIPv6Rendered); v != "off" {
		t.Errorf("state %q, want off", v)
	}

	// The next start with IPv6 still off does nothing more.
	sets, acts = len(f.agent.ConfigSets()), len(f.agent.ServiceActions())
	f.s.followIPv6(f.ctx)
	if len(f.agent.ConfigSets()) != sets || len(f.agent.ServiceActions()) != acts {
		t.Errorf("a second start with IPv6 off rendered again: %+v %v", f.agent.ConfigSets()[sets:], f.agent.ServiceActions()[acts:])
	}

	// IPv6 back, its address not on the interface yet.
	f.agent.SetActiveState("nginx.service", "")
	f.s.SetIPv6(func() bool { return true })
	sets, acts = len(f.agent.ConfigSets()), len(f.agent.ServiceActions())
	f.s.followIPv6(f.ctx)
	if c := siteConf(f, "live.example.com"); c != liveBefore {
		t.Errorf("the live site with IPv6 back differs from before:\n%s\n--- before\n%s", c, liveBefore)
	}
	if c := siteConf(f, "broken.example.com"); strings.Contains(c, "listen [") {
		t.Errorf("the failed site was rendered again: its owner's apply does that:\n%s", c)
	}
	if c, _ := f.agent.File(filepath.Join(dir, "ip-2001:db8::10.conf")); !strings.Contains(c, "listen [2001:db8::10]:80 default_server;") {
		t.Errorf("no default server for the site's IPv6 address with IPv6 back:\n%s", c)
	}
	// The live site's block and its address's default server, one check.
	got = setsOf(f, sets, "host:ipv6")
	if len(got) != 1 || len(got[0].Files) != 2 || len(got[0].Validate) != 1 || !slices.Equal(got[0].TryReload, []string{"nginx.service"}) || len(got[0].Reload) > 0 {
		t.Fatalf("IPv6 back: %+v", got)
	}
	main, _ = f.agent.File("/etc/postfix/main.cf")
	dove, _ = f.agent.File("/etc/dovecot/dovecot.conf")
	// Postfix's limits leave the address out once it comes (followIPv6Addrs).
	if main != strings.Replace(mainBefore, " [2001:db8::10] [2001:db8::11]\n", "\n", 1) || main == mainBefore || dove != doveBefore {
		t.Errorf("the mail server with IPv6 back differs from before:\n%s\n%s", main, dove)
	}
	if !restarted(f, acts, postfixService) || !restarted(f, acts, dovecotService) {
		t.Errorf("postfix and dovecot did not start again with IPv6 back: %v", f.agent.ServiceActions()[acts:])
	}
	if slices.Contains(f.agent.ServiceActions()[acts:], "nginx.service start") {
		t.Errorf("a nginx that runs was started: %v", f.agent.ServiceActions()[acts:])
	}
	if v, _ := f.db.GetSetting(f.ctx, settingIPv6Rendered); v != "on" {
		t.Errorf("state %q, want on", v)
	}
}

// A follow whose check of nginx fails leaves the sites' state as it was —
// the next start tries again, and the sites wait for it — and the mail
// server follows all the same: renderMail takes the host's state of now,
// and dovecot, which failed at boot on listen = *, ::, is not left down
// for a site's block. The doctor names the part behind, the nginx files.
func TestIPv6FollowThatFailsIsTriedAgain(t *testing.T) {
	f := ipv6Host(t)
	f.s.SetIPv6(func() bool { return false })
	f.s.SetHostIPv6s(func() []string { return nil })
	f.agent.CheckFails = map[string]string{"/usr/sbin/nginx": "nginx: [emerg] unknown directive \"brotli\""}
	acts := len(f.agent.ServiceActions())
	f.s.followIPv6(f.ctx)
	if _, err := f.db.GetSetting(f.ctx, settingIPv6Rendered); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a follow whose nginx part failed was remembered for the sites: %v", err)
	}
	if !restarted(f, acts, dovecotService) || !restarted(f, acts, postfixService) {
		t.Errorf("the mail server did not follow a change whose nginx part failed: %v", f.agent.ServiceActions()[acts:])
	}
	if dove, _ := f.agent.File("/etc/dovecot/dovecot.conf"); !strings.Contains(dove, "\nlisten = *\n") {
		t.Errorf("dovecot with IPv6 off:\n%s", dove)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingIPv6MailRendered); v != "off" {
		t.Errorf("mail state %q, want off", v)
	}
	if c := f.s.ipv6Check(f.ctx); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "the sites' nginx files are not rendered without it yet") || strings.Contains(c.Detail, "mail server") {
		t.Errorf("doctor after a failed follow of nginx: %+v", c)
	}
	f.s.refreshSiteConfigs(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingSitesRendered); v != "" {
		t.Errorf("the sites were compared before their blocks followed the change (version %q)", v)
	}

	f.agent.CheckFails = nil
	acts = len(f.agent.ServiceActions())
	f.s.followIPv6(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingIPv6Rendered); v != "off" {
		t.Errorf("state %q after the next start, want off", v)
	}
	if restarted(f, acts, dovecotService) || restarted(f, acts, postfixService) {
		t.Errorf("the mail server, followed already, started again: %v", f.agent.ServiceActions()[acts:])
	}
}

// The start-up refresh does not compare the sites with the templates while
// their blocks are rendered for another IPv6 state: their applies, each
// checked with the others' IPv6 listens, would fail one after another.
func TestSiteRefreshWaitsForTheIPv6Follow(t *testing.T) {
	f := ipv6Host(t)
	f.s.SetIPv6(func() bool { return false })
	f.s.refreshSiteConfigs(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingSitesRendered); v != "" {
		t.Errorf("the sites were compared before the IPv6 change was followed (version %q)", v)
	}
	f.s.followIPv6(f.ctx)
	f.s.refreshSiteConfigs(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingSitesRendered); v == "" {
		t.Error("the sites were not compared once the change was followed")
	}
}

// A site's apply on a host without IPv6 renders no IPv6 listen and keeps the
// site's address; with IPv6 back its next apply listens there again.
func TestSiteApplyWithoutHostIPv6(t *testing.T) {
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	f.s.SetHostIPv6s(func() []string { return []string{"2001:db8::10"} })
	f.createSite(map[string]any{"domain": "six.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	before := siteConf(f, "six.example.com")
	if !strings.Contains(before, "listen [2001:db8::10]:80;") {
		t.Fatalf("no IPv6 listen to begin with:\n%s", before)
	}
	f.s.SetIPv6(func() bool { return false })
	f.s.SetHostIPv6s(func() []string { return nil })
	f.siteAction("six.example.com", "apply")
	if c := siteConf(f, "six.example.com"); strings.Contains(c, "listen [") || !strings.Contains(c, "listen 203.0.113.10:80;") {
		t.Errorf("an apply without IPv6:\n%s", c)
	}
	if site, _ := f.db.GetSiteByDomain(f.ctx, "six.example.com"); site == nil || site.IPv6 != "2001:db8::10" {
		t.Errorf("the site lost its IPv6 address: %+v", site)
	}
	f.s.SetIPv6(func() bool { return true })
	f.s.SetHostIPv6s(func() []string { return []string{"2001:db8::10"} })
	f.siteAction("six.example.com", "apply")
	if c := siteConf(f, "six.example.com"); c != before {
		t.Errorf("an apply with IPv6 back:\n%s\n--- before\n%s", c, before)
	}
}

// Without IPv6 dovecot listens on every IPv4 address (public) or on
// 127.0.0.1 alone (local) — ::1 is left out even where it could be bound
// (net.ipv6.ip_nonlocal_bind binds any IPv6 address) — and postfix takes
// IPv4 alone; with IPv6 back both are what they were.
func TestMailWithoutHostIPv6(t *testing.T) {
	f := mailListenFixture(t)
	mainBefore, _ := f.agent.File("/etc/postfix/main.cf")
	doveBefore, _ := f.agent.File("/etc/dovecot/dovecot.conf")
	f.s.SetIPv6(func() bool { return false })
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
		t.Fatalf("mail apply: %s %s", job.Status, job.Error)
	}
	main, _ := f.agent.File("/etc/postfix/main.cf")
	dove, _ := f.agent.File("/etc/dovecot/dovecot.conf")
	if !strings.Contains(main, "\ninet_interfaces = all\ninet_protocols = ipv4\n") || !strings.Contains(dove, "\nlisten = *\n") {
		t.Errorf("public without IPv6:\n%s\n%s", main, dove)
	}
	if status, raw := f.putListen("local"); status != http.StatusOK {
		t.Fatalf("PUT listen local: %d %s", status, raw)
	}
	if dove, _ := f.agent.File("/etc/dovecot/dovecot.conf"); !strings.Contains(dove, "\nlisten = 127.0.0.1\n") {
		t.Errorf("local without IPv6:\n%s", dove)
	}
	if status, raw := f.putListen("public"); status != http.StatusOK {
		t.Fatalf("PUT listen public: %d %s", status, raw)
	}
	f.s.SetIPv6(func() bool { return true })
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
		t.Fatalf("mail apply: %s %s", job.Status, job.Error)
	}
	main, _ = f.agent.File("/etc/postfix/main.cf")
	dove, _ = f.agent.File("/etc/dovecot/dovecot.conf")
	if main != mainBefore || dove != doveBefore {
		t.Errorf("with IPv6 back the mail server differs from before:\n%s\n%s", main, dove)
	}
}

// Without IPv6 the sites' IPv6 addresses are no "addresses not on this
// server" (FAIL): the doctor's ipv6 line names them as left out (WARN), says
// ok where no site has one, and says when the files are rendered for
// another state than the host has.
func TestDoctorIPv6Line(t *testing.T) {
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	f.s.SetHostIPv6s(func() []string { return []string{"2001:db8::10"} })
	if c := f.s.ipv6Check(f.ctx); c != nil {
		t.Errorf("a host with IPv6 got a line: %+v", c)
	}
	f.createSite(map[string]any{"domain": "six.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.s.SetIPv6(func() bool { return false })
	f.s.SetHostIPv6s(func() []string { return nil })
	// No mail server of the panel here: the line names the sites' files
	// alone.
	if c := f.s.ipv6Check(f.ctx); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "the sites' nginx files are not rendered without it yet") {
		t.Errorf("off, rendered for on: %+v", c)
	}
	if err := f.db.SetSetting(f.ctx, settingIPv6Rendered, "off"); err != nil {
		t.Fatal(err)
	}
	if off := f.s.sitesOffHost(f.ctx); len(off) > 0 {
		t.Errorf("the IPv6 address left out counts as not on this server: %v", off)
	}
	c := f.s.ipv6Check(f.ctx)
	if c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "the IPv6 listens of 1 sites are left out") || !strings.Contains(c.Detail, "six.example.com") || !strings.Contains(c.Detail, "--ipv6 none") {
		t.Errorf("off, a site with IPv6: %+v", c)
	}
	var doc apitypes.Doctor
	f.call(http.MethodGet, "/system/doctor", nil, http.StatusOK, &doc)
	lines := map[string]string{}
	for _, c := range doc.Checks {
		lines[c.Name] = c.Status
	}
	if lines["ipv6"] != "warn" || lines["site addresses"] != "" {
		t.Errorf("the doctor without IPv6: %+v", doc.Checks)
	}
	f.updateSite("six.example.com", map[string]any{"ipv6": "none"})
	if c := f.s.ipv6Check(f.ctx); c == nil || c.Status != "ok" {
		t.Errorf("off, no site with IPv6: %+v", c)
	}
	f.s.SetIPv6(func() bool { return true })
	if c := f.s.ipv6Check(f.ctx); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "on again") {
		t.Errorf("on, rendered for off: %+v", c)
	}
	// With IPv6 an address the host has not is still one (FAIL).
	f.s.SetHostIPv6s(func() []string { return []string{"2001:db8::10"} })
	f.updateSite("six.example.com", map[string]any{"ipv6": "2001:db8::10"})
	f.s.SetHostIPv6s(func() []string { return nil })
	if off := f.s.sitesOffHost(f.ctx); len(off["2001:db8::10"]) != 1 {
		t.Errorf("with IPv6, a site's address the host has not: %v", off)
	}
}

// The start-up refresh follows the change before anything else checks
// nginx: where the kernel has no IPv6, every check fails while a block still
// listens on an IPv6 address.
func TestStartupRefreshFollowsIPv6First(t *testing.T) {
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	f.s.SetHostIPv6s(func() []string { return []string{"2001:db8::10"} })
	f.createSite(map[string]any{"domain": "six.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.s.SetIPv6(func() bool { return false })
	f.s.SetHostIPv6s(func() []string { return nil })
	sets := len(f.agent.ConfigSets())
	f.s.startupRefresh(f.ctx)
	if c := siteConf(f, "six.example.com"); strings.Contains(c, "listen [") {
		t.Errorf("the start left the IPv6 listen:\n%s", c)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingIPv6Rendered); v != "off" {
		t.Errorf("state %q, want off", v)
	}
	for _, s := range f.agent.ConfigSets()[sets:] {
		if slices.ContainsFunc(s.Validate, func(v []string) bool { return len(v) > 0 && v[0] == "/usr/sbin/nginx" }) {
			if s.Origin != "host:ipv6" {
				t.Errorf("nginx was checked first for %s, before the IPv6 change was followed", s.Origin)
			}
			break
		}
	}
}

// A follow whose mail part fails — dovecot does not start again on its new
// configuration, say for an override that names listen = *, :: — leaves
// the mail's state as it was, and the next start renders the mail server
// again; the sites' blocks followed, and are remembered so: the sites are
// compared with the templates at this start already, the next start does
// not render them again, and the doctor names the mail server alone.
func TestIPv6FollowWhoseMailFailsIsTriedAgain(t *testing.T) {
	f := ipv6Host(t)
	f.s.SetIPv6(func() bool { return false })
	f.s.SetHostIPv6s(func() []string { return nil })
	f.agent.ServiceFails[dovecotService+" restart"] = "Job for dovecot.service failed"
	f.s.followIPv6(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingIPv6Rendered); v != "off" {
		t.Errorf("the sites' state %q, want off", v)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingIPv6MailRendered); v == "off" {
		t.Error("a follow whose mail part failed was remembered for the mail")
	}
	if c := siteConf(f, "live.example.com"); strings.Contains(c, "listen [") {
		t.Errorf("the live site with IPv6 off:\n%s", c)
	}
	if c := f.s.ipv6Check(f.ctx); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "the mail server is not rendered without it yet") || strings.Contains(c.Detail, "nginx files") {
		t.Errorf("doctor after a failed follow of the mail: %+v", c)
	}
	f.s.refreshSiteConfigs(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingSitesRendered); v == "" {
		t.Error("the sites were not compared once their blocks followed the change")
	}

	delete(f.agent.ServiceFails, dovecotService+" restart")
	sets, acts := len(f.agent.ConfigSets()), len(f.agent.ServiceActions())
	f.s.followIPv6(f.ctx)
	if !restarted(f, acts, dovecotService) {
		t.Errorf("the next start did not start dovecot again: %v", f.agent.ServiceActions()[acts:])
	}
	if got := setsOf(f, sets, "host:ipv6"); len(got) > 0 {
		t.Errorf("the sites' blocks, followed already, were rendered again: %+v", got)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingIPv6MailRendered); v != "off" {
		t.Errorf("mail state %q after the next start, want off", v)
	}
	if c := f.s.ipv6Check(f.ctx); c == nil || strings.Contains(c.Detail, "not rendered") {
		t.Errorf("doctor once both followed: %+v", c)
	}
}

// A build of 0.9.16 before the mail had a state of its own wrote one for
// both, host.ipv6_rendered (the testbed's hosts): it stands for the mail
// too until the mail's own is written. Off and rendered for off, nothing
// is done again; IPv6 back with the mail part failing, the mail stays
// rendered for off — not taken for on by the sites' state that moved on —,
// and the next start renders it again.
func TestIPv6StateOfAnEarlierBuild(t *testing.T) {
	f := ipv6Host(t)
	f.s.SetIPv6(func() bool { return false })
	f.s.SetHostIPv6s(func() []string { return nil })
	f.s.followIPv6(f.ctx)
	if err := f.db.DeleteSetting(f.ctx, settingIPv6MailRendered); err != nil {
		t.Fatal(err)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingIPv6Rendered); v != "off" {
		t.Fatalf("state %q, want off", v)
	}
	sets, acts := len(f.agent.ConfigSets()), len(f.agent.ServiceActions())
	f.s.followIPv6(f.ctx)
	if len(f.agent.ConfigSets()) != sets || len(f.agent.ServiceActions()) != acts {
		t.Errorf("a host rendered for off by the earlier build rendered again: %+v %v", f.agent.ConfigSets()[sets:], f.agent.ServiceActions()[acts:])
	}
	if c := f.s.ipv6Check(f.ctx); c == nil || strings.Contains(c.Detail, "not rendered") {
		t.Errorf("doctor on the earlier build's state: %+v", c)
	}

	f.s.SetIPv6(func() bool { return true })
	f.agent.ServiceFails[dovecotService+" restart"] = "Job for dovecot.service failed"
	f.s.followIPv6(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingIPv6Rendered); v != "on" {
		t.Errorf("the sites' state %q, want on", v)
	}
	if c := f.s.ipv6Check(f.ctx); c == nil || !strings.Contains(c.Detail, "the mail server is rendered without it still") {
		t.Errorf("doctor with the mail behind: %+v", c)
	}
	delete(f.agent.ServiceFails, dovecotService+" restart")
	acts = len(f.agent.ServiceActions())
	f.s.followIPv6(f.ctx)
	if !restarted(f, acts, dovecotService) {
		t.Errorf("the next start did not render the mail server again: %v", f.agent.ServiceActions()[acts:])
	}
	if c := f.s.ipv6Check(f.ctx); c != nil {
		t.Errorf("doctor once both followed: %+v", c)
	}
}

// The follow keeps what an administrator chose: a nginx stopped stays
// stopped (the set reloads it only while it runs, and only a failed one is
// started), and the mail ports neither the panel's firewall nor firewalld
// change with IPv6 — one closed in firewalld stays closed, either way.
func TestIPv6FollowKeepsTheAdministratorsChoices(t *testing.T) {
	f := ipv6Host(t)
	if err := f.db.SetSetting(f.ctx, settingFirewall, "yes"); err != nil {
		t.Fatal(err)
	}
	fw := newFakeFirewalld(true, "22/tcp", "25/tcp")
	f.agent.ToolHook = fw.hook
	f.agent.SetActiveState("nginx.service", "inactive")
	tools, acts := len(f.agent.Tools()), len(f.agent.ServiceActions())
	f.s.SetIPv6(func() bool { return false })
	f.s.SetHostIPv6s(func() []string { return nil })
	f.s.followIPv6(f.ctx)
	f.s.SetIPv6(func() bool { return true })
	f.s.followIPv6(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingIPv6Rendered); v != "on" {
		t.Fatalf("state %q, want on", v)
	}
	if slices.Contains(f.agent.ServiceActions()[acts:], "nginx.service start") {
		t.Errorf("a nginx an administrator stopped was started: %v", f.agent.ServiceActions()[acts:])
	}
	if calls := firewallCalls(f, tools); len(calls) > 0 {
		t.Errorf("the follow touched the firewall: %v", calls)
	}
	if !restarted(f, acts, postfixService) || !restarted(f, acts, dovecotService) {
		t.Errorf("postfix and dovecot did not start again: %v", f.agent.ServiceActions()[acts:])
	}
}

// ipv6Back is ipv6Host rendered for IPv6 off, then back with no global
// IPv6 address on the interface yet: the follow left opendkim's trusted
// hosts without the site's address, and the refresh's last step waits for
// it (ipv6AddrsPoll is short).
func ipv6Back(t *testing.T) *siteFixture {
	t.Helper()
	f := ipv6Host(t)
	prevPoll, prevWait := ipv6AddrsPoll, ipv6AddrsWait
	ipv6AddrsPoll = time.Millisecond
	t.Cleanup(func() { ipv6AddrsPoll, ipv6AddrsWait = prevPoll, prevWait })
	f.s.SetIPv6(func() bool { return false })
	f.s.SetHostIPv6s(func() []string { return nil })
	f.s.followIPv6(f.ctx)
	f.s.SetIPv6(func() bool { return true })
	f.s.followIPv6(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingIPv6Rendered); v != "on" {
		t.Fatalf("state %q, want on", v)
	}
	if trusted := trustedHosts(f); !strings.Contains(trusted, "\n127.0.0.1\n") || strings.Contains(trusted, "2001:db8::10") {
		t.Fatalf("opendkim's trusted hosts before the address came:\n%s", trusted)
	}
	return f
}

func trustedHosts(f *siteFixture) string {
	c, _ := f.agent.File("/etc/opendkim/TrustedHosts")
	return c
}

// IPv6 back, the address the site listens on comes from the router a while
// after the panel's start — another one first: once it is there, opendkim's
// trusted hosts take both and opendkim starts again on them — mail the host
// sends from either is signed.
func TestIPv6BackTrustsTheAddressOnceItComes(t *testing.T) {
	f := ipv6Back(t)
	ipv6AddrsWait = time.Minute
	var calls atomic.Int32
	f.s.SetHostIPv6s(func() []string {
		switch n := calls.Add(1); {
		case n <= 3:
			return nil
		case n <= 6:
			return []string{"2001:db8::99"}
		}
		return []string{"2001:db8::99", "2001:db8::10"}
	})
	acts := len(f.agent.ServiceActions())
	f.s.followIPv6Addrs(f.ctx)
	if trusted := trustedHosts(f); !strings.Contains(trusted, "\n2001:db8::10\n") || !strings.Contains(trusted, "\n2001:db8::99\n") {
		t.Errorf("opendkim's trusted hosts once the address came:\n%s", trusted)
	}
	if main, _ := f.agent.File("/etc/postfix/main.cf"); !strings.Contains(main, "$mynetworks 203.0.113.10 [2001:db8::99] [2001:db8::10]\n") {
		t.Errorf("postfix's limits count the host itself:\n%s", main)
	}
	if !slices.Contains(f.agent.ServiceActions()[acts:], dkimService+" reload-or-restart") {
		t.Errorf("opendkim did not start again on its trusted hosts: %v", f.agent.ServiceActions()[acts:])
	}
	// Once: the next start has nothing to wait for.
	sets := len(f.agent.ConfigSets())
	f.s.followIPv6Addrs(f.ctx)
	if got := f.agent.ConfigSets()[sets:]; len(got) > 0 {
		t.Errorf("the wait ran twice: %+v", got)
	}
}

// An address that never comes is not trusted: the wait ends at its bound
// with the mail as the follow rendered it.
func TestIPv6BackTrustsNoAddressThatNeverComes(t *testing.T) {
	f := ipv6Back(t)
	ipv6AddrsWait = 20 * time.Millisecond
	sets := len(f.agent.ConfigSets())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.s.followIPv6Addrs(f.ctx)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the wait for an address that never comes did not end")
	}
	if got := f.agent.ConfigSets()[sets:]; len(got) > 0 {
		t.Errorf("the mail was rendered again with no address come: %+v", got)
	}
	if trusted := trustedHosts(f); strings.Contains(trusted, "2001:db8::10") {
		t.Errorf("an address the host has not is trusted:\n%s", trusted)
	}
}

// The start-up refresh waits for the addresses at its end: IPv6 back at the
// start, the address from the router after the follow restarted the mail
// server.
func TestStartupRefreshTrustsTheIPv6AddressesThatCome(t *testing.T) {
	f := ipv6Host(t)
	prevPoll, prevWait := ipv6AddrsPoll, ipv6AddrsWait
	ipv6AddrsPoll, ipv6AddrsWait = time.Millisecond, time.Minute
	t.Cleanup(func() { ipv6AddrsPoll, ipv6AddrsWait = prevPoll, prevWait })
	f.s.SetIPv6(func() bool { return false })
	f.s.SetHostIPv6s(func() []string { return nil })
	f.s.followIPv6(f.ctx)
	f.s.SetIPv6(func() bool { return true })
	acts := len(f.agent.ServiceActions())
	f.s.SetHostIPv6s(func() []string {
		if !restarted(f, acts, dovecotService) {
			return nil
		}
		return []string{"2001:db8::10"}
	})
	f.s.startupRefresh(f.ctx)
	if trusted := trustedHosts(f); !strings.Contains(trusted, "\n2001:db8::10\n") {
		t.Errorf("opendkim's trusted hosts after the start:\n%s", trusted)
	}
}

// The panel reads the host's IPv6 from the kernel (hostIPv6) unless a test
// or the demo answers itself.
func TestNewReadsTheHostIPv6(t *testing.T) {
	inet6, conf := fakeProcIPv6(t, false, nil)
	prevInet6, prevConf := procIfInet6, procIPv6Conf
	procIfInet6, procIPv6Conf = inet6, conf
	t.Cleanup(func() { procIfInet6, procIPv6Conf = prevInet6, prevConf })
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	db, err := store.Open(context.Background(), filepath.Join(cfg.DataDir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	rel, _ := osprofile.ParseOSRelease(strings.NewReader("ID=debian\nVERSION_ID=13\n"))
	profile, _ := osprofile.FromRelease(rel)
	s := New(cfg, db, agent.NewClient(filepath.Join(t.TempDir(), "none.sock")), jobs.NewRunner(db, 1, nil), profile, nil)
	if s.ipv6On() {
		t.Error("a kernel without IPv6 (no if_inet6) reads as IPv6 on")
	}
	if err := os.WriteFile(inet6, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !s.ipv6On() {
		t.Error("a kernel with IPv6 reads as off")
	}
}
