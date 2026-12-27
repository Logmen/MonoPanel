package api

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"monopanel/internal/render"
	"monopanel/internal/store"
)

// A site listens on the host's IPv6 by default, can be kept on IPv4 only,
// and its security headers and rate limit reach the nginx config.
func TestSiteIPv6HeadersAndRateLimit(t *testing.T) {
	f := newFixture(t, nil)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	f.s.SetHostIPv6s(func() []string { return []string{"2001:db8::10"} })
	f.login()

	site := f.createSite(map[string]any{"domain": "six.example.com", "user": "alex", "security_headers": true, "rate_limit": 20})
	if site.IPv6 != "2001:db8::10" || !site.SecurityHeaders || site.RateLimit != 20 {
		t.Fatalf("site: ipv6=%q headers=%v rate=%d", site.IPv6, site.SecurityHeaders, site.RateLimit)
	}
	conf, _ := f.agent.File("/etc/nginx/monopanel/sites/six.example.com.conf")
	zone := render.Site{Domain: "six.example.com"}.RateZone()
	for _, want := range []string{"listen [2001:db8::10]:80;", "add_header X-Content-Type-Options nosniff always;", "limit_req_zone $" + zone + "_key zone=" + zone + ":2m rate=20r/s;", "limit_req zone=" + zone + " burst=40 nodelay;"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("nginx config lacks %q:\n%s", want, conf)
		}
	}

	four := f.createSite(map[string]any{"domain": "four.example.com", "user": "alex", "ipv6": "none"})
	if four.IPv6 != "" {
		t.Fatalf("ipv6=none kept %q", four.IPv6)
	}
	if c4, _ := f.agent.File("/etc/nginx/monopanel/sites/four.example.com.conf"); !strings.Contains(c4, "listen 203.0.113.10:80;") || strings.Contains(c4, "listen [") {
		t.Fatal("an IPv4-only site must not listen on IPv6")
	}

	// An address the host does not have is refused; switching off works.
	f.call(http.MethodPatch, "/sites/six.example.com", map[string]any{"ipv6": "2001:db8::99"}, http.StatusUnprocessableEntity, nil)
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPatch, "/sites/six.example.com", map[string]any{"ipv6": "none", "rate_limit": 0, "security_headers": false}, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
		t.Fatalf("apply after the update: %s %s", job.Status, job.Error)
	}
	conf, _ = f.agent.File("/etc/nginx/monopanel/sites/six.example.com.conf")
	for _, gone := range []string{"listen [", "limit_req", "X-Frame-Options"} {
		if strings.Contains(conf, gone) {
			t.Fatalf("nginx config still has %q after switching off", gone)
		}
	}
}

// zonesTwice are the zones of the rate limits that the server blocks on the
// host define more than once, for which nginx refuses the configuration.
func (f *siteFixture) zonesTwice(domains ...string) []string {
	f.t.Helper()
	defined := map[string]int{}
	var twice []string
	for _, d := range domains {
		block, _ := f.agent.File(siteBlockPath(d))
		zones := regexp.MustCompile(`(?m)^limit_req_zone \S+ zone=(\w+):`).FindAllStringSubmatch(block, -1)
		if len(zones) != 1 || !strings.Contains(block, "limit_req zone="+zones[0][1]+" ") {
			f.t.Fatalf("%s: the zone of its rate limit: %v\n%s", d, zones, block)
		}
		if defined[zones[0][1]]++; defined[zones[0][1]] == 2 {
			twice = append(twice, zones[0][1])
		}
	}
	return twice
}

// Two domains that differ in a dot and a hyphen each have a zone for their
// rate limit, also while one of them still has the block an older version
// wrote, and the first start of a version gives that one its new name.
func TestRateZonesOfDomainsThatFlattenAlike(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "my-shop.example.com", "user": "alex", "ssl": "none", "rate_limit": 20})
	zone := render.Site{Domain: "my-shop.example.com"}
	block, _ := f.agent.File(siteBlockPath("my-shop.example.com"))
	older := strings.ReplaceAll(block, zone.RateZone(), zone.FormerRateZone())
	if older == block {
		t.Fatalf("not an older block:\n%s", block)
	}
	f.writeAsAgent(siteBlockPath("my-shop.example.com"), older)

	site := f.createSite(map[string]any{"domain": "my.shop.example.com", "user": "alex", "ssl": "none", "rate_limit": 5})
	if site.Status != store.SiteActive {
		t.Fatalf("the second site: %s %s", site.Status, site.LastError)
	}
	if twice := f.zonesTwice("my-shop.example.com", "my.shop.example.com"); len(twice) > 0 {
		t.Errorf("beside an older block: zones defined twice: %v", twice)
	}
	if job := f.firstStart(); job == nil || job.Status != store.JobDone {
		t.Fatalf("the first start: %+v", job)
	}
	if now, _ := f.agent.File(siteBlockPath("my-shop.example.com")); now != block {
		t.Errorf("the first start left the older block:\n%s", now)
	}
	if twice := f.zonesTwice("my-shop.example.com", "my.shop.example.com"); len(twice) > 0 {
		t.Errorf("after the first start: zones defined twice: %v", twice)
	}
}

// Directives of the administrator's own that refer to the zone of the rate
// limit by its former name go on working: the site keeps that name while they
// do.
func TestRateZoneOfOwnDirectivesStays(t *testing.T) {
	f := newSiteFixture(t)
	dir := filepath.Join(f.s.hostRoot, "/etc/nginx/monopanel/sites/own.example.com.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	custom := func(directives string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "login.conf"), []byte(directives), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	names := render.Site{Domain: "own.example.com"}
	custom("location = /login { limit_req zone=mp_own_example_com burst=2; try_files $uri /index.php?$args; }\n")
	f.createSite(map[string]any{"domain": "own.example.com", "user": "alex", "ssl": "none", "rate_limit": 20})
	if block, _ := f.agent.File(siteBlockPath("own.example.com")); strings.Contains(block, names.RateZone()) || !strings.Contains(block, "zone="+names.FormerRateZone()+":2m") {
		t.Errorf("own directives name %s, and the block does not define it:\n%s", names.FormerRateZone(), block)
	}
	// Another zone whose name only begins alike is none of the panel's.
	custom("location = /login { limit_req zone=mp_own_example_com_login burst=2; try_files $uri /index.php?$args; }\n")
	if job := f.firstStart(); job == nil || job.Status != store.JobDone {
		t.Fatalf("the first start: %+v", job)
	}
	if block, _ := f.agent.File(siteBlockPath("own.example.com")); !strings.Contains(block, "zone="+names.RateZone()+":2m") || strings.Contains(block, names.FormerRateZone()+"_key") {
		t.Errorf("no directive names the former zone any more, and the block still defines it:\n%s", block)
	}
}
