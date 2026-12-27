package api

import (
	"slices"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/store"
)

// An override of the pool's template that switches catch_workers_output on:
// the agent writes no pool of it, and a site's apply says so while the site
// is whole. Further on it had taken the old branch's pool away already when
// the agent refused the new one, and a switch of the PHP version left the
// site without PHP.
func TestSiteApplyEndsBeforeAPoolTheAgentRefuses(t *testing.T) {
	f := newSiteFixture(t)
	if err := f.db.UpsertPHPVersion(f.ctx, &store.PHPVersion{Version: "8.3", Source: "sury", Status: store.PHPInstalled}); err != nil {
		t.Fatal(err)
	}
	const domain, pool83, pool84 = "o.example.com", "/etc/php/8.3/fpm/pool.d/o.example.com.conf", "/etc/php/8.4/fpm/pool.d/o.example.com.conf"
	f.createSite(map[string]any{"domain": domain, "user": "alex", "php_version": "8.3", "ssl": "none"})
	f.certOf(mustUser(t, f, "alex"), store.CertKindCustom, domain)
	site := mustSite(t, f, domain)
	site.SSL = "auto"
	if err := f.db.UpdateSite(f.ctx, site); err != nil {
		t.Fatal(err)
	}
	src := builtin(t, f.s.render, "php-fpm/pool.conf.tmpl")
	p := f.override("php-fpm/pool.conf.tmpl", strings.Replace(src, "catch_workers_output = no", "catch_workers_output = yes", 1))

	sets, actions, removed := len(f.agent.ConfigSets()), len(f.agent.ServiceActions()), len(f.agent.Removed())
	j := f.patchSiteJob(domain, map[string]any{"php_version": "8.4"})
	if want := "the site's configuration stays as it is: the override " + p + " switches catch_workers_output on"; j.Status != store.JobFailed || !strings.HasPrefix(j.Error, want) || !strings.Contains(j.Error, "mp site apply "+domain) {
		t.Fatalf("switch: %s %q, want %q", j.Status, j.Error, want)
	}
	if got := f.agent.Removed()[removed:]; len(got) > 0 {
		t.Errorf("removed: %v", got)
	}
	if _, ok := f.agent.File(pool83); !ok {
		t.Error("the pool of the old branch is gone")
	}
	if got := f.agent.ServiceActions()[actions:]; slices.ContainsFunc(got, func(a string) bool { return strings.Contains(a, "fpm") }) {
		t.Errorf("php-fpm: %v", got)
	}
	// Nothing written; nginx alone reads its files again: an apply comes
	// after a renewal too, and the certificate must not run out for this.
	got := f.agent.ConfigSets()[sets:]
	for _, set := range got {
		for _, file := range set.Files {
			if strings.Contains(file.Path, "/pool.d/") || strings.HasPrefix(file.Path, "/etc/nginx/") {
				t.Errorf("written: %s", file.Path)
			}
		}
	}
	if !slices.ContainsFunc(got, func(set agent.ApplyConfigSetRequest) bool {
		return slices.Equal(set.TryReload, []string{"nginx.service"}) && len(set.Validate) == 1 && set.Force
	}) {
		t.Errorf("nginx did not read the certificates again: %+v", got)
	}
	if got := mustSite(t, f, domain); got.Status != store.SiteError || got.PHPVersion != "8.4" {
		t.Errorf("site: %s on %s", got.Status, got.PHPVersion)
	}

	// Suspended, the site needs no pool.
	f.siteAction(domain, "suspend")
	if _, ok := f.agent.File(pool83); ok {
		t.Error("the pool of a suspended site stays")
	}
	// Without the line everything goes through.
	f.override("php-fpm/pool.conf.tmpl", src)
	f.siteAction(domain, "unsuspend")
	if _, ok := f.agent.File(pool84); !ok {
		t.Error("no pool on the new branch")
	}
}
