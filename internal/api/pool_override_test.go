package api

import (
	"regexp"
	"strings"
	"testing"

	"monopanel/internal/phpmyadmin"
	"monopanel/internal/store"
)

// An override of the pool's template that switches catch_workers_output on,
// as the built-in did up to 0.8.19: the agent writes no such pool. The panel
// writes it with the line off, so the site goes on, a switch of the PHP
// version too, and the job says so.
func TestSitePoolOfAnOverrideThatCatchesWorkersOutput(t *testing.T) {
	f := newSiteFixture(t)
	if err := f.db.UpsertPHPVersion(f.ctx, &store.PHPVersion{Version: "8.3", Source: "sury", Status: store.PHPInstalled}); err != nil {
		t.Fatal(err)
	}
	src := builtin(t, f.s.render, "php-fpm/pool.conf.tmpl")
	p := f.override("php-fpm/pool.conf.tmpl", strings.Replace(src, "catch_workers_output = no", "catch_workers_output = yes", 1))
	const domain = "o.example.com"
	f.createSite(map[string]any{"domain": domain, "user": "alex", "php_version": "8.3", "ssl": "none"})
	j := f.patchSiteJob(domain, map[string]any{"php_version": "8.4"})
	if j.Status != store.JobDone {
		t.Fatalf("switch: %s %q", j.Status, j.Error)
	}
	pool, ok := f.agent.File("/etc/php/8.4/fpm/pool.d/" + domain + ".conf")
	if !ok || !strings.Contains(pool, "\ncatch_workers_output = no\n") || len(catchingPools(pool)) > 0 {
		t.Errorf("the pool:\n%s", pool)
	}
	if log := f.lastJobLog("site.apply"); !strings.Contains(log, "warning: the override "+p+" switches catch_workers_output on; the panel writes the pool with it off") {
		t.Errorf("the job says nothing of it:\n%s", log)
	}
	if d := f.driftOf(domain); d.any() {
		t.Errorf("drift: %+v", d)
	}
}

// phpMyAdmin's pool has a template of its own, and may have such an override.
func TestPMAPoolOfAnOverrideThatCatchesWorkersOutput(t *testing.T) {
	f, _ := newPMAFixture(t)
	src := builtin(t, f.s.render, "phpmyadmin/pool.conf.tmpl")
	f.override("phpmyadmin/pool.conf.tmpl", strings.Replace(src, "catch_workers_output = no", "catch_workers_output = yes", 1))
	f.pmaInstalled(map[string]any{})
	const file = "/etc/php/8.4/fpm/pool.d/" + phpmyadmin.Pool + ".conf"
	pool, ok := f.agent.File(file)
	if !ok || !strings.Contains(pool, "\ncatch_workers_output = no\n") || len(catchingPools(pool)) > 0 {
		t.Errorf("the pool:\n%s", pool)
	}

	// One an older panel wrote from it changes at the first start, once.
	old := regexp.MustCompile(`(?m)^php_admin_flag\[fastcgi\.logging\].*\n`).ReplaceAllString(pool, "")
	old = strings.Replace(old, "catch_workers_output = no", "catch_workers_output = yes", 1)
	f.agent.Reset() // what is written wins over ReadFile
	f.agent.ReadFile = map[string]string{file: old}
	from := len(f.agent.ConfigSets())
	f.s.refreshPHPMyAdmin(f.ctx)
	f.s.refreshPHPMyAdmin(f.ctx)
	if sets := f.agent.ConfigSets()[from:]; len(sets) != 1 || len(sets[0].Files) != 1 || len(catchingPools(sets[0].Files[0].Content)) > 0 {
		t.Errorf("at the start, %d times: %+v", len(sets), sets)
	}
}
