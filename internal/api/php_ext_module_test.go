package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/agent/agenttest"
	"monopanel/internal/apitypes"
)

// extByName is the list as a map.
func extByName(list []apitypes.PHPExtension) map[string]apitypes.PHPExtension {
	out := map[string]apitypes.PHPExtension{}
	for _, e := range list {
		out[e.Name] = e
	}
	return out
}

// extCallIndex is the position of the first agent call to the path whose body
// holds every one of the strings, -1 when none does.
func extCallIndex(calls []agenttest.Call, path string, holds ...string) int {
	for i, c := range calls {
		if c.Path != path {
			continue
		}
		ok := true
		for _, h := range holds {
			ok = ok && strings.Contains(string(c.Body), h)
		}
		if ok {
			return i
		}
	}
	return -1
}

// After apt-get remove (not purge) of php8.4-memcache the package is in state
// rc: its ini stays in mods-available, its module is gone. The list showed it
// installed, and mp php ext enable only linked the ini — php-fpm logged
// "Unable to load dynamic library" and the panel said "enabled". Installed
// now means the module is there; enabling such an extension installs its
// package first, and the doctor names it while it is switched on.
func TestPHPExtensionModuleGone(t *testing.T) {
	f := newSiteFixture(t)
	mods, so := "/etc/php/8.4/mods-available", "/usr/lib/php/20240924"
	f.agent.DirEntries[mods] = []string{"opcache.ini", "memcache.ini", "imagick.ini", "custom.ini", "tuning.ini", "odd.ini", "srv.ini"}
	f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini", "20-memcache.ini", "20-imagick.ini", "30-custom.ini"}
	f.agent.Stat[so+"/opcache.so"] = false
	f.agent.Stat[so+"/imagick.so"] = false
	f.agent.Stat[so+"/xcustom.so"] = false // custom.ini loads it by name, quoted
	f.agent.ReadFile[mods+"/memcache.ini"] = "; configuration for php memcache module\n; priority=20\nextension=memcache.so\n"
	f.agent.ReadFile[mods+"/custom.ini"] = "extension = \"xcustom\" ; a local build\n"
	f.agent.ReadFile[mods+"/tuning.ini"] = "memory_limit = 256M\n"      // settings alone: nothing to miss
	f.agent.ReadFile[mods+"/odd.ini"] = "extension=xodd\n"              // named otherwise, and gone
	f.agent.ReadFile[mods+"/srv.ini"] = "extension=/srv/build/own.so\n" // where the agent does not look
	f.agent.PackageFiles = map[string][]string{"php8.4-memcache": {so + "/memcache.so"}}

	var out apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/8.4/extensions", nil, http.StatusOK, &out)
	got := extByName(out.Extensions)
	if e := got["memcache"]; e.Installed || !e.Enabled || e.Missing != so+"/memcache.so" || e.Package != "php8.4-memcache" {
		t.Fatalf("memcache without its module: %+v", e)
	}
	if e := got["odd"]; e.Installed || e.Missing != so+"/xodd.so" {
		t.Errorf("odd.ini loads xodd, which is gone: %+v", e)
	}
	for _, name := range []string{"opcache", "imagick", "custom", "tuning", "sodium", "srv"} {
		if e := got[name]; !e.Installed || e.Missing != "" {
			t.Errorf("%s is there: %+v", name, e)
		}
	}

	c := f.s.phpExtModulesCheck(f.ctx)
	if c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "PHP 8.4 memcache ("+so+"/memcache.so is not there; mp php ext enable 8.4 memcache installs php8.4-memcache)") {
		t.Fatalf("the doctor's line: %+v", c)
	}
	if !slices.ContainsFunc(f.s.doctor(f.ctx).Checks, func(c apitypes.Check) bool { return c.Name == "php extensions" && c.Status == "warn" }) {
		t.Error("the doctor runs without the php extensions line")
	}

	before := len(f.agent.Calls())
	var after apitypes.PHPExtensions
	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "memcache", "enabled": true}, http.StatusOK, &after)
	calls := f.agent.Calls()[before:]
	install := extCallIndex(calls, "/v1/pkg", `"install"`, "php8.4-memcache")
	enmod := extCallIndex(calls, "/v1/tool", "phpenmod", "memcache")
	if install < 0 || enmod < install {
		t.Fatalf("the package must go in before the ini is linked: install %d, phpenmod %d: %v", install, enmod, calls)
	}
	if !strings.Contains(string(calls[install].Body), `"keep_fpm"`) {
		t.Errorf("the install keeps php-fpm running, as for an offered extension: %s", calls[install].Body)
	}
	if act := f.agent.UnitAction("php8.4-fpm.service"); act != "reload-or-restart" {
		t.Errorf("php-fpm not reloaded: %q", act)
	}
	if e := extByName(after.Extensions)["memcache"]; !e.Installed || e.Missing != "" {
		t.Errorf("memcache after the install: %+v", e)
	}
	if c := f.s.phpExtModulesCheck(f.ctx); c == nil || c.Status != "ok" {
		t.Errorf("the doctor's line after the install: %+v", c)
	}
}

// An ini whose module no package brings — a loader put in by hand and
// deleted — is not switched on: the refusal says why and how to switch it
// off, and switching it off works while its module is gone.
func TestPHPExtensionModuleGoneNoPackage(t *testing.T) {
	f := newSiteFixture(t)
	mods, so := "/etc/php/8.4/mods-available", "/usr/lib/php/20240924"
	loader := so + "/ioncube_loader_lin_8.4.so"
	f.agent.DirEntries[mods] = []string{"opcache.ini", "ioncube.ini"}
	f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini", "00-ioncube.ini"}
	f.agent.Stat[so+"/opcache.so"] = false
	f.agent.ReadFile[mods+"/ioncube.ini"] = "zend_extension = " + loader + "\n"
	f.agent.MissingPackages = map[string]bool{"php8.4-ioncube": true}

	var out apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/8.4/extensions", nil, http.StatusOK, &out)
	if e := extByName(out.Extensions)["ioncube"]; e.Installed || !e.Enabled || e.Missing != loader || e.Package != "" {
		t.Fatalf("ioncube without its loader: %+v", e)
	}
	if c := f.s.phpExtModulesCheck(f.ctx); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "no package of the repositories brings it: put the module back, or mp php ext disable 8.4 ioncube") {
		t.Fatalf("the doctor's line: %+v", c)
	}

	before := len(f.agent.Calls())
	var problem struct{ Detail string }
	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "ioncube", "enabled": true}, http.StatusUnprocessableEntity, &problem)
	if !strings.Contains(problem.Detail, "its module "+loader+" is not there, and no package of the repositories brings it for PHP 8.4 (none of php8.4-ioncube)") || !strings.Contains(problem.Detail, "mp php ext disable 8.4 ioncube") {
		t.Errorf("the refusal: %q", problem.Detail)
	}
	for _, c := range f.agent.Calls()[before:] {
		if (c.Path == "/v1/pkg" && strings.Contains(string(c.Body), `"install"`)) || c.Path == "/v1/tool" {
			t.Errorf("the refused enable ran %s %s", c.Path, c.Body)
		}
	}
	if act := f.agent.UnitAction("php8.4-fpm.service"); act != "" {
		t.Errorf("php-fpm reloaded for a refusal: %q", act)
	}

	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "ioncube", "enabled": false}, http.StatusOK, nil)
	if extCallIndex(f.agent.Calls()[before:], "/v1/tool", "phpdismod", "ioncube") < 0 {
		t.Error("switching off an extension whose module is gone must unlink its ini")
	}
	f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini"} // what phpdismod did
	// Switched off and not installed: nothing to switch off any more, as
	// for an extension nobody installed.
	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "ioncube", "enabled": false}, http.StatusUnprocessableEntity, nil)
	if c := f.s.phpExtModulesCheck(f.ctx); c == nil || c.Status != "ok" {
		t.Errorf("the doctor names only extensions switched on: %+v", c)
	}
}

// A package installed and its module deleted since: the install changes
// nothing, and the extension is not switched on — the message says how to
// put the file back. The branch is reloaded all the same, as after every
// run that kept its php-fpm running.
func TestPHPExtensionModuleStillMissing(t *testing.T) {
	f := newSiteFixture(t)
	mods, so := "/etc/php/8.4/mods-available", "/usr/lib/php/20240924"
	f.agent.DirEntries[mods] = []string{"opcache.ini", "mysqli.ini"}
	f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini"}
	f.agent.Stat[so+"/opcache.so"] = false
	f.agent.ReadFile[mods+"/mysqli.ini"] = "extension=mysqli.so\n"

	var out apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/8.4/extensions", nil, http.StatusOK, &out)
	if e := extByName(out.Extensions)["mysqli"]; e.Installed || e.Enabled || e.Package != "php8.4-mysql" || !e.Critical {
		t.Fatalf("mysqli without its module: %+v", e)
	}
	before := len(f.agent.Calls())
	var problem struct{ Detail string }
	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "mysqli", "enabled": true}, http.StatusUnprocessableEntity, &problem)
	if !strings.Contains(problem.Detail, "php8.4-mysql is installed, and the module of mysqli, "+so+"/mysqli.so, is still not there") || !strings.Contains(problem.Detail, "apt-get install --reinstall php8.4-mysql") {
		t.Errorf("the message: %q", problem.Detail)
	}
	calls := f.agent.Calls()[before:]
	if extCallIndex(calls, "/v1/pkg", `"install"`, "php8.4-mysql") < 0 {
		t.Error("the package was not asked for")
	}
	if extCallIndex(calls, "/v1/tool", "phpenmod") >= 0 {
		t.Error("an ini whose module is not there was linked")
	}
	if act := f.agent.UnitAction("php8.4-fpm.service"); act != "reload-or-restart" {
		t.Errorf("the branch is reloaded after the run that kept it: %q", act)
	}
	if kept := keptBranches(f); len(kept) > 0 {
		t.Errorf("left to settle after the reload: %v", kept)
	}

	// Switched on as well, a module a typical site needs fails the doctor.
	f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini", "20-mysqli.ini"}
	if c := f.s.phpExtModulesCheck(f.ctx); c == nil || c.Status != "fail" || !strings.Contains(c.Detail, "PHP 8.4 mysqli") {
		t.Errorf("the doctor's line: %+v", c)
	}
}

// What PHP has compiled in has no module and stays built in, on: Debian's
// 8.5 opcache, whatever ini mods-available holds for it.
func TestPHPExtensionModuleBuiltInUnaffected(t *testing.T) {
	f := newSiteFixture(t)
	f.installedPHP("8.5")
	mods, so := "/etc/php/8.5/mods-available", "/usr/lib/php/20250925"
	f.agent.DirEntries[mods] = []string{"opcache.ini", "imagick.ini"}
	f.agent.DirEntries["/etc/php/8.5/fpm/conf.d"] = []string{"10-opcache.ini", "20-imagick.ini"}
	f.agent.Stat[so+"/imagick.so"] = false
	f.agent.ReadFile[mods+"/opcache.ini"] = "zend_extension=opcache.so\n"
	var out apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/8.5/extensions", nil, http.StatusOK, &out)
	got := extByName(out.Extensions)
	for _, name := range []string{"opcache", "sodium"} {
		if e := got[name]; !e.BuiltIn || !e.Installed || !e.Enabled || e.Missing != "" || e.Package != "" {
			t.Errorf("%s on 8.5: %+v", name, e)
		}
	}
	if c := f.s.phpExtModulesCheck(f.ctx); c == nil || c.Status != "ok" {
		t.Errorf("the doctor's line: %+v", c)
	}
}

// EL (Remi): php.d's inis name their module on their extension line; one
// whose module is gone is not installed either, and enabling it installs
// the Remi package that brings it (php84-php-pecl-memcache).
func TestPHPExtensionModuleGoneEL(t *testing.T) {
	withOSRelease(t, "ID=almalinux\nVERSION_ID=9.6\nID_LIKE=\"rhel centos fedora\"\n")
	f := newSiteFixture(t)
	dir, so := "/etc/opt/remi/php84/php.d", "/opt/remi/php84/root/usr/lib64/php/modules"
	f.agent.DirEntries[dir] = []string{"10-opcache.ini", "20-bcmath.ini", "40-memcache.ini", "50-redis.ini", "99-monopanel.ini"}
	f.agent.ReadFile[dir+"/10-opcache.ini"] = "zend_extension=opcache\n"
	f.agent.ReadFile[dir+"/20-bcmath.ini"] = "; Enable bcmath extension module\nextension=bcmath\n"
	f.agent.ReadFile[dir+"/40-memcache.ini"] = "; Enable memcache extension module\nextension=memcache.so\n"
	f.agent.ReadFile[dir+"/50-redis.ini"] = "; extension = redis.so ; switched off in MonoPanel\n"
	f.agent.Stat[so+"/opcache.so"] = false
	f.agent.PackageFiles = map[string][]string{"php84-php-pecl-memcache": {so + "/memcache.so"}}

	var out apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/8.4/extensions", nil, http.StatusOK, &out)
	got := extByName(out.Extensions)
	if e := got["memcache"]; e.Installed || !e.Enabled || e.Missing != so+"/memcache.so" || e.Package != "php84-php-pecl-memcache" {
		t.Fatalf("memcache without its module: %+v", e)
	}
	if e := got["redis"]; e.Installed || e.Enabled || e.Missing != so+"/redis.so" || e.Package != "php84-php-pecl-redis6" {
		t.Fatalf("redis switched off, without its module: %+v", e)
	}
	if e := got["opcache"]; !e.Installed || !e.Enabled {
		t.Fatalf("opcache: %+v", e)
	}
	// Remi's own inis name the module without ".so": the file that is gone,
	// and that PHP's "Unable to load" names, is bcmath.so.
	if e := got["bcmath"]; e.Installed || e.Missing != so+"/bcmath.so" || e.Package != "php84-php-bcmath" {
		t.Fatalf("bcmath without its module: %+v", e)
	}
	before := len(f.agent.Calls())
	var after apitypes.PHPExtensions
	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "memcache", "enabled": true}, http.StatusOK, &after)
	if extCallIndex(f.agent.Calls()[before:], "/v1/pkg", `"install"`, "php84-php-pecl-memcache") < 0 {
		t.Error("the Remi package was not installed")
	}
	if e := extByName(after.Extensions)["memcache"]; !e.Installed || !e.Enabled || e.Missing != "" {
		t.Errorf("memcache after the install: %+v", e)
	}
}

// The values of the lines that load an extension, as PHP reads them.
func TestExtLineValues(t *testing.T) {
	for content, want := range map[string][]string{
		"extension=memcache.so\n":                                   {"memcache.so"},
		"; priority=20\nextension = \"redis.so\" ; quoted\n":        {"redis.so"},
		"zend_extension=opcache\nopcache.enable=1\n":                {"opcache"},
		"; extension=memcached.so ; switched off in MonoPanel\n":    {"memcached.so"},
		";extension=old.so\nextension=new.so\n":                     {"new.so"},
		"memory_limit=1G\n":                                         nil,
		"zend_extension = /opt/ioncube/ioncube_loader_lin_8.4.so\n": {"/opt/ioncube/ioncube_loader_lin_8.4.so"},
	} {
		if got := extLineValues(content); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", content, got, want)
		}
	}
	for v, want := range map[string][]string{
		"memcache.so":       {"/d/memcache.so"},
		"opcache":           {"/d/opcache", "/d/opcache.so"},
		"/opt/x/loader.so":  {"/opt/x/loader.so"},
		"../../tmp/evil.so": nil,
		"":                  nil,
	} {
		if got := modulePaths("/d", v); !slices.Equal(got, want) {
			t.Errorf("modulePaths(%q) = %q, want %q", v, got, want)
		}
	}
}

// A host where no module of the branch is found where the layout expects
// them — another extension_dir — has nothing reported missing: every
// extension would pass for one whose package went.
func TestPHPExtensionModuleDirUnknown(t *testing.T) {
	f := newSiteFixture(t)
	mods := "/etc/php/8.4/mods-available"
	f.agent.DirEntries[mods] = []string{"opcache.ini", "memcache.ini"}
	f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini", "20-memcache.ini"}
	f.agent.ReadFile[mods+"/opcache.ini"] = "zend_extension=opcache.so\n"
	f.agent.ReadFile[mods+"/memcache.ini"] = "extension=memcache.so\n"
	var out apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/8.4/extensions", nil, http.StatusOK, &out)
	for _, e := range out.Extensions {
		if (e.Name == "opcache" || e.Name == "memcache") && (!e.Installed || e.Missing != "") {
			t.Errorf("%s: %+v", e.Name, e)
		}
	}
	if c := f.s.phpExtModulesCheck(f.ctx); c == nil || c.Status != "ok" {
		t.Errorf("the doctor's line: %+v", c)
	}
}
