package api

import (
	"net/http"
	"strings"
	"testing"

	"monopanel/internal/apitypes"
)

// Расширения ветки: список берётся из mods-available, состояние — из phpquery.
func TestPHPExtensionsListAndToggle(t *testing.T) {
	f := newSiteFixture(t)
	f.agent.DirEntries["/etc/php/8.4/mods-available"] = []string{"opcache.ini", "imagick.ini", "redis.ini", "README"}
	f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini", "20-imagick.ini"}

	var out apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/8.4/extensions", nil, http.StatusOK, &out)
	installed := 0
	for _, e := range out.Extensions {
		if e.Installed && !e.BuiltIn { // sodium is in php8.4-common
			installed++
		}
	}
	if installed != 3 { // README is not an extension; the offered extras are not installed
		t.Fatalf("не .ini попал в список: %+v", out.Extensions)
	}
	state := map[string]apitypes.PHPExtension{}
	for _, e := range out.Extensions {
		state[e.Name] = e
	}
	if !state["imagick"].Enabled || state["redis"].Enabled {
		t.Fatalf("состояние не из phpquery: %+v", out.Extensions)
	}
	if !state["opcache"].Critical || state["redis"].Critical {
		t.Fatalf("пометка о критичности: %+v", out.Extensions)
	}

	// Выключение зовёт phpdismod и перезапускает php-fpm ветки.
	f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini"}
	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "imagick", "enabled": false}, http.StatusOK, &out)
	dismod := false
	for _, c := range f.agent.Calls() {
		if c.Path == "/v1/tool" && strings.Contains(string(c.Body), "phpdismod") && strings.Contains(string(c.Body), "imagick") {
			dismod = true
		}
	}
	if !dismod {
		t.Fatalf("phpdismod не вызван: %v", f.agent.Calls())
	}
	if act := f.agent.UnitAction("php8.4-fpm.service"); act != "reload-or-restart" {
		t.Fatalf("php-fpm не перезапущен: %q", act)
	}
	for _, e := range out.Extensions {
		if e.Name == "imagick" && e.Enabled {
			t.Fatal("ответ должен показывать новое состояние")
		}
	}

	// Несуществующее расширение и неустановленная ветка.
	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "nosuch", "enabled": true}, http.StatusUnprocessableEntity, nil)
	f.call(http.MethodGet, "/php/versions/7.4/extensions", nil, http.StatusNotFound, nil)
}

// On EL the extensions are the ini files of the branch's php.d: switching one
// off comments its extension= line out and keeps the rest of the file.
func TestPHPExtensionsOnEL(t *testing.T) {
	withOSRelease(t, "ID=almalinux\nVERSION_ID=9.6\nID_LIKE=\"rhel centos fedora\"\n")
	f := newSiteFixture(t)
	dir := "/etc/opt/remi/php84/php.d"
	f.agent.DirEntries[dir] = []string{"10-opcache.ini", "40-imagick.ini", "50-memcached.ini", "99-monopanel.ini"}
	f.agent.ReadFile[dir+"/10-opcache.ini"] = "zend_extension=opcache\n"
	f.agent.ReadFile[dir+"/40-imagick.ini"] = "; Enable imagick extension module\nextension = imagick.so\n\nimagick.skip_version_check=1\n"
	f.agent.ReadFile[dir+"/50-memcached.ini"] = "; extension=memcached.so ; switched off in MonoPanel\n"

	var out struct {
		Extensions []struct {
			Name    string
			Enabled bool
		}
	}
	f.call(http.MethodGet, "/php/versions/8.4/extensions", nil, http.StatusOK, &out)
	got := map[string]bool{}
	for _, e := range out.Extensions {
		got[e.Name] = e.Enabled
	}
	if !got["opcache"] || !got["imagick"] || got["memcached"] {
		t.Fatalf("EL extensions: %+v", out.Extensions)
	}
	for _, e := range out.Extensions {
		if e.Name == "memcache" && e.Enabled {
			t.Fatalf("memcache is only offered on this host: %+v", e)
		}
	}

	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "imagick", "enabled": false}, http.StatusOK, &out)
	ini, _ := f.agent.File(dir + "/40-imagick.ini")
	if !strings.Contains(ini, "; extension = imagick.so ; switched off in MonoPanel") || !strings.Contains(ini, "imagick.skip_version_check=1") {
		t.Fatalf("imagick.ini after switching off:\n%s", ini)
	}
	if act := f.agent.UnitAction("php84-php-fpm.service"); act != "reload-or-restart" {
		t.Fatalf("php-fpm not restarted: %q", act)
	}
	for _, e := range out.Extensions {
		if e.Name == "imagick" && e.Enabled {
			t.Fatal("imagick still reported enabled")
		}
	}
	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "memcached", "enabled": true}, http.StatusOK, &out)
	if ini, _ := f.agent.File(dir + "/50-memcached.ini"); !strings.HasPrefix(ini, "extension=memcached.so\n") {
		t.Fatalf("memcached.ini after switching on must lose the marker:\n%s", ini)
	}
	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "nosuch", "enabled": true}, http.StatusUnprocessableEntity, nil)
}

// Optional extensions the repository offers but nobody installed show up in
// the list; switching one on installs its package first.
func TestPHPOfferedExtensionInstalls(t *testing.T) {
	f := newSiteFixture(t)
	f.agent.DirEntries["/etc/php/8.4/mods-available"] = []string{"opcache.ini", "imagick.ini"}
	f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini", "20-imagick.ini"}
	var out struct {
		Extensions []struct {
			Name      string
			Enabled   bool
			Installed bool
			Package   string
		}
	}
	f.call(http.MethodGet, "/php/versions/8.4/extensions", nil, http.StatusOK, &out)
	var memcache *struct {
		Name      string
		Enabled   bool
		Installed bool
		Package   string
	}
	for i := range out.Extensions {
		if out.Extensions[i].Name == "memcache" {
			memcache = &out.Extensions[i]
		}
		if out.Extensions[i].Name == "imagick" && !out.Extensions[i].Installed {
			t.Fatalf("imagick is installed: %+v", out.Extensions[i])
		}
	}
	if memcache == nil || memcache.Installed || memcache.Enabled || memcache.Package != "php8.4-memcache" {
		t.Fatalf("memcache must be offered as not installed: %+v", memcache)
	}
	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "memcache", "enabled": false}, http.StatusUnprocessableEntity, nil)
	f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "memcache", "enabled": true}, http.StatusOK, &out)
	installed := false
	for _, c := range f.agent.Calls() {
		if c.Path == "/v1/pkg" && strings.Contains(string(c.Body), `"install"`) && strings.Contains(string(c.Body), "php8.4-memcache") {
			installed = true
		}
	}
	if !installed {
		t.Fatal("switching an offered extension on must install its package")
	}
}

// From PHP 8.5 opcache is built in and always on; Remi's 10-opcache.ini
// holds its settings and no zend_extension line. The list showed it off and
// "needed by a typical site", and a toggle changed nothing but restarted FPM.
// An ini of settings alone is no extension to switch on.
func TestPHPBuiltInOpcache(t *testing.T) {
	withOSRelease(t, "ID=almalinux\nVERSION_ID=9.6\nID_LIKE=\"rhel centos fedora\"\n")
	f := newSiteFixture(t)
	f.installedPHP("8.5")
	dir := "/etc/opt/remi/php85/php.d"
	f.agent.DirEntries[dir] = []string{"10-opcache.ini", "40-imagick.ini", "90-tuning.ini", "99-monopanel.ini"}
	f.agent.ReadFile[dir+"/10-opcache.ini"] = "; Enable Zend OPcache\nopcache.enable=1\nopcache.memory_consumption=128\n"
	f.agent.ReadFile[dir+"/40-imagick.ini"] = "extension = imagick.so\n"
	f.agent.ReadFile[dir+"/90-tuning.ini"] = "apc.shm_size=64M\n"

	var out apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/8.5/extensions", nil, http.StatusOK, &out)
	got := map[string]apitypes.PHPExtension{}
	for _, e := range out.Extensions {
		got[e.Name] = e
	}
	if e := got["opcache"]; !e.Enabled || !e.BuiltIn || !e.Installed || e.Critical {
		t.Errorf("opcache on 8.5: %+v", e)
	}
	if _, ok := got["tuning"]; ok {
		t.Errorf("an ini of settings is listed as an extension: %+v", out.Extensions)
	}
	if e := got["imagick"]; !e.Enabled || e.BuiltIn {
		t.Errorf("imagick: %+v", e)
	}
	var problem struct{ Detail string }
	f.call(http.MethodPost, "/php/versions/8.5/extensions", map[string]any{"name": "opcache", "enabled": false}, http.StatusUnprocessableEntity, &problem)
	if !strings.Contains(problem.Detail, "opcache is built into PHP 8.5 and always on") || !strings.Contains(problem.Detail, "--ini opcache.enable=0") {
		t.Errorf("the refusal: %q", problem.Detail)
	}
	if act := f.agent.UnitAction("php85-php-fpm.service"); act != "" {
		t.Errorf("FPM restarted for a built-in extension: %q", act)
	}
	if _, wrote := f.agent.File(dir + "/10-opcache.ini"); wrote {
		t.Error("the opcache ini was rewritten")
	}

	// Before 8.5 opcache is an extension like the others.
	f.installedPHP("8.4")
	f.agent.DirEntries["/etc/opt/remi/php84/php.d"] = []string{"10-opcache.ini"}
	f.agent.ReadFile["/etc/opt/remi/php84/php.d/10-opcache.ini"] = "zend_extension=opcache\n"
	var older apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/8.4/extensions", nil, http.StatusOK, &older)
	for _, e := range older.Extensions {
		if e.Name == "opcache" && (e.BuiltIn || !e.Enabled || !e.Critical) {
			t.Errorf("opcache on 8.4: %+v", e)
		}
	}
}

// Debian: Sury builds no php8.5-opcache, opcache is in PHP itself; it is listed
// on and built in whatever mods-available holds, and phpdismod never runs for
// it.
func TestPHPBuiltInOpcacheOnDebian(t *testing.T) {
	f := newSiteFixture(t)
	f.installedPHP("8.5")
	f.agent.DirEntries["/etc/php/8.5/mods-available"] = []string{"imagick.ini"}
	f.agent.DirEntries["/etc/php/8.5/fpm/conf.d"] = []string{"20-imagick.ini"}
	var out apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/8.5/extensions", nil, http.StatusOK, &out)
	found := false
	for _, e := range out.Extensions {
		if e.Name == "opcache" {
			found = e.Enabled && e.BuiltIn && e.Installed && e.Package == ""
		}
	}
	if !found {
		t.Errorf("opcache on Debian 8.5: %+v", out.Extensions)
	}
	f.call(http.MethodPost, "/php/versions/8.5/extensions", map[string]any{"name": "opcache", "enabled": false}, http.StatusUnprocessableEntity, nil)
	for _, c := range f.agent.Calls() {
		if c.Path == "/v1/tool" && strings.Contains(string(c.Body), "opcache") {
			t.Errorf("a tool ran for the built-in opcache: %s", c.Body)
		}
	}
}
