package api

import (
	"net/http"
	"strings"
	"testing"

	"monopanel/internal/apitypes"
)

func extensionsByName(list []apitypes.PHPExtension) map[string]apitypes.PHPExtension {
	got := map[string]apitypes.PHPExtension{}
	for _, e := range list {
		got[e.Name] = e
	}
	return got
}

// Debian and Ubuntu (Sury, and Ubuntu's own PHP) have sodium in
// php<v>-common from 7.3: no ini in mods-available and no php<v>-sodium to
// install. The list said "not installed — enabling installs php8.5-sodium",
// and enabling it would have failed on a package no repository has. It is
// built in and on now, like opcache, and a toggle is refused without
// installing anything.
func TestPHPSodiumBuiltInOnDebian(t *testing.T) {
	f := newSiteFixture(t)
	f.installedPHP("8.5")
	f.agent.DirEntries["/etc/php/8.5/mods-available"] = []string{"imagick.ini", "sockets.ini"}
	f.agent.DirEntries["/etc/php/8.5/fpm/conf.d"] = []string{"20-imagick.ini", "20-sockets.ini"}
	var out apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/8.5/extensions", nil, http.StatusOK, &out)
	got := extensionsByName(out.Extensions)
	if e := got["sodium"]; !e.Enabled || !e.BuiltIn || !e.Installed || e.Package != "" {
		t.Errorf("sodium on Debian 8.5: %+v", e)
	}
	// Debian's 8.5 still loads sockets from its ini: an extension to switch.
	if e := got["sockets"]; !e.Enabled || e.BuiltIn {
		t.Errorf("sockets on Debian 8.5: %+v", e)
	}
	var problem struct{ Detail string }
	f.call(http.MethodPost, "/php/versions/8.5/extensions", map[string]any{"name": "sodium", "enabled": true}, http.StatusUnprocessableEntity, &problem)
	if !strings.Contains(problem.Detail, "sodium is built into PHP 8.5 and always on") {
		t.Errorf("the refusal: %q", problem.Detail)
	}
	for _, c := range f.agent.Calls() {
		if c.Path == "/v1/pkg" && strings.Contains(string(c.Body), "sodium") {
			t.Errorf("a package was asked for: %s", c.Body)
		}
	}

	// 7.2 has its php7.2-sodium: offered until installed, as before.
	f.installedPHP("7.2")
	f.agent.DirEntries["/etc/php/7.2/mods-available"] = []string{"opcache.ini"}
	var old apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/7.2/extensions", nil, http.StatusOK, &old)
	if e := extensionsByName(old.Extensions)["sodium"]; e.BuiltIn || e.Installed || e.Package != "php7.2-sodium" {
		t.Errorf("sodium on 7.2: %+v", e)
	}
}

// Remi compiles sockets into php85-php-common: no .so and no ini in php.d,
// so the 8.5 list built from php.d left it out, though php-fpm loads it, and
// a toggle answered "no such extension". It is listed built in and on now;
// in 8.4 it is an ini like any other.
func TestPHPSocketsBuiltInOnRemi85(t *testing.T) {
	withOSRelease(t, "ID=rocky\nVERSION_ID=10.1\nID_LIKE=\"rhel centos fedora\"\n")
	f := newSiteFixture(t)
	f.installedPHP("8.5", "8.4")
	f.agent.DirEntries["/etc/opt/remi/php85/php.d"] = []string{"10-opcache.ini", "20-sodium.ini"}
	f.agent.ReadFile["/etc/opt/remi/php85/php.d/10-opcache.ini"] = "opcache.enable=1\n"
	f.agent.ReadFile["/etc/opt/remi/php85/php.d/20-sodium.ini"] = "extension=sodium\n"
	f.agent.DirEntries["/etc/opt/remi/php84/php.d"] = []string{"20-sockets.ini"}
	f.agent.ReadFile["/etc/opt/remi/php84/php.d/20-sockets.ini"] = "extension=sockets\n"

	var out apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/8.5/extensions", nil, http.StatusOK, &out)
	got := extensionsByName(out.Extensions)
	if e := got["sockets"]; !e.Enabled || !e.BuiltIn || !e.Installed {
		t.Errorf("sockets on Remi 8.5: %+v", e)
	}
	if e := got["sodium"]; !e.Enabled || e.BuiltIn {
		t.Errorf("sodium on Remi 8.5 is a module of its own: %+v", e)
	}
	var problem struct{ Detail string }
	f.call(http.MethodPost, "/php/versions/8.5/extensions", map[string]any{"name": "sockets", "enabled": false}, http.StatusUnprocessableEntity, &problem)
	if !strings.Contains(problem.Detail, "sockets is built into PHP 8.5 and always on") {
		t.Errorf("the refusal: %q", problem.Detail)
	}
	var older apitypes.PHPExtensions
	f.call(http.MethodGet, "/php/versions/8.4/extensions", nil, http.StatusOK, &older)
	if e := extensionsByName(older.Extensions)["sockets"]; !e.Enabled || e.BuiltIn {
		t.Errorf("sockets on Remi 8.4: %+v", e)
	}
}
