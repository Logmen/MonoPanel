package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// The journal of php8.4-fpm, the CLI's own help example, is that of
// php8.4-fpm.service: the dot is no unit type. The API added .service only
// to a name without any dot, the agent's journalctl policy refused the name,
// and mp logs answered 502 quoting the very shape it had sent. A name that
// is no unit name at all is the caller's mistake, 422.
func TestSystemLogsCompletesADottedUnit(t *testing.T) {
	f := newSiteFixture(t)
	for in, want := range map[string]string{"php8.4-fpm": "php8.4-fpm.service", "nginx": "nginx.service", "php85-php-fpm.service": "php85-php-fpm.service", "monopanel-api.socket": "monopanel-api.socket"} {
		var out apitypes.LogTail
		f.call(http.MethodGet, "/system/logs/"+in+"?lines=5", nil, http.StatusOK, &out)
		tools := f.agent.Tools()
		last := tools[len(tools)-1]
		if last.Name != "journalctl" || len(last.Args) < 2 || last.Args[1] != want || out.Path != "journal:"+want {
			t.Errorf("%s: %+v, %q", in, last, out.Path)
		}
	}
	for _, bad := range []string{".hidden", "-nginx"} {
		var problem struct{ Detail string }
		f.call(http.MethodGet, "/system/logs/"+bad, nil, http.StatusUnprocessableEntity, &problem)
		if !strings.Contains(problem.Detail, "is not a unit name") {
			t.Errorf("%s: %q", bad, problem.Detail)
		}
	}
}

// Remi's branches all run .../sbin/php-fpm, and the doctor named each check
// after the binary: three identical "config php-fpm" lines, one per branch,
// and a failure would not say which. They carry the branch's unit now, as an
// account's Apache does.
func TestDoctorNamesEachPHPBranchCheck(t *testing.T) {
	withOSRelease(t, "ID=rocky\nVERSION_ID=10.1\nID_LIKE=\"rhel centos fedora\"\n")
	f := newSiteFixture(t)
	f.installedPHP("7.4", "8.2", "8.5")
	var names []string
	for _, c := range f.s.doctor(f.ctx).Checks {
		if strings.HasPrefix(c.Name, "config php") {
			names = append(names, c.Name)
		}
	}
	slices.Sort(names)
	want := []string{"config php74-php-fpm.service", "config php82-php-fpm.service", "config php84-php-fpm.service", "config php85-php-fpm.service"}
	if !slices.Equal(names, want) {
		t.Errorf("checks %q, want %q", names, want)
	}
}

// memcached, Sphinx and the accounts' Valkey instances, which the panel
// installs and sites depend on (Bitrix's cache, search and sessions), are
// checked like nginx and php-fpm: a stopped one fails the doctor. mp status
// and the Services page list them. One that is not installed is not.
func TestDoctorChecksMemcachedSphinxAndValkey(t *testing.T) {
	f := newSiteFixture(t)
	u, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateValkey(f.ctx, &store.ValkeyInstance{UserID: u.ID, Purpose: store.ValkeySessions, MemoryMB: 64, Status: "active"}); err != nil {
		t.Fatal(err)
	}
	f.agent.ActiveState = map[string]string{"monopanel-valkey-alex-sessions.service": "failed"}
	got := map[string]string{}
	for _, c := range f.s.doctor(f.ctx).Checks {
		got[c.Name] = c.Status
	}
	for name, want := range map[string]string{
		"service memcached.service":                      "ok",
		"service sphinxsearch.service":                   "ok",
		"service monopanel-valkey-alex-sessions.service": "fail",
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q (all: %v)", name, got[name], want, got)
		}
	}
	for _, unit := range []string{"memcached.service", "sphinxsearch.service", "monopanel-valkey-alex-sessions.service"} {
		if units := f.s.knownUnits(f.ctx, adminView); !slices.Contains(units, unit) {
			t.Errorf("the services list lacks %s: %v", unit, units)
		}
	}

	// memcached kept installed and unused on purpose — stopped and
	// disabled — is a warning, not a failure that fails every doctor run; a
	// stopped one still enabled stays a failure.
	f.agent.ActiveState = map[string]string{"memcached.service": "inactive", "sphinxsearch.service": "failed"}
	f.agent.UnitFileState = map[string]string{"memcached.service": "disabled"}
	got = map[string]string{}
	for _, c := range f.s.doctor(f.ctx).Checks {
		got[c.Name] = c.Status
	}
	if got["service memcached.service"] != "warn" || got["service sphinxsearch.service"] != "fail" {
		t.Errorf("stopped tools: %v", got)
	}
	f.agent.ActiveState, f.agent.UnitFileState = nil, nil

	f.agent.MissingPackages = map[string]bool{"memcached": true, "sphinxsearch": true}
	for _, c := range f.s.doctor(f.ctx).Checks {
		if c.Name == "service memcached.service" || c.Name == "service sphinxsearch.service" {
			t.Errorf("a tool that is not installed is checked: %+v", c)
		}
	}
}

// adminView is an administrator's principal, for the unit lists.
var adminView = &principal{Principal: apitypes.Principal{Login: "admin", Role: store.RoleAdmin}}

// The units of an account carry its login — monopanel-apache@<login>,
// monopanel-valkey-<login>-<purpose> — and GET /system/status answers every
// account that signed in: an account's dashboard showed the other accounts'
// logins and that they run a sessions instance. It gets its own units alone
// (and the host's), an administrator, and GET /services, all of them.
func TestSystemStatusShowsAnAccountItsOwnUnitsAlone(t *testing.T) {
	f := newApacheFixture(t)
	f.userWithPassword("bob", "bob-password", 1502)
	f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "mode": "apache"})
	f.createSite(map[string]any{"domain": "b.example.com", "user": "bob", "php_version": "8.4", "ssl": "none", "mode": "apache"})
	for _, login := range []string{"alex", "bob"} {
		u, err := f.db.GetUserByLogin(f.ctx, login)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.db.CreateValkey(f.ctx, &store.ValkeyInstance{UserID: u.ID, Purpose: store.ValkeySessions, MemoryMB: 64, Status: "active"}); err != nil {
			t.Fatal(err)
		}
	}
	units := func(path string) []string {
		var out []string
		var status apitypes.SystemStatus
		var list []struct{ Unit string }
		if path == "/system/status" {
			f.call(http.MethodGet, path, nil, http.StatusOK, &status)
			for _, st := range status.Services {
				out = append(out, st.Unit)
			}
			return out
		}
		f.call(http.MethodGet, path, nil, http.StatusOK, &list)
		for _, st := range list {
			out = append(out, st.Unit)
		}
		return out
	}
	everyone := []string{"monopanel-apache@alex.service", "monopanel-apache@bob.service", "monopanel-valkey-alex-sessions.service", "monopanel-valkey-bob-sessions.service"}
	for _, path := range []string{"/system/status", "/services"} {
		got := units(path)
		for _, unit := range append(everyone, "nginx.service", "memcached.service") {
			if !slices.Contains(got, unit) {
				t.Errorf("the administrator's %s lacks %s: %v", path, unit, got)
			}
		}
	}

	f.loginAs("bob", "bob-password")
	got := units("/system/status")
	for _, unit := range []string{"nginx.service", "memcached.service", "monopanel-apache@bob.service", "monopanel-valkey-bob-sessions.service"} {
		if !slices.Contains(got, unit) {
			t.Errorf("bob's status lacks %s: %v", unit, got)
		}
	}
	for _, unit := range got {
		if strings.Contains(unit, "alex") {
			t.Errorf("bob's status shows alex's %s: %v", unit, got)
		}
	}
	f.call(http.MethodGet, "/services", nil, http.StatusForbidden, nil)
}
