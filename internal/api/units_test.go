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
		if !slices.Contains(f.s.knownUnits(), unit) {
			t.Errorf("the services list lacks %s: %v", unit, f.s.knownUnits())
		}
	}

	f.agent.MissingPackages = map[string]bool{"memcached": true, "sphinxsearch": true}
	for _, c := range f.s.doctor(f.ctx).Checks {
		if c.Name == "service memcached.service" || c.Name == "service sphinxsearch.service" {
			t.Errorf("a tool that is not installed is checked: %+v", c)
		}
	}
}
