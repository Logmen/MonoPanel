package osprofile

import (
	"slices"
	"strings"
	"testing"
)

func layoutOn(t *testing.T, release, version string) (Profile, *PHPLayout) {
	t.Helper()
	rel, err := ParseOSRelease(strings.NewReader(release))
	if err != nil {
		t.Fatal(err)
	}
	p, err := FromRelease(rel)
	if err != nil {
		t.Fatal(err)
	}
	return p, PHP(p, version)
}

// An account's own php-fpm is the branch's with another unit, php-fpm.conf
// and pool directory; the branch's layout stays what it is.
func TestPHPLayoutOfAccount(t *testing.T) {
	_, l := layoutOn(t, ubuntuRelease, "8.4")
	own := l.OfAccount("alex")
	if own == nil || own.Account != "alex" || own.Version != "8.4" || own.FPMService != "monopanel-php8.4-fpm@alex.service" ||
		own.FPMConf != "/etc/php/8.4/fpm/monopanel/alex/php-fpm.conf" || own.PoolDir != "/etc/php/8.4/fpm/monopanel/alex/pool.d" ||
		own.FPMBinary != l.FPMBinary || !slices.Equal(own.IniDirs, l.IniDirs) ||
		!slices.Equal(own.FPMCheckArgv, []string{"/usr/sbin/php-fpm8.4", "-t", "-y", "/etc/php/8.4/fpm/monopanel/alex/php-fpm.conf"}) {
		t.Fatalf("alex's: %+v", own)
	}
	if l.Account != "" || l.FPMService != "php8.4-fpm.service" || l.PoolDir != "/etc/php/8.4/fpm/pool.d" || l.FPMCheckArgv[3] != "/etc/php/8.4/fpm/php-fpm.conf" {
		t.Fatalf("the branch's changed: %+v", l)
	}
	for _, login := range []string{"", "root", "Alex", "../x", "a/b", "a b", "1x", strings.Repeat("a", 33)} {
		if own := l.OfAccount(login); own != nil {
			t.Errorf("%q: %+v", login, own)
		}
	}
	if (*PHPLayout)(nil).OfAccount("alex") != nil {
		t.Error("of no branch")
	}
	if _, el := layoutOn(t, almaRelease, "8.4"); el.OfAccount("alex") != nil {
		t.Error("Remi's php-fpm has no template of the panel's")
	}
}

func TestFPMAccountNames(t *testing.T) {
	deb, _ := layoutOn(t, ubuntuRelease, "8.4")
	el, _ := layoutOn(t, almaRelease, "8.4")
	for _, v := range FPMAccountVersions() {
		own := PHP(deb, v).OfAccount("shop_2")
		if version, login, ok := FPMAccountOf(own.FPMService); !ok || version != v || login != "shop_2" {
			t.Errorf("%s: %s %s %v", own.FPMService, version, login, ok)
		}
		if version, login, ok := FPMAccountCheckOf(deb, own.FPMCheckArgv); !ok || version != v || login != "shop_2" {
			t.Errorf("%q: %s %s %v", own.FPMCheckArgv, version, login, ok)
		}
		if _, _, ok := FPMAccountCheckOf(el, own.FPMCheckArgv); ok {
			t.Errorf("%q on EL", own.FPMCheckArgv)
		}
	}
	for _, unit := range []string{"php8.4-fpm.service", FPMAccountTemplate("8.4"), "monopanel-php8.4-fpm@root.service", "monopanel-php8.4-fpm@alex", "monopanel-php8.4-fpm@alex.timer",
		"monopanel-php8.4-fpm@A.service", "monopanel-php84-fpm@alex.service", "monopanel-php9.9-fpm@alex.service", "monopanel-apache@alex.service", "monopanel-php8.4-fpm@a@b.service", ""} {
		if v, login, ok := FPMAccountOf(unit); ok {
			t.Errorf("%q: %s %s", unit, v, login)
		}
	}
	for _, argv := range [][]string{nil, {"/usr/sbin/php-fpm8.4", "-t", "-y"}, {"/usr/sbin/php-fpm8.4", "-t", "-y", "/etc/php/8.4/fpm/php-fpm.conf"},
		{"/usr/sbin/php-fpm8.3", "-t", "-y", "/etc/php/8.4/fpm/monopanel/alex/php-fpm.conf"}, {"/usr/sbin/php-fpm8.4", "-F", "-y", "/etc/php/8.4/fpm/monopanel/alex/php-fpm.conf"},
		{"/usr/sbin/php-fpm8.4", "-t", "-y", "/etc/php/8.4/fpm/monopanel/alex/../alex/php-fpm.conf"}} {
		if v, login, ok := FPMAccountCheckOf(deb, argv); ok {
			t.Errorf("%q: %s %s", argv, v, login)
		}
	}
}
