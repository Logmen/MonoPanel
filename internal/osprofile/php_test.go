package osprofile

import (
	"slices"
	"strings"
	"testing"
)

func TestPHPLayouts(t *testing.T) {
	rel, _ := ParseOSRelease(strings.NewReader(ubuntuRelease))
	deb, _ := FromRelease(rel)
	l := PHP(deb, "8.4")
	if l.FPMService != "php8.4-fpm.service" || l.PoolDir != "/etc/php/8.4/fpm/pool.d" || l.CLIBinary != "/usr/bin/php8.4" {
		t.Fatalf("sury layout: %+v", l)
	}
	if !contains(l.CorePackages, "php8.4-fpm") || !contains(l.CorePackages, "php8.4-mysql") || contains(l.ExtraPackages, "php8.4-imap") || contains(l.ExtraPackages, "php8.4-mcrypt") {
		t.Fatalf("sury packages 8.4: core=%v extra=%v", l.CorePackages, l.ExtraPackages)
	}
	old := PHP(deb, "5.6")
	// В 8.5 opcache встроен, отдельного пакета в Sury нет — просить его
	// значит завалить установку целиком.
	if newest := suryLayout("8.5"); contains(newest.CorePackages, "php8.5-opcache") {
		t.Errorf("php8.5-opcache не существует: %v", newest.CorePackages)
	}
	if l84 := suryLayout("8.4"); !contains(l84.CorePackages, "php8.4-opcache") {
		t.Errorf("для 8.4 пакет opcache нужен: %v", l84.CorePackages)
	}
	if contains(old.CorePackages, "php5.6-opcache") || !contains(old.ExtraPackages, "php5.6-mcrypt") || contains(old.ExtraPackages, "php5.6-sodium") {
		t.Fatalf("sury packages 5.6: core=%v extra=%v", old.CorePackages, old.ExtraPackages)
	}
	rel, _ = ParseOSRelease(strings.NewReader(almaRelease))
	el, _ := FromRelease(rel)
	r := PHP(el, "8.4")
	if r.FPMService != "php84-php-fpm.service" || r.PoolDir != "/etc/opt/remi/php84/php-fpm.d" || !contains(r.CorePackages, "php84-php-mysqlnd") {
		t.Fatalf("remi layout: %+v", r)
	}
	m := PHPVersions(el)
	if len(m) != 12 || m[0].Version != "5.6" || m[0].Available || !m[11].Available || m[11].Support != "active" {
		t.Fatalf("matrix EL10: %+v", m)
	}
	if !ValidPHPVersion("8.3") || ValidPHPVersion("9.9") {
		t.Fatal("version validation")
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Every branch has its extension_dir, where its modules are looked for: a
// branch without one would have no extension found missing.
func TestPHPExtensionDir(t *testing.T) {
	for _, v := range phpAllVersions {
		if l := suryLayout(v); !strings.HasPrefix(l.ExtensionDir, "/usr/lib/php/") || len(l.ExtensionDir) != len("/usr/lib/php/20230831") {
			t.Errorf("sury %s: %q", v, l.ExtensionDir)
		}
	}
	if l := suryLayout("8.3"); l.ExtensionDir != "/usr/lib/php/20230831" {
		t.Errorf("sury 8.3: %q", l.ExtensionDir)
	}
	if l := suryLayout("8.5"); l.ExtensionDir != "/usr/lib/php/20250925" {
		t.Errorf("sury 8.5: %q", l.ExtensionDir)
	}
	if l := remiLayout("8.3"); l.ExtensionDir != "/opt/remi/php83/root/usr/lib64/php/modules" {
		t.Errorf("remi 8.3: %q", l.ExtensionDir)
	}
}

// The packages asked for an extension whose module is gone: the one that
// ships it among several first.
func TestPHPExtensionPackages(t *testing.T) {
	sury, remi := suryLayout("8.3"), remiLayout("8.4")
	for _, c := range []struct {
		l    PHPLayout
		ext  string
		want []string
	}{
		{sury, "memcache", []string{"php8.3-memcache"}},
		{sury, "mysqli", []string{"php8.3-mysql", "php8.3-mysqli"}},
		{sury, "pdo_sqlite", []string{"php8.3-sqlite3", "php8.3-pdo_sqlite"}},
		{sury, "xsl", []string{"php8.3-xml", "php8.3-xsl"}},
		{sury, "ctype", []string{"php8.3-common", "php8.3-ctype"}},
		{remi, "memcache", []string{"php84-php-pecl-memcache", "php84-php-memcache"}},
		{remi, "redis", []string{"php84-php-pecl-redis6", "php84-php-redis", "php84-php-pecl-redis"}},
		{remi, "pdo_mysql", []string{"php84-php-mysqlnd", "php84-php-pdo_mysql", "php84-php-pecl-pdo_mysql"}},
		{remi, "zip", []string{"php84-php-pecl-zip", "php84-php-zip"}},
	} {
		if got := c.l.ExtensionPackages(c.ext); !slices.Equal(got, c.want) {
			t.Errorf("%s %s: %v, want %v", c.l.Source, c.ext, got, c.want)
		}
	}
}

// APCu keeps the data of every account of a branch in one cache: no branch
// comes with it. The panel offers it, finds its package by the extension's
// name, and upgrades and removes it with the branch.
func TestPHPOnRequestPackages(t *testing.T) {
	for release, pkg := range map[string]string{ubuntuRelease: "php8.4-apcu", almaRelease: "php84-php-pecl-apcu"} {
		rel, _ := ParseOSRelease(strings.NewReader(release))
		p, _ := FromRelease(rel)
		for _, v := range phpAllVersions {
			l := PHP(p, v)
			for _, installed := range append(slices.Clone(l.CorePackages), l.ExtraPackages...) {
				if strings.Contains(installed, "apcu") {
					t.Errorf("%s comes with PHP %s", installed, v)
				}
			}
		}
		l := PHP(p, "8.4")
		if !slices.Equal(l.OnRequestPackages, []string{pkg}) || !slices.Contains(l.Packages(), pkg) || !slices.Contains(PHPPackages(p, "8.4"), pkg) {
			t.Errorf("%s: on request %q, all %q", pkg, l.OnRequestPackages, l.Packages())
		}
		if got := l.ExtensionPackages("apcu"); len(got) == 0 || got[0] != pkg {
			t.Errorf("the packages of apcu: %q, want %s first", got, pkg)
		}
	}
	if !SharedCacheExtension("apcu") || SharedCacheExtension("opcache") || SharedCacheExtension("redis") {
		t.Error("SharedCacheExtension: apcu alone")
	}
}

// opcache.validate_permission came with 5.6.29 and 7.0.14: the package's
// version decides, and one that says nothing of the branch counts as older.
func TestOpcacheChecksPermission(t *testing.T) {
	for _, c := range []struct {
		version, pkg string
		want         bool
	}{
		{"5.6", "5.6.40-114+0~20260911.1+debian13~1.gbp5c1d2e", true},
		{"5.6", "5.6.29-1", true},
		{"5.6", "5.6.28-1", false},
		{"5.6", "5.6.4+dfsg-4", false},
		{"5.6", "", false},
		{"5.6", "7.0.33-1", false},
		{"7.0", "7.0.33-102+0~20260911.1", true},
		{"7.0", "1:7.0.14-1", true},
		{"7.0", "7.0.13-2", false},
		{"7.0", "7.0", false},
		{"7.0", "7.0.x", false},
		{"7.1", "", true},
		{"8.5", "8.5.13-1", true},
	} {
		if got := OpcacheChecksPermission(c.version, c.pkg); got != c.want {
			t.Errorf("OpcacheChecksPermission(%q, %q) = %v", c.version, c.pkg, got)
		}
	}
}
