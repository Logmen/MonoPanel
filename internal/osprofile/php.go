package osprofile

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// PHPSource identifies where PHP packages come from.
const (
	PHPSourceSury = "sury"
	PHPSourceRemi = "remi"
)

// PHPLayout describes one installed PHP version on this OS: package names,
// binaries, config directories and the FPM unit.
type PHPLayout struct {
	Version string `json:"version"`
	Source  string `json:"source"`
	// Account is the login whose php-fpm of its own this is (OfAccount); ""
	// for the branch's, which every account shares.
	Account    string   `json:"account,omitempty"`
	FPMBinary  string   `json:"fpm_binary"`
	FPMService string   `json:"fpm_service"`
	FPMConfDir string   `json:"fpm_conf_dir"`
	FPMConf    string   `json:"fpm_conf"`
	PoolDir    string   `json:"pool_dir"`
	IniDirs    []string `json:"ini_dirs"`
	// CLIIniDir is the one of IniDirs the CLI reads; on Remi CLI and FPM
	// share a single directory.
	CLIIniDir    string   `json:"cli_ini_dir"`
	CLIBinary    string   `json:"cli_binary"`
	FPMCheckArgv []string `json:"fpm_check_argv"`
	// CorePackages must all install; ExtraPackages are best effort (old
	// branches lack some extensions).
	CorePackages  []string `json:"core_packages"`
	ExtraPackages []string `json:"extra_packages"`
	// OnRequestPackages are offered in the extension list and installed only
	// when somebody switches them on: extensions whose cache every account of
	// the branch shares (SharedCacheExtension).
	OnRequestPackages []string `json:"on_request_packages,omitempty"`
	// BuiltInExtensions are compiled into this branch's PHP: always loaded,
	// no package of their own and no ini that switches them (opcache from
	// 8.5; on Debian and Ubuntu sodium from 7.3, on Remi sockets from 8.5).
	// The extension list shows them on and refuses to switch them.
	BuiltInExtensions []string `json:"built_in_extensions,omitempty"`
	// ExtensionDir is the directory the branch's PHP loads shared modules
	// from, its extension_dir: an ini's extension=memcache.so loads
	// <ExtensionDir>/memcache.so. A package removed without its
	// configuration (apt-get remove, not purge) takes the module away and
	// leaves the ini, so an extension "is there" when its module is.
	ExtensionDir string `json:"extension_dir,omitempty"`
	// RepoPackages are the packages of the repository itself (used to detect
	// whether the version is installed): the FPM package.
	FPMPackage string `json:"fpm_package"`
}

// PHPVersionInfo is one entry of the availability matrix.
type PHPVersionInfo struct {
	Version   string `json:"version"`
	Support   string `json:"support"` // active | security | eol
	Available bool   `json:"available"`
	Note      string `json:"note,omitempty"`
}

// phpSupport is the upstream status as of 2026-09 (see docs/02 §3.1).
var phpSupport = map[string]string{
	"5.6": "eol", "7.0": "eol", "7.1": "eol", "7.2": "eol", "7.3": "eol", "7.4": "eol", "8.0": "eol", "8.1": "eol",
	"8.2": "security", "8.3": "security", "8.4": "active", "8.5": "active",
}

var phpAllVersions = []string{"5.6", "7.0", "7.1", "7.2", "7.3", "7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5"}

// PHPVersions returns the availability matrix for a profile.
func PHPVersions(p Profile) []PHPVersionInfo {
	out := make([]PHPVersionInfo, 0, len(phpAllVersions))
	for _, v := range phpAllVersions {
		info := PHPVersionInfo{Version: v, Support: phpSupport[v], Available: true}
		if p.Family() == FamilyRHEL && p.Release().MajorVersion() == "10" && versionLess(v, "7.4") {
			info.Available = false
			info.Note = "Remi does not build branches older than 7.4 for EL10"
		}
		if p.Family() == FamilyUnknown {
			info.Available = false
			info.Note = "no PHP package source for this OS"
		}
		out = append(out, info)
	}
	return out
}

func versionLess(a, b string) bool {
	var am, an, bm, bn int
	fmt.Sscanf(a, "%d.%d", &am, &an)
	fmt.Sscanf(b, "%d.%d", &bm, &bn)
	return am < bm || (am == bm && an < bn)
}

// ValidPHPVersion reports whether v is a known branch like "8.4".
func ValidPHPVersion(v string) bool {
	for _, k := range phpAllVersions {
		if k == v {
			return true
		}
	}
	return false
}

// PHPExtensions is the standard extension set (see docs/02 §3.2), in the
// vendor-neutral names used for package lists below.
var phpCoreExt = []string{"mysql", "mbstring", "intl", "gd", "curl", "zip", "xml", "soap", "bcmath", "opcache", "readline", "sqlite3"}
var phpExtraExt = []string{"gmp", "imagick", "redis", "igbinary", "memcached", "memcache", "xsl", "ldap", "imap", "mcrypt", "sodium"}

// phpOnRequestExt are offered and not installed with a branch.
var phpOnRequestExt = []string{"apcu"}

// SharedCacheExtension reports whether an extension keeps the data of every
// pool of a branch in one shared memory: the php-fpm master of the branch
// makes it, and its pools are the sites of all the accounts. APCu's entries
// have no owner, and the extension has no setting that parts them, so a
// branch gets it only when somebody asks for it.
func SharedCacheExtension(name string) bool { return slices.Contains(phpOnRequestExt, name) }

// zendModuleAPI is each branch's ZEND_MODULE_API_NO, which names its
// extension_dir in Debian's packaging of PHP (Sury's and the distributions'
// own): /usr/lib/php/20230831 is PHP 8.3's.
var zendModuleAPI = map[string]string{
	"5.6": "20131226", "7.0": "20151012", "7.1": "20160303", "7.2": "20170718", "7.3": "20180731", "7.4": "20190902",
	"8.0": "20200930", "8.1": "20210902", "8.2": "20220829", "8.3": "20230831", "8.4": "20240924", "8.5": "20250925",
}

func suryLayout(v string) PHPLayout {
	base := "/etc/php/" + v
	l := PHPLayout{
		Version: v, Source: PHPSourceSury,
		FPMBinary:  "/usr/sbin/php-fpm" + v,
		FPMService: "php" + v + "-fpm.service",
		FPMConfDir: base + "/fpm",
		FPMConf:    base + "/fpm/php-fpm.conf",
		PoolDir:    base + "/fpm/pool.d",
		IniDirs:    []string{base + "/fpm/conf.d", base + "/cli/conf.d"},
		CLIIniDir:  base + "/cli/conf.d",
		CLIBinary:  "/usr/bin/php" + v,
		FPMPackage: "php" + v + "-fpm",
	}
	if api := zendModuleAPI[v]; api != "" {
		l.ExtensionDir = "/usr/lib/php/" + api
	}
	l.FPMCheckArgv = []string{l.FPMBinary, "-t", "-y", l.FPMConf}
	l.CorePackages = []string{"php" + v + "-fpm", "php" + v + "-cli"}
	for _, e := range phpCoreExt {
		// Отдельный пакет opcache существует только с 7.0 по 8.4: в 5.6 он
		// внутри ядра, а начиная с 8.5 Sury его не собирает — opcache встроен,
		// и php8.5-opcache в репозитории просто нет.
		if e == "opcache" && (versionLess(v, "7.0") || !versionLess(v, "8.5")) {
			continue
		}
		if e == "sqlite3" && versionLess(v, "7.0") {
			continue
		}
		l.CorePackages = append(l.CorePackages, "php"+v+"-"+e)
	}
	for _, e := range phpExtraExt {
		switch e {
		case "mcrypt":
			if !versionLess(v, "7.2") {
				continue
			}
		case "sodium":
			// Sury builds php<v>-sodium for 7.0–7.2 only (the PECL
			// libsodium before 7.2, the bundled one in 7.2): from 7.3
			// sodium is compiled into php<v>-common, and the name is in no
			// repository.
			if versionLess(v, "7.0") || !versionLess(v, "7.3") {
				continue
			}
		case "imap":
			if !versionLess(v, "8.4") {
				continue
			}
		}
		l.ExtraPackages = append(l.ExtraPackages, "php"+v+"-"+e)
	}
	for _, e := range phpOnRequestExt {
		l.OnRequestPackages = append(l.OnRequestPackages, "php"+v+"-"+e)
	}
	if !versionLess(v, "7.3") {
		l.BuiltInExtensions = append(l.BuiltInExtensions, "sodium")
	}
	if !versionLess(v, "8.5") {
		l.BuiltInExtensions = append(l.BuiltInExtensions, "opcache")
	}
	return l
}

func remiLayout(v string) PHPLayout {
	short := "php" + strings.ReplaceAll(v, ".", "")
	root := "/opt/remi/" + short + "/root"
	conf := "/etc/opt/remi/" + short
	l := PHPLayout{
		Version: v, Source: PHPSourceRemi,
		FPMBinary:    root + "/usr/sbin/php-fpm",
		FPMService:   short + "-php-fpm.service",
		FPMConfDir:   conf,
		FPMConf:      conf + "/php-fpm.conf",
		PoolDir:      conf + "/php-fpm.d",
		IniDirs:      []string{conf + "/php.d"},
		CLIIniDir:    conf + "/php.d",
		CLIBinary:    root + "/usr/bin/php",
		FPMPackage:   short + "-php-fpm",
		ExtensionDir: root + "/usr/lib64/php/modules",
	}
	l.FPMCheckArgv = []string{l.FPMBinary, "-t", "-y", l.FPMConf}
	l.CorePackages = []string{short + "-php-fpm", short + "-php-cli", short + "-php-mysqlnd", short + "-php-mbstring", short + "-php-intl", short + "-php-gd", short + "-php-pecl-zip", short + "-php-xml", short + "-php-soap", short + "-php-bcmath", short + "-php-opcache", short + "-php-pdo", short + "-php-process"}
	l.ExtraPackages = []string{short + "-php-gmp", short + "-php-pecl-imagick", short + "-php-pecl-redis6", short + "-php-pecl-igbinary", short + "-php-pecl-memcached", short + "-php-pecl-memcache", short + "-php-ldap", short + "-php-sodium"}
	for _, e := range phpOnRequestExt {
		l.OnRequestPackages = append(l.OnRequestPackages, short+"-php-pecl-"+e)
	}
	if !versionLess(v, "8.5") {
		// Remi compiles both into php<XY>-php-common from 8.5 (it provides
		// php85-php-sockets and php85-php-opcache): no .so, and php.d has no
		// ini for sockets at all and one of settings alone for opcache.
		l.BuiltInExtensions = []string{"opcache", "sockets"}
	}
	return l
}

// Packages are all the packages the panel installs for the branch: with it,
// and on request.
func (l *PHPLayout) Packages() []string {
	return slices.Concat(l.CorePackages, l.ExtraPackages, l.OnRequestPackages)
}

// OpcacheChecksPermission reports whether the OPcache of a branch has
// opcache.validate_permission, which has it check that a worker may read a
// script before it serves the script from the cache. It came with PHP 5.6.29
// and 7.0.14; 7.1 and later always had it. pkg is the version of the branch's
// FPM package ("5.6.40-114+0~20260911.1+debian13~1.gbp5c1d2e"): for 5.6 and
// 7.0 one that is empty or says nothing of the branch counts as a PHP without
// it.
func OpcacheChecksPermission(version, pkg string) bool {
	since := 0
	switch {
	case version == "5.6":
		since = 29
	case version == "7.0":
		since = 14
	default:
		return true
	}
	if _, rest, epoch := strings.Cut(pkg, ":"); epoch {
		pkg = rest
	}
	patch, ok := strings.CutPrefix(pkg, version+".")
	if !ok {
		return false
	}
	if i := strings.IndexFunc(patch, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		patch = patch[:i]
	}
	n, err := strconv.Atoi(patch)
	return err == nil && n >= since
}

// suryExtPackage names the package of an extension that does not come in
// a php<v>-<extension> of its own: several modules in one package, the rest
// of PHP's own in php<v>-common.
var suryExtPackage = map[string]string{
	"mysqlnd": "mysql", "mysqli": "mysql", "pdo_mysql": "mysql",
	"dom": "xml", "simplexml": "xml", "xmlreader": "xml", "xmlwriter": "xml", "xsl": "xml", "wddx": "xml",
	"pdo_sqlite": "sqlite3", "pdo_pgsql": "pgsql", "pdo_odbc": "odbc", "pdo_dblib": "sybase", "pdo_firebird": "interbase",
	"calendar": "common", "ctype": "common", "exif": "common", "ffi": "common", "fileinfo": "common", "ftp": "common",
	"gettext": "common", "iconv": "common", "pdo": "common", "phar": "common", "posix": "common", "shmop": "common",
	"sockets": "common", "sysvmsg": "common", "sysvsem": "common", "sysvshm": "common", "tokenizer": "common",
}

// remiExtPackage is the same for Remi's php<XY>-php-<package>.
var remiExtPackage = map[string]string{
	"mysqlnd": "mysqlnd", "mysqli": "mysqlnd", "pdo_mysql": "mysqlnd",
	"dom": "xml", "simplexml": "xml", "xmlreader": "xml", "xmlwriter": "xml", "xsl": "xml", "wddx": "xml",
	"pdo": "pdo", "pdo_sqlite": "pdo", "sqlite3": "pdo",
	"posix": "process", "shmop": "process", "sysvmsg": "process", "sysvsem": "process", "sysvshm": "process", "pcntl": "process",
	"pdo_pgsql": "pgsql", "pdo_odbc": "odbc", "pdo_dblib": "pdo-dblib", "pdo_firebird": "pdo-firebird",
	"bz2": "common", "calendar": "common", "ctype": "common", "curl": "common", "exif": "common", "fileinfo": "common",
	"ftp": "common", "gettext": "common", "iconv": "common", "phar": "common", "sockets": "common", "tokenizer": "common",
}

// ExtensionPackages names the packages that may bring an extension's
// module, the likeliest first: the one that ships it among several, the
// branch's own package of that name (Remi's PECL builds are
// php<XY>-php-pecl-redis6 and such), then the usual names. Which of them
// the repositories carry the caller asks them.
func (l *PHPLayout) ExtensionPackages(ext string) []string {
	var out []string
	add := func(pkg string) {
		if !slices.Contains(out, pkg) {
			out = append(out, pkg)
		}
	}
	switch l.Source {
	case PHPSourceSury:
		prefix := "php" + l.Version + "-"
		if pkg, ok := suryExtPackage[ext]; ok {
			add(prefix + pkg)
		}
		add(prefix + ext)
	case PHPSourceRemi:
		prefix := "php" + strings.ReplaceAll(l.Version, ".", "") + "-php-"
		if pkg, ok := remiExtPackage[ext]; ok {
			add(prefix + pkg)
		}
		for _, pkg := range l.Packages() {
			name := strings.TrimPrefix(strings.TrimPrefix(pkg, prefix), "pecl-")
			if strings.HasPrefix(pkg, prefix) && strings.TrimRight(name, "0123456789") == ext {
				add(pkg)
			}
		}
		add(prefix + ext)
		add(prefix + "pecl-" + ext)
	}
	return out
}

// PHP returns the layout of a version for a profile (nil for unsupported OS).
func PHP(p Profile, version string) *PHPLayout {
	switch p.Family() {
	case FamilyDebian:
		l := suryLayout(version)
		return &l
	case FamilyRHEL:
		l := remiLayout(version)
		return &l
	}
	return nil
}
