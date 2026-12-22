package osprofile

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// An account's php-fpm of its own. The php-fpm of a branch makes its shared
// memory when it starts, the OPcache above all, and every pool it runs has
// it: accounts whose pools one master runs are parted there by nothing but
// php-fpm's own settings, which a request may carry other values of. An
// account whose web server opens its pool's socket itself (Apache mode)
// therefore gets a master of its own for each branch its sites use, with an
// OPcache of its own: monopanel-php<branch>-fpm@<login>.service, a template
// of the panel's package. The binary, php.ini and the extensions are the
// branch's; the master's php-fpm.conf and its pools lie in
//
//	/etc/php/<branch>/fpm/monopanel/<login>/php-fpm.conf
//	/etc/php/<branch>/fpm/monopanel/<login>/pool.d/<domain>.conf
//
// The unit follows the branch's: what restarts, stops, starts or reloads
// php<branch>-fpm.service — the distribution's packages after an upgrade, a
// module switched on, an administrator — does the same to it.
const (
	fpmAccountPrefix = "monopanel-php"
	fpmAccountMark   = "-fpm@"
	fpmAccountDir    = "monopanel"
)

var fpmAccountLoginRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// OfAccount is the layout of the php-fpm login has of its own on the
// branch: another unit, php-fpm.conf, pool directory and check, everything
// else the branch's. nil where the panel ships no template for one: with
// Remi's packages (EL has no Apache mode), and for a name that is no login.
func (l *PHPLayout) OfAccount(login string) *PHPLayout {
	if l == nil || l.Source != PHPSourceSury || !fpmAccountLoginRe.MatchString(login) || login == "root" {
		return nil
	}
	own := *l
	own.Account = login
	own.FPMService = FPMAccountUnit(l.Version, login)
	dir := path.Join(l.FPMAccountsDir(), login)
	own.FPMConf, own.PoolDir = path.Join(dir, "php-fpm.conf"), path.Join(dir, "pool.d")
	own.FPMCheckArgv = []string{l.FPMBinary, "-t", "-y", own.FPMConf}
	return &own
}

// FPMAccountsDir holds the php-fpm configurations of the accounts that have
// a master of their own on the branch, one directory each.
func (l *PHPLayout) FPMAccountsDir() string { return path.Join(l.FPMConfDir, fpmAccountDir) }

// FPMAccountTemplate is the name of a branch's unit template,
// monopanel-php<branch>-fpm@.service.
func FPMAccountTemplate(version string) string { return FPMAccountUnit(version, "") }

// FPMAccountUnit is the unit of login's php-fpm on a branch.
func FPMAccountUnit(version, login string) string {
	return fpmAccountPrefix + version + fpmAccountMark + login + ".service"
}

// FPMAccountOf reads the branch and the login from the name of an account's
// php-fpm unit; ok is false for any other unit, the bare template included.
func FPMAccountOf(unit string) (version, login string, ok bool) {
	rest, ok := strings.CutPrefix(unit, fpmAccountPrefix)
	if !ok {
		return "", "", false
	}
	version, rest, ok = strings.Cut(rest, fpmAccountMark)
	if !ok || !ValidPHPVersion(version) {
		return "", "", false
	}
	login, ok = strings.CutSuffix(rest, ".service")
	if !ok || !fpmAccountLoginRe.MatchString(login) || login == "root" {
		return "", "", false
	}
	return version, login, true
}

// FPMAccountCheckOf reads the branch and the login from the configuration
// check of an account's php-fpm (OfAccount's FPMCheckArgv), argument for
// argument; ok is false for any other argv.
func FPMAccountCheckOf(p Profile, argv []string) (version, login string, ok bool) {
	if len(argv) != 4 {
		return "", "", false
	}
	login = path.Base(path.Dir(argv[3]))
	for _, v := range phpAllVersions {
		if own := PHP(p, v).OfAccount(login); own != nil && slices.Equal(argv, own.FPMCheckArgv) {
			return v, login, true
		}
	}
	return "", "", false
}

// FPMAccountVersions are the branches the panel ships a unit template for.
func FPMAccountVersions() []string { return slices.Clone(phpAllVersions) }
