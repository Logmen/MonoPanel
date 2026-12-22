package confcheck

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// The php-fpm an account has of its own on a PHP branch,
// monopanel-php<branch>-fpm@<login>.service (osprofile.OfAccount). Its files
// lie in /etc/php/<branch>/fpm/monopanel/<login>/:
//
//	php-fpm.conf         the master's settings, and nothing but its own pools
//	pool.d/<domain>.conf the pool of a site
//
// The master runs as root like the branch's, so everything checkFPM asks of
// that one it asks of this one as well. What comes on top keeps the account
// alone in it: every pool runs as the login the directory is named after,
// and the master includes no other pools, so its OPcache holds that
// account's scripts only.

// accountFPMRoot is the directory of a branch's accounts.
var accountFPMRoot = regexp.MustCompile(`^(/etc/php/[0-9]+\.[0-9]+/fpm/monopanel)(?:/(.*))?$`)

// accountFPM is a file of an account's php-fpm.
type accountFPM struct {
	dir   string // the account's directory
	login string
	main  bool // php-fpm.conf, else a pool file
}

// accountFPMFile tells whether p lies among the accounts' php-fpm files and
// whose it is; a file there none of their masters reads, or that of no
// hosting account, is refused.
func (c *checker) accountFPMFile(p string) (*accountFPM, error) {
	m := accountFPMRoot.FindStringSubmatch(p)
	if m == nil {
		return nil, nil
	}
	parts := strings.Split(m[2], "/")
	f := &accountFPM{login: parts[0], dir: path.Join(m[1], parts[0])}
	switch {
	case len(parts) == 2 && parts[1] == "php-fpm.conf":
		f.main = true
	case len(parts) == 3 && parts[1] == "pool.d" && strings.HasSuffix(parts[2], ".conf") && apacheSiteNameRe.MatchString(strings.TrimSuffix(parts[2], ".conf")):
	default:
		return nil, notAllowed("writing "+p, "an account's own php-fpm reads %s/<login>/php-fpm.conf and pool.d/<domain>.conf there", m[1])
	}
	if err := c.panelAccount(f.login); err != nil {
		return nil, notAllowed("writing "+p, "the php-fpm of %s runs its pools as an account of the panel: %v", f.login, err)
	}
	return f, nil
}

// checkAccountFPM is what an account's master must be beyond checkFPM.
func (c *checker) checkAccountFPM(f *accountFPM, content []byte) error {
	entries, err := parsePHPIni(content)
	if err != nil {
		return err
	}
	users := map[string]bool{}
	for _, e := range entries {
		what := fmt.Sprintf("php-fpm setting %q", e.key)
		v, _ := iniToken(e.raw)
		if e.section != "" && !strings.EqualFold(e.section, "global") {
			if f.main {
				return atLine(e.line, notAllowed(what, "the php-fpm.conf of an account's own php-fpm holds no pools; they are the files of its pool.d"))
			}
			users[e.section] = users[e.section] || e.base == "user"
			if e.base == "user" && v != f.login {
				return atLine(e.line, notAllowed(fmt.Sprintf("php-fpm pool [%s] setting %q = %s", e.section, e.key, v), "the php-fpm of %s runs pools of that account alone: its OPcache is theirs", f.login))
			}
			continue
		}
		switch e.base {
		case "pid":
			return atLine(e.line, notAllowed(what, "systemd tells the masters of the accounts apart, not a pid file"))
		case "error_log":
			if v != "syslog" {
				return atLine(e.line, notAllowed(what+" = "+v, "the log of an account's own php-fpm goes to syslog, the journal of its unit"))
			}
		case "include":
			if v != f.dir+"/pool.d/*.conf" {
				return atLine(e.line, notAllowed(what+" = "+v, "the php-fpm of %s includes its own pools alone: %s/pool.d/*.conf", f.login, f.dir))
			}
		}
	}
	for pool, named := range users {
		if !named {
			return notAllowed(fmt.Sprintf("php-fpm pool [%s]", pool), "it names no user; the php-fpm of %s runs its pools as that account", f.login)
		}
	}
	return nil
}
