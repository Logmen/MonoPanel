package confcheck

import (
	"strings"
	"testing"

	"monopanel/internal/render"
)

const (
	alexFPM     = "/etc/php/8.4/fpm/monopanel/alex/php-fpm.conf"
	alexFPMPool = "/etc/php/8.4/fpm/monopanel/alex/pool.d/example.com.conf"
	alexPool    = "[example.com]\nuser = alex\ngroup = alex\nlisten = /run/monopanel/php/example.com_8.4.sock\n"
	alexInclude = "include = /etc/php/8.4/fpm/monopanel/alex/pool.d/*.conf\n"
)

// The php-fpm an account has of its own, as the panel writes it.
func TestAccountFPMPasses(t *testing.T) {
	own := func(login, version string) string {
		return renderT(t, "php-fpm/account.conf.tmpl", render.FPMAccount{Login: login, Version: version, PoolDir: "/etc/php/" + version + "/fpm/monopanel/" + login + "/pool.d"})
	}
	apache := func(login, domain, version string) string {
		return renderT(t, "php-fpm/pool.conf.tmpl", pool(func(p *render.Pool) {
			p.Name, p.User, p.Group, p.ListenOwner, p.Socket = domain, login, login, login, "/run/monopanel/php/"+domain+"_"+version+".sock"
			p.Home, p.DataDir, p.TmpDir, p.BinDir = "/var/www/"+login, "/var/www/"+login+"/data", "/var/www/"+login+"/data/tmp", "/var/www/"+login+"/data/bin"
			p.LogDir = "/var/log/monopanel/sites/" + login
		}))
	}
	runAcceptances(t, []acceptance{
		{"alex's php-fpm.conf", alexFPM, own("alex", "8.4")},
		{"shop's on 5.6", "/etc/php/5.6/fpm/monopanel/shop/php-fpm.conf", own("shop", "5.6")},
		{"alex's pool", alexFPMPool, apache("alex", "example.com", "8.4")},
		{"shop's pool on 5.6", "/etc/php/5.6/fpm/monopanel/shop/pool.d/shop.example.com.conf", apache("shop", "shop.example.com", "5.6")},
		{"other global settings", alexFPM, "[global]\nerror_log = syslog\nlog_level = notice\nprocess.max = 64\n" + alexInclude},
	})
}

// The master of an account's php-fpm runs as root, and its OPcache is that
// account's: nothing of another account's gets into it, and nothing of its
// configuration names a file elsewhere.
func TestAccountFPMRefusals(t *testing.T) {
	runRefusals(t, []refusal{
		// Files no such master reads.
		{"beside the accounts", "/etc/php/8.4/fpm/monopanel/php-fpm.conf", alexInclude, []string{"writing /etc/php/8.4/fpm/monopanel/php-fpm.conf", "<login>/php-fpm.conf"}},
		{"another file", "/etc/php/8.4/fpm/monopanel/alex/php.ini", "memory_limit = 1G\n", []string{"writing "}},
		{"below pool.d", "/etc/php/8.4/fpm/monopanel/alex/pool.d/sub/example.com.conf", alexPool, []string{"writing "}},
		{"a hidden pool", "/etc/php/8.4/fpm/monopanel/alex/pool.d/.x.conf", alexPool, []string{"writing "}},
		{"a pool that is none", "/etc/php/8.4/fpm/monopanel/alex/pool.d/example.com.ini", "memory_limit = 1G\n", []string{"writing "}},
		// Whose it is: a hosting account.
		{"of root", "/etc/php/8.4/fpm/monopanel/root/php-fpm.conf", "[global]\ninclude = /etc/php/8.4/fpm/monopanel/root/pool.d/*.conf\n", []string{"the php-fpm of root"}},
		{"of nobody known", "/etc/php/8.4/fpm/monopanel/nosuch/pool.d/x.conf", "[x]\nuser = nosuch\n", []string{"the php-fpm of nosuch"}},
		{"of an account in a root group", "/etc/php/8.4/fpm/monopanel/evil/pool.d/x.conf", "[x]\nuser = evil\n", []string{"the php-fpm of evil"}},
		{"of the panel's API", "/etc/php/8.4/fpm/monopanel/monopanel/pool.d/x.conf", "[x]\nuser = monopanel\n", []string{"the php-fpm of monopanel"}},
		// Another account's pool in it.
		{"another account's pool", alexFPMPool, "[example.com]\nuser = shop\ngroup = shop\n", []string{"line 2", "user", "shop", "that account alone"}},
		{"a second pool of another's", alexFPMPool, alexPool + "[b.example.com]\nuser = shop\ngroup = shop\n", []string{"[b.example.com]", "shop"}},
		{"another user on top", alexFPMPool, alexPool + "user = shop\ngroup = shop\n", []string{"shop"}},
		{"a pool of no user", alexFPMPool, "[example.com]\nlisten = /run/monopanel/php/example.com_8.4.sock\n", []string{"[example.com]", "names no user"}},
		{"one of two pools without a user", alexFPMPool, alexPool + "[b.example.com]\npm = ondemand\n", []string{"[b.example.com]", "names no user"}},
		// The master takes its own pools and no others.
		{"the branch's pools", alexFPM, "[global]\ninclude = /etc/php/8.4/fpm/pool.d/*.conf\n", []string{"include"}},
		{"another account's pools", alexFPM, "[global]\ninclude = /etc/php/8.4/fpm/monopanel/shop/pool.d/*.conf\n", []string{"include"}},
		{"a pool by its name", alexFPM, "[global]\ninclude = /etc/php/8.4/fpm/monopanel/alex/pool.d/example.com.conf\n", []string{"include", "alone"}},
		{"a file of the home", alexFPM, "[global]\ninclude = /var/www/alex/data/*.conf\n", []string{"include"}},
		{"a pool in php-fpm.conf", alexFPM, "[global]\n" + alexInclude + alexPool, []string{"holds no pools"}},
		{"include in a pool file", alexFPMPool, "include = /etc/php/8.4/fpm/monopanel/shop/pool.d/*.conf\n" + alexPool, []string{"include"}},
		{"global settings in a pool file", alexFPMPool, "[global]\nerror_log = syslog\n" + alexPool, []string{"error_log"}},
		// What root opens beside it.
		{"a pid file", alexFPM, "[global]\npid = /run/php/php8.4-fpm.pid\n" + alexInclude, []string{"pid"}},
		{"a log file", alexFPM, "[global]\nerror_log = /var/log/php8.4-fpm.log\n" + alexInclude, []string{"error_log", "syslog"}},
		{"a log in the home", alexFPM, "[global]\nerror_log = /var/www/alex/data/fpm.log\n" + alexInclude, []string{"error_log"}},
		{"another daemon setting", alexFPM, "[global]\nprefix = /var/www/alex\n" + alexInclude, []string{"prefix"}},
		// The rules every pool has.
		{"a socket elsewhere", alexFPMPool, "[example.com]\nuser = alex\ngroup = alex\nlisten = /var/www/alex/data/x.sock\n", []string{"listen"}},
		{"the idle pool's name", alexFPMPool, "[www]\nuser = alex\ngroup = alex\n", []string{"[www]"}},
	})
	// The branch's master takes none of the accounts' pools.
	refuse(t, "/etc/php/8.4/fpm/php-fpm.conf", "[global]\ninclude=/etc/php/8.4/fpm/monopanel/alex/pool.d/*.conf\n", "include")
	refuse(t, "/etc/php/8.4/fpm/php-fpm.conf", "[global]\ninclude=/etc/php/8.4/fpm/monopanel/*/pool.d/*.conf\n", "include")
	if err := Check(alexFPM, []byte(strings.Repeat("[", 3))); err == nil {
		t.Error("an unreadable php-fpm.conf passed")
	}
}
