package render

import (
	"fmt"
	"io/fs"
	"path"
	"reflect"
	"sort"
	"strings"

	"monopanel/templates"
)

// model is how the panel renders a template: the type of the data it hands
// it, and the files rendered with it (RenderSet) whose blocks it may call. A
// set entry ending in "/" stands for every file of that directory.
type model struct {
	data reflect.Type
	set  []string
}

func modelOf[T any](set ...string) model { return model{data: reflect.TypeFor[T](), set: set} }

// siteSet are the files a site's server block is rendered with: the presets'
// blocks and the blocks that pass a request on to PHP.
var siteSet = []string{"nginx/presets/", SiteUpstreamTemplate}

// models are the templates the panel renders and what it renders them with,
// by the call sites in internal/api (a test there holds them to it). A
// static check of an override (Check) walks the template against this type:
// an override copied from an older version may ask for a field the model no
// longer has, and would fail every apply of what it configures.
var models = map[string]model{
	"apache/account.conf.tmpl":             modelOf[ApacheAccount](),
	"apache/site.conf.tmpl":                modelOf[Site](),
	"cron/crontab.tmpl":                    modelOf[Crontab](),
	"fail2ban/jail.local.tmpl":             modelOf[Fail2ban](),
	"fail2ban/ports.conf.tmpl":             modelOf[Fail2banPorts](),
	"logrotate/sites.tmpl":                 modelOf[SiteLogrotate](),
	"mail/dovecot.conf.tmpl":               modelOf[Dovecot](),
	"mail/dovecot24.conf.tmpl":             modelOf[Dovecot](),
	"mail/main.cf.tmpl":                    modelOf[Postfix](),
	"mail/master.cf.tmpl":                  modelOf[PostfixMaster](),
	"mail/opendkim.conf.tmpl":              modelOf[OpenDKIM](),
	"mail/roundcube.inc.php.tmpl":          modelOf[Roundcube](),
	"mail/roundcube_visitor.php.tmpl":      modelOf[RoundcubeVisitor](),
	"mail/webmail.conf.tmpl":               modelOf[Webmail](),
	"memcached/memcached.conf.tmpl":        modelOf[Memcached](),
	"memcached/sysconfig.tmpl":             modelOf[Memcached](),
	"mysql/monopanel.cnf.tmpl":             modelOf[MySQLConf](),
	"nftables/monopanel.nft.tmpl":          modelOf[Firewall](),
	"nginx/ip-default.conf.tmpl":           modelOf[IPDefault](),
	"nginx/nginx.conf.tmpl":                modelOf[NginxMain](),
	"nginx/real-ip.conf.tmpl":              modelOf[RealIP](),
	"nginx/site.conf.tmpl":                 modelOf[Site](siteSet...),
	"nginx/site-suspended.conf.tmpl":       modelOf[Site](siteSet...),
	"php-fpm/account.conf.tmpl":            modelOf[FPMAccount](),
	"php-fpm/pool.conf.tmpl":               modelOf[Pool](),
	"php/monopanel.ini.tmpl":               modelOf[PHPIni](),
	"phpmyadmin/config.inc.php.tmpl":       modelOf[PhpMyAdmin](),
	"phpmyadmin/nginx.conf.tmpl":           modelOf[PhpMyAdmin](),
	"phpmyadmin/pool.conf.tmpl":            modelOf[PhpMyAdmin](),
	"phpmyadmin/signon.php.tmpl":           modelOf[PhpMyAdmin](),
	"site/index.html.tmpl":                 modelOf[Welcome](),
	"sphinx/monopanel-sphinx.service.tmpl": modelOf[Sphinx](),
	"sphinx/sphinx.conf.tmpl":              modelOf[Sphinx](),
	"sphinx/sphinx3.conf.tmpl":             modelOf[Sphinx](),
	"systemd/app.service.tmpl":             modelOf[AppUnit](),
	"systemd/valkey.service.tmpl":          modelOf[ValkeyUnit](),
}

// static are the files the panel writes as they are (Snippets, Source):
// an override replaces them whole, and nothing in them refers to a model.
// An entry ending in "/" stands for every file of that directory. Each is
// in a format where a line that starts with staticComment is a comment —
// nginx's, fail2ban's filters (configparser), systemd's units — which an
// override's base line is (a test holds new ones to that).
var static = []string{"fail2ban/filter-monopanel.conf", "fail2ban/filter-monopanel-dovecot.conf", "fail2ban/filter-monopanel-nginx-auth.conf", "fail2ban/filter-monopanel-postfix.conf", "nginx/snippets/", "systemd/monopanel-php-fpm@.service"}

// staticComment starts a comment line in every static file.
const staticComment = "#"

// DataType is the name of the type the panel renders a template with, e.g.
// render.Postfix; "" for a file that is no template of its own.
func DataType(name string) string {
	if m, ok := models[name]; ok {
		return m.data.String()
	}
	return ""
}

// Set returns the files a template is rendered with (RenderSet's extra
// files), in a stable order; none for a template rendered alone.
func (r *Renderer) Set(name string) ([]string, error) {
	m, ok := models[name]
	if !ok {
		return nil, nil
	}
	return expand(m.set)
}

// expand turns directory entries ("nginx/presets/") into the embedded files
// under them.
func expand(list []string) ([]string, error) {
	var out []string
	for _, e := range list {
		if !strings.HasSuffix(e, "/") {
			out = append(out, e)
			continue
		}
		entries, err := fs.ReadDir(templates.FS, strings.TrimSuffix(e, "/"))
		if err != nil {
			return nil, fmt.Errorf("templates %s: %w", e, err)
		}
		var names []string
		for _, d := range entries {
			if !d.IsDir() {
				names = append(names, path.Join(e, d.Name()))
			}
		}
		sort.Strings(names)
		out = append(out, names...)
	}
	return out, nil
}

// isStatic tells whether name is a file the panel copies as it is.
func isStatic(name string) bool {
	for _, s := range static {
		if name == s || (strings.HasSuffix(s, "/") && strings.HasPrefix(name, s)) {
			return true
		}
	}
	return false
}

// rootsOf are the templates whose rendering reads name: itself when the
// panel renders it, and those whose set it belongs to (a preset belongs to
// the sites' server blocks).
func rootsOf(name string) []string {
	var out []string
	for root, m := range models {
		if root == name {
			out = append(out, root)
			continue
		}
		set, err := expand(m.set)
		if err != nil {
			continue
		}
		for _, f := range set {
			if f == name {
				out = append(out, root)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}
