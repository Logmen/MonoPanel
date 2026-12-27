package api

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"monopanel/internal/render"
	"monopanel/internal/store"
)

// A browser keeps cookies by host name: to the webmail's port it sends those
// of everything that answers on the mail server's name — the panel and
// phpMyAdmin where that is the panel's —, and to the address of its site those
// of whatever shares it. The webmail's PHP runs in a hosting account's pool,
// so both server blocks hand on the webmail's own cookies alone
// (render.CookieFilter): what Roundcube reads, and what the mail settings add
// for a plugin an administrator put in by hand.

// roundcubeCookies are the cookies Roundcube's PHP reads: the session and the
// key that goes with it. What its scripts keep in the browser (the colour
// scheme, the width of a list) they read there themselves.
var roundcubeCookies = []string{"roundcube_sessid", "roundcube_sessauth"}

// The nginx variables of the filter, one for each server block: nginx reads
// both files.
const (
	webmailPortCookies = "monopanel_webmail_cookie"
	webmailSiteCookies = "monopanel_webmail_site_cookie"
)

// maxWebmailCookies bounds the cookies the settings add: a map of nginx's each.
const maxWebmailCookies = 16

// settingWebmailCookies is the webmail site whose config.inc.php was looked
// through for cookies under names of its own (webmailKeepsItsCookies).
const settingWebmailCookies = "mail.webmail_cookies"

// webmailCookieFilter is the filter of one of the webmail's server blocks.
func webmailCookieFilter(c mailConfig, variable string) render.CookieFilter {
	names := slices.Clone(roundcubeCookies)
	for _, n := range c.WebmailCookies {
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return render.CookieFilter{Var: variable, Names: names}
}

// webmailCookieNames checks the cookies the settings are to add (the API takes
// maxWebmailCookies at most): names nginx's configuration can hold, and none
// of the panel's or phpMyAdmin's.
func webmailCookieNames(list []string) ([]string, error) {
	out := []string{}
	for _, n := range list {
		n = strings.TrimSpace(n)
		switch {
		case n == "" || slices.Contains(out, n) || slices.Contains(roundcubeCookies, n):
			continue
		case !render.CookieNameOK(n):
			return nil, fmt.Errorf("a cookie of a webmail plugin is named by letters, digits, \"_\" and \"-\", 64 at most: %q", n)
		case foreignCookie(n) != "":
			return nil, fmt.Errorf("the cookie %s is %s: the webmail runs as a hosting account and does not get it", n, foreignCookie(n))
		}
		out = append(out, n)
	}
	return out, nil
}

// foreignCookie says whose a cookie is that never goes to the webmail.
func foreignCookie(name string) string {
	n := strings.ToLower(name)
	if strings.Contains(n, "mp_session") {
		return "the panel's"
	}
	for _, p := range []string{"monopanel", "phpmyadmin", "pmaauth", "pmauser", "pma_"} {
		if strings.HasPrefix(n, p) {
			return "phpMyAdmin's"
		}
	}
	return ""
}

// withWebmailCookies is a site's server block with the filter where the site
// is the webmail's. A proxy site runs no PHP of the panel's.
func (s *Server) withWebmailCookies(ctx context.Context, site *store.Site, login, block string) string {
	if site.Mode == store.ModeProxy {
		return block
	}
	c := s.loadMailConfig(ctx)
	if !c.Installed || c.Webmail != site.Domain {
		return block
	}
	return webmailCookieFilter(c, webmailSiteCookies).Apply(block, s.nginxBackendInclude(login))
}

// applyWebmailSite queues an apply of the webmail's site, whose server block
// follows the mail settings. One that is not in service gets the filter with
// its next apply.
func (s *Server) applyWebmailSite(ctx context.Context, domain, actor string) error {
	site, err := s.db.GetSiteByDomain(ctx, domain)
	if errors.Is(err, store.ErrNotFound) || err == nil && site.Status != store.SiteActive {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = s.enqueueSiteApply(ctx, site, actor)
	return err
}

// rcCookieRe is a line of config.inc.php that names one of Roundcube's two
// cookies otherwise.
var rcCookieRe = regexp.MustCompile(`(?m)^[ \t]*\$config\[\s*['"]session_(?:auth_)?name['"]\s*\]\s*=\s*['"]([^'"\\]*)['"]\s*;`)

// configuredCookies are the names a config.inc.php gives Roundcube's cookies
// where they are not the usual ones. A name that is none, or not the
// webmail's to have, is left out: the file may be the hosting account's.
func configuredCookies(conf string) []string {
	var out []string
	for _, m := range rcCookieRe.FindAllStringSubmatch(conf, -1) {
		if names, err := webmailCookieNames(m[1:]); err == nil && len(names) == 1 && !slices.Contains(out, names[0]) {
			out = append(out, names[0])
		}
	}
	return out
}

// addWebmailCookies puts names into the settings, next to those that are
// there; it answers the ones that were not.
func addWebmailCookies(c *mailConfig, names []string) []string {
	var added []string
	for _, n := range names {
		if !slices.Contains(c.WebmailCookies, n) && len(c.WebmailCookies) < maxWebmailCookies {
			c.WebmailCookies, added = append(c.WebmailCookies, n), append(added, n)
		}
	}
	return added
}

// webmailKeepsItsCookies looks, once, whether the config.inc.php of a webmail
// an earlier version set up names Roundcube's cookies otherwise, and lets
// those through: the server blocks handed on every cookie but the panel's
// then, and nobody could sign in to such a webmail once they name theirs. It
// goes before anything that writes the blocks. A webmail job reads the file
// it writes itself.
func (s *Server) webmailKeepsItsCookies(ctx context.Context) {
	c := s.loadMailConfig(ctx)
	if !c.Installed || c.Webmail == "" {
		return
	}
	if done, _ := s.db.GetSetting(ctx, settingWebmailCookies); done == c.Webmail {
		return
	}
	names, err := s.webmailConfigCookies(ctx, c.Webmail)
	if err != nil {
		s.log.Warn("mail: the webmail's config.inc.php was not read, and its PHP gets Roundcube's usual cookies alone; where the file names them otherwise, mp mail settings --webmail-cookies lets them through; the next start reads it again", "site", c.Webmail, "err", err)
		return
	}
	var added []string
	if len(names) > 0 {
		if _, err = s.changeMailConfig(ctx, func(cur *mailConfig) { added = addWebmailCookies(cur, names) }); err != nil {
			s.log.Warn("mail: the cookies the webmail's config.inc.php names were not added to the mail settings", "cookies", strings.Join(names, ", "), "err", err)
			return
		}
	}
	if len(added) > 0 {
		s.log.Info("mail: the webmail's config.inc.php names cookies of its own, which its PHP goes on getting (mp mail settings --webmail-cookies)", "site", c.Webmail, "cookies", strings.Join(added, ", "))
	}
	if err := s.db.SetSetting(ctx, settingWebmailCookies, c.Webmail); err != nil {
		s.log.Warn("mail: the webmail's cookies", "err", err)
	}
}

// webmailConfigCookies are the cookies the config.inc.php of the webmail's
// site names. The file is the owner's, so it is read as the owner.
func (s *Server) webmailConfigCookies(ctx context.Context, domain string) ([]string, error) {
	site, err := s.db.GetSiteByDomain(ctx, domain)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	owner, err := s.db.GetUserByID(ctx, site.UserID)
	if err != nil {
		return nil, err
	}
	l := s.layoutFor(site, owner)
	raw, err := s.fsop(ctx, owner, nil, "read", strings.TrimPrefix(path.Join(l.siteRoot, "config", "config.inc.php"), l.home+"/"))
	if err != nil {
		return nil, err
	}
	return configuredCookies(string(raw)), nil
}
