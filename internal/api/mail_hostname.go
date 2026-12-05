package api

import (
	"context"
	"fmt"
	"strings"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// The mail server's host name as a local destination (render.Postfix
// HostnameLocal). Postfix qualifies a bare recipient with the host name
// (myorigin = $myhostname): what cron, unattended-upgrades, smartd or mdadm
// send to root goes to root@<host name>. Up to 0.9.15 the name was no local
// destination, so postfix sent that mail by SMTP to the name — this very
// host —, which bounced it ("mail for … loops back to myself", or "Host not
// found" where the name does not resolve): system mail to root never
// arrived. Now the name is in mydestination, and local(8) delivers that mail
// here, through /etc/aliases, unless an account has the name as a domain.

// settingMailHostnameLocal is what the last render that put main.cf in place
// decided (mailHostnameUse): "yes" with the host name in mydestination,
// "no" without. followMailHostname renders again when the decision of now
// is another one — or none was recorded yet, on a host whose mail server a
// version before 0.9.16 installed.
const settingMailHostnameLocal = "mail.hostname_local"

// mailHostnameUse is what has the mail server's host name as a domain besides
// the host: the panel's mail domain of that very name — active or not,
// receiving or send-only —, or a site with it as its domain or alias. The
// name is the host's own only while neither has it. A name of the panel's
// mail domains gets its mail where the domain's goes — its mailboxes, or the
// real MX of a send-only domain —, and postfix must not find it both in
// mydestination and in virtual_mailbox_domains (it warns, and the local
// transport takes the domain's mail). A site's name gets its mail at its MX,
// which is often another server's (the site's mail with a mail service): in
// mydestination the sites' own mail to it — a contact form's to info@ — would
// stay here and bounce as an unknown local user. The exact name only: a
// mail.<site's domain> is the host's own.
type mailHostnameUse struct {
	domain *store.MailDomain
	site   *store.Site
	alias  bool // the name is the site's alias, not its domain
}

// local says whether mydestination gets the host name: nothing else has it,
// and it is not one of the names main.cf lists there anyway.
func (u mailHostnameUse) local(c mailConfig) bool {
	h := mailHostnameKey(c.Hostname)
	return u.domain == nil && u.site == nil && h != "" && h != "localhost" && h != "localhost.localdomain"
}

// what names it for the log and the doctor.
func (u mailHostnameUse) what() string {
	switch {
	case u.domain != nil && u.domain.SendOnly:
		return "the send-only mail domain " + u.domain.Name
	case u.domain != nil && !u.domain.Active:
		return "the disabled mail domain " + u.domain.Name
	case u.domain != nil:
		return "the mail domain " + u.domain.Name
	case u.site != nil && u.alias:
		return "an alias of the site " + u.site.Domain
	case u.site != nil:
		return "the site " + u.site.Domain
	}
	return ""
}

// mailHostnameKey is a host name as the database's names compare with it.
func mailHostnameKey(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func (s *Server) mailHostnameUse(ctx context.Context, c mailConfig) (mailHostnameUse, error) {
	var u mailHostnameUse
	h := mailHostnameKey(c.Hostname)
	if h == "" {
		return u, nil
	}
	domains, err := s.db.ListMailDomains(ctx, 0)
	if err != nil {
		return u, err
	}
	for _, d := range domains {
		if mailHostnameKey(d.Name) == h {
			u.domain = d
			return u, nil
		}
	}
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return u, err
	}
	for _, site := range sites {
		if mailHostnameKey(site.Domain) == h {
			u.site = site
			return u, nil
		}
		for _, a := range site.Aliases {
			if mailHostnameKey(a) == h {
				u.site, u.alias = site, true
				return u, nil
			}
		}
	}
	return u, nil
}

// yesNo is a decision as settingMailHostnameLocal keeps it.
func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// followMailHostname renders the mail configuration again once the host
// name's place in mydestination is not the one the last render gave it: at
// the first start of 0.9.16 — no render recorded one yet, and every host
// whose mail server an earlier version installed sent root's mail away —,
// after a job that gave a site the name or took it from one (a change of the
// mail domains renders by itself), and within the hour after a render that
// failed (retryMoves). A render, not a job: main.cf changes, and postfix and
// dovecot are reloaded, not restarted; a host whose decision stays as it was
// is not touched.
func (s *Server) followMailHostname(ctx context.Context) {
	c := s.loadMailConfig(ctx)
	if !c.Installed {
		return
	}
	use, err := s.mailHostnameUse(ctx, c)
	if err != nil {
		s.log.Warn("mail: the host name's place in mydestination is not known; the next start tries again", "err", err)
		return
	}
	want := use.local(c)
	if last, _ := s.db.GetSetting(ctx, settingMailHostnameLocal); last == yesNo(want) {
		return
	}
	// The render's own lines say "mail: …" already.
	logf := func(format string, args ...any) { s.log.Info(fmt.Sprintf(format, args...)) }
	if want {
		logf("mail: %s becomes a local destination: system mail to root@%s is delivered on this host (mydestination); the mail configuration is applied again", c.Hostname, c.Hostname)
	} else {
		logf("mail: %s is %s: it leaves mydestination, its mail goes where the domain's goes; the mail configuration is applied again", c.Hostname, use.what())
	}
	if err := s.applyMailConfig(ctx, logf, false); err != nil && !mailConfigApplied(err) {
		s.log.Warn("mail: the mail configuration was not applied again; the next start or the hourly retry tries again", "err", err)
	}
}

// mailRootCheck is the doctor's "mail to root" line while the mail server is
// installed: where the mail the host's programs send to root — cron's,
// unattended-upgrades', smartd's — goes, which postfix addresses to root@
// the host name (myorigin). A warning only where this very server refuses
// it: the host name is a mail domain of the panel that has no mailbox, alias
// or catch-all for root.
func (s *Server) mailRootCheck(ctx context.Context, c mailConfig) *apitypes.Check {
	const name = "mail to root"
	use, err := s.mailHostnameUse(ctx, c)
	if err != nil || c.Hostname == "" {
		return nil
	}
	addr := "root@" + c.Hostname
	var out apitypes.Check
	switch {
	case use.local(c):
		out = check(name, "ok", fmt.Sprintf("%s is delivered on this host (mydestination): /etc/aliases, then /var/mail/root", addr))
	case use.domain != nil && use.domain.Active && !use.domain.SendOnly:
		taker, err := s.mailAddressTaker(ctx, use.domain, "root")
		switch {
		case err != nil:
			return nil
		case taker == "":
			out = check(name, "warn", fmt.Sprintf("system mail to root (cron, unattended upgrades) goes to %s, and the mail domain %s has no mailbox root, no alias root and no catch-all: it bounces; mp mail alias add %s <your address>", addr, use.domain.Name, addr))
		default:
			out = check(name, "ok", fmt.Sprintf("%s goes to the %s of the mail domain %s", addr, taker, use.domain.Name))
		}
	default:
		out = check(name, "ok", fmt.Sprintf("%s leaves this host for the MX of %s: the name is %s", addr, mailHostnameKey(c.Hostname), use.what()))
	}
	return &out
}

// mailAddressTaker names what of a receiving mail domain takes the address
// local@domain — "mailbox", "alias" or "catch-all" (postfix's order: the
// alias table first, a catch-all last) —, "" for nothing: postfix refuses
// it as an unknown user.
func (s *Server) mailAddressTaker(ctx context.Context, d *store.MailDomain, local string) (string, error) {
	aliases, err := s.db.ListMailAliases(ctx, d.ID, 0)
	if err != nil {
		return "", err
	}
	catchAll := false
	for _, a := range aliases {
		if !a.Active || len(a.Destinations()) == 0 {
			continue
		}
		switch {
		case strings.EqualFold(a.Source, local):
			return "alias", nil
		case a.Source == "@":
			catchAll = true
		}
	}
	boxes, err := s.db.ListMailboxes(ctx, d.ID, 0)
	if err != nil {
		return "", err
	}
	for _, b := range boxes {
		if b.Active && strings.EqualFold(b.LocalPart, local) {
			return "mailbox", nil
		}
	}
	if catchAll {
		return "catch-all", nil
	}
	return "", nil
}
