package api

import (
	"context"
	"fmt"
	"regexp"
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
// Only the host's own mail: from outside, the name's local recipients take
// none but the postmaster's (hostnameRecipients).

// settingMailHostnameLocal is what the last render that put main.cf in place
// decided (mailHostnameUse): "yes" with the host name in mydestination,
// "no" without. followMailHostname renders again when the decision of now
// is another one — or none was recorded yet, on a host whose mail server a
// version before 0.9.16 installed.
const settingMailHostnameLocal = "mail.hostname_local"

// settingMailLocalGuard is the guard of the host's own names the last
// render put in place with main.cf (mailLocalGuard): since 0.9.16 main.cf
// reads the hostname_recipients table whatever the host name, and the table
// refuses outside clients the local recipients of localhost,
// localhost.localdomain and the host's address literals too
// (hostnameRecipients). followMailHostname renders once where another one
// is recorded, or none — a host whose main.cf an earlier version wrote,
// which delivered <login>@localhost from anywhere.
const (
	settingMailLocalGuard = "mail.local_guard"
	mailLocalGuard        = "1"
)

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
	return u.domain == nil && u.site == nil && h != "" && !listedDestination(h)
}

// delivered says whether postfix delivers root@<host name> on this host:
// mydestination gets the name, or main.cf lists it there anyway — a host
// that took localhost.localdomain from the system's host name.
func (u mailHostnameUse) delivered(c mailConfig) bool {
	return u.local(c) || (u.domain == nil && u.site == nil && listedDestination(mailHostnameKey(c.Hostname)))
}

// listedDestination says whether main.cf lists the name in mydestination
// whatever the host name is.
func listedDestination(name string) bool {
	return name == "localhost" || name == "localhost.localdomain"
}

// hostnameRecipientsMap is the regexp table smtpd_recipient_restrictions
// reads after reject_unauth_destination (main.cf), whatever the host name.
const hostnameRecipientsMap = "hostname_recipients"

// hostnameRecipients is that table: the local recipients of the host's own
// names take no mail from outside clients — neither mynetworks nor signed
// in —, refused before reject_unlisted_recipient, so that root, the
// system's aliases (info@, sales@ and abuse@ go to root on EL) and the
// accounts' logins take no mail from the internet and answer alike whether
// they exist or not. The host's own mail — sendmail, cron, a program on
// 127.0.0.1 — passes before the table (pickup knows no smtpd restrictions;
// permit_mynetworks), and so does a client signed in over SMTP. The names:
//
//   - localhost and localhost.localdomain, which mydestination lists
//     whatever the host name is: up to 0.9.15 port 25 delivered
//     <login>@localhost from anywhere to /var/mail/<login>, and its 250 or
//     550 told which logins exist. No outside client can mean this server
//     by them — to a client they are its own host (RFC 6761) —, so the
//     postmaster is refused too.
//   - The address literals of the host's own addresses ([192.0.2.1],
//     [IPv6:2001:db8::1]), which postfix counts as local whatever
//     mydestination says: the same, but for the postmaster — a literal is
//     how RFC 5321 (4.1.3) lets a sender reach a host whose DNS is broken,
//     to report it, and postmaster is where such reports go (4.5.1). Any
//     literal: reject_unauth_destination before the table refuses those
//     of other hosts.
//   - The host name while it is a local destination (local): its
//     postmaster alone, as RFC 5321 wants one for a name the server
//     serves (dovecot's notices name it). Up to 0.9.15 postfix refused
//     them all as relaying.
//
// Patterns, not domain keys: postfix's access tables match a domain's
// subdomains too (parent_domain_matches_subdomains), and an account's mail
// domain below the host name would be refused. Postfix compares regexp
// tables without regard to case, and reads the first pattern that matches.
func hostnameRecipients(hostname string, local bool) string {
	out := "# The host's own names are local destinations for its own mail (sendmail, cron, programs on\n" +
		"# 127.0.0.1); from outside, their local recipients take no mail.\n" +
		"# localhost and localhost.localdomain: to a client they are its own host (RFC 6761).\n" +
		"/@localhost(\\.localdomain)?$/ REJECT\n" +
		"# The address literals of the host's addresses: their postmaster alone (RFC 5321, 4.1.3 and 4.5.1).\n" +
		"/^postmaster@\\[(ipv6:)?[0-9a-f.:]+\\]$/ DUNNO\n" +
		"/@\\[.*\\]$/ REJECT\n"
	h := mailHostnameKey(hostname)
	if !local || h == "" {
		return out + "# The host name is not a local destination of its own (mydestination): no line for it.\n"
	}
	q := regexp.QuoteMeta(h)
	return out + "# The host name is a local destination (mydestination) for the host's own mail to root:\n" +
		"# its postmaster alone.\n" +
		"/^postmaster@" + q + "$/ DUNNO\n" +
		"/@" + q + "$/ REJECT\n"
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
// name's place in mydestination is not the one the last render gave it, or
// the guard of the host's own names not this version's (mailLocalGuard): at
// the first start of 0.9.16 — no render recorded either yet, every host
// whose mail server an earlier version installed sent root's mail away and
// took mail for <login>@localhost from anywhere —, after a job that gave a
// site the name or took it from one (a change of the mail domains renders
// by itself), and within the hour after a render that failed (retryMoves).
// A render, not a job: main.cf changes, and postfix and dovecot are
// reloaded, not restarted; a host whose decision and guard stay as they
// were is not touched.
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
	last, _ := s.db.GetSetting(ctx, settingMailHostnameLocal)
	guard, _ := s.db.GetSetting(ctx, settingMailLocalGuard)
	if last == yesNo(want) && guard == mailLocalGuard {
		return
	}
	// The render's own lines say "mail: …" already.
	logf := func(format string, args ...any) { s.log.Info(fmt.Sprintf(format, args...)) }
	if guard != mailLocalGuard {
		again := ""
		if last == yesNo(want) {
			again = "; the mail configuration is applied again"
		}
		logf("mail: outside clients no longer reach the local recipients of localhost, localhost.localdomain and the host's address literals (port 25 delivered <login>@localhost to /var/mail/<login>, and its answer told which logins exist)%s", again)
	}
	switch {
	case last == yesNo(want):
		// The guard alone, whose line says so: the host name keeps its
		// place.
	case want:
		logf("mail: %s becomes a local destination: system mail to root@%s is delivered on this host (mydestination), mail from outside to its local recipients is refused but the postmaster's; the mail configuration is applied again", c.Hostname, c.Hostname)
	case use.delivered(c):
		logf("mail: %s is in mydestination already (main.cf lists it): system mail to root@%s is delivered on this host; the mail configuration is applied again", c.Hostname, c.Hostname)
	default:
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
// it or sends it back to itself: the host name is a mail domain of the panel
// that has no mailbox, alias or catch-all for root, or one that is disabled
// — in no map, so postfix sends root's mail by SMTP to the name's MX, this
// host while the domain's DNS still points here ("loops back to myself").
func (s *Server) mailRootCheck(ctx context.Context, c mailConfig) *apitypes.Check {
	const name = "mail to root"
	use, err := s.mailHostnameUse(ctx, c)
	if err != nil || c.Hostname == "" {
		return nil
	}
	addr := "root@" + c.Hostname
	var out apitypes.Check
	switch {
	case use.delivered(c):
		out = check(name, "ok", fmt.Sprintf("%s is delivered on this host (mydestination): /etc/aliases, then /var/mail/root", addr))
	case use.domain != nil && !use.domain.Active && !use.domain.SendOnly:
		out = check(name, "warn", fmt.Sprintf("system mail to root (cron, unattended upgrades) goes to %s, and the mail domain %s is disabled, in no map of postfix: it goes by SMTP to the MX of %s and bounces as a loop while that MX is this host; mp mail domain set %s --active true takes it here again", addr, use.domain.Name, use.domain.Name, use.domain.Name))
	case use.domain != nil && !use.domain.SendOnly:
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
