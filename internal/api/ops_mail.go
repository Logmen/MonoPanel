package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/danielgtaylor/huma/v2"
	"golang.org/x/crypto/bcrypt"

	"monopanel/internal/acme"
	"monopanel/internal/agent"
	"monopanel/internal/agent/confcheck"
	"monopanel/internal/mailpolicy"
	"monopanel/internal/osprofile"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

// Where the mail stack keeps its state. The panel owns every one of these
// files: it rewrites them in full on each change, so nothing here is a place
// for hand edits.
const (
	settingMail = "mail"
	// settingWebmailPortReady is the webmail port the host was last prepared
	// for: set back when nginx did not take the block on a new one, and
	// cleared once the port is switched off (webmailNotTaken says why).
	settingWebmailPortReady = "mail.webmail_port_ready"
	mailBase                = "/var/mail/monopanel"
	postfixDir              = "/etc/postfix"
	postfixMapsDir          = "/etc/postfix/monopanel"
	dovecotConf             = "/etc/dovecot/dovecot.conf"
	dovecotDir              = "/etc/dovecot/monopanel"
	dovecotUsers            = "/etc/dovecot/monopanel/users"
	dkimDir                 = "/etc/opendkim"
	dkimConf                = "/etc/opendkim.conf"
	dkimDefaults            = "/etc/default/opendkim"
	dkimSocketPath          = "/run/opendkim/opendkim.sock"
	vmailUser               = "vmail"
	// quotaStatusSocket is dovecot's answer to postfix whether a mailbox has
	// room, in postfix's queue directory (both dovecot templates).
	quotaStatusSocket = "private/quota-status"

	postfixService = "postfix.service"
	dovecotService = "dovecot.service"
	dkimService    = "opendkim.service"
)

var (
	mailDomainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	localPartRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)
)

// mailConfig is the server-wide half of the mail settings; domains, mailboxes
// and aliases live in their own tables.
type mailConfig struct {
	// Булевы поля пишутся всегда: с omitempty выключенный порт 25 исчезал бы
	// из JSON и при следующей загрузке снова становился включённым.
	Installed bool     `json:"installed"`
	Hostname  string   `json:"hostname,omitempty"`
	MaxSizeMB int      `json:"max_size_mb,omitempty"`
	POP3      bool     `json:"pop3"`
	DKIM      bool     `json:"dkim"`
	Port25    bool     `json:"port25"`
	RBL       []string `json:"rbl,omitempty"`
	// SendLimit is how many recipients an account's mail may have within an
	// hour (the mail policy's HourlyRecipients); 0, the default, is no limit.
	SendLimit int `json:"send_limit,omitempty"`
	// BlockDirectSMTP leaves port 25 of other hosts to root and postfix
	// (applyLocalGuard).
	BlockDirectSMTP bool   `json:"block_direct_smtp,omitempty"`
	VmailUID        int    `json:"vmail_uid,omitempty"`
	VmailGID        int    `json:"vmail_gid,omitempty"`
	Webmail         string `json:"webmail,omitempty"`
	WebmailPort     int    `json:"webmail_port,omitempty"`
	WebmailVersion  string `json:"webmail_version,omitempty"`
	// WebmailCookies are the cookies the webmail's PHP gets besides
	// Roundcube's own (webmail_cookies.go).
	WebmailCookies []string `json:"webmail_cookies,omitempty"`
	// WebmailServer is the server the webmail's config.inc.php names, as
	// the webmail job wrote it: the mail server's name (its certificate
	// checked) or localhost (webmailFollowsCertificate).
	WebmailServer  string `json:"webmail_server,omitempty"`
	PostfixVersion string `json:"postfix_version,omitempty"`
	DovecotVersion string `json:"dovecot_version,omitempty"`
	// MapType is the postfix lookup table type: hash, or lmdb where postfix
	// is built without Berkeley DB (EL 10).
	MapType string `json:"map_type,omitempty"`
	// Listen is where postfix and dovecot listen: mailListenLocal on the
	// loopback addresses alone, "" (public) on every address. Empty is
	// public, so the settings of a host that never chose stay as they were,
	// byte for byte, and so do the files rendered from them.
	Listen string `json:"listen,omitempty"`
	// ListenPending: listen changed, and postfix and dovecot have not
	// started again on it yet, or firewalld has not followed it
	// (mailListenMoved). A switch whose render, restart or firewalld step
	// failed is finished by the next change of the settings, mp mail apply
	// or an install, not only by a switch again — the setting saved
	// already says where it is going.
	ListenPending bool `json:"listen_pending,omitempty"`
}

// The values of the mail setting listen (apitypes.MailSettingsRequest).
const (
	mailListenPublic = "public"
	mailListenLocal  = "local"
)

// local says whether mail listens on the loopback addresses alone: the
// sites' mail goes out through sendmail and 127.0.0.1:25, and nothing of
// the mail server is reachable from outside — a host whose domains are all
// send-only needs no more.
func (c mailConfig) local() bool { return c.Listen == mailListenLocal }

// listenMode is the setting as the API names it.
func (c mailConfig) listenMode() string {
	if c.local() {
		return mailListenLocal
	}
	return mailListenPublic
}

// mailLocalRefusal is the answer to a mailbox, an alias or a domain that
// receives mail while mail listens on localhost only: nothing outside could
// deliver its mail.
const mailLocalRefusal = "mail listens on localhost only: mp mail settings --listen public first"

// mailListenUnfinished is the warning of a switch of listen that has not
// started postfix and dovecot again on it, or not brought firewalld along
// (ListenPending).
const mailListenUnfinished = "the switch of mp mail settings --listen did not finish: postfix and dovecot may still listen as before, or firewalld not follow; mp mail apply finishes it"

// dovecotListen is dovecot's listen for the settings: "" (the template's
// every address, "*, ::") when public, the loopback addresses the host has
// when local — IPv6 ones only where the host has IPv6 at all (ipv6On), and
// ::1 only where it can bind it: dovecot does not start on an address it
// cannot bind, while postfix takes what the loopback interface carries by
// itself (inet_interfaces = loopback-only).
func (s *Server) dovecotListen(c mailConfig) string {
	v6 := s.ipv6On()
	if !c.local() {
		if v6 {
			return ""
		}
		return "*"
	}
	if v6 && s.loopback6 != nil && s.loopback6() {
		return "127.0.0.1, ::1"
	}
	return "127.0.0.1"
}

// hasLoopback6 says whether this host can bind ::1: not where IPv6 is
// switched off (ipv6.disable=1, or disable_ipv6 on lo).
func hasLoopback6() bool {
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	l.Close() //nolint:errcheck // a probe: nothing to close but the socket
	return true
}

func (c mailConfig) mapType() string {
	if c.MapType == "" {
		return "hash"
	}
	return c.MapType
}

func (s *Server) loadMailConfig(ctx context.Context) mailConfig {
	c, _ := s.readMailConfig(ctx)
	return c
}

// readMailConfig is loadMailConfig that says when the stored settings could
// not be read: c is the defaults then.
func (s *Server) readMailConfig(ctx context.Context) (mailConfig, error) {
	c := mailConfig{MaxSizeMB: 50, POP3: true, DKIM: true, Port25: true}
	raw, err := s.db.GetSetting(ctx, settingMail)
	if err == nil {
		_ = json.Unmarshal([]byte(raw), &c)
	}
	if c.MaxSizeMB <= 0 {
		c.MaxSizeMB = 50
	}
	return c, err
}

func (s *Server) saveMailConfig(ctx context.Context, c mailConfig) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return s.db.SetSetting(ctx, settingMail, string(b))
}

// changeMailConfig is how the mail settings change: change runs on them
// read afresh, under webmailMu, and what it leaves is saved before anyone
// else reads them to change them. They are one record, and a change that
// saved what it had read earlier — before an install of minutes, or an
// agent call — would put back what changed meanwhile: another change of the
// settings, or the webmail its site's removal took out (forgetWebmail). It
// answers the settings as saved. Not for a caller that holds webmailMu.
func (s *Server) changeMailConfig(ctx context.Context, change func(c *mailConfig)) (mailConfig, error) {
	s.webmailMu.Lock()
	defer s.webmailMu.Unlock()
	c := s.loadMailConfig(ctx)
	change(&c)
	return c, s.saveMailConfig(ctx, c)
}

// mailTLS returns the certificate the mail services should present. A valid
// panel certificate for the mail hostname wins (one of its name, or one that
// covers it: systemCert); otherwise a self-signed pair
// under <data>/mail keeps the daemons able to start (and clients complaining).
func (s *Server) mailTLS(ctx context.Context, c mailConfig) (certPath, keyPath, kind string, until *time.Time) {
	if c.Hostname == "" {
		return "", "", "none", nil
	}
	if cert := s.systemCert(ctx, c.Hostname); cert != nil {
		return cert.CertPath, cert.KeyPath, cert.Kind, cert.NotAfter
	}
	dir := filepath.Join(s.cfg.DataDir, "mail")
	cp, kp := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", "", "none", nil
	}
	created, err := EnsureSelfSigned(cp, kp, []string{c.Hostname})
	if err != nil {
		s.log.Warn("mail: self-signed certificate", "err", err)
		return "", "", "none", nil
	}
	if created {
		// A new pair takes the directory's var_lib_t, which smtpd may not
		// read (selinuxMailPolicy): back to cert_t.
		s.relabelMailTLS(ctx)
	}
	return cp, kp, store.CertKindSelfSigned, nil
}

// mapToken reports whether a name can go into the mail maps as one field:
// postfix's lookup tables are "key blanks value" lines, dovecot's users file
// separates its fields with colons, opendkim's KeyTable a value of three, an
// alias lists its recipients with commas, and names become maildir and key
// paths. The API lets no such character into a domain, an address or a
// selector; a value that came another way (a migration import, a restored or
// edited database) would otherwise add a line of its own — a password for
// another tenant's address, a mailbox in somebody else's maildir.
func mapToken(v string) bool {
	if v == "" || v == "." || v == ".." {
		return false
	}
	for _, r := range v {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == ':' || r == '/' || r == ',' {
			return false
		}
	}
	return true
}

// mapHash reports whether a password hash can be the second field of
// dovecot's users file: no colon (it would shift uid, gid and home into the
// hash's hands), no line break or other control character. An empty one
// stays allowed: a mailbox that arrived without a password (a migration
// whose source could not hand it over) keeps receiving mail, and no password
// matches an empty field — the mailbox signs in once somebody sets one.
func mapHash(h string) bool {
	for _, r := range h {
		if unicode.IsControl(r) || r == ':' {
			return false
		}
	}
	return true
}

// badMapEntry is the refusal for a value that would garble the maps. It names
// the entry, and nothing has been written when it comes.
func badMapEntry(entry, problem string) error {
	return fmt.Errorf("mail maps: %s %s; fix or delete it, nothing was written", entry, problem)
}

const badMapName = "is empty or has blanks, control characters, \":\", \"/\" or \",\" in it, which would change the lines of the mail maps"

// badMapDomain is the refusal for a mail domain that is not a host name. Past
// the characters mapToken refuses, opendkim's SigningTable is a pattern file
// in which "*" matches anything: a domain "*" would sign every tenant's mail
// with its own key.
const badMapDomain = "is not a domain name (lower-case Latin letters, digits, hyphens, dots); anything else could change what the lines of the mail maps say"

// mailMaps renders the data files: what postfix accepts, where dovecot finds
// passwords and which keys opendkim signs with. hostLocal is the host name's
// place in mydestination (mailHostnameUse), which the hostname_recipients
// table guards with the host's other own names.
func (s *Server) mailMaps(ctx context.Context, c mailConfig, hostLocal bool) ([]agent.FileSpec, []string, error) {
	domains, err := s.db.ListMailDomains(ctx, 0)
	if err != nil {
		return nil, nil, err
	}
	boxes, err := s.db.ListMailboxes(ctx, 0, 0)
	if err != nil {
		return nil, nil, err
	}
	aliases, err := s.db.ListMailAliases(ctx, 0, 0)
	if err != nil {
		return nil, nil, err
	}
	byID := map[int64]*store.MailDomain{}
	var domainLines, lenientLines, users, keyTable, signingTable []string
	// opendkim signs the mail of these hosts (InternalHosts) and does not
	// verify it (ExternalIgnoreList): the loopback and the host's own
	// addresses — the clients the mail policy takes for local ones and
	// checks (their socket's owner) before opendkim signs. Addresses only,
	// no names: opendkim matches a name against the client's name postfix
	// reports (its forward-confirmed reverse DNS), so that a name made any
	// host whose PTR and A records say so — an account's mail domain here,
	// the server's own host name seen through a NAT — one whose mail this
	// server signs, while the policy took it for inbound mail and checked
	// nothing.
	if c.Hostname != "" && !mapToken(c.Hostname) {
		return nil, nil, badMapEntry(fmt.Sprintf("the mail server hostname %q", c.Hostname), badMapName)
	}
	trusted := append([]string{"127.0.0.1", "::1"}, s.ownAddresses()...)
	files := []agent.FileSpec{}
	for _, d := range domains {
		byID[d.ID] = d
		if !d.Active {
			continue
		}
		// The API's own rule for a domain, the same since mail came in.
		if !mailDomainRe.MatchString(d.Name) {
			return nil, nil, badMapEntry(fmt.Sprintf("mail domain %q", d.Name), badMapDomain)
		}
		// A send-only domain is not in the maps postfix receives by: mail
		// from the sites to its addresses goes to the real MX instead of a
		// mailbox that does not exist here. Its DKIM key still signs.
		if !d.SendOnly {
			domainLines = append(domainLines, d.Name+" OK")
		}
		if d.Lenient && !d.SendOnly {
			lenientLines = append(lenientLines, d.Name+" OK")
		}
		if !c.DKIM || d.DKIMSelector == "" || d.DKIMKeyEnc == "" || s.secrets == nil {
			continue
		}
		if !mapToken(d.DKIMSelector) {
			return nil, nil, badMapEntry(fmt.Sprintf("the DKIM selector %q of mail domain %q", d.DKIMSelector, d.Name), badMapName)
		}
		key, err := s.secrets.Decrypt(d.DKIMKeyEnc)
		if err != nil {
			s.log.Warn("mail: DKIM key unreadable", "domain", d.Name, "err", err)
			continue
		}
		path := fmt.Sprintf("%s/keys/%s/%s.private", dkimDir, d.Name, d.DKIMSelector)
		files = append(files, agent.FileSpec{Path: path, Content: key, Mode: 0o600, Owner: "opendkim", Group: "opendkim"})
		keyTable = append(keyTable, fmt.Sprintf("%s._domainkey.%s %s:%s:%s", d.DKIMSelector, d.Name, d.Name, d.DKIMSelector, path))
		signingTable = append(signingTable, fmt.Sprintf("*@%s %s._domainkey.%s", d.Name, d.DKIMSelector, d.Name))
	}

	// The domains with a catch-all: postfix resolves virtual_alias_maps
	// (cleanup, before virtual_mailbox_maps) and "@example.com" there
	// matches every address of the domain that has no line of its own in the
	// same table — the domain's mailboxes too, and the mailboxes an alias
	// leads to. Each mailbox of such a domain gets a line that maps it to
	// itself (VIRTUAL_README), so the catch-all collects only the addresses
	// that are neither a mailbox nor an alias.
	catchAll := map[int64]bool{}
	for _, a := range aliases {
		if d := byID[a.DomainID]; d != nil && d.Active && a.Active && a.Source == "@" && len(a.Destinations()) > 0 {
			catchAll[d.ID] = true
		}
	}

	// Ящик, снятый с публикации, не принимает почту и не пускает в IMAP:
	// его нет ни в карте postfix, ни в файле паролей dovecot. With a
	// catch-all in its domain, its mail goes to the catch-all: for the mail
	// server it is an address that does not exist.
	var boxLines []string
	// senders: the addresses a mailbox may send from, by address — one line
	// each, since postmap keeps only one of two lines with the same key.
	senders := map[string][]string{}
	addSender := func(from, box string) {
		if !slices.Contains(senders[from], box) {
			senders[from] = append(senders[from], box)
		}
	}
	byAddress := map[string]*store.Mailbox{}
	for _, b := range boxes {
		d := byID[b.DomainID]
		if d == nil || !d.Active || !b.Active {
			continue
		}
		if !mapToken(b.Address) || !mapToken(b.LocalPart) {
			return nil, nil, badMapEntry(fmt.Sprintf("mailbox %q (local part %q)", b.Address, b.LocalPart), badMapName)
		}
		// Dovecot finds the maildir by the address, postfix by the domain
		// and the local part: a mailbox of this domain that carries another
		// domain's address would sign in to that domain's mail.
		if b.Address != b.LocalPart+"@"+d.Name {
			return nil, nil, badMapEntry(fmt.Sprintf("mailbox %q (local part %q) of mail domain %q", b.Address, b.LocalPart, d.Name), "is not the local part at the domain, so dovecot and postfix would take it for different mailboxes")
		}
		if !mapHash(b.PasswordHash) {
			return nil, nil, badMapEntry(fmt.Sprintf("mailbox %q", b.Address), "has a password hash with a colon or a control character, which would add lines to dovecot's users file (set a new password)")
		}
		byAddress[b.Address] = b
		boxLines = append(boxLines, fmt.Sprintf("%s %s/%s/", b.Address, d.Name, b.LocalPart))
		addSender(b.Address, b.Address)
		users = append(users, fmt.Sprintf("%s:%s::::::%s", b.Address, b.PasswordHash, dovecotQuotaField(c, b.QuotaMB)))
	}

	// aliasMap: the recipients of each address of the aliases table, one
	// line each.
	aliasMap := map[string][]string{}
	for _, a := range aliases {
		d := byID[a.DomainID]
		if d == nil || !d.Active || !a.Active {
			continue
		}
		if !mapToken(a.Source) {
			return nil, nil, badMapEntry(fmt.Sprintf("alias %q of mail domain %q", a.Source, d.Name), badMapName)
		}
		if len(a.Destinations()) == 0 {
			continue // postmap would skip a line without a value anyway
		}
		for _, to := range a.Destinations() {
			if !mapToken(to) {
				return nil, nil, badMapEntry(fmt.Sprintf("the recipient %q of alias %q of mail domain %q", to, a.Source, d.Name), badMapName)
			}
		}
		address := a.Source + "@" + d.Name
		if a.Source == "@" {
			address = "@" + d.Name
		}
		dests := a.Destinations()
		if byAddress[address] != nil {
			// A mailbox with the alias's address: the API refuses both
			// orders now, but 0.9.13 let a mailbox be created over an alias,
			// which then took all of its mail, and wrote two lines with one
			// key to the senders map. The mailbox keeps its mail, and the
			// alias's recipients get their copy, until one of the two is
			// deleted.
			s.log.Warn("mail: an alias and a mailbox share an address; the mailbox keeps its mail and the alias forwards a copy — delete one of them", "address", address)
			if !slices.Contains(dests, address) {
				dests = append([]string{address}, dests...)
			}
		}
		aliasMap[address] = dests
		// Отправлять от имени алиаса могут те ящики, куда он ведёт.
		if a.Source != "@" {
			for _, to := range dests {
				if byAddress[to] != nil {
					addSender(address, to)
				}
			}
		}
	}
	// The mailboxes of a domain with a catch-all map to themselves (see
	// catchAll): an explicit alias line of the same address, which carries
	// the mailbox itself (above), is not doubled.
	for _, b := range byAddress {
		if catchAll[b.DomainID] && aliasMap[b.Address] == nil {
			aliasMap[b.Address] = []string{b.Address}
		}
	}

	aliasLines := make([]string, 0, len(aliasMap))
	for address, dests := range aliasMap {
		aliasLines = append(aliasLines, address+" "+strings.Join(dests, ", "))
	}
	senderLines := make([]string, 0, len(senders))
	for from, who := range senders {
		senderLines = append(senderLines, from+" "+strings.Join(who, ","))
	}
	sort.Strings(domainLines)
	sort.Strings(lenientLines)
	sort.Strings(boxLines)
	sort.Strings(aliasLines)
	sort.Strings(senderLines)
	sort.Strings(users)
	const header = mailMapHeader
	maps := []string{"domains", "mailboxes", "aliases", "senders", "lenient"}
	content := [][]string{domainLines, boxLines, aliasLines, senderLines, lenientLines}
	for i, name := range maps {
		files = append(files, daemonTable(postfixMapsDir+"/"+name, header+strings.Join(content[i], "\n")+"\n"))
	}
	files = append(files,
		// It names nobody: every account may read it.
		agent.FileSpec{Path: postfixMapsDir + "/submission_header_checks", Mode: 0o644,
			Content: header + "# Mail a client sends through 587/465 must not reveal the client's address.\n/^Received:.*with ESMTPSA/ IGNORE\n/^X-Originating-IP:/ IGNORE\n"},
		daemonTable(postfixMapsDir+"/"+hostnameRecipientsMap, header+hostnameRecipients(c.Hostname, hostLocal)),
		agent.FileSpec{Path: dovecotUsers, Content: header + strings.Join(users, "\n") + "\n", Mode: 0o640, Owner: "root", Group: "dovecot"},
		// The mail policy reads the sender of a local submission from the
		// copy of pickup's header this table makes (mailpolicy).
		agent.FileSpec{Path: mailpolicy.HeaderChecksFile, Content: mailpolicy.HeaderChecksContent, Mode: 0o644},
	)
	if c.DKIM {
		files = append(files,
			daemonTable(dkimDir+"/KeyTable", header+strings.Join(keyTable, "\n")+"\n"),
			daemonTable(dkimDir+"/SigningTable", header+strings.Join(signingTable, "\n")+"\n"),
			agent.FileSpec{Path: dkimDir + "/TrustedHosts", Content: header + strings.Join(trusted, "\n") + "\n", Mode: 0o644},
		)
	}
	return files, maps, nil
}

// settingMailTables is who may read the lookup tables the last render wrote
// (mailTables): up to 0.9.16 every account of the server could.
const (
	settingMailTables = "mail.tables"
	mailTables        = "1"
)

// closeMailTables renders the mail configuration once more on a host whose
// lookup tables an earlier version wrote, readable by every account
// (daemonTable): at the first start of this one, and within the hour after a
// render that failed (retryMoves). The same render puts the limits on the
// queue of the built-in main.cf in place. A render, not a job: postfix and
// dovecot are reloaded at most.
//
// It goes by the tables too, not by its bookkeeping alone: after a rollback
// the earlier version writes them, and a main.cf without those limits, with
// its next mail change, and the setting outlives the upgrade that follows.
func (s *Server) closeMailTables(ctx context.Context) {
	c := s.loadMailConfig(ctx)
	if !c.Installed {
		return
	}
	if v, _ := s.db.GetSetting(ctx, settingMailTables); v == mailTables {
		open := s.openMailTable(ctx, c)
		if open == "" {
			return
		}
		s.log.Warn("mail: an earlier version has written the lookup tables since this one closed them", "table", open)
	}
	logf := func(format string, args ...any) { s.log.Info(fmt.Sprintf(format, args...)) }
	logf("mail: the lookup tables of postfix and opendkim, which name every mailbox and forwarding address, become root's and their daemon's to read; the mail configuration is applied again")
	if err := s.applyMailConfig(ctx, logf, false); err != nil && !mailConfigApplied(err) {
		s.log.Warn("mail: the mail configuration was not applied again; the next start or the hourly retry tries again", "err", err)
	}
}

// openMailTable is a lookup table of the mail configuration c that every
// account can read, "" when there is none or the agent does not say.
func (s *Server) openMailTable(ctx context.Context, c mailConfig) string {
	var tables []string
	for p := range confcheck.DaemonTables {
		// With signing off opendkim's are not the render's (closeKeyTables).
		if c.DKIM || !strings.HasPrefix(p, dkimDir+"/") {
			tables = append(tables, p)
		}
	}
	slices.Sort(tables)
	st, err := s.agent.Stat(ctx, tables...)
	if err != nil {
		return ""
	}
	for _, e := range st.Entries {
		if e.Exists && !strings.HasSuffix(e.Mode, "---") {
			return e.Path
		}
	}
	return ""
}

// closeKeyTables empties and closes the tables of opendkim that a render
// with signing on left. With signing off no render writes them and postfix
// does not ask opendkim, but they name the domains of all accounts, and up
// to 0.9.16 every account could read them. They stay in place: an opendkim
// that still runs names them in its configuration and would not start again
// without them. A failure is no reason to refuse the mail change.
func (s *Server) closeKeyTables(ctx context.Context) {
	st, err := s.agent.Stat(ctx, dkimDir+"/KeyTable", dkimDir+"/SigningTable")
	if err != nil {
		s.log.Warn("mail: opendkim's tables, which nothing reads with signing off, were not looked at", "err", err)
		return
	}
	var files []agent.FileSpec
	for _, e := range st.Entries {
		if e.Exists {
			files = append(files, daemonTable(e.Path, mailMapHeader+"\n"))
		}
	}
	if len(files) == 0 {
		return
	}
	if _, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: files, Origin: "mail:dkim-off"}); err != nil {
		s.log.Warn("mail: opendkim's tables, which nothing reads with signing off, were not emptied: they name mail domains to whoever can read them", "err", err)
	}
}

// ownAddresses are the host's own addresses, the loopback ones aside.
func (s *Server) ownAddresses() []string {
	var out []string
	for _, ip := range append(s.hostIPs(), s.hostIPv6s()...) {
		if a, err := netip.ParseAddr(ip); err == nil && !a.IsLoopback() && !slices.Contains(out, a.String()) {
			out = append(out, a.String())
		}
	}
	return out
}

// mailMapHeader begins the generated tables.
const mailMapHeader = "# Generated by MonoPanel — do not edit: changes will be overwritten.\n"

// daemonTable is a table that names domains, mailboxes or the addresses
// mail is forwarded to: root's, of the group of the daemon that reads it,
// closed to the accounts, each of which would read the others' in it. The
// tables postmap compiles from them take their mode (the agent's
// postmapRun).
func daemonTable(p, content string) agent.FileSpec {
	return agent.FileSpec{Path: p, Content: content, Mode: confcheck.DaemonTableMode, Owner: "root", Group: confcheck.DaemonTables[p]}
}

// applyMail regenerates every mail configuration file and reloads what the
// change actually touched. It runs after each edit, so it must be cheap:
// adding a mailbox writes two files and must not drop anybody's IMAP
// session. The sessions of a mailbox whose own sign-in the edit ended are
// another matter (endMailSessions).
func (s *Server) applyMail(ctx context.Context, logf func(string, ...any)) error {
	return s.renderMail(ctx, logf, false, false)
}

// applyMailRequest is applyMail for a request of the API, which has
// changed the mail data or settings already: once its turn comes, the
// render runs to its end whatever the client does (nginxRequestContext).
// A client that left in the middle — the webmail's block on its port has
// nginx waited for 15 s and more when the master does not take it — would
// leave the change half applied, and a block the master refused in place.
// It answers the context the rest of the request runs on — the panel's
// firewall, the answer, the audit entry: its own as well, bounded from the
// render's end. Bounded from before the wait for the render's turn, it
// could have run out by then (a render the request waited for may take
// minutes), and the rest of a change that went in would fail.
func (s *Server) applyMailRequest(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if s.beforeMailRender != nil {
		s.beforeMailRender()
	}
	err := s.renderMail(ctx, nil, false, true)
	rest, cancel := nginxRequestContext(ctx)
	return rest, cancel, err
}

// mailWebmailError is a render's failure past the mail server's own
// configuration: the webmail's server block on its port, which nginx
// serves (applyWebmailPort). Postfix's and dovecot's files are in place by
// then, so what follows them — a switch of listen (mailListenMoved) — goes
// on; nginx refusing the block, or broken for another reason, does not
// hold the mail server back. The error is the block's, status included.
type mailWebmailError struct{ err error }

func (e mailWebmailError) Error() string { return e.err.Error() }
func (e mailWebmailError) Unwrap() error { return e.err }

// mailConfigApplied says whether a render that failed (applyMailConfig,
// applyMailRequest) had written the mail server's own configuration all
// the same: only the webmail's block failed.
func mailConfigApplied(err error) bool {
	var we mailWebmailError
	return errors.As(err, &we)
}

// mailApplyError is a request's answer to an applyMailRequest that failed.
// One whose outcome the panel knows — nginx did not take the webmail's
// block on its port, and what the file holds now is known (422,
// nginxNotTaken) — keeps its status, as the same refusal does in the site's
// directives and the trusted proxies; the rest is the agent's or a
// service's (502).
func mailApplyError(err error) error {
	var se huma.StatusError
	if errors.As(err, &se) {
		return huma.NewError(se.GetStatus(), err.Error())
	}
	return huma.Error502BadGateway(err.Error())
}

// applyMailConfig is applyMail with a say in whether the services are reloaded
// even though no file changed — which is what a renewed certificate needs: the
// paths in main.cf stay the same while the file behind them is new.
func (s *Server) applyMailConfig(ctx context.Context, logf func(string, ...any), force bool) error {
	return s.renderMail(ctx, logf, force, false)
}

// renderMail is applyMailConfig; detach runs it on a context of its own
// once its turn comes, bounded by nginxRequestTimeout: a request's
// (applyMailRequest), and a follow-up of a certificate that must not end
// with its request or job (mailFollowsCert), nor hold the render's lock and
// webmailMu for ever on an agent that hangs. The rest keep their job's
// context: a stop of the API ends them.
func (s *Server) renderMail(ctx context.Context, logf func(string, ...any), force, detach bool) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	// One render at a time, each from the settings as they are when its
	// turn comes (mailRenderMu says why).
	s.mailRenderMu.Lock()
	defer s.mailRenderMu.Unlock()
	if detach {
		var cancel context.CancelFunc
		ctx, cancel = nginxRequestContext(ctx)
		defer cancel()
	}
	c := s.loadMailConfig(ctx)
	if !c.Installed {
		return errors.New("mail server is not installed: mp mail install")
	}
	// The OS may have moved dovecot 2.3 → 2.4 or Postfix 3.8 → 3.10 in a
	// release upgrade since the install: the syntax and the key exchange
	// groups follow the versions installed now (with OpenSSL's: tlsCaps).
	caps := s.tlsCaps(ctx)
	if v := caps.Dovecot; v != "" && v != c.DovecotVersion {
		logf("dovecot %s → %s", c.DovecotVersion, v)
		// The version alone, over the settings as they are by now
		// (changeMailConfig says why); the rest of the run renders
		// those.
		var err error
		if c, err = s.changeMailConfig(ctx, func(cur *mailConfig) { cur.DovecotVersion = v }); err != nil {
			return err
		}
	}
	if v := caps.Postfix; v != "" && v != c.PostfixVersion {
		logf("postfix %s → %s", c.PostfixVersion, v)
		var err error
		if c, err = s.changeMailConfig(ctx, func(cur *mailConfig) { cur.PostfixVersion = v }); err != nil {
			return err
		}
	}
	refused, _ := s.db.GetSetting(ctx, settingTLSDovecotError)
	pfGroups, curveList := mailTLSGroups(caps, s.postQuantum(ctx), refused != "")
	// The policy's account and its file before the mailboxes it names can
	// sign in (the users file below), its unit running before postfix is
	// told to wait for it (main.cf below).
	if err := s.ensureMailPolicyAccount(ctx); err != nil {
		return err
	}
	if err := s.writeMailPolicy(ctx); err != nil {
		return err
	}
	// The host name is a local destination unless an account has it as a
	// domain (mailHostnameUse): system mail to root stays on the host. The
	// maps guard it with localhost and the address literals
	// (hostname_recipients), main.cf lists it.
	use, err := s.mailHostnameUse(ctx, c)
	if err != nil {
		return err
	}
	hostLocal := use.local(c)
	files, maps, err := s.mailMaps(ctx, c, hostLocal)
	if err != nil {
		return err
	}
	data, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: files, Origin: "mail:data"})
	if err != nil {
		return err
	}
	// Right after the users file, which dovecot reads by itself: whatever
	// fails further down, a password that no longer signs in reads no mail.
	s.endMailSessions(ctx, logf, data.SignInsEnded)
	if !c.DKIM {
		s.closeKeyTables(ctx)
	}
	// Таблицы ключей opendkim читает при старте: пока его не перезагрузить,
	// письма нового домена уйдут без подписи.
	dkimChanged, mapsChanged := false, false
	for _, p := range data.Written {
		if strings.HasPrefix(p, dkimDir+"/") {
			dkimChanged = true
		}
		mapsChanged = mapsChanged || postfixKeepsOld(c, maps, p)
	}
	// One that does not run yet — a fresh install — is not started here: it
	// would start on the distribution's opendkim.conf, which the panel's
	// replaces only below (EL 10's names a key file that is not there: the
	// unit crash-loops into its start limit, and the reload below fails),
	// and the reload below starts it on the panel's.
	if dkimChanged && c.DKIM {
		if st, err := s.agent.Service(ctx, dkimService, "status"); err == nil && st.Status.ActiveState == "active" {
			if _, err := s.agent.Service(ctx, dkimService, "reload-or-restart"); err != nil {
				return err
			}
			logf("opendkim restarted: the key tables changed")
		}
	}
	for _, m := range maps {
		res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "postmap", Args: []string{c.mapType() + ":" + postfixMapsDir + "/" + m}, TimeoutSeconds: 60})
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("postmap %s: %s", m, strings.TrimSpace(res.Output))
		}
	}

	if err := s.startMailPolicy(ctx, logf); err != nil {
		return err
	}
	// EL: a postfix that does not run starts before the check of the new
	// configuration (postfix check) — which would make a missing data
	// directory with /var/lib's label (jobMailInstall says more).
	if s.profile.Family() != osprofile.FamilyDebian {
		if st, err := s.agent.Service(ctx, postfixService, "status"); err == nil && st.Status.ActiveState != "active" {
			if _, err := s.agent.Service(ctx, postfixService, "start"); err != nil {
				logf("warning: postfix did not start before its configuration is checked: %v", err)
			}
		}
	}
	if s.remakeMailSelfSigned(ctx, c) {
		logf("mail: the self-signed certificate is made again with an ECDSA P-384 key (the certificate minimum, %s)", acme.Minimum)
		force = true // the services read the new pair at their reload
	}
	certPath, keyPath, kind, _ := s.mailTLS(ctx, c)
	tls := certPath != ""
	// The TLS session caches are Berkeley DB btree tables where postfix has
	// it; the system CA store is a hashed directory on Debian and one bundle
	// file on EL.
	cacheType, ca := "btree", "smtp_tls_CApath = /etc/ssl/certs"
	compat, tlsProtocols := postfixCompat(c.PostfixVersion), ">=TLSv1.2"
	if compat != "3.6" {
		tlsProtocols = "!SSLv2, !SSLv3, !TLSv1, !TLSv1.1"
	}
	if c.mapType() == "lmdb" {
		cacheType = "lmdb"
	}
	if s.profile.Family() != osprofile.FamilyDebian {
		ca = "smtp_tls_CAfile = /etc/pki/tls/certs/ca-bundle.crt"
	}
	own := s.ownAddresses()
	for i, ip := range own {
		own[i] = bracket(ip)
	}
	master, err := s.render.Render("mail/master.cf.tmpl", render.PostfixMaster{
		MapsDir: postfixMapsDir, TLS: tls, Port25: c.Port25,
		PickupCleanup: mailpolicy.PickupCleanup, PickupDaemonName: mailpolicy.PickupDaemonName, PickupHeaderChecks: mailpolicy.HeaderChecksFile,
	})
	if err != nil {
		return err
	}
	doveTemplate := dovecotTemplate(c)
	doveSum, _ := s.dovecotTemplateSum(c)
	force = force || s.dovecotOwesReload(ctx, doveSum)
	var apply *agent.ApplyConfigSetResponse
	var written []string // across both tries: opendkim's restart below looks at the first one too
	for {
		dove, err := s.render.Render(doveTemplate, render.Dovecot{
			Hostname: c.Hostname, MailBase: mailBase, UsersFile: dovecotUsers, VmailUser: vmailUser,
			VmailUID: c.VmailUID, VmailGID: c.VmailGID, TLS: tls, CertPath: certPath, KeyPath: keyPath,
			POP3: c.POP3, Postmaster: "postmaster@" + c.Hostname, CurveList: curveList, Listen: s.dovecotListen(c),
		})
		if err != nil {
			return err
		}
		// Postfix asks dovecot's quota-status where dovecot.conf has it: an
		// override from before the service has none.
		quotaStatus := ""
		if strings.Contains(dove, "/"+quotaStatusSocket+" {") {
			quotaStatus = quotaStatusSocket
		}
		main, err := s.render.Render("mail/main.cf.tmpl", render.Postfix{
			Hostname: c.Hostname, HostnameLocal: hostLocal, MapsDir: postfixMapsDir, MailBase: mailBase,
			MessageSizeBytes: int64(c.MaxSizeMB) * 1024 * 1024, VmailUID: c.VmailUID, VmailGID: c.VmailGID,
			TLS: tls, CertPath: certPath, KeyPath: keyPath, RBL: c.RBL, Milters: s.mailMilters(c),
			CompatLevel: compat, MapType: c.mapType(), CacheType: cacheType, CA: ca, TLSProtocols: tlsProtocols, TLSGroups: pfGroups,
			LoopbackOnly: c.local(), IPv4Only: !s.ipv6On(), OwnAddresses: own, QuotaStatus: quotaStatus,
		})
		if err != nil {
			return err
		}
		confFiles := []agent.FileSpec{
			{Path: postfixDir + "/main.cf", Content: main, Mode: 0o644},
			{Path: postfixDir + "/master.cf", Content: master, Mode: 0o644},
			{Path: dovecotConf, Content: dove, Mode: 0o644},
		}
		reload := []string{postfixService, dovecotService}
		validate := [][]string{{"/usr/sbin/postfix", "check"}, {"/usr/bin/doveconf", "-n"}}
		if c.DKIM {
			dkimSocket, _ := s.dkimSocket()
			dkim, err := s.render.Render("mail/opendkim.conf.tmpl", render.OpenDKIM{
				Socket: dkimSocket, KeyTable: dkimDir + "/KeyTable",
				SigningTable: dkimDir + "/SigningTable", TrustedHosts: dkimDir + "/TrustedHosts",
			})
			if err != nil {
				return err
			}
			confFiles = append(confFiles, agent.FileSpec{Path: dkimConf, Content: dkim, Mode: 0o644})
			// Debian's unit takes the socket from /etc/default; on EL the unit
			// runs opendkim -x /etc/opendkim.conf and the file above is enough.
			if s.profile.Family() == osprofile.FamilyDebian {
				confFiles = append(confFiles, agent.FileSpec{Path: dkimDefaults, Mode: 0o644,
					Content: "# Generated by MonoPanel\nRUNDIR=/run/opendkim\nSOCKET=\"local:" + dkimSocketPath + "\"\nUSER=opendkim\nGROUP=opendkim\nPIDFILE=$RUNDIR/$NAME.pid\n"})
			}
			reload = append(reload, dkimService)
		}
		apply, err = s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{
			Files: confFiles, Validate: validate, Reload: reload, Force: force, Origin: "mail",
		})
		if err != nil {
			return err
		}
		written = append(written, apply.Written...)
		// doveconf -n takes any group list; dovecot finds one its OpenSSL
		// refuses only when a client connects, and IMAP would fail every
		// handshake. A new list is checked with one, and taken out again if
		// dovecot fails it: IMAP keeps working on the library's groups, the
		// refusal is kept for the doctor, and no list is written again until
		// mp ssl policy --pq on tries once more.
		if curveList == "" || !tls || !slices.Contains(apply.Written, dovecotConf) {
			break
		}
		perr := s.mailTLSProbe(ctx)
		if perr == nil {
			break
		}
		logf("warning: dovecot fails TLS handshakes with ssl_curve_list = %s (%v): the list is taken out", curveList, perr)
		s.setTLSError(ctx, settingTLSDovecotError, fmt.Errorf("dovecot %s failed TLS handshakes with ssl_curve_list %s (%v); the list was taken out", shortVersion(c.DovecotVersion), curveList, perr))
		curveList = ""
		force = true
	}
	// The tables postfix's daemons hold open take the change now, before
	// the answer: a postfix whose main.cf stayed as it was is reloaded once
	// a table it keeps changed (postfixKeepsOld, postfixTakesMaps).
	if mapsChanged && !slices.Contains(apply.Reloaded, postfixService) {
		if err := s.postfixTakesMaps(ctx); err != nil {
			return err
		}
	}
	// The policy this render followed, with TLS or (no certificate yet)
	// without: the start-up refresh compares it with the policy of now.
	if err := s.db.SetSetting(ctx, settingTLSMailGroups, mailGroupsSig(pfGroups, curveList)); err != nil {
		logf("warning: %v", err)
	}
	// So does the host name's place in mydestination, and the guard of the
	// host's own names (followMailHostname).
	if err := s.db.SetSetting(ctx, settingMailHostnameLocal, yesNo(hostLocal)); err != nil {
		logf("warning: %v", err)
	}
	if err := s.db.SetSetting(ctx, settingMailLocalGuard, mailLocalGuard); err != nil {
		logf("warning: %v", err)
	}
	// And who may read the lookup tables (closeMailTables).
	if err := s.db.SetSetting(ctx, settingMailTables, mailTables); err != nil {
		logf("warning: %v", err)
	}
	// And the template dovecot's sockets are as (closeMailSockets).
	if err := s.db.SetSetting(ctx, settingMailSockets, doveSum); err != nil {
		logf("warning: %v", err)
	}
	// opendkim re-reads its tables on a reload but keeps the socket it started
	// with: a changed opendkim.conf takes a restart.
	for _, p := range written {
		if p == dkimConf && c.DKIM {
			if _, err := s.agent.Service(ctx, dkimService, "restart"); err != nil {
				return err
			}
		}
	}
	logf("mail: %d files written, %d unchanged, TLS: %s", len(written)+len(data.Written), len(apply.Unchanged)+len(data.Unchanged), kind)
	s.mailPolicyInPlace(ctx)
	if err := s.applyWebmailPort(ctx, logf, c, certPath, keyPath); err != nil {
		return mailWebmailError{err}
	}
	// The daemons present the certificate of now: the webmail follows it.
	s.webmailFollowsCertificate(ctx)
	return nil
}

// postfixKeepsOld says whether postfix's running daemons go on with what a
// file of the maps the render wrote (p) said before: a table of Berkeley DB
// (hash:, btree: — Debian, Ubuntu, EL 9), which they look at again only
// lazily (postfixTakesMaps), and a regexp table, which they read once at
// their start. LMDB's tables (EL 10) are multi-writer for postfix: every
// lookup reads the last transaction committed, and postmap rebuilds one in
// a single transaction, so nothing waits for a reload there.
func postfixKeepsOld(c mailConfig, maps []string, p string) bool {
	dir, name := path.Split(p)
	if dir != postfixMapsDir+"/" {
		return false
	}
	return c.mapType() != "lmdb" || !slices.Contains(maps, name)
}

// postfixTakesMaps has postfix's running daemons read the maps postmap just
// built: a reload, which ends the daemons that hold the tables open as soon
// as they are idle, and the next ones open the new files. Without it a
// domain added a moment ago took no mail, "554 Relay access denied" — a
// refusal for good, which bounces the sender's message —, in about one try
// in four on the testbed, for up to ten seconds and often longer: whether a
// domain is this host's is trivial-rewrite's answer to smtpd
// (reject_unauth_destination); trivial-rewrite, whose clients stay
// connected, looks whether its tables changed only every ten seconds, and
// smtpd keeps the answers it got for the next sessions of its process (up
// to a hundred). And a daemon compares a table's time in whole seconds: one
// that opened it within the second postmap rewrote it never noticed — a
// new mailbox "User unknown" (550) until it ended. A try-reload: a postfix
// that does not run reads the tables at its start. A failure fails the
// change, whose maps are in place already: mp mail apply reloads postfix
// whatever changed, and so does the next change of a map.
func (s *Server) postfixTakesMaps(ctx context.Context) error {
	if _, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{TryReload: []string{postfixService}, Force: true, Origin: "mail:maps"}); err != nil {
		return fmt.Errorf("the mail maps are in place, but postfix was not reloaded to read them: %w", err)
	}
	return nil
}

// webmailConfPath is the nginx server block that publishes the webmail on a
// port of the mail host. http.d is included at http level, so a server block
// belongs there and not among the per-domain sites.
func (s *Server) webmailConfPath() string {
	return path.Join(s.profile.Web().NginxConfDir, "monopanel", "http.d", "monopanel-webmail.conf")
}

// applyWebmailPort publishes (or unpublishes) Roundcube on its own port. The
// certificate and the name are the mail server's own, so no DNS record and no
// second certificate are needed — which is the whole point of the port.
func (s *Server) applyWebmailPort(ctx context.Context, logf func(string, ...any), c mailConfig, certPath, keyPath string) error {
	conf := s.webmailConfPath()
	// The webmail's site and this block change together (webmailMu): the
	// removal of the site takes both away (removeSitePaths), and a change
	// that read the settings before it must not write the block back after.
	s.webmailMu.Lock()
	defer s.webmailMu.Unlock()
	// The port the host was prepared for before this render: the port of
	// the block on disk; one the settings name and it does not is new to
	// this render (webmailNotTaken, webmailBlockUnreadable).
	ready, _ := s.db.GetSetting(ctx, settingWebmailPortReady)
	// What the block is now goes back when nginx does not take the change
	// (webmailNotTaken). One the panel cannot read stays as it is, as the
	// rest of the mail change goes through: every mail change passes here.
	prev, err := s.readNginxFile(conf)
	if err != nil {
		return s.webmailBlockUnreadable(ctx, logf, c, ready, err)
	}
	drop := func() error {
		removed, err := s.writeNginxFile(ctx, conf, "", "mail:webmail", false)
		if err != nil {
			return s.webmailNotTaken(ctx, logf, c, prev, "", ready, err)
		}
		if removed {
			logf("webmail port disabled")
			if c.WebmailPort == 0 {
				// Switched off: a port given again is new to its render
				// (webmailNotTaken), as a first one is.
				s.setWebmailReady(ctx, "")
			}
		}
		// No server block of an older panel logs into data/logs any more.
		s.webmailMoved(ctx)
		return nil
	}
	cur := s.loadMailConfig(ctx)
	c.Webmail, c.WebmailCookies = cur.Webmail, cur.WebmailCookies
	if c.Webmail == "" {
		return drop()
	}
	// Looked for before the port: an older panel removed the site and left
	// the settings naming it, with a port — every mail change then failed
	// here — or without one, and the status went on linking to it.
	site, err := s.db.GetSiteByDomain(ctx, c.Webmail)
	if errors.Is(err, store.ErrNotFound) {
		if err := s.forgetWebmail(ctx, logf, c.Webmail); err != nil {
			return err
		}
		return drop()
	}
	if err != nil {
		return fmt.Errorf("webmail site %s: %w", c.Webmail, err)
	}
	if c.WebmailPort == 0 || certPath == "" {
		return drop()
	}
	owner, err := s.db.GetUserByID(ctx, site.UserID)
	if err != nil {
		return err
	}
	if site.Status == store.SiteDeleting || owner.Status == store.UserDeleting {
		// Its removal takes the block away with the site's own server block
		// and the settings with it; until then the block stays as it is, and
		// none is written for a site on the way out.
		logf("the webmail's site %s is being removed: the webmail port stays as it is until then", site.Domain)
		return nil
	}
	// Its block logs into the site log tree, as the sites do, which nginx
	// may open on an enforcing host only once the tree's label rule is in
	// place: without it the block would fail the next start of nginx, for
	// every site (a reload keeps the block that runs), or every mail change
	// where the check before the reload catches it. The rule is tried
	// first; where it still is not in place, the block stays as it is — one
	// an older panel set up, logging into data/logs, the move of the logs
	// re-renders once the rule is there — and the rest of the mail settings
	// go through: every mail change passes here.
	if err := s.siteLogsRuleMissing(ctx, logf); err != nil {
		// A mail change of the API itself has no job log to say it in.
		s.log.Warn("mail: the webmail on its port stays as it is until the SELinux label rule of the site log tree is in place; the panel tries the rule again every hour", "port", c.WebmailPort, "err", err)
		logf("warning: the webmail on port %d stays as it is: %v; nginx could not open its logs in the tree. The panel tries the rule again every hour; once it is in place, the next mail change (or mp mail apply) writes the webmail's server block", c.WebmailPort, err)
		return nil
	}
	// The host is prepared for the port once: the SELinux label that lets
	// nginx bind it and the opening in firewalld, where there is one.
	if v, _ := s.db.GetSetting(ctx, settingWebmailPortReady); v != fmt.Sprint(c.WebmailPort) {
		if err := s.selinuxHTTPPort(ctx, c.WebmailPort); err != nil {
			return err
		}
		s.firewalldOpen(ctx, logf, fmt.Sprintf("%d/tcp", c.WebmailPort))
		if err := s.db.SetSetting(ctx, settingWebmailPortReady, fmt.Sprint(c.WebmailPort)); err != nil {
			return err
		}
	}
	l := s.layoutFor(site, owner)
	ip := site.IP
	if ip == "" {
		if ips := s.hostIPs(); len(ips) > 0 {
			ip = ips[0]
		}
	}
	cookies := webmailCookieFilter(c, webmailPortCookies)
	body, err := s.render.Render("mail/webmail.conf.tmpl", render.Webmail{
		IP: ip, Port: c.WebmailPort, ServerName: c.Hostname, CertPath: certPath, KeyPath: keyPath,
		Home: path.Clean(l.home), Docroot: l.docroot, LogDir: s.siteLogDir(owner.Login), Socket: s.poolNow(l), ClientMaxBodySize: site.ClientMaxBody,
		Cookies: cookies,
	})
	if err != nil {
		return err
	}
	// An override copied from an older version has that one's lines.
	if body, err = s.guardedFor(ctx, body, l); err != nil {
		return err
	}
	// The settings being applied name the cookies, not the stored ones.
	body = cookies.Apply(body, "")
	// Next to the logs of the site it lives in, made before nginx opens them.
	logs, err := s.ensureSiteLogs(ctx, owner.Login, webmailLogNames...)
	if err != nil {
		return fmt.Errorf("webmail logs: %w", err)
	}
	written, err := s.writeNginxFile(ctx, conf, body, "mail:webmail", false)
	if err != nil {
		return s.webmailNotTaken(ctx, logf, c, prev, body, ready, err)
	}
	// Its logs are in the tree now, an older panel's went into data/logs:
	// the jails read them from here on. Logs made only now (a port just
	// given to the webmail, files that went) the jails list from here on
	// too, and fail2ban reads them once it restarts (refreshFail2banAfter).
	if moved := s.webmailMoved(ctx); moved || len(logs.Created) > 0 {
		s.refreshFail2banAfter(ctx, logs.Created)
	}
	if written {
		logf("webmail at https://%s:%d/", c.Hostname, c.WebmailPort)
	}
	return nil
}

// webmailNotTaken is the answer to a write of the webmail's server block on
// its port — asked, "" for its removal — that nginx did not take; prev is
// the block before, ready the port the host was prepared for before this
// render (settingWebmailPortReady). The previous block goes back
// (nginxNotTaken), and the mail settings follow what the file holds then: a
// port whose block went back is not the webmail's port, and the status, the
// doctor and the panel's firewall would name it. They name the port of the
// block that is back again — none, when there was no block and the port was
// new to this render (a first --port) — unless a change saved since this
// render read them names another (its own render follows). A port the host
// was prepared for before, whose block was not there for another reason —
// a move of the webmail's site to another address took it, a hand removed
// it — stays the administrator's choice: a conflict of the moment (a port
// another program holds on the new address) does not take it away, and the
// answer and the doctor say that nothing serves it. The caller holds
// webmailMu.
func (s *Server) webmailNotTaken(ctx context.Context, logf func(string, ...any), c mailConfig, prev, asked, ready string, err error) error {
	conf := s.webmailConfPath()
	holds, answer := s.nginxNotTaken(ctx, conf, prev, asked, "mail:webmail", err, nginxWords{
		write:    "the write of the webmail's server block (" + conf + ")",
		rejected: "nginx rejected the webmail's server block (previous version restored)",
		written:  fmt.Sprintf("nginx did not take the webmail's server block on port %d on reload, although nginx -t passed", c.WebmailPort),
		removed:  "nginx did not take the configuration without the webmail's server block",
		stays:    fmt.Sprintf("the new server block (port %d) is still in place", c.WebmailPort),
		gone:     "the webmail's server block stays removed",
	})
	if holds != nginxPrevious || prev == asked {
		return answer
	}
	port, ok := webmailBlockPort(prev)
	if !ok || port == c.WebmailPort {
		return answer
	}
	status := http.StatusUnprocessableEntity
	var se huma.StatusError
	if errors.As(answer, &se) {
		status = se.GetStatus()
	}
	if prev == "" && ready == strconv.Itoa(c.WebmailPort) {
		logf("warning: nginx did not take the webmail's server block on port %d: nothing serves the webmail on it until nginx takes the block", c.WebmailPort)
		return huma.NewError(status, fmt.Sprintf("%s; the mail settings still name port %d, which nothing serves until nginx takes the webmail's server block on it (mp mail apply writes it again)", answer.Error(), c.WebmailPort))
	}
	cur := s.loadMailConfig(ctx)
	if cur.WebmailPort != c.WebmailPort {
		return answer
	}
	cur.WebmailPort = port
	bg := context.WithoutCancel(ctx)
	if serr := s.saveMailConfig(bg, cur); serr != nil {
		return huma.NewError(status, fmt.Sprintf("%s; the mail settings still name port %d, which the webmail is not on: %v", answer.Error(), c.WebmailPort, serr))
	}
	// The host is prepared for the port of the block that is back, as it
	// was: a port tried again is new to that render as well.
	s.setWebmailReady(bg, ready)
	now := fmt.Sprintf("port %d again, the port the webmail is on", port)
	if port == 0 {
		now = "no webmail port again: the webmail is on none"
	}
	logf("warning: nginx did not take the webmail's server block on port %d: the mail settings name %s", c.WebmailPort, now)
	// The panel's firewall opens the port the settings name, and no other.
	s.firewallFollowsMail(ctx, logf)
	return huma.NewError(status, answer.Error()+"; the mail settings name "+now)
}

// setWebmailReady sets settingWebmailPortReady to ready ("" none): back to
// what it was before a render prepared the host for a port whose block went
// back, or to none once the port is switched off.
func (s *Server) setWebmailReady(ctx context.Context, ready string) {
	var err error
	if ready == "" {
		err = s.db.DeleteSetting(ctx, settingWebmailPortReady)
		if errors.Is(err, store.ErrNotFound) {
			err = nil
		}
	} else {
		err = s.db.SetSetting(ctx, settingWebmailPortReady, ready)
	}
	if err != nil {
		s.log.Warn("mail: the webmail port the host was prepared for", "err", err)
	}
}

// webmailBlockUnreadable is the answer of a render to a webmail's server
// block the panel cannot read: it could not put it back if nginx did not
// take a new one, so the block stays as it is. The rest of the mail change
// goes through — every mail change passes here — unless it moves the
// webmail's port: the settings would name a port the block is not on, and
// the panel's firewall would open that one and close the webmail's. The
// port then goes back to the one the host was prepared for (ready), the
// port of the block on disk, and the answer says so (502).
func (s *Server) webmailBlockUnreadable(ctx context.Context, logf func(string, ...any), c mailConfig, ready string, err error) error {
	conf := s.webmailConfPath()
	s.log.Warn("mail: the webmail's server block on its port stays as it is: the panel cannot read it, and could not put it back if nginx did not take a new one", "file", conf, "err", err)
	logf("warning: the webmail's server block on its port stays as it is: the panel cannot read %s (%v), and could not put it back if nginx did not take a new one", conf, err)
	// No port prepared yet (a panel that never wrote the block): nothing
	// says what the block on disk is on.
	port, known := readyPort(ready)
	if !known || port == c.WebmailPort {
		return nil
	}
	cur := s.loadMailConfig(ctx)
	if cur.WebmailPort != c.WebmailPort {
		return nil // a change saved since this render read them: its own render follows
	}
	msg := fmt.Sprintf("the webmail's server block was not changed: the panel cannot read %s, which it would put back if nginx did not take the change: %v", conf, err)
	cur.WebmailPort = port
	if serr := s.saveMailConfig(context.WithoutCancel(ctx), cur); serr != nil {
		return huma.Error502BadGateway(fmt.Sprintf("%s; the mail settings still name port %d, which the webmail is not on: %v", msg, c.WebmailPort, serr))
	}
	s.firewallFollowsMail(ctx, logf)
	return huma.Error502BadGateway(fmt.Sprintf("%s; the mail settings name port %d again, the port the block was written for", msg, port))
}

// readyPort is the port settingWebmailPortReady names; not known for none.
func readyPort(ready string) (int, bool) {
	port, err := strconv.Atoi(ready)
	return port, err == nil
}

// webmailListenRe finds the port of the first listen of a webmail block.
var webmailListenRe = regexp.MustCompile(`(?m)^\s*listen\s+(?:\S*:)?(\d+)[\s;]`)

// webmailBlockPort is the port the webmail's server block (content)
// listens on: 0 for no block; not ok for a block whose port it cannot
// find (a template an administrator changed).
func webmailBlockPort(content string) (int, bool) {
	if content == "" {
		return 0, true
	}
	m := webmailListenRe.FindStringSubmatch(content)
	if m == nil {
		return 0, false
	}
	port, err := strconv.Atoi(m[1])
	return port, err == nil
}

// forgetWebmail takes a site whose removal took the webmail's server block
// away out of the mail settings, read afresh, so that mail.apply looks for
// it no more and the status links to it no more; the port stays chosen for
// a webmail installed again. The caller holds webmailMu.
func (s *Server) forgetWebmail(ctx context.Context, logf func(string, ...any), domain string) error {
	c := s.loadMailConfig(ctx)
	if c.Webmail != domain {
		return nil
	}
	c.Webmail, c.WebmailVersion = "", ""
	if err := s.saveMailConfig(context.WithoutCancel(ctx), c); err != nil {
		return fmt.Errorf("mail settings: %w", err)
	}
	// No server block of an older panel logs into data/logs any more.
	s.webmailMoved(ctx)
	// A mail change of the API itself has no job log to say it in.
	s.log.Info("mail: the webmail's site is gone, and the mail settings no longer name it", "site", domain)
	logf("%s held the webmail: the mail settings no longer name it, and nothing serves the webmail now (mp mail webmail <domain> installs it again)", domain)
	// Its port leaves the panel's firewall with it.
	if c.WebmailPort > 0 {
		s.firewallFollowsMail(ctx, logf)
	}
	return nil
}

// firewallFollowsMail reloads the panel's firewall, where it is on, or closes
// in firewalld what the panel opened there and has left, after a change of
// what the mail settings publish outside the settings themselves
// (which reload it in their own handler): the webmail job that puts the
// webmail on its port and the removal of the webmail's site. The firewall
// opens the webmail's port only while the settings name a webmail
// (firewallMailPorts); without the reload a webmail installed with --port
// answered on the host itself, and nowhere else, until the next change of
// the mail settings or the firewall, and a removed one's port stayed open.
func (s *Server) firewallFollowsMail(ctx context.Context, logf func(string, ...any)) {
	// The nginx jails close the webmail's port along with the sites'.
	s.refreshFail2ban(context.WithoutCancel(ctx))
	if err := s.panelPortsFollow(context.WithoutCancel(ctx), logf); err != nil {
		logf("warning: the firewall was not reloaded: %v; mp firewall apply loads it again", err)
	}
}

// mailMilters are postfix's milters: the panel's mail policy first, with a
// default action of its own — tempfail: while it is down mail waits, it
// never leaves unchecked — then opendkim, under milter_default_action
// (accept: while it is down mail goes unsigned), when DKIM is on.
func (s *Server) mailMilters(c mailConfig) string {
	policy := s.mailPolicyListener().MilterToken()
	if !c.DKIM {
		return policy
	}
	_, milter := s.dkimSocket()
	return policy + ", " + milter
}

// dkimSocket is where opendkim listens, in its own notation and in
// postfix's. Debian: the unix socket of the package. EL: a loopback TCP
// port — the targeted policy lets postfix connect to any port, while the
// unix socket works only where the policy still has a domain for opendkim
// (EL 10 dropped it: opendkim runs unconfined there and its socket is
// var_run_t, which smtpd may not touch). 8891 is the policy's milter port.
func (s *Server) dkimSocket() (opendkim, postfix string) {
	if s.profile.Family() == osprofile.FamilyDebian {
		return "local:" + dkimSocketPath, "local:" + dkimSocketPath
	}
	return "inet:8891@127.0.0.1", "inet:127.0.0.1:8891"
}

// newDKIMKey generates a signing key: the PEM opendkim reads and the base64
// public key that goes into the TXT record.
func newDKIMKey() (private, public string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	private = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", "", err
	}
	return private, base64.StdEncoding.EncodeToString(der), nil
}

// probePort reports whether something answers on the loopback port and, when
// asked, what it says: the panel has to tell an administrator that another
// daemon already owns port 25. Ports that start TLS right away (465, 993, 995,
// вебпочта) never say anything readable — спрашивать их баннер значит просто
// выждать таймаут, поэтому banner там false.
func probePort(port int, banner bool) (bool, string) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 400*time.Millisecond)
	if err != nil {
		return false, ""
	}
	defer conn.Close() //nolint:errcheck // проба порта, закрывать нечего
	if !banner {
		return true, ""
	}
	conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond)) //nolint:errcheck // best effort: the banner is decoration
	buf := make([]byte, 200)
	n, _ := conn.Read(buf)
	return true, strings.TrimSpace(string(buf[:n]))
}

// reachPort dials a port on one of the host's own addresses.
func reachPort(ip string, port int) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprint(port)), 400*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close() //nolint:errcheck // проба порта, закрывать нечего
	return true
}

// probeResult is one answered (or unanswered) port.
type probeResult struct {
	Open   bool
	Banner string
	// LocalOnly: the port answers on 127.0.0.1 but not on the host's own
	// outside address — postfix still bound to loopback after the install
	// stub, for one. Clients cannot reach such a listener.
	LocalOnly bool
	// Outside: the port answers on the host's own outside address. Neither
	// this nor LocalOnly is set where the host has no outside address to
	// try.
	Outside bool
}

// plaintextPorts are the ones that greet a client in the clear; only there is
// a banner worth waiting for.
var plaintextPorts = map[int]bool{25: true, 587: true, 143: true, 110: true, 4190: true}

// probePorts checks the ports at once: восемь последовательных проб с
// ожиданием баннера превращали страницу почты в четыре секунды ожидания.
func (s *Server) probePorts(ports []int) map[int]probeResult {
	out := make(map[int]probeResult, len(ports))
	outside := ""
	if ips := s.hostIPs(); len(ips) > 0 {
		outside = ips[0]
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, port := range ports {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			open, banner := s.probe(port, plaintextPorts[port])
			reached := open && outside != "" && s.reach(outside, port)
			mu.Lock()
			out[port] = probeResult{Open: open, Banner: banner, LocalOnly: open && outside != "" && !reached, Outside: reached}
			mu.Unlock()
		}(port)
	}
	wg.Wait()
	return out
}

// dovecot24 says whether the installed dovecot reads the 2.4 configuration
// syntax: Debian 13 and Ubuntu 26.04 ship it, and it is not compatible with
// 2.3 — settings are renamed, blocks are named, quota and sieve changed.
// dovecotTemplate is the template dovecot.conf is rendered from on this
// host: the 2.4 syntax has one of its own (and an override of its own,
// under that name in the templates' override directory).
func dovecotTemplate(c mailConfig) string {
	if dovecot24(c) {
		return "mail/dovecot24.conf.tmpl"
	}
	return "mail/dovecot.conf.tmpl"
}

func dovecot24(c mailConfig) bool {
	m := dovecotVersionRe.FindStringSubmatch(c.DovecotVersion)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major > 2 || (major == 2 && minor >= 4)
}

// dovecotQuotaField is a mailbox's quota as an extra field of the users file,
// in the syntax of the installed dovecot; 0 means no limit. Dovecot 2.3 reads
// a zero limit of the * rule as none (its quota_rule documentation: "0 means
// unlimited"), 2.4 takes the word unlimited.
func dovecotQuotaField(c mailConfig, quotaMB int) string {
	if dovecot24(c) {
		if quotaMB <= 0 {
			return "userdb_quota_storage_size=unlimited"
		}
		return fmt.Sprintf("userdb_quota_storage_size=%dM", quotaMB)
	}
	if quotaMB <= 0 {
		return "userdb_quota_rule=*:storage=0"
	}
	return fmt.Sprintf("userdb_quota_rule=*:storage=%dM", quotaMB)
}

// hashMailPassword produces what dovecot's passwd-file expects. BLF-CRYPT is
// dovecot's own blowfish implementation, so it does not depend on what the
// host's libc crypt supports. Bcrypt reads 72 bytes of a password and no
// more: a longer one is the request's fault, not the server's.
func hashMailPassword(password string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(password), 11)
	if errors.Is(err, bcrypt.ErrPasswordTooLong) {
		return "", huma.Error422UnprocessableEntity("password: at most 72 bytes (a Latin letter is one byte, a Cyrillic one two)")
	}
	if err != nil {
		return "", err
	}
	return "{BLF-CRYPT}" + string(h), nil
}

// mailDomainOK reports whether a name is a domain the mail stack can use: two
// labels or more of Latin letters, digits and hyphens, no longer than DNS
// allows.
func mailDomainOK(name string) bool {
	if len(name) > 253 || !mailDomainRe.MatchString(name) {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) > 63 {
			return false
		}
	}
	return true
}

// normMailDomain is a mail domain's name as the panel keeps it: lower case,
// without the blanks around it and without the trailing dot of DNS's root.
// Every command that takes a domain looks it up this way: one that added
// "Example.COM." and then answered "not served by the panel" to the same
// spelling contradicted itself.
func normMailDomain(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// splitAddress validates and splits user@example.com. The domain part is
// normalised as a domain on its own is (normMailDomain).
func splitAddress(addr string) (local, domain string, err error) {
	addr = strings.ToLower(strings.TrimSpace(addr))
	local, domain, ok := strings.Cut(addr, "@")
	domain = strings.TrimSuffix(domain, ".")
	if !ok || !mailDomainOK(domain) {
		return "", "", errors.New("address must look like user@example.com")
	}
	// "@example.com" — catch-all домена; внутри он живёт под именем "@".
	if local == "" {
		local = "@"
	}
	if local != "@" && !localPartRe.MatchString(local) {
		return "", "", errors.New("a mailbox name may contain only Latin letters, digits, dots, hyphens and underscores")
	}
	if len(local) > 64 {
		return "", "", errors.New("mailbox name is longer than 64 characters")
	}
	return local, domain, nil
}

// aliasRecipients checks and normalises the recipients of an alias: each a
// full address, user@example.com, in lower case and once — a repeat, also
// one that differed only in case or blanks, is folded into the first. A bare
// "@example.com" is refused: it is the spelling of a catch-all's own
// address, and as a recipient postfix reads it as "the same name at
// example.com", which nothing in the panel says. bad is the recipient
// refused, as given.
func aliasRecipients(in []string) (dests []string, bad string, err error) {
	dests, _, bad, err = recipientsOf(in, false)
	return dests, bad, err
}

// recipientsOf is aliasRecipients that, with bare, keeps a bare
// "@example.com" as well — in lower case, once — and lists those it kept.
// A migration takes them so from a source of 0.9.13 or older, which accepted
// them: the maps carry them as they carry such a row of an upgraded server,
// and the alias delivers as it did there.
func recipientsOf(in []string, bare bool) (dests, domains []string, bad string, err error) {
	dests = []string{}
	seen := map[string]bool{}
	for _, raw := range in {
		to := strings.TrimSpace(raw)
		if to == "" {
			continue
		}
		local, domain, err := splitAddress(to)
		if err != nil {
			return nil, nil, to, err
		}
		addr := local + "@" + domain
		if local == "@" {
			if !bare {
				return nil, nil, to, errors.New("a recipient must be a full address like user@example.com; for the same name at another domain, write that name out")
			}
			addr = "@" + domain
			if !seen[addr] {
				domains = append(domains, addr)
			}
		}
		if seen[addr] {
			continue
		}
		seen[addr] = true
		dests = append(dests, addr)
	}
	return dests, domains, "", nil
}

// mailDomainFor resolves a domain and checks that the caller owns it. The
// name is taken in any spelling the panel accepts when the domain is added.
func (s *Server) mailDomainFor(ctx context.Context, name string) (*store.MailDomain, error) {
	raw := strings.ToLower(name)
	name = normMailDomain(name)
	d, err := s.db.GetMailDomain(ctx, name)
	if errors.Is(err, store.ErrNotFound) && raw != name {
		// A row that came in another way than the API (see mapToken) may
		// carry a dot of its own at the end: it is still found, and deleted,
		// by its name as it is.
		d, err = s.db.GetMailDomain(ctx, raw)
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, errors.New("domain " + name + " is not served by the panel")
	}
	if err != nil {
		return nil, err
	}
	p := principalFrom(ctx)
	if p.Role != store.RoleAdmin && d.UserID != p.UserID {
		return nil, errors.New("domain " + name + " is not served by the panel")
	}
	return d, nil
}

// mailWarnings collects what an administrator still has to do. The probes are
// passed in: the status page has already asked every port once.
func (s *Server) mailWarnings(ctx context.Context, c mailConfig, tls string, probes map[int]probeResult) []string {
	var out []string
	// On localhost only no mail client connects and no mail arrives from
	// outside: the certificate and port 25 are nobody's concern there, as
	// in the doctor (mailCheck), and a certificate for a name whose mail
	// another server takes is one ACME may not even issue.
	if !c.local() {
		if tls == store.CertKindSelfSigned {
			out = append(out, "self-signed certificate: mail clients will complain; issue a certificate for "+c.Hostname)
		} else if tls == "none" {
			out = append(out, "no certificate: submission (587/465) is off, since passwords would travel in plain text")
		}
		if !c.Port25 {
			out = append(out, "accepting mail on port 25 is off: no mail will arrive from outside")
		}
	}
	if c.Installed && c.ListenPending {
		out = append(out, mailListenUnfinished)
	}
	if missing := missingMailPorts(c, probes); len(missing) > 0 {
		out = append(out, "ports not listening: "+strings.Join(missing, ", ")+"; see journalctl -u postfix -u dovecot")
	}
	if outside := outsideMailPorts(c, probes); len(outside) > 0 {
		out = append(out, "the settings say localhost only, yet "+strings.Join(outside, ", ")+" answer on "+s.outsideIP()+": mp service restart postfix and mp service restart dovecot")
	}
	// Localhost only, and firewalld still lets mail in: an administrator
	// opened the ports — or a port this configuration does not open, which
	// an earlier panel's install did (POP3 switched off since), stayed
	// out of the record at its adoption (adoptMailFirewalld). Nothing
	// answers there from outside; closing is the administrator's to decide.
	if c.local() {
		if open := s.firewalldMailOpen(ctx); len(open) > 0 {
			args := "--remove-port=" + strings.Join(open, " --remove-port=")
			out = append(out, "firewalld lets the mail ports "+strings.Join(open, " ")+" in, though mail listens on localhost only: firewall-cmd --permanent "+args+" and firewall-cmd "+args+" close them")
		}
	}
	if c.DKIM && s.secrets == nil {
		out = append(out, "the panel's encryption key is unavailable: DKIM keys cannot be read")
	}
	if n, err := s.db.ListMailDomains(ctx, 0); err == nil && len(n) == 0 {
		out = append(out, "no domains added yet")
	}
	return out
}
