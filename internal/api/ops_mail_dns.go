package api

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// newDKIMSelector names a new DKIM key: "mp" and the day it is made, UTC. A
// key that replaces one of the same day gets a letter after the date
// (mp20261128b, then c …), so every rotation has a selector of its own: the
// old key's record stays where it is, and the mail signed before keeps
// verifying while the new record is published next to it. old is the
// selector of the key replaced, "" for a domain's first.
func newDKIMSelector(old string, now time.Time) string {
	base := "mp" + now.UTC().Format("20060102")
	suffix, same := strings.CutPrefix(old, base)
	switch {
	case !same:
		return base
	case suffix == "":
		return base + "b"
	case len(suffix) == 1 && suffix[0] >= 'b' && suffix[0] < 'z':
		return base + string(suffix[0]+1)
	}
	// Past z, or a selector of this day the panel did not make (a migration
	// keeps the source's): the time of day, which no rotation of the day has
	// taken. Another one in the same second counts on from the selector it
	// replaces (…t153045b, …c, past z …zb), never back to one of before.
	stamp := base + "t" + now.UTC().Format("150405")
	rest, again := strings.CutPrefix(old, stamp)
	if !again {
		return stamp
	}
	if n := len(rest); n > 0 && rest[n-1] >= 'b' && rest[n-1] < 'z' {
		return stamp + rest[:n-1] + string(rest[n-1]+1)
	}
	return stamp + rest + "b"
}

// publicRecords asks public resolvers, not the host's: what matters is the
// record the rest of the world sees, and /etc/hosts must not answer for it.
// It is the Server's recordLookup, which tests and the demo replace.
func publicRecords(ctx context.Context, name string, qtype uint16) ([]string, error) {
	fqdn := dns.Fqdn(name)
	var lastErr error
	for _, server := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		c := &dns.Client{Timeout: 5 * time.Second}
		m := new(dns.Msg)
		m.SetQuestion(fqdn, qtype)
		m.RecursionDesired = true
		r, _, err := c.ExchangeContext(ctx, m, server)
		if err != nil {
			lastErr = err
			continue
		}
		out := []string{}
		for _, rr := range r.Answer {
			switch v := rr.(type) {
			case *dns.MX:
				out = append(out, fmt.Sprintf("%d %s", v.Preference, strings.TrimSuffix(v.Mx, ".")))
			case *dns.TXT:
				out = append(out, strings.Join(v.Txt, ""))
			case *dns.A:
				out = append(out, v.A.String())
			case *dns.AAAA:
				out = append(out, v.AAAA.String())
			case *dns.PTR:
				out = append(out, strings.TrimSuffix(v.Ptr, "."))
			case *dns.CNAME:
				out = append(out, strings.TrimSuffix(v.Target, "."))
			}
		}
		return out, nil
	}
	return nil, lastErr
}

// dkimValue extracts p= from a DKIM record.
func dkimValue(txt string) string {
	for _, part := range strings.Split(txt, ";") {
		part = strings.TrimSpace(part)
		if rest, ok := strings.CutPrefix(part, "p="); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// cgnatPrefix is the shared address space of carrier-grade NAT (RFC 6598):
// not private by RFC 1918, and still no address the internet reaches.
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// publicIPv4s keeps the addresses the internet can reach: a record in public
// DNS may name these and no other — not a private network's (RFC 1918), not
// carrier NAT's, not a loopback or link-local one.
func publicIPv4s(ips []string) []string {
	var out []string
	for _, ip := range ips {
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || cgnatPrefix.Contains(a) {
			continue
		}
		out = append(out, a.String())
	}
	return out
}

// mailDNS builds the records the domain needs and compares them with what is
// published right now. The records name the server's public addresses, the
// ones sites and certificates use (hostIPs) less the private ones: a private
// NIC beside the public one — a back-end network, a VPN — is nobody's to
// reach from outside. A server with private addresses only is behind NAT:
// the address its records need is the public one its provider forwards to it,
// which the panel does not see, so it names none and checks none.
func (s *Server) mailDNS(ctx context.Context, d *store.MailDomain) apitypes.MailDNS {
	c := s.loadMailConfig(ctx)
	own := s.hostIPs()
	out := apitypes.MailDNS{Domain: d.Name, Hostname: c.Hostname, IPv4: publicIPv4s(own), OK: true}
	out.BehindNAT = len(out.IPv4) == 0 && len(own) > 0
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	add := func(r apitypes.MailDNSRecord) {
		if r.Required && r.Status != "ok" {
			out.OK = false
		}
		out.Records = append(out.Records, r)
	}

	// A-запись почтового хоста: без неё не выпустить сертификат и не принять почту.
	hostRec := apitypes.MailDNSRecord{Name: c.Hostname, Type: "A", Value: strings.Join(out.IPv4, ", "), Status: "unknown", Required: true,
		Note: "the server name must point to this address"}
	if out.BehindNAT {
		hostRec.Note = fmt.Sprintf("this server has private addresses only (%s), it is behind NAT: point the name to the public address that is forwarded to it", strings.Join(own, ", "))
	}
	if addrs, err := s.recordLookup(ctx, c.Hostname, dns.TypeA); err == nil {
		hostRec.Found = strings.Join(addrs, ", ")
		hostRec.Status = "missing"
		for _, a := range addrs {
			if slices.Contains(out.IPv4, a) {
				hostRec.Status = "ok"
			}
		}
		switch {
		case hostRec.Status == "ok" || len(addrs) == 0:
		case out.BehindNAT:
			// Whether the address is the one forwarded here, only the
			// provider knows.
			hostRec.Status = "unknown"
		default:
			hostRec.Status = "mismatch"
		}
	}
	add(hostRec)

	if d.SendOnly {
		add(s.sendOnlyMX(ctx, d.Name, c.Hostname))
		add(s.sendOnlySPF(ctx, d.Name, c.Hostname, out.IPv4))
		s.addDKIMAndDMARC(ctx, d, add)
		add(s.mailPTR(ctx, c.Hostname, out.IPv4, out.BehindNAT))
		return out
	}

	mx := apitypes.MailDNSRecord{Name: d.Name, Type: "MX", Value: "10 " + c.Hostname, Status: "unknown", Required: true,
		Note: "where the domain's mail is delivered"}
	if answers, err := s.recordLookup(ctx, d.Name, dns.TypeMX); err == nil {
		mx.Found = strings.Join(answers, "; ")
		mx.Status = "missing"
		var others []string
		for _, a := range answers {
			f := strings.Fields(a)
			switch {
			case len(f) != 2:
			case strings.EqualFold(f[1], c.Hostname):
				mx.Status = "ok"
			default:
				others = append(others, f[1])
			}
		}
		if mx.Status == "missing" && len(answers) > 0 {
			mx.Status = "mismatch"
			// A name of its own that leads to this server's address — the
			// mail.<domain> of a server moved from another panel — works:
			// the mail arrives here. The certificate is the mail server's
			// own, which a sender checks only with MTA-STS or DANE.
			if host := s.mxHere(ctx, others, out.IPv4); host != "" {
				mx.Status = "ok"
				mx.Warning = fmt.Sprintf("the MX %s points to this server, so the domain's mail arrives here; the mail server's certificate is for %s, though, and senders that check it (MTA-STS, DANE) want the MX to be %s", host, c.Hostname, c.Hostname)
			}
		}
	}
	add(mx)

	spfValue := fmt.Sprintf("v=spf1 mx a:%s -all", c.Hostname)
	spf := apitypes.MailDNSRecord{Name: d.Name, Type: "TXT", Value: spfValue, Status: "unknown", Required: true,
		Note: "who may send mail on behalf of the domain"}
	if answers, err := s.recordLookup(ctx, d.Name, dns.TypeTXT); err == nil {
		spf.Status = "missing"
		for _, a := range answers {
			if !strings.HasPrefix(strings.ToLower(a), "v=spf1") {
				continue
			}
			spf.Found = a
			spf.Status = "mismatch"
			if strings.Contains(a, " mx") || strings.Contains(a, "a:"+c.Hostname) {
				spf.Status = "ok"
			}
		}
	}
	add(spf)

	s.addDKIMAndDMARC(ctx, d, add)
	add(s.mailPTR(ctx, c.Hostname, out.IPv4, out.BehindNAT))
	return out
}

// addDKIMAndDMARC adds the signing key and the policy records: the same for
// a domain received here and a send-only one.
func (s *Server) addDKIMAndDMARC(ctx context.Context, d *store.MailDomain, add func(apitypes.MailDNSRecord)) {
	if d.DKIMSelector != "" && d.DKIMPublic != "" {
		name := d.DKIMSelector + "._domainkey." + d.Name
		value := "v=DKIM1; h=sha256; k=rsa; p=" + d.DKIMPublic
		rec := apitypes.MailDNSRecord{Name: name, Type: "TXT", Value: value, Status: "unknown", Required: true,
			Note: "message signing; the value is long, but many DNS panels split it themselves"}
		if answers, err := s.recordLookup(ctx, name, dns.TypeTXT); err == nil {
			rec.Status = "missing"
			for _, a := range answers {
				if !strings.Contains(a, "p=") {
					continue
				}
				rec.Found = a
				if dkimValue(a) == d.DKIMPublic {
					rec.Status = "ok"
				} else {
					rec.Status = "mismatch"
				}
			}
		}
		add(rec)
	}

	// The reports go to postmaster@ of the domain only where this server
	// takes that address: nothing makes it for a domain, and the server
	// refuses an address it has no mailbox, alias or catch-all for, so
	// reports sent there would be lost. A send-only domain's mail, and its
	// postmaster@, are another server's.
	postmaster := "postmaster@" + d.Name
	dmarc := apitypes.MailDNSRecord{Name: "_dmarc." + d.Name, Type: "TXT",
		Value:  "v=DMARC1; p=quarantine; adkim=r; aspf=r",
		Status: "unknown", Required: true, Note: "what to do with messages that fail the checks"}
	suggestion := ""
	switch {
	case d.SendOnly:
		dmarc.Note += "; for the reports, add rua=mailto: with an address your mail provider keeps"
	case s.mailAddressHere(ctx, d, "postmaster"):
		dmarc.Value = fmt.Sprintf("v=DMARC1; p=quarantine; rua=mailto:%s; adkim=r; aspf=r", postmaster)
	default:
		suggestion = fmt.Sprintf("%s does not exist here, so the suggested record asks for no reports: create it (a mailbox, or mp mail alias add %s <your address>) and add rua=mailto:%s to the record to get them", postmaster, postmaster, postmaster)
	}
	if answers, err := s.recordLookup(ctx, "_dmarc."+d.Name, dns.TypeTXT); err == nil {
		dmarc.Status = "missing"
		for _, a := range answers {
			if strings.HasPrefix(strings.ToLower(a), "v=dmarc1") {
				dmarc.Found, dmarc.Status = a, "ok"
			}
		}
	}
	if dmarc.Status == "ok" {
		// Published: what it says goes, and an address of it that this
		// server refuses is worth a word.
		if lost := s.reportsRefused(ctx, d, dmarc.Found); len(lost) > 0 {
			dmarc.Warning = fmt.Sprintf("the record sends reports to %s, which this server refuses: they are lost until the address exists here (a mailbox or an alias) or the record names another", strings.Join(lost, ", "))
		}
	} else {
		dmarc.Warning = suggestion
	}
	add(dmarc)
}

// mailAddressHere reports whether this server takes mail for local@ of the
// domain: an active mailbox or alias of that address, or the domain's
// catch-all.
func (s *Server) mailAddressHere(ctx context.Context, d *store.MailDomain, local string) bool {
	if !d.Active || d.SendOnly {
		return false
	}
	if b, err := s.db.GetMailbox(ctx, local+"@"+d.Name); err == nil && b.DomainID == d.ID && b.Active {
		return true
	}
	for _, source := range []string{local, "@"} {
		if a, err := s.db.GetMailAlias(ctx, d.ID, source); err == nil && a.Active && len(a.Destinations()) > 0 {
			return true
		}
	}
	return false
}

// reportsRefused lists the rua= and ruf= addresses of a DMARC record that are
// at a mail domain of the same account here and that this server does not
// take. An address elsewhere is not this server's to judge, and another
// account's domain is none of this one's business. Nor is a send-only
// domain's: its mail, the reports' mailbox too, is received by its mail
// provider, and the panel keeps no mailbox or alias of it to look at.
func (s *Server) reportsRefused(ctx context.Context, d *store.MailDomain, record string) []string {
	var out []string
	for _, tag := range strings.Split(record, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(tag), "=")
		if !ok || (!strings.EqualFold(strings.TrimSpace(k), "rua") && !strings.EqualFold(strings.TrimSpace(k), "ruf")) {
			continue
		}
		for _, uri := range strings.Split(v, ",") {
			uri = strings.TrimSpace(uri)
			if len(uri) < 7 || !strings.EqualFold(uri[:7], "mailto:") {
				continue
			}
			// mailto:reports@example.com!10m — a size limit after "!".
			addr, _, _ := strings.Cut(uri[7:], "!")
			local, domain, err := splitAddress(addr)
			if err != nil || local == "@" {
				continue
			}
			owner := d
			if domain != d.Name {
				other, err := s.db.GetMailDomain(ctx, domain)
				if err != nil || other.UserID != d.UserID {
					continue
				}
				owner = other
			}
			if owner.SendOnly {
				continue
			}
			if !s.mailAddressHere(ctx, owner, local) && !slices.Contains(out, local+"@"+domain) {
				out = append(out, local+"@"+domain)
			}
		}
	}
	return out
}

// mxHere returns the first of the MX hosts whose address is one of this
// server's, "" when none leads here.
func (s *Server) mxHere(ctx context.Context, hosts, ipv4 []string) string {
	own := map[string]bool{}
	for _, ip := range append(append([]string{}, ipv4...), s.hostIPv6s()...) {
		if a, err := netip.ParseAddr(ip); err == nil {
			own[a.Unmap().String()] = true
		}
	}
	for _, h := range hosts {
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			addrs, err := s.recordLookup(ctx, h, qtype)
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if ip, err := netip.ParseAddr(a); err == nil && own[ip.Unmap().String()] {
					return h
				}
			}
		}
	}
	return ""
}

// mailPTR checks the reverse record of the server's first public address.
// Behind NAT the reverse record is the public address's, which the panel does
// not know: it says so and looks nothing up.
func (s *Server) mailPTR(ctx context.Context, hostname string, ipv4 []string, nat bool) apitypes.MailDNSRecord {
	ptr := apitypes.MailDNSRecord{Name: strings.Join(ipv4, ", "), Type: "PTR", Value: hostname, Status: "unknown",
		Note: "the reverse zone is set up by the hosting provider; without PTR, mail ends up in spam more often"}
	if nat {
		ptr.Note = "the server is behind NAT: the reverse record belongs to its public address, the hosting provider sets it up; without PTR, mail ends up in spam more often"
	}
	if len(ipv4) > 0 {
		if rev, err := dns.ReverseAddr(ipv4[0]); err == nil {
			if answers, err := s.recordLookup(ctx, rev, dns.TypePTR); err == nil {
				ptr.Status = "missing"
				for _, a := range answers {
					ptr.Found = a
					if strings.EqualFold(strings.TrimSuffix(a, "."), hostname) {
						ptr.Status = "ok"
					} else {
						ptr.Status = "mismatch"
					}
				}
			}
		}
	}
	return ptr
}

// sendOnlyMX: another server receives the domain's mail, so the MX must stay
// there. Pointing it here would bounce everything — this server does not
// accept mail for a send-only domain.
func (s *Server) sendOnlyMX(ctx context.Context, domain, hostname string) apitypes.MailDNSRecord {
	rec := apitypes.MailDNSRecord{Name: domain, Type: "MX", Value: "your mail provider's servers, not " + hostname, Status: "unknown",
		Note: "the domain is send-only here: its mail is received by another server"}
	answers, err := s.recordLookup(ctx, domain, dns.TypeMX)
	if err != nil {
		return rec
	}
	rec.Found = strings.Join(answers, "; ")
	switch {
	case len(answers) == 0:
		rec.Status = "missing"
		rec.Note = "without an MX the domain receives no mail at all; your mail provider gives the value"
	default:
		rec.Status = "ok"
		for _, a := range answers {
			if f := strings.Fields(a); len(f) == 2 && strings.EqualFold(f[1], hostname) {
				rec.Status, rec.Required = "mismatch", true
				rec.Note = "the MX points to this server, which only sends for the domain: incoming mail would be refused"
			}
		}
	}
	return rec
}

// sendOnlySPF: the provider already has an SPF record for the domain; this
// server has to be added to it, not put in its place — "-all" with this
// server alone would fail the provider's own mail.
func (s *Server) sendOnlySPF(ctx context.Context, domain, hostname string, ipv4 []string) apitypes.MailDNSRecord {
	mech := "a:" + hostname
	rec := apitypes.MailDNSRecord{Name: domain, Type: "TXT", Value: "v=spf1 " + mech + " ~all", Status: "unknown", Required: true,
		Note: "add " + mech + " to the SPF record of your mail provider instead of replacing it"}
	answers, err := s.recordLookup(ctx, domain, dns.TypeTXT)
	if err != nil {
		return rec
	}
	rec.Status = "missing"
	for _, a := range answers {
		if !strings.HasPrefix(strings.ToLower(a), "v=spf1") {
			continue
		}
		rec.Found, rec.Status = a, "mismatch"
		rec.Value = spfWith(a, mech)
		if strings.Contains(a, mech) {
			rec.Status = "ok"
		}
		for _, ip := range ipv4 {
			if strings.Contains(a, "ip4:"+ip) {
				rec.Status = "ok"
			}
		}
	}
	return rec
}

// spfWith inserts a mechanism into an SPF record before its "all" term.
func spfWith(record, mech string) string {
	if strings.Contains(record, mech) {
		return record
	}
	f := strings.Fields(record)
	for i, t := range f {
		if strings.HasSuffix(strings.ToLower(t), "all") && (len(t) == 3 || strings.ContainsAny(t[:1], "+-~?")) {
			return strings.Join(append(append(append([]string{}, f[:i]...), mech), f[i:]...), " ")
		}
	}
	return record + " " + mech
}
