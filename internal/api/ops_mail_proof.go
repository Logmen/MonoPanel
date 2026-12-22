package api

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

const (
	mailProofLabel  = "_monopanel."
	mailProofPrefix = "monopanel-verify="
	// mailProofTimeout bounds the lookup of the proof, both resolvers
	// included: somebody waits for the answer.
	mailProofTimeout = 8 * time.Second
	// mailProofTries is how many lookups an account may ask for in a minute.
	mailProofTries = 5
)

// publicSuffix says whether a name is one that registries hand names out
// under (com.kz, co.uk): nobody's own, and whoever held it here would keep
// every other account from the names below it (foreignDomain). Only the
// registries' part of the list counts: its private part (github.io,
// blogspot.com) lists names that somebody owns.
func publicSuffix(name string) bool {
	suffix, icann := publicsuffix.PublicSuffix(name)
	return icann && suffix == name
}

// suffixRefusal is the answer to an ordinary account that takes a public
// suffix as a mail domain, a site or an alias.
func suffixRefusal(name string) string {
	return name + " is a public suffix: names are registered under it, so it is no account's own; only an administrator can use it"
}

// mailProof is the TXT record that shows the domain to be the account's: a
// name below the domain, which only who runs its DNS can add, and a token of
// this panel, this account and this domain. Nothing is stored: the token is
// the same at every try, and another account's record is no use. The time the
// account was made goes in with its id, which SQLite gives again once the
// newest account is deleted: the record left in a customer's DNS must not
// speak for whoever comes next.
func (s *Server) mailProof(owner *store.User, domain string) (name, value string) {
	mac := s.secrets.MAC("mail domain proof", strconv.FormatInt(owner.ID, 10), time.Time(owner.CreatedAt).UTC().Format(time.RFC3339), domain)
	return mailProofLabel + domain, mailProofPrefix + hex.EncodeToString(mac[:16])
}

// proveMailDomain lets an ordinary account have a mail domain (receives: one
// whose mail is delivered here) only if the domain is shown to be its own:
// this server takes the mail its sites and mailboxes send to its domains
// itself, whatever DNS says, and signs and refuses senders by them. The proof
// is a TXT record (mailProof), looked up now, or a domain above that the
// account has already. A site of the name proves nothing: nobody asks for
// proof of those. Nil when shown; the refusal carries the record in its
// details for the clients to show.
func (s *Server) proveMailDomain(ctx context.Context, owner *store.User, domain string, receives bool) error {
	if publicSuffix(domain) {
		return huma.Error422UnprocessableEntity(suffixRefusal(domain))
	}
	if own, err := s.underOwnMailDomain(ctx, owner.ID, domain, receives); err != nil || own {
		return err
	}
	if s.secrets == nil {
		return huma.Error422UnprocessableEntity("the encryption key is unavailable, so the panel cannot check whose domain this is; an administrator can add it")
	}
	if !s.mailProofLimit.allow(strconv.FormatInt(owner.ID, 10)) {
		return huma.Error429TooManyRequests("too many checks of a domain's DNS record; try again in a minute")
	}
	name, value := s.mailProof(owner, domain)
	ctx, cancel := context.WithTimeout(ctx, mailProofTimeout)
	defer cancel()
	answers, err := s.recordLookup(ctx, name, dns.TypeTXT)
	status, why := "missing", "public DNS has no such record yet"
	if err != nil {
		s.log.Warn("mail: the record that proves a domain could not be looked up", "record", name, "err", err)
		status, why = "unknown", "public DNS did not answer just now"
	}
	for _, a := range answers {
		// Some DNS panels keep the quotes a value was typed with.
		a = strings.Trim(a, "\" ")
		if a == value {
			return nil
		}
		if strings.HasPrefix(a, mailProofPrefix) {
			status, why = "mismatch", "the record is there with another value"
		}
	}
	return huma.Error422UnprocessableEntity(
		"a TXT record must show that "+domain+" is yours, and "+why+": publish "+name+" with the value "+value+" and try again, or ask an administrator, who needs no record",
		&huma.ErrorDetail{Location: apitypes.MailProofName, Message: "name of the TXT record", Value: name},
		&huma.ErrorDetail{Location: apitypes.MailProofValue, Message: "value of the TXT record", Value: value},
		&huma.ErrorDetail{Location: apitypes.MailProofStatus, Message: why, Value: status},
	)
}

// underOwnMailDomain says whether the name lies below a mail domain of the
// account: whoever has the domain has the names under it. Below a send-only
// domain only another send-only one does: receiving is more than the account
// has there, and a domain added before proof was asked for would otherwise
// receive under any name of its own. Nor does a public suffix that an
// administrator gave to the account open the names registered under it.
func (s *Server) underOwnMailDomain(ctx context.Context, ownerID int64, name string, receives bool) (bool, error) {
	for {
		_, parent, ok := strings.Cut(name, ".")
		if !ok || !strings.Contains(parent, ".") || publicSuffix(parent) {
			return false, nil
		}
		name = parent
		d, err := s.db.GetMailDomain(ctx, name)
		switch {
		case errors.Is(err, store.ErrNotFound):
		case err != nil:
			return false, err
		case d.UserID != ownerID:
			return false, nil
		case !receives || !d.SendOnly:
			return true, nil
		}
	}
}

// refuseNewSuffix refuses an ordinary account a site name that is a public
// suffix, unless the site has it already (had): a site named so before the
// rule keeps its names and can still be changed.
func refuseNewSuffix(p *principal, names, had []string) error {
	if p.Role == store.RoleAdmin {
		return nil
	}
	for _, n := range names {
		if publicSuffix(n) && !slices.Contains(had, n) {
			return huma.Error422UnprocessableEntity(suffixRefusal(n))
		}
	}
	return nil
}
