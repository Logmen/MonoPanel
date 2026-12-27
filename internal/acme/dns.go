package acme

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/desec"
	"github.com/go-acme/lego/v4/providers/dns/digitalocean"
	"github.com/go-acme/lego/v4/providers/dns/gandiv5"
	"github.com/go-acme/lego/v4/providers/dns/hetzner"
	"github.com/go-acme/lego/v4/providers/dns/namecheap"
	"github.com/go-acme/lego/v4/providers/dns/rfc2136"
)

// DNSProviderTypes lists the lego DNS providers exposed in the panel with the
// environment variables each expects (dnsOptionalKeys has the optional ones).
var DNSProviderTypes = map[string][]string{
	"cloudflare":   {"CLOUDFLARE_DNS_API_TOKEN"},
	"hetzner":      {"HETZNER_API_KEY"},
	"digitalocean": {"DO_AUTH_TOKEN"},
	"gandiv5":      {"GANDIV5_PERSONAL_ACCESS_TOKEN"},
	"desec":        {"DESEC_TOKEN"},
	"namecheap":    {"NAMECHEAP_API_USER", "NAMECHEAP_API_KEY"},
	"rfc2136":      {"RFC2136_NAMESERVER", "RFC2136_TSIG_KEY", "RFC2136_TSIG_SECRET", "RFC2136_TSIG_ALGORITHM"},
}

// dnsOptionalKeys are the settings a provider takes besides those: the ones
// its page in lego documents (v4.35, providers/dns/<type>/<type>.toml).
// Whatever is stored becomes an environment variable of this process during
// an order, so nothing else is taken — LEGO_*, which steers lego itself (the
// CA certificates it trusts), and *_FILE, which reads a file of the server,
// least of all: no list may have either. dnsNoCNAME is the one exception.
var dnsOptionalKeys = map[string][]string{
	"cloudflare": append([]string{"CLOUDFLARE_ZONE_API_TOKEN", "CLOUDFLARE_EMAIL", "CLOUDFLARE_API_KEY", "CLOUDFLARE_BASE_URL",
		"CF_DNS_API_TOKEN", "CF_ZONE_API_TOKEN", "CF_API_EMAIL", "CF_API_KEY"}, dnsTimings("CLOUDFLARE")...),
	"hetzner":      append([]string{"HETZNER_API_TOKEN"}, dnsTimings("HETZNER")...),
	"digitalocean": append([]string{"DO_API_URL"}, dnsTimings("DO")...),
	"gandiv5":      append([]string{"GANDIV5_API_KEY"}, dnsTimings("GANDIV5")...),
	"desec":        dnsTimings("DESEC"),
	"namecheap":    append([]string{"NAMECHEAP_SANDBOX"}, dnsTimings("NAMECHEAP")...),
	// lego documents these as DNSUPDATE_* and reads RFC2136_* as well.
	"rfc2136": append(rfc2136Settings("RFC2136"), rfc2136Settings("DNSUPDATE")...),
}

// dnsNoCNAME, true, has lego write the record into the zone itself instead of
// following a CNAME at _acme-challenge: a zone whose wildcard is a CNAME
// answers with it there. Every type takes it.
const dnsNoCNAME = "LEGO_DISABLE_CNAME_SUPPORT"

func dnsTimings(prefix string) []string {
	return []string{prefix + "_PROPAGATION_TIMEOUT", prefix + "_POLLING_INTERVAL", prefix + "_TTL", prefix + "_HTTP_TIMEOUT"}
}

func rfc2136Settings(prefix string) []string {
	return []string{prefix + "_ZONES", prefix + "_PROPAGATION_TIMEOUT", prefix + "_POLLING_INTERVAL", prefix + "_TTL", prefix + "_DNS_TIMEOUT", prefix + "_SEQUENCE_INTERVAL"}
}

// DNSProviderKeys are all the settings a provider of the type takes, the
// expected ones first.
func DNSProviderKeys(typ string) []string {
	return slices.Concat(DNSProviderTypes[typ], dnsOptionalKeys[typ], []string{dnsNoCNAME})
}

// UnknownDNSKeys are the keys of creds a provider of the type does not take,
// sorted.
func UnknownDNSKeys(typ string, creds map[string]string) []string {
	known := DNSProviderKeys(typ)
	var out []string
	for k := range creds {
		if !slices.Contains(known, k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// dnsMu serialises DNS-01 orders: lego providers read credentials from the
// process environment.
var dnsMu sync.Mutex

// newNamecheap makes the provider that asks a service outside for this
// server's address first; tests replace it.
var newNamecheap = func() (challenge.Provider, error) { return namecheap.NewDNSProvider() }

// dnsProvider builds a lego provider from credentials; the returned release
// func restores the environment and must be deferred. A key the type does not
// take — a panel up to 0.9.16 stored any — stays out of the environment and
// is named with logf: the provider works without it.
func dnsProvider(typ string, creds map[string]string, logf func(string, ...any)) (challenge.Provider, func(), error) {
	expected, ok := DNSProviderTypes[typ]
	if !ok {
		return nil, nil, fmt.Errorf("unsupported DNS provider %q", typ)
	}
	for _, k := range expected {
		if creds[k] == "" && k != "RFC2136_TSIG_ALGORITHM" {
			return nil, nil, errors.New("missing credential " + k)
		}
	}
	unknown := UnknownDNSKeys(typ, creds)
	for _, k := range unknown {
		logf("DNS provider: the stored key %q is not a setting of %s and is left out", k, typ)
	}
	dnsMu.Lock()
	inOrder.Store(newScrubber(creds, nil))
	prev := map[string]*string{}
	for k, v := range creds {
		if slices.Contains(unknown, k) {
			continue
		}
		if old, ok := os.LookupEnv(k); ok {
			o := old
			prev[k] = &o
		} else {
			prev[k] = nil
		}
		os.Setenv(k, v) //nolint:errcheck // provider env is swapped under the mutex above
	}
	release := func() {
		for k, old := range prev {
			if old == nil {
				os.Unsetenv(k) //nolint:errcheck // provider env is swapped under the mutex above
			} else {
				os.Setenv(k, *old) //nolint:errcheck // provider env is swapped under the mutex above
			}
		}
		inOrder.Store(nil)
		dnsMu.Unlock()
	}
	var p challenge.Provider
	var err error
	switch typ {
	case "cloudflare":
		p, err = cloudflare.NewDNSProvider()
	case "hetzner":
		p, err = hetzner.NewDNSProvider()
	case "digitalocean":
		p, err = digitalocean.NewDNSProvider()
	case "gandiv5":
		p, err = gandiv5.NewDNSProvider()
	case "desec":
		p, err = desec.NewDNSProvider()
	case "namecheap":
		p, err = newNamecheap()
	case "rfc2136":
		p, err = rfc2136.NewDNSProvider()
	}
	if err != nil {
		release()
		return nil, nil, err
	}
	return p, release, nil
}
