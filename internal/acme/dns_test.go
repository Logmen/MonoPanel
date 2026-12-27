package acme

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
)

// dnsCreds are made-up credentials of the type: the expected keys, and the
// optional ones when all is set.
func dnsCreds(typ string, all bool) map[string]string {
	creds := map[string]string{}
	for _, k := range DNSProviderTypes[typ] {
		creds[k] = "made-up"
	}
	if all {
		for _, k := range dnsOptionalKeys[typ] {
			creds[k] = "300"
		}
	}
	if typ == "rfc2136" {
		creds["RFC2136_NAMESERVER"], creds["RFC2136_TSIG_ALGORITHM"] = "ns1.example.com", "hmac-sha256."
	}
	return creds
}

// noWorld stands in for the network. Namecheap's provider asks a server of
// theirs for this host's address as it is made; nobody else may ask anything.
type noWorld struct{}

func (noWorld) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "dynamicdns.park-your-domain.com" {
		return nil, fmt.Errorf("a test asks %s", r.URL.Host)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("203.0.113.10")), Request: r}, nil
}

// Every type works with the keys the panel asks for and with every optional
// one, none of which steers lego itself or reads a file of the server.
func TestDNSProviderKeys(t *testing.T) {
	// The name lego reads, spelled out: the lists below hold the constant.
	if !slices.Contains(DNSProviderKeys("cloudflare"), "LEGO_DISABLE_CNAME_SUPPORT") {
		t.Error("LEGO_DISABLE_CNAME_SUPPORT is not taken")
	}
	world := http.DefaultTransport
	http.DefaultTransport = noWorld{}
	t.Cleanup(func() { http.DefaultTransport = world })
	quiet := func(format string, args ...any) { t.Errorf(format, args...) }
	for typ := range DNSProviderTypes {
		if len(dnsOptionalKeys[typ]) == 0 {
			t.Errorf("%s has no optional settings", typ)
		}
		for _, k := range DNSProviderKeys(typ) {
			if (strings.HasPrefix(k, "LEGO_") && k != dnsNoCNAME) || strings.HasSuffix(k, "_FILE") {
				t.Errorf("%s takes %s", typ, k)
			}
		}
		for _, all := range []bool{false, true} {
			_, release, err := dnsProvider(typ, dnsCreds(typ, all), quiet)
			if err != nil {
				t.Errorf("%s (all: %v): %v", typ, all, err)
				continue
			}
			release()
		}
	}
	for typ := range dnsOptionalKeys {
		if DNSProviderTypes[typ] == nil {
			t.Errorf("optional settings of %s, which the panel does not offer", typ)
		}
	}
}

// A provider an older panel stored with keys of any name works on: what its
// type does not take stays out of the process's environment and is named in
// the log, by name alone; the rest is there for the order and gone after it.
func TestDNSProviderLeavesStoredKeysOut(t *testing.T) {
	stray := []string{"CLOUDFLARE_BASE_URL_FILE", "CLOUDFLARE_DNS_API_TOKEN_FILE", "HETZNER_API_KEY", "HTTPS_PROXY", "LEGO_CA_CERTIFICATES", "MP_DNS_TEST_STRAY", "SSL_CERT_FILE", "odd\nname"}
	creds := map[string]string{"CLOUDFLARE_DNS_API_TOKEN": "made-up-token", "CLOUDFLARE_PROPAGATION_TIMEOUT": "300", dnsNoCNAME: "true"}
	for _, k := range stray {
		creds[k] = "stray-value"
	}
	t.Setenv("CLOUDFLARE_PROPAGATION_TIMEOUT", "7")
	var logged []string
	p, release, err := dnsProvider("cloudflare", creds, func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
	if err != nil || p == nil {
		t.Fatalf("a provider with stray keys must work: %v", err)
	}
	for _, k := range stray {
		if v := os.Getenv(k); v == "stray-value" {
			t.Errorf("%q is in the environment during the order", k)
		}
	}
	if os.Getenv("CLOUDFLARE_DNS_API_TOKEN") != "made-up-token" || os.Getenv("CLOUDFLARE_PROPAGATION_TIMEOUT") != "300" || os.Getenv(dnsNoCNAME) != "true" {
		t.Error("the provider's own settings are not in the environment")
	}
	release()
	if _, ok := os.LookupEnv("CLOUDFLARE_DNS_API_TOKEN"); ok || os.Getenv("CLOUDFLARE_PROPAGATION_TIMEOUT") != "7" {
		t.Error("the environment is not as it was after the order")
	}
	if len(logged) != len(stray) {
		t.Fatalf("logged %d lines for %d keys: %q", len(logged), len(stray), logged)
	}
	for i, k := range stray {
		if !strings.Contains(logged[i], fmt.Sprintf("%q", k)) || strings.Contains(logged[i], "stray-value") || strings.Contains(logged[i], "\n") {
			t.Errorf("line for %q: %q", k, logged[i])
		}
	}
	if got := UnknownDNSKeys("cloudflare", creds); !slices.Equal(got, stray) {
		t.Errorf("unknown keys: %q", got)
	}
}
