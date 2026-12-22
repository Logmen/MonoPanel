package api

import (
	"net/http"
	"strings"
	"testing"

	"monopanel/internal/acme"
	"monopanel/internal/store"
)

// A DNS provider takes its own settings and no others: each becomes an
// environment variable of the panel's process during an order. What the web
// form proposes for each type — its keys and <PREFIX>_PROPAGATION_TIMEOUT —
// is among them.
func TestDNSProviderTakesItsOwnKeysOnly(t *testing.T) {
	f := newSiteFixture(t)
	creds := func(typ string, extra ...string) map[string]string {
		out := map[string]string{}
		for _, k := range append(append([]string{}, acme.DNSProviderTypes[typ]...), extra...) {
			out[k] = "made-up"
		}
		return out
	}
	for _, key := range []string{"LEGO_CA_CERTIFICATES", "CLOUDFLARE_DNS_API_TOKEN_FILE", "CLOUDFLARE_API_TOKEN", "HTTPS_PROXY", "PATH", "HETZNER_API_KEY", "cloudflare_ttl", ""} {
		status, body := f.do(http.MethodPost, "/dns-providers", map[string]any{"name": "cf", "type": "cloudflare", "credentials": creds("cloudflare", key)})
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), "unknown credential "+key+": cloudflare takes CLOUDFLARE_DNS_API_TOKEN, ") {
			t.Errorf("%q: %d %s", key, status, body)
		}
	}
	// A misspelt name of the one key it needs is told as such.
	status, body := f.do(http.MethodPost, "/dns-providers", map[string]any{"name": "cf", "type": "cloudflare", "credentials": map[string]string{"CLOUDFLARE_TOKEN": "made-up"}})
	if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), "unknown credential CLOUDFLARE_TOKEN") {
		t.Errorf("a misspelt key: %d %s", status, body)
	}
	var list []*store.DNSProvider
	if f.call(http.MethodGet, "/dns-providers", nil, http.StatusOK, &list); len(list) != 0 {
		t.Fatalf("a refused provider was stored: %+v", list)
	}
	for typ, keys := range acme.DNSProviderTypes {
		prefix, _, _ := strings.Cut(keys[0], "_")
		f.call(http.MethodPost, "/dns-providers", map[string]any{"name": typ, "type": typ, "credentials": creds(typ, prefix+"_PROPAGATION_TIMEOUT")}, http.StatusCreated, nil)
	}
}
