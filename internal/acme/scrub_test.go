package acme

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/go-acme/lego/v4/challenge"
	legolog "github.com/go-acme/lego/v4/log"
	"github.com/go-acme/lego/v4/providers/dns/namecheap"
)

// A provider's key is in none of what an order leaves behind — its error,
// lego's own lines of the log — when the provider cannot be reached, answers
// with what it was sent, or refuses; the host and the reason are. The client
// is lego's own, which wants the key in the address it asks.
func TestProviderErrorsKeepTheKey(t *testing.T) {
	const key = `nc+key/with=odd&"signs" 1`
	ca, directory, m := subscriptionCA(t)
	ca.Lock()
	ca.Subscriptions = nil
	ca.Unlock()
	var logged bytes.Buffer
	was := legolog.Logger
	legolog.Logger = slogAdapter{log: slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	t.Cleanup(func() { legolog.Logger = was })

	asked := 0
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.URL.Query().Get("ApiKey") != key {
			t.Errorf("asked with the key %q", r.URL.Query().Get("ApiKey"))
		}
		inJSON, _ := json.Marshal(key)
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, "no such key: %s, %q, %s, in /xml.response?%s", key, key, inJSON, r.URL.RawQuery)
	}))
	t.Cleanup(echo.Close)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	l.Close()

	base := ""
	constructor := newNamecheap
	t.Cleanup(func() { newNamecheap = constructor })
	newNamecheap = func() (challenge.Provider, error) {
		cfg := namecheap.NewDefaultConfig()
		cfg.APIUser, cfg.APIKey = os.Getenv("NAMECHEAP_API_USER"), os.Getenv("NAMECHEAP_API_KEY")
		cfg.ClientIP, cfg.BaseURL = "203.0.113.9", base
		return namecheap.NewDNSProviderConfig(cfg)
	}
	for _, c := range []struct {
		what, base string
		want       []string
	}{
		{"cannot be reached", "https://" + closed + "/xml.response", []string{"*.example.com", "https://" + closed + "/xml.response?***", "connection refused"}},
		{"answers with the key", echo.URL + "/xml.response", []string{"status code: 500", "no such key: ***"}},
		{"no address", "ftp://" + closed, []string{"unsupported protocol scheme"}},
	} {
		base = c.base
		logged.Reset()
		_, err := m.Issue(context.Background(), IssueRequest{Names: []string{"*.example.com"}, Directory: directory, DNSProviderType: "namecheap",
			DNSCredentials: map[string]string{"NAMECHEAP_API_USER": "shop", "NAMECHEAP_API_KEY": key, dnsNoCNAME: "true"}})
		if err == nil {
			t.Fatalf("%s: a certificate", c.what)
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: the error does not say %q: %v", c.what, w, err)
			}
		}
		for where, text := range map[string]string{"the error": err.Error(), "the log": logged.String()} {
			for _, form := range []string{key, url.QueryEscape(key), url.PathEscape(key), "nc+key", "nc%2Bkey"} {
				if strings.Contains(text, form) {
					t.Errorf("%s: %s has the key: %s", c.what, where, text)
				}
			}
		}
		if c.base != "ftp://"+closed && !strings.Contains(logged.String(), "cleaning up failed") {
			t.Errorf("%s: lego did not log what it could not remove: %s", c.what, logged.String())
		}
	}
	if asked == 0 {
		t.Fatal("the provider was not asked")
	}
	if inOrder.Load() != nil {
		t.Error("the credentials are kept after the order")
	}
}

// What is no secret stays readable, a stand-in for a key hides nothing, and
// the cause is still found in a cleaned error.
func TestScrubber(t *testing.T) {
	s := newScrubber(map[string]string{
		"RFC2136_NAMESERVER": "ns1.example.com:53", "RFC2136_TSIG_KEY": "acme.example.com.", "RFC2136_TSIG_ALGORITHM": "hmac-sha256.", "RFC2136_TSIG_SECRET": "c2VjcmV0LXRzaWc+/w==",
		"CLOUDFLARE_EMAIL": "ops@example.com", "NAMECHEAP_API_USER": "username", "HETZNER_API_KEY": "unused", "HETZNER_API_TOKEN": " tok-long-1 ", "DO_AUTH_TOKEN": "tok-long-1-and-more", "STORED_BEFORE": "whatever-it-is",
	}, &EAB{KID: "kid-of-the-eab", HMAC: testKey})
	for in, want := range map[string]string{
		"dial tcp ns1.example.com:53 (acme.example.com., hmac-sha256.): no key for ops@example.com, username, unused": "",
		"with c2VjcmV0LXRzaWc+/w== and c2VjcmV0LXRzaWc%2B%2Fw%3D%3D":                                                  "with *** and ***",
		"tok-long-1-and-more, tok-long-1.":                                                                            "***, ***.",
		"kid-of-the-eab signs with " + testKey:                                                                        "kid-of-the-eab signs with ***",
		"whatever-it-is":                                                                                              "***",
		`Get "https://u:pw@h.example.com/a?b=c&d=e": EOF`:                                                             `Get "https://u:***@h.example.com/a?***": EOF`,
		"see https://h.example.com/docs/#limits":                                                                      "",
	} {
		if want == "" {
			want = in
		}
		if got := s.text(in); got != want {
			t.Errorf("%s\n  reads %s\n  want  %s", in, got, want)
		}
	}
	cause := &net.OpError{Op: "dial", Err: errors.New("refused")}
	err := s.error(fmt.Errorf("asked with tok-long-1: %w", cause))
	var op *net.OpError
	if err.Error() != "asked with ***: dial: refused" || !errors.As(err, &op) || op != cause {
		t.Errorf("a cleaned error: %v, its cause %v", err, op)
	}
	if plain := errors.New("nothing in it"); s.error(plain) != plain || s.error(nil) != nil {
		t.Error("an error without a credential changed")
	}
	// A setting nobody declared harmless is a secret.
	for typ := range DNSProviderTypes {
		for _, k := range DNSProviderKeys(typ) {
			named := strings.Contains(k, "TOKEN") || strings.Contains(k, "SECRET") || strings.HasSuffix(k, "API_KEY")
			if dnsSecret(k) != named {
				t.Errorf("%s: a secret %v", k, dnsSecret(k))
			}
		}
	}
}
