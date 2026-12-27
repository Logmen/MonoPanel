package acme

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"monopanel/internal/secrets"
)

// scrubber takes the credentials of an order out of what is said about it.
// The error of a DNS provider that cannot be reached quotes the address that
// was asked, and some providers want the key in it; others quote the answer,
// which may repeat what was sent. An order's error becomes that of its job,
// the certificate's last_error, a line of the log and the body of webhooks,
// so it leaves this package without them. What is left still names the host
// and the reason.
type scrubber struct{ values *strings.Replacer }

// dnsPlainSettings end the names of a DNS provider's settings that are no
// secrets: where it is, whose account it is, how long to wait. Every other
// setting is one.
var dnsPlainSettings = []string{"_TTL", "_TIMEOUT", "_INTERVAL", "_ZONES", "_NAMESERVER", "_ALGORITHM", "_TSIG_KEY", "_EMAIL", "_USER", "_URL", "_SANDBOX", "_CNAME_SUPPORT"}

func dnsSecret(key string) bool {
	return !slices.ContainsFunc(dnsPlainSettings, func(end string) bool { return strings.HasSuffix(key, end) })
}

// minHidden is the length a credential is looked for from. A shorter one is
// a stand-in ("x" for a key that is not used): hiding it would take letters
// out of every word.
const minHidden = 8

// newScrubber hides the credentials of a DNS provider and the key of a
// subscription, in the forms they take in an error: as they are, encoded in
// an address, escaped in a quoted text or in JSON.
func newScrubber(creds map[string]string, eab *EAB) *scrubber {
	var hidden []string
	for k, v := range creds {
		if dnsSecret(k) {
			hidden = append(hidden, v)
		}
	}
	if eab != nil {
		hidden = append(hidden, eab.HMAC)
	}
	forms := map[string]bool{}
	for _, v := range hidden {
		if v = strings.TrimSpace(v); len(v) < minHidden {
			continue
		}
		quoted := strconv.Quote(v)
		inJSON, _ := json.Marshal(v)
		for _, form := range []string{v, url.QueryEscape(v), url.PathEscape(v), quoted[1 : len(quoted)-1], string(inJSON[1 : len(inJSON)-1])} {
			forms[form] = true
		}
	}
	// The longest first: one may begin like another.
	var pairs []string
	for _, form := range slices.SortedFunc(maps.Keys(forms), func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) }) {
		pairs = append(pairs, form, secrets.Hidden)
	}
	return &scrubber{values: strings.NewReplacer(pairs...)}
}

var urlInText = regexp.MustCompile(`https?://[^\s"]+`)

// text is t without the credentials. The query of every address goes as a
// whole, whatever a provider calls the parameter its key is in.
func (s *scrubber) text(t string) string {
	t = urlInText.ReplaceAllStringFunc(t, func(u string) string {
		address, _, query := strings.Cut(u, "?")
		if address = secrets.ShowURL(address); query {
			address += "?" + secrets.Hidden
		}
		return address
	})
	return s.values.Replace(t)
}

// error is err with a text without the credentials; what it was made of is
// still found by errors.As.
func (s *scrubber) error(err error) error {
	if err == nil {
		return nil
	}
	text := s.text(err.Error())
	if text == err.Error() {
		return err
	}
	return &scrubbedError{text: text, err: err}
}

type scrubbedError struct {
	text string
	err  error
}

func (e *scrubbedError) Error() string { return e.text }
func (e *scrubbedError) Unwrap() error { return e.err }

// inOrder hides the credentials of the DNS-01 order under way — there is one
// at a time (dnsMu) — in the lines lego itself logs: a record that could not
// be removed after the order is an error it only writes there.
var inOrder atomic.Pointer[scrubber]
