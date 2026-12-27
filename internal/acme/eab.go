package acme

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/certcrypto"
)

// SectigoDV is the directory of Sectigo's domain-validated certificates. The
// CA orders for the names of a subscription only and knows whose order it is
// by the keys of the subscription (EAB).
const SectigoDV = "https://acme.sectigo.com/v2/DV"

// EAB is an external account binding (RFC 8555 §7.3.4): the keys a CA that
// sells its certificates hands out with a subscription. The panel makes an
// ACME account of its own and signs it with them, once; the account orders
// from then on. The CA puts no limit on the accounts of a subscription, so
// every server has its own.
type EAB struct {
	KID  string // the key's id ("EAB MAC ID")
	HMAC string // the key ("EAB MAC key"), base64url without padding
}

// minEABKey is the length of an HMAC-SHA256 key: a shorter one is refused by
// the signing library, in words that say nothing of what is wrong.
const minEABKey = 32

// ParseEAB checks a subscription's keys as they were pasted: with spaces or
// line breaks around or inside them, with base64's own alphabet and padding.
func ParseEAB(kid, hmac string) (EAB, error) {
	kid = strings.TrimSpace(kid)
	switch {
	case kid == "":
		return EAB{}, errors.New("the EAB key id (EAB MAC ID) is missing")
	case len(kid) > 256 || strings.ContainsFunc(kid, func(r rune) bool { return r <= ' ' || r > '~' }):
		return EAB{}, errors.New("the EAB key id (EAB MAC ID) is one word of Latin letters, digits and signs: copy it as it is shown")
	}
	hmac = strings.TrimRight(strings.Join(strings.Fields(hmac), ""), "=")
	hmac = strings.NewReplacer("+", "-", "/", "_").Replace(hmac)
	if hmac == "" {
		return EAB{}, errors.New("the EAB key (EAB MAC key) is missing")
	}
	raw, err := base64.RawURLEncoding.DecodeString(hmac)
	if err != nil {
		return EAB{}, errors.New("the EAB key (EAB MAC key) is not base64: copy it as it is shown")
	}
	if len(raw) < minEABKey {
		return EAB{}, fmt.Errorf("the EAB key (EAB MAC key) is too short (%d bytes of %d at least): copy all of it", len(raw), minEABKey)
	}
	return EAB{KID: kid, HMAC: hmac}, nil
}

// directoryHost is the host of an ACME directory, for a message.
func directoryHost(directory string) string {
	if u, err := url.Parse(directory); err == nil && u.Host != "" {
		return u.Host
	}
	return directory
}

// eabAccountDir is where the account of a subscription lives: under a digest
// of its key id, which may hold what a file name may not.
func (m *Manager) eabAccountDir(directory, kid string) string {
	sum := sha256.Sum256([]byte(kid))
	return filepath.Join(m.Dir, "accounts", sanitize(directoryHost(directory)), "eab-"+hex.EncodeToString(sum[:16]))
}

// Register makes an account at the CA with a subscription's keys and puts it
// in the place of the one the panel had for them. It is how keys are proved
// when they are entered: a new account every time, because the CA does not
// look at the keys again for one it knows. When it fails nothing changes. It
// returns the account's URL.
func (m *Manager) Register(directory, email string, eab EAB) (_ string, err error) {
	defer func() { err = newScrubber(nil, &eab).error(err) }()
	dir := m.eabAccountDir(directory, eab.KID)
	defer lockAccount(dir)()
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return "", err
	}
	defer os.Remove(filepath.Dir(dir)) //nolint:errcheck // goes only when empty: the CA took nothing and no other account is there
	fresh, err := os.MkdirTemp(filepath.Dir(dir), ".new-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(fresh) //nolint:errcheck // a leftover of a refused registration; a taken one has moved
	acct, _, err := loadOrCreateAccount(fresh, email)
	if err != nil {
		return "", err
	}
	if _, err := m.registeredClient(fresh, acct, directory, certcrypto.EC384, &eab, func(string, ...any) {}); err != nil {
		return "", err
	}
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	if err := os.Rename(fresh, dir); err != nil {
		return "", err
	}
	return acct.Registration.URI, nil
}

// Forget removes a subscription's account from this server: its key, which
// orders certificates for the subscription's names, goes. The CA is not told:
// the certificates it issued stay valid, other servers have accounts of
// their own.
func (m *Manager) Forget(directory string, kid string) error {
	dir := m.eabAccountDir(directory, kid)
	defer lockAccount(dir)()
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	os.Remove(filepath.Dir(dir)) //nolint:errcheck // the CA's own directory goes with the last account in it
	return nil
}

// CAAForbids says whether a CA may not issue for a name because of a CAA
// record in its DNS (RFC 8659), which lists the CAs that may.
func CAAForbids(err error) bool {
	var p *legoacme.ProblemDetails
	return errors.As(err, &p) && p.Type == "urn:ietf:params:acme:error:caa"
}

// Refused says that the CA turned a request down, and in which words: an
// order for a name that is not in the subscription, keys it does not know.
// Not the CA's trouble with itself (5xx), with the rate of the requests or
// with reaching the site: those pass or have nothing to do with whose order
// it is.
func Refused(err error) (detail string, ok bool) {
	var p *legoacme.ProblemDetails
	// The result of a validation has no request of its own (Method): what
	// the CA found on the site is told as it is.
	if !errors.As(err, &p) || p.Method == "" || p.HTTPStatus < 400 || p.HTTPStatus >= 500 ||
		p.HTTPStatus == http.StatusTooManyRequests || p.Type == legoacme.RateLimitedErr || p.Type == legoacme.BadNonceErr {
		return "", false
	}
	detail = p.Detail
	for _, sub := range p.SubProblems {
		if sub.Detail != "" && !strings.Contains(detail, sub.Detail) {
			detail = strings.TrimSpace(detail + " " + sub.Detail)
		}
	}
	if detail == "" {
		detail = p.Type
	}
	return detail, true
}
