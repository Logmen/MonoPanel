// Package acmetest is a certificate authority to test against: RFC 8555 as
// far as the panel's client goes, with the ways of a CA that sells its
// certificates — an account needs the keys of a subscription (EAB), orders
// are taken for the names of the subscription only, and a certificate takes
// its time. It checks what a real CA checks: the signature of every request,
// nonces, the binding of an account to its subscription, and the challenge,
// which it fetches from the site.
//
// It is for tests alone (scripts/testbed/fakeca runs it as a program): it
// keeps everything in memory and its root is trusted by nobody.
package acmetest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CA is the authority: an http.Handler to be served over TLS. Its settings
// may change between requests under Lock.
type CA struct {
	sync.Mutex
	// Subscriptions are the names each key id may order: "example.com" also
	// stands for www.example.com, "*.example.com" for the wildcard alone.
	// nil is a CA without subscriptions, like Let's Encrypt.
	Subscriptions map[string][]string
	// Keys are the HMAC keys of the subscriptions, as handed out (base64url).
	Keys map[string]string
	// Fetch gets what the site answers for a challenge; nil asks
	// http://<name>/ on port 80, as a real CA does.
	Fetch func(ctx context.Context, name, path string) (string, error)
	// Processing is how long an order takes to become a certificate.
	Processing time.Duration
	// Lifetime of the certificates; 90 days when zero.
	Lifetime time.Duration

	issuer   *x509.Certificate
	key      *ecdsa.PrivateKey
	root     *x509.Certificate
	nonces   map[string]bool
	accounts []*account
	orders   []*order
	serial   int64
}

type account struct {
	kid    string // the subscription, "" without one
	key    *ecdsa.PublicKey
	thumb  string
	closed bool
}

type order struct {
	account int
	names   []string
	valid   []bool   // per name: its challenge was passed
	failed  []string // per name: what was wrong with it
	tokens  []string
	ready   time.Time // when the certificate is there; zero before finalize
	cert    []byte
}

// New makes a CA whose certificates name organization as their issuer.
func New(organization string) *CA {
	ca := &CA{nonces: map[string]bool{}, serial: 1000}
	rootKey := newKey()
	ca.root = sign(&x509.Certificate{Subject: pkix.Name{Organization: []string{organization}, CommonName: organization + " Test Root"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotAfter: time.Now().AddDate(10, 0, 0)}, nil, rootKey.Public(), rootKey, 1)
	ca.key = newKey()
	ca.issuer = sign(&x509.Certificate{Subject: pkix.Name{Organization: []string{organization}, CommonName: organization + " Test DV"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotAfter: time.Now().AddDate(5, 0, 0)}, ca.root, ca.key.Public(), rootKey, 2)
	return ca
}

func newKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func sign(tmpl, parent *x509.Certificate, pub any, by *ecdsa.PrivateKey, serial int64) *x509.Certificate {
	tmpl.SerialNumber, tmpl.NotBefore = big.NewInt(serial), time.Now().Add(-time.Hour)
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, by)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return c
}

// RootPEM is the CA's root certificate.
func (ca *CA) RootPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.root.Raw})
}

// AccountsOf counts the accounts registered with a subscription's key ("" for
// those without one).
func (ca *CA) AccountsOf(kid string) int {
	ca.Lock()
	defer ca.Unlock()
	n := 0
	for _, a := range ca.accounts {
		if a.kid == kid {
			n++
		}
	}
	return n
}

// Certificates counts the certificates issued.
func (ca *CA) Certificates() int {
	ca.Lock()
	defer ca.Unlock()
	n := 0
	for _, o := range ca.orders {
		if o.cert != nil {
			n++
		}
	}
	return n
}

// problem is an error answer (RFC 7807).
type problem struct {
	status int
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func refuse(status int, typ, format string, args ...any) *problem {
	return &problem{status: status, Status: status, Type: "urn:ietf:params:acme:error:" + typ, Detail: fmt.Sprintf(format, args...)}
}

// jws is a request's body, and what it holds once verified.
type jws struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type header struct {
	Alg   string          `json:"alg"`
	Nonce string          `json:"nonce"`
	URL   string          `json:"url"`
	KID   string          `json:"kid"`
	JWK   json.RawMessage `json:"jwk"`
}

var b64 = base64.RawURLEncoding

func (ca *CA) nonce() string {
	b := make([]byte, 16)
	rand.Read(b) //nolint:errcheck // never fails
	n := b64.EncodeToString(b)
	ca.nonces[n] = true
	return n
}

// publicKey reads an EC key from its JWK and gives its thumbprint (RFC 7638).
func publicKey(raw json.RawMessage) (*ecdsa.PublicKey, string, error) {
	var k struct{ Crv, Kty, X, Y string }
	if err := json.Unmarshal(raw, &k); err != nil || k.Kty != "EC" {
		return nil, "", fmt.Errorf("an EC key is wanted")
	}
	curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384()}[k.Crv]
	x, errX := b64.DecodeString(k.X)
	y, errY := b64.DecodeString(k.Y)
	if curve == nil || errX != nil || errY != nil {
		return nil, "", fmt.Errorf("a broken EC key")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, slices.Concat([]byte{4}, x, y))
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256([]byte(`{"crv":"` + k.Crv + `","kty":"EC","x":"` + k.X + `","y":"` + k.Y + `"}`))
	return pub, b64.EncodeToString(sum[:]), nil
}

func verify(m *jws, alg string, key *ecdsa.PublicKey) bool {
	h := map[string]func() hash.Hash{"ES256": sha256.New, "ES384": sha512.New384}[alg]
	sig, err := b64.DecodeString(m.Signature)
	if h == nil || err != nil || len(sig) == 0 || len(sig)%2 != 0 {
		return false
	}
	d := h()
	io.WriteString(d, m.Protected+"."+m.Payload) //nolint:errcheck // a hash
	return ecdsa.Verify(key, d.Sum(nil), new(big.Int).SetBytes(sig[:len(sig)/2]), new(big.Int).SetBytes(sig[len(sig)/2:]))
}

// ServeHTTP answers /directory and what it leads to.
func (ca *CA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	base := "https://" + r.Host
	ca.Lock()
	defer ca.Unlock()
	switch {
	case r.URL.Path == "/directory":
		reply(w, http.StatusOK, map[string]any{"newNonce": base + "/nonce", "newAccount": base + "/account", "newOrder": base + "/newOrder", "revokeCert": base + "/revoke", "keyChange": base + "/key",
			"meta": map[string]any{"externalAccountRequired": ca.Subscriptions != nil}})
		return
	case r.URL.Path == "/nonce":
		w.Header().Set("Replay-Nonce", ca.nonce())
		return
	}
	w.Header().Set("Replay-Nonce", ca.nonce())
	if p := ca.post(w, r, base); p != nil {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(p.status)
		json.NewEncoder(w).Encode(p) //nolint:errcheck // the client's connection
	}
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v) //nolint:errcheck // the client's connection
}

// post answers a signed request.
func (ca *CA) post(w http.ResponseWriter, r *http.Request, base string) *problem {
	var m jws
	var h header
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if json.Unmarshal(body, &m) != nil {
		return refuse(400, "malformed", "not a JWS")
	}
	raw, _ := b64.DecodeString(m.Protected)
	payload, err := b64.DecodeString(m.Payload)
	if json.Unmarshal(raw, &h) != nil || err != nil {
		return refuse(400, "malformed", "not a JWS")
	}
	if !ca.nonces[h.Nonce] {
		return refuse(400, "badNonce", "an unknown nonce")
	}
	delete(ca.nonces, h.Nonce)
	if h.URL != base+r.URL.Path {
		return refuse(401, "unauthorized", "signed for %s", h.URL)
	}
	part := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if part[0] == "account" && len(part) == 1 {
		return ca.newAccount(w, &m, &h, payload, base)
	}
	id, err := strconv.Atoi(h.KID[strings.LastIndex(h.KID, "/")+1:])
	if err != nil || id < 0 || id >= len(ca.accounts) || ca.accounts[id].closed {
		return refuse(400, "accountDoesNotExist", "no such account")
	}
	acct := ca.accounts[id]
	if !verify(&m, h.Alg, acct.key) {
		return refuse(401, "unauthorized", "a wrong signature")
	}
	if part[0] == "newOrder" {
		return ca.newOrder(w, id, payload, base)
	}
	n, name := -1, -1
	if len(part) > 1 {
		n, _ = strconv.Atoi(part[1])
	}
	if len(part) > 2 {
		name, _ = strconv.Atoi(part[2])
	}
	if n < 0 || n >= len(ca.orders) || ca.orders[n].account != id || name >= len(ca.orders[n].names) {
		return refuse(404, "malformed", "no such object")
	}
	o := ca.orders[n]
	switch part[0] {
	case "order":
		reply(w, http.StatusOK, ca.order(n, base))
	case "authz":
		reply(w, http.StatusOK, ca.authz(n, name, base))
	case "challenge":
		ca.validate(r.Context(), o, name, acct)
		w.Header().Add("Link", fmt.Sprintf(`<%s/authz/%d/%d>;rel="up"`, base, n, name))
		reply(w, http.StatusOK, ca.challenge(n, name, base))
	case "finalize":
		return ca.finalize(w, n, payload, base)
	case "certificate":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(o.cert) //nolint:errcheck // the client's connection
	default:
		return refuse(404, "malformed", "no such object")
	}
	return nil
}

func (ca *CA) newAccount(w http.ResponseWriter, m *jws, h *header, payload []byte, base string) *problem {
	key, thumb, err := publicKey(h.JWK)
	if err != nil {
		return refuse(400, "badPublicKey", "%v", err)
	}
	if !verify(m, h.Alg, key) {
		return refuse(401, "unauthorized", "a wrong signature")
	}
	var req struct {
		Terms   bool `json:"termsOfServiceAgreed"`
		Binding *jws `json:"externalAccountBinding"`
	}
	if json.Unmarshal(payload, &req) != nil || !req.Terms {
		return refuse(403, "userActionRequired", "the terms of service are not agreed to")
	}
	for i, a := range ca.accounts {
		if a.thumb == thumb {
			w.Header().Set("Location", fmt.Sprintf("%s/account/%d", base, i))
			reply(w, http.StatusOK, map[string]string{"status": "valid"})
			return nil
		}
	}
	kid := ""
	if ca.Subscriptions != nil {
		if req.Binding == nil {
			return refuse(400, "externalAccountRequired", `The request must include a value for the "externalAccountBinding" field`)
		}
		if p := ca.bound(req.Binding, h.JWK, base+"/account", &kid); p != nil {
			return p
		}
	}
	ca.accounts = append(ca.accounts, &account{kid: kid, key: key, thumb: thumb})
	w.Header().Set("Location", fmt.Sprintf("%s/account/%d", base, len(ca.accounts)-1))
	reply(w, http.StatusCreated, map[string]string{"status": "valid"})
	return nil
}

// bound checks an account's binding: signed with the subscription's key, for
// this very request, over the account's own key.
func (ca *CA) bound(b *jws, jwk json.RawMessage, url string, kid *string) *problem {
	var h header
	raw, _ := b64.DecodeString(b.Protected)
	inner, _ := b64.DecodeString(b.Payload)
	sig, _ := b64.DecodeString(b.Signature)
	if json.Unmarshal(raw, &h) != nil || h.Alg != "HS256" || h.URL != url || !sameJSON(inner, jwk) {
		return refuse(400, "malformed", "a broken external account binding")
	}
	key, err := b64.DecodeString(ca.Keys[h.KID])
	if err != nil || len(key) == 0 {
		return refuse(401, "unauthorized", "The key identifier in the external account binding is unknown")
	}
	d := hmac.New(sha256.New, key)
	io.WriteString(d, b.Protected+"."+b.Payload) //nolint:errcheck // a hash
	if !hmac.Equal(sig, d.Sum(nil)) {
		return refuse(401, "unauthorized", "The external account binding is signed with another key")
	}
	*kid = h.KID
	return nil
}

func sameJSON(a, b []byte) bool {
	var x, y map[string]string
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && fmt.Sprint(x) == fmt.Sprint(y)
}

func (ca *CA) newOrder(w http.ResponseWriter, acct int, payload []byte, base string) *problem {
	var req struct {
		Identifiers []struct{ Type, Value string } `json:"identifiers"`
	}
	if json.Unmarshal(payload, &req) != nil || len(req.Identifiers) == 0 {
		return refuse(400, "malformed", "no names")
	}
	o := &order{account: acct}
	for _, id := range req.Identifiers {
		if ca.Subscriptions != nil && !covers(ca.Subscriptions[ca.accounts[acct].kid], id.Value) {
			return refuse(403, "rejectedIdentifier", "The domain %s is not in the subscription", id.Value)
		}
		o.names, o.tokens = append(o.names, id.Value), append(o.tokens, ca.nonce())
	}
	o.valid, o.failed = make([]bool, len(o.names)), make([]string, len(o.names))
	ca.orders = append(ca.orders, o)
	w.Header().Set("Location", fmt.Sprintf("%s/order/%d", base, len(ca.orders)-1))
	reply(w, http.StatusCreated, ca.order(len(ca.orders)-1, base))
	return nil
}

func covers(names []string, name string) bool {
	return slices.Contains(names, name) || (!strings.HasPrefix(name, "*.") && slices.Contains(names, strings.TrimPrefix(name, "www.")))
}

func (ca *CA) order(n int, base string) map[string]any {
	o := ca.orders[n]
	ids, authz := []map[string]string{}, []string{}
	status := "ready"
	for i, name := range o.names {
		ids = append(ids, map[string]string{"type": "dns", "value": name})
		authz = append(authz, fmt.Sprintf("%s/authz/%d/%d", base, n, i))
		switch {
		case o.failed[i] != "":
			status = "invalid"
		case !o.valid[i] && status == "ready":
			status = "pending"
		}
	}
	out := map[string]any{"identifiers": ids, "authorizations": authz, "finalize": fmt.Sprintf("%s/finalize/%d", base, n)}
	if !o.ready.IsZero() {
		status = "processing"
		if !time.Now().Before(o.ready) {
			status = "valid"
			out["certificate"] = fmt.Sprintf("%s/certificate/%d", base, n)
		}
	}
	out["status"] = status
	return out
}

func (ca *CA) authz(n, i int, base string) map[string]any {
	o := ca.orders[n]
	return map[string]any{"status": o.status(i), "identifier": map[string]string{"type": "dns", "value": strings.TrimPrefix(o.names[i], "*.")},
		"wildcard": strings.HasPrefix(o.names[i], "*."), "challenges": []any{ca.challenge(n, i, base)}}
}

func (o *order) status(i int) string {
	switch {
	case o.failed[i] != "":
		return "invalid"
	case o.valid[i]:
		return "valid"
	}
	return "pending"
}

func (ca *CA) challenge(n, i int, base string) map[string]any {
	o := ca.orders[n]
	typ := "http-01"
	if strings.HasPrefix(o.names[i], "*.") {
		typ = "dns-01" // no other proves a wildcard; this CA never passes it
	}
	out := map[string]any{"type": typ, "url": fmt.Sprintf("%s/challenge/%d/%d", base, n, i), "token": o.tokens[i], "status": o.status(i)}
	if o.failed[i] != "" {
		out["error"] = refuse(403, "unauthorized", "%s", o.failed[i])
	}
	return out
}

// validate asks the site for the challenge.
func (ca *CA) validate(ctx context.Context, o *order, i int, acct *account) {
	fetch := ca.Fetch
	if fetch == nil {
		fetch = fetchSite
	}
	want := o.tokens[i] + "." + acct.thumb
	// The site may be this very process's business: not under the lock.
	ca.Unlock()
	got, err := fetch(ctx, o.names[i], "/.well-known/acme-challenge/"+o.tokens[i])
	ca.Lock()
	switch {
	case err != nil:
		o.failed[i] = fmt.Sprintf("Fetching http://%s/: %v", o.names[i], err)
	case strings.TrimSpace(got) != want:
		o.failed[i] = fmt.Sprintf("The site %s answered something else than the challenge", o.names[i])
	default:
		o.valid[i] = true
	}
}

func fetchSite(ctx context.Context, name, path string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+name+path, nil)
	if err != nil {
		return "", err
	}
	res, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 4096))
	if err == nil && res.StatusCode != http.StatusOK {
		err = fmt.Errorf("%s", res.Status)
	}
	return string(b), err
}

func (ca *CA) finalize(w http.ResponseWriter, n int, payload []byte, base string) *problem {
	o := ca.orders[n]
	var req struct {
		CSR string `json:"csr"`
	}
	der, err := []byte(nil), json.Unmarshal(payload, &req)
	if err == nil {
		der, err = b64.DecodeString(req.CSR)
	}
	csr, perr := x509.ParseCertificateRequest(der)
	if err != nil || perr != nil || csr.CheckSignature() != nil {
		return refuse(400, "badCSR", "not a certificate request")
	}
	if slices.Contains(o.valid, false) {
		return refuse(403, "orderNotReady", "the names are not validated")
	}
	if !slices.Equal(slices.Sorted(slices.Values(csr.DNSNames)), slices.Sorted(slices.Values(o.names))) {
		return refuse(400, "badCSR", "the request is for %v", csr.DNSNames)
	}
	life := ca.Lifetime
	if life == 0 {
		life = 90 * 24 * time.Hour
	}
	ca.serial++
	leaf := sign(&x509.Certificate{Subject: pkix.Name{CommonName: o.names[0]}, DNSNames: o.names, NotAfter: time.Now().Add(life),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca.issuer, csr.PublicKey, ca.key, ca.serial)
	var chain bytes.Buffer
	for _, c := range []*x509.Certificate{leaf, ca.issuer} {
		pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}) //nolint:errcheck // a buffer
	}
	o.cert, o.ready = chain.Bytes(), time.Now().Add(ca.Processing)
	w.Header().Set("Location", fmt.Sprintf("%s/order/%d", base, n))
	reply(w, http.StatusOK, ca.order(n, base))
	return nil
}
