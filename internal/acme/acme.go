// Package acme issues certificates through any ACME directory (Let's Encrypt
// by default) with the lego library. HTTP-01 challenges are answered from a
// webroot that nginx serves on every :80 server (snippet acme.conf).
package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	legolog "github.com/go-acme/lego/v4/log"
	"github.com/go-acme/lego/v4/providers/http/webroot"
	"github.com/go-acme/lego/v4/registration"
)

// Well-known directories.
const (
	LetsEncrypt        = lego.LEDirectoryProduction
	LetsEncryptStaging = lego.LEDirectoryStaging
)

// Manager holds the on-disk layout: <Dir>/accounts/<host>/<email>/ for ACME
// accounts (<host>/eab-<digest>/ for that of a subscription), <Webroot>/.well-known/acme-challenge/ for HTTP-01 tokens and
// <CertsDir>/<name>/ for issued certificates.
type Manager struct {
	Dir       string
	Webroot   string
	CertsDir  string
	UserAgent string
	Log       *slog.Logger
	// Transport carries the requests to the certificate authorities instead of
	// lego's own (nil): the demo's, which has no internet access.
	Transport http.RoundTripper
}

var legoLoggerOnce sync.Once

// New creates a manager and routes lego's log output to slog.
func New(dir, webroot, certsDir, userAgent string, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	legoLoggerOnce.Do(func() { legolog.Logger = slogAdapter{log: log.With("component", "lego")} })
	return &Manager{Dir: dir, Webroot: webroot, CertsDir: certsDir, UserAgent: userAgent, Log: log}
}

type slogAdapter struct{ log *slog.Logger }

func (a slogAdapter) Fatal(args ...any)   { a.log.Error(clean(fmt.Sprint(args...))) }
func (a slogAdapter) Fatalln(args ...any) { a.log.Error(clean(fmt.Sprint(args...))) }
func (a slogAdapter) Fatalf(format string, args ...any) {
	a.log.Error(clean(fmt.Sprintf(format, args...)))
}
func (a slogAdapter) Print(args ...any)   { a.log.Debug(clean(fmt.Sprint(args...))) }
func (a slogAdapter) Println(args ...any) { a.log.Debug(clean(fmt.Sprint(args...))) }
func (a slogAdapter) Printf(format string, args ...any) {
	a.log.Debug(clean(fmt.Sprintf(format, args...)))
}

// clean is a line of lego's without the credentials of the order under way.
func clean(line string) string {
	if s := inOrder.Load(); s != nil {
		return s.text(line)
	}
	return line
}

var (
	labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ValidateName checks a hostname for HTTP-01 issuance (no wildcards, no IPs).
func ValidateName(name string) error {
	if strings.Contains(name, "*") {
		return errors.New("wildcard names need DNS-01: add a DNS provider and pass --dns")
	}
	return ValidateNameDNS(name)
}

// ValidateNameDNS validates a hostname that may start with "*." (DNS-01).
func ValidateNameDNS(name string) error {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if n == "" || len(n) > 253 {
		return errors.New("empty or too long hostname")
	}
	n = strings.TrimPrefix(n, "*.")
	if strings.Contains(n, "*") {
		return errors.New("wildcard is only allowed as the leftmost label")
	}
	labels := strings.Split(n, ".")
	if len(labels) < 2 {
		return fmt.Errorf("%q is not a fully qualified hostname", name)
	}
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			return fmt.Errorf("invalid hostname label %q in %q", l, name)
		}
	}
	if regexp.MustCompile(`^[0-9.]+$`).MatchString(n) {
		return errors.New("IP addresses cannot be issued via HTTP-01")
	}
	return nil
}

// certLabelRe is a label of a name a certificate carries: labelRe's, and with
// underscores, which no public CA signs and internal ones do.
var certLabelRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// ValidateCertName checks a name before a certificate's record and its
// directory are called by it: a hostname — of one label too —, "*." and one,
// or an IP address. An imported certificate brings its names along, and
// whoever made it wrote them: a SAN may be any text, a path into another
// certificate's directory included.
func ValidateCertName(name string) error {
	n := NormalizeName(name)
	if net.ParseIP(n) != nil {
		return nil
	}
	ok := n != "" && len(n) <= 253
	for l := range strings.SplitSeq(strings.TrimPrefix(n, "*."), ".") {
		// wildcardDir stands for the star of another name (CertDirName).
		ok = ok && certLabelRe.MatchString(l) && l != wildcardDir
	}
	if !ok {
		if len(name) > 100 {
			name = strings.ToValidUTF8(name[:100], "") + "…"
		}
		return fmt.Errorf("%q is neither a hostname nor an IP address", name)
	}
	return nil
}

// NormalizeName lowercases and trims a hostname.
func NormalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// NameCovers says whether a name a certificate carries covers host, by the
// rules browsers follow (RFC 6125 §6.4.3, CA/B Baseline Requirements): the
// same name, or "*." and a suffix with exactly one label in place of the
// star — *.example.com covers www.example.com, not example.com and not
// a.b.example.com. A star inside a label (f*.example.com) covers nothing,
// and no wildcard covers an address.
func NameCovers(pattern, host string) bool {
	p, h := NormalizeName(pattern), NormalizeName(host)
	if p == "" || h == "" {
		return false
	}
	if p == h {
		return !strings.Contains(p, "*")
	}
	rest, ok := strings.CutPrefix(p, "*")
	if !ok || !strings.HasPrefix(rest, ".") || strings.Contains(rest, "*") || len(rest) < 2 || net.ParseIP(h) != nil {
		return false
	}
	label, ok := strings.CutSuffix(h, rest)
	return ok && label != "" && !strings.ContainsAny(label, ".*")
}

// CertCovers says whether any of a certificate's names covers host.
func CertCovers(names []string, host string) bool {
	for _, n := range names {
		if NameCovers(n, host) {
			return true
		}
	}
	return false
}

type account struct {
	Email        string
	Registration *registration.Resource
	key          crypto.PrivateKey
}

func (a *account) GetEmail() string                        { return a.Email }
func (a *account) GetRegistration() *registration.Resource { return a.Registration }
func (a *account) GetPrivateKey() crypto.PrivateKey        { return a.key }

func sanitize(s string) string {
	s = strings.ToLower(s)
	return regexp.MustCompile(`[^a-z0-9._@-]+`).ReplaceAllString(s, "_")
}

func (m *Manager) accountDir(directory, email string) string {
	if email == "" {
		email = "default"
	}
	return filepath.Join(m.Dir, "accounts", sanitize(directoryHost(directory)), sanitize(email))
}

// accountLocks holds one mutex per account directory. The setup of an
// account — read or make its key, register it with the CA, save the
// registration — runs under it: parallel orders (renew all, the renewal
// loop, two clicks) would otherwise each find no key, write their own and
// register it, and the key left on disk could end up next to the
// registration of another one, which the CA refuses from then on. The
// directory is the key, so two Managers on the same files share the lock.
var accountLocks sync.Map // account dir -> *sync.Mutex

func lockAccount(dir string) (unlock func()) {
	mu, _ := accountLocks.LoadOrStore(dir, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	return mu.(*sync.Mutex).Unlock
}

// loadOrCreateAccount reads the account in dir, making its key on first use.
// Callers hold the account's lock.
func loadOrCreateAccount(dir, email string) (*account, bool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	acct := &account{Email: email}
	keyPath := filepath.Join(dir, "account.key")
	created := false
	if b, err := os.ReadFile(keyPath); err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, false, errors.New("account key is not PEM: " + keyPath)
		}
		k, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, false, fmt.Errorf("parse account key: %w", err)
		}
		acct.key = k
	} else {
		// A new account's key is P-384 (the certificate minimum); one
		// already on disk keeps its curve — another key would be another
		// account at the CA, and what is bound to the old one with it.
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, false, err
		}
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, false, err
		}
		// Written whole or not at all: a key cut short by a crash would
		// fail every later order with "not PEM".
		if err := atomicWrite(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, false, err
		}
		acct.key = k
		created = true
	}
	if b, err := os.ReadFile(filepath.Join(dir, "registration.json")); err == nil {
		var reg registration.Resource
		if json.Unmarshal(b, &reg) == nil && reg.URI != "" {
			acct.Registration = &reg
		}
	}
	return acct, created, nil
}

func saveRegistration(dir string, reg *registration.Resource) error {
	b, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(dir, "registration.json"), b, 0o600)
}

// certificateTimeout is how long an order that passed its validations may
// take to become a certificate. Let's Encrypt needs seconds; commercial CAs
// take their time, and lego's own 30 seconds have been too few for them. The
// certificate is asked for every sixtieth of it.
const certificateTimeout = 3 * time.Minute

// accountClient returns a lego client acting for an account registered with
// the CA — that of (directory, email), or with eab the subscription's —,
// loaded from disk, or made and registered on first use. The whole setup
// holds the account's lock (see accountLocks); the orders the client places
// afterwards run in parallel.
func (m *Manager) accountClient(directory, email string, eab *EAB, keyType certcrypto.KeyType, logf func(string, ...any)) (*lego.Client, error) {
	dir := m.accountDir(directory, email)
	if eab != nil {
		dir = m.eabAccountDir(directory, eab.KID)
	}
	defer lockAccount(dir)()
	acct, _, err := loadOrCreateAccount(dir, email)
	if err != nil {
		return nil, err
	}
	return m.registeredClient(dir, acct, directory, keyType, eab, logf)
}

// registeredClient is a lego client for acct, which lives in dir and is
// registered with the CA first when it is not yet.
func (m *Manager) registeredClient(dir string, acct *account, directory string, keyType certcrypto.KeyType, eab *EAB, logf func(string, ...any)) (*lego.Client, error) {
	cfg := lego.NewConfig(acct)
	cfg.CADirURL = directory
	cfg.Certificate.KeyType = keyType
	cfg.Certificate.Timeout = certificateTimeout
	cfg.UserAgent = m.UserAgent
	cfg.HTTPClient.Timeout = 90 * time.Second
	if m.Transport != nil {
		cfg.HTTPClient.Transport = m.Transport
	}
	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("acme client: %w", err)
	}
	if acct.Registration != nil {
		logf("ACME account: %s", acct.Registration.URI)
		return client, nil
	}
	var reg *registration.Resource
	switch {
	case eab != nil:
		reg, err = client.Registration.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{TermsOfServiceAgreed: true, Kid: eab.KID, HmacEncoded: eab.HMAC})
	case client.GetExternalAccountRequired():
		return nil, fmt.Errorf("%s takes orders only with the keys of a subscription (EAB): add the CA with them first (mp ssl ca add)", directoryHost(directory))
	default:
		reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	}
	if err != nil {
		return nil, fmt.Errorf("acme registration: %w", err)
	}
	acct.Registration = reg
	if err := saveRegistration(dir, reg); err != nil {
		return nil, err
	}
	logf("ACME account registered at %s", directory)
	return client, nil
}

// IssueRequest describes an order.
type IssueRequest struct {
	Names     []string
	Email     string
	Directory string
	EAB       *EAB   // the subscription the order goes to, for a CA that has them
	KeyType   string // ec384 (default) | rsa3072 | rsa4096; ec256 and rsa2048 are ordered as ec384 and rsa3072 (NormalizeKeyType)
	Logf      func(format string, args ...any)
	// DNSProviderType with DNSCredentials switches to DNS-01 (wildcards).
	DNSProviderType string
	DNSCredentials  map[string]string
}

// Result describes an issued certificate.
type Result struct {
	Name      string
	Names     []string
	CertPath  string
	KeyPath   string
	ChainPath string
	CertInfo  *CertInfo
	CertURL   string
}

// Issue orders a certificate and writes it under CertsDir/<primary name>/.
// Its errors carry none of the order's credentials (scrubber).
func (m *Manager) Issue(ctx context.Context, req IssueRequest) (_ *Result, err error) {
	if req.DNSProviderType != "" || req.EAB != nil {
		defer func() { err = newScrubber(req.DNSCredentials, req.EAB).error(err) }()
	}
	logf := req.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if len(req.Names) == 0 {
		return nil, errors.New("no names")
	}
	names := make([]string, 0, len(req.Names))
	for _, n := range req.Names {
		n = NormalizeName(n)
		var err error
		if req.DNSProviderType != "" {
			err = ValidateNameDNS(n)
		} else {
			err = ValidateName(n)
		}
		if err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	directory := req.Directory
	if directory == "" {
		directory = LetsEncrypt
	}
	canon, _, err := NormalizeKeyType(req.KeyType)
	if err != nil {
		return nil, err
	}
	keyType := legoKeyType(canon)
	if err := m.ensureWebroot(); err != nil {
		return nil, err
	}
	// The challenge's provider first: wrong DNS credentials fail the order
	// before anything is registered.
	var dnsChallenge challenge.Provider
	if req.DNSProviderType != "" {
		p, release, err := dnsProvider(req.DNSProviderType, req.DNSCredentials, logf)
		if err != nil {
			return nil, err
		}
		defer release()
		dnsChallenge = p
	}

	client, err := m.accountClient(directory, req.Email, req.EAB, keyType, logf)
	if err != nil {
		return nil, err
	}
	if dnsChallenge != nil {
		if err := client.Challenge.SetDNS01Provider(dnsChallenge, dns01.AddRecursiveNameservers([]string{"1.1.1.1:53", "8.8.8.8:53"})); err != nil {
			return nil, err
		}
		logf("challenge: DNS-01 via %s", req.DNSProviderType)
	} else {
		provider, err := webroot.NewHTTPProvider(m.Webroot)
		if err != nil {
			return nil, err
		}
		if err := client.Challenge.SetHTTP01Provider(provider); err != nil {
			return nil, err
		}
	}

	logf("ordering certificate for %s (%s)", strings.Join(names, ", "), keyType)
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: names, Bundle: true})
	if err != nil {
		return nil, fmt.Errorf("acme order: %w", err)
	}
	certPath, keyPath, chainPath, err := m.WriteFiles(names[0], res.Certificate, res.PrivateKey, res.IssuerCertificate)
	if err != nil {
		return nil, err
	}
	info, err := ParseCertificatePEM(res.Certificate)
	if err != nil {
		return nil, err
	}
	logf("issued by %s, valid until %s", info.Issuer, info.NotAfter.Format(time.RFC3339))
	return &Result{Name: names[0], Names: names, CertPath: certPath, KeyPath: keyPath, ChainPath: chainPath, CertInfo: info, CertURL: res.CertURL}, nil
}

// WriteFiles stores fullchain.pem (0644), privkey.pem (0600) and chain.pem
// atomically under CertsDir/<name>/. A name that is none (ValidateCertName)
// has no directory there, and nothing is written.
func (m *Manager) WriteFiles(name string, fullchain, key, chain []byte) (certPath, keyPath, chainPath string, err error) {
	if err := ValidateCertName(name); err != nil {
		return "", "", "", fmt.Errorf("the files of a certificate: %w", err)
	}
	dir := filepath.Join(m.CertsDir, CertDirName(name))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", "", err
	}
	certPath, keyPath, chainPath = filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"), filepath.Join(dir, "chain.pem")
	if err := atomicWrite(keyPath, key, 0o600); err != nil {
		return "", "", "", err
	}
	if err := atomicWrite(certPath, fullchain, 0o644); err != nil {
		return "", "", "", err
	}
	if len(chain) > 0 {
		if err := atomicWrite(chainPath, chain, 0o644); err != nil {
			return "", "", "", err
		}
	}
	return certPath, keyPath, chainPath, nil
}

// wildcardDir stands for the star in the name of a directory.
const wildcardDir = "_wildcard_"

// CertDirName maps a (possibly wildcard) name to a directory name.
func CertDirName(name string) string {
	return strings.ReplaceAll(NormalizeName(name), "*", wildcardDir)
}

// Remove deletes the certificate directory of a name. A record from before
// names were checked may have one that leads elsewhere: what is there is not
// its own — another certificate's, as a rule — and stays; the record can go.
func (m *Manager) Remove(name string) error {
	const longest = 255 // of a directory's name: one that is longer was never made
	dir := CertDirName(name)
	if dir == "" || dir == "." || dir == ".." || len(dir) > longest || strings.ContainsAny(dir, "/\x00") || strings.Contains(NormalizeName(name), wildcardDir) {
		return nil
	}
	return os.RemoveAll(filepath.Join(m.CertsDir, dir))
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// CertInfo summarises a leaf certificate.
type CertInfo struct {
	Subject     string    `json:"subject"`
	Names       []string  `json:"names"`
	Issuer      string    `json:"issuer"`
	IssuerOrg   string    `json:"issuer_org,omitempty"`
	Serial      string    `json:"serial"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	SelfSigned  bool      `json:"self_signed"`
	Fingerprint string    `json:"fingerprint_sha256"`
	// Key is the leaf's key (KeyStrength: ec384, rsa2048, …) and KeyOK
	// whether it meets the certificate minimum.
	Key   string `json:"key,omitempty"`
	KeyOK bool   `json:"key_ok"`
}

// ParseCertificateFile reads the first certificate of a PEM file.
func ParseCertificateFile(path string) (*CertInfo, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseCertificatePEM(b)
}

// ParseCertificatePEM parses the first certificate of a PEM bundle.
func ParseCertificatePEM(b []byte) (*CertInfo, error) {
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no PEM certificate found")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(leaf.Raw)
	hexs := hex.EncodeToString(sum[:])
	parts := make([]string, 0, 32)
	for i := 0; i < len(hexs); i += 2 {
		parts = append(parts, strings.ToUpper(hexs[i:i+2]))
	}
	// Each name once, the way the panel writes names (lower case, no
	// trailing dot): a certificate may carry one twice — OpenSSL 4 adds the
	// CN to the SAN it was given — and the record would list it twice.
	names := make([]string, 0, len(leaf.DNSNames)+len(leaf.IPAddresses))
	seen := map[string]bool{}
	for _, n := range leaf.DNSNames {
		if n = NormalizeName(n); n != "" && !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	for _, ip := range leaf.IPAddresses {
		if n := ip.String(); !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	key, keyOK := KeyStrength(leaf.PublicKey)
	return &CertInfo{
		Key:         key,
		KeyOK:       keyOK,
		Subject:     leaf.Subject.CommonName,
		Names:       names,
		Issuer:      leaf.Issuer.CommonName,
		IssuerOrg:   strings.Join(leaf.Issuer.Organization, " "),
		Serial:      serialHex(leaf.SerialNumber),
		NotBefore:   leaf.NotBefore,
		NotAfter:    leaf.NotAfter,
		SelfSigned:  leaf.Issuer.String() == leaf.Subject.String(),
		Fingerprint: strings.Join(parts, ":"),
	}, nil
}

// serialHex writes a serial as openssl, browsers and CA portals do:
// upper-case hex of whole bytes, so a first byte below 0x10 keeps its
// leading zero (09 2A … is "092A…", not "92a…"). Stored serials of the old
// form are rewritten the same way by the store migration cert_serial_bytes.
func serialHex(n *big.Int) string {
	s := strings.ToUpper(n.Text(16))
	if len(s)%2 == 1 {
		s = "0" + s
	}
	return s
}

// ensureWebroot creates the challenge directory world-readable regardless of
// the process umask: nginx workers run as another user. A level that already
// has the right mode is left alone — it may belong to root (the agent made
// it), and chmod on it would fail for the service user.
func (m *Manager) ensureWebroot() error {
	for _, d := range []string{m.Webroot, filepath.Join(m.Webroot, ".well-known"), filepath.Join(m.Webroot, ".well-known", "acme-challenge")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("webroot: %w", err)
		}
		st, err := os.Stat(d)
		if err != nil {
			return fmt.Errorf("webroot: %w", err)
		}
		if st.Mode().Perm() != 0o755 {
			if err := os.Chmod(d, 0o755); err != nil {
				return fmt.Errorf("webroot: %w", err)
			}
		}
	}
	return nil
}

// Probe verifies that the local web server answers HTTP-01 requests for name
// from the webroot: it writes a token and fetches it via localIP with the Host
// header set to name.
func (m *Manager) Probe(ctx context.Context, name, localIP string) error {
	dir := filepath.Join(m.Webroot, ".well-known", "acme-challenge")
	if err := m.ensureWebroot(); err != nil {
		return err
	}
	tokenBytes := make([]byte, 16)
	if _, err := rand.Read(tokenBytes); err != nil {
		return err
	}
	token := "monopanel-probe-" + hex.EncodeToString(tokenBytes)
	path := filepath.Join(dir, token)
	if err := os.WriteFile(path, []byte(token), 0o644); err != nil {
		return fmt.Errorf("write probe: %w", err)
	}
	defer os.Remove(path)
	_ = os.Chmod(path, 0o644) // the web server's user must read challenge files whatever the umask
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+localIP+"/.well-known/acme-challenge/"+token, nil)
	if err != nil {
		return err
	}
	req.Host = name
	res, err := (&http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return fmt.Errorf("port 80 on %s is not answering: %w (install nginx: mp stack install nginx)", localIP, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1024))
	if res.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != token {
		return fmt.Errorf("HTTP-01 path is not served from the panel webroot for %s (HTTP %d): another web server owns port 80 or nginx config is stale", name, res.StatusCode)
	}
	return nil
}
