package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// The certificate authorities. Let's Encrypt is built in and needs nothing;
// any other that takes orders for a subscription — Sectigo sells its
// certificates so — is added with the subscription's keys (ACME external
// account binding) and orders under the name it was given here.

const (
	// settingACMECA names the CA of new certificates; without it that is
	// Let's Encrypt.
	settingACMECA = "acme.ca"

	caLetsEncrypt        = "letsencrypt"
	caLetsEncryptStaging = "letsencrypt-staging"
)

// reservedCANames are no names for an authority: the CAs built in, and the
// word that stands for none in particular.
var reservedCANames = []string{caLetsEncrypt, caLetsEncryptStaging, "default"}

type authoritiesOutput struct {
	Body apitypes.Authorities
}

type authorityInput struct {
	Body apitypes.AuthorityRequest
}

type authorityKeysInput struct {
	Name string `path:"name"`
	Body apitypes.AuthorityKeysRequest
}

type authorityDefaultInput struct {
	Body apitypes.AuthorityDefaultRequest
}

type authorityDefaultOutput struct {
	Body apitypes.AuthorityDefaultRequest
}

type authorityNameInput struct {
	Name string `path:"name"`
}

type authorityOutput struct {
	Status int
	Body   *apitypes.Authority
}

// caChoice is what a request says about the CA of its order.
type caChoice struct {
	CA        string // letsencrypt, letsencrypt-staging or an authority's name
	Staging   bool
	Directory string
}

// orderCA picks where a certificate is ordered, by one rule for every kind
// of them — the sites', the mail server's, the panel's own: the CA the
// request names; else the one the certificate is renewed at already (c, nil
// for a new one); else the default of the panel. It returns the authority's
// name, empty for a CA without a subscription's keys, and the directory.
// Nothing moves an order from one CA to another by itself: what a CA refuses
// is told, not ordered elsewhere.
func (s *Server) orderCA(ctx context.Context, want caChoice, c *store.Certificate) (ca, directory string, err error) {
	name := want.CA
	switch {
	case name != "" && (want.Staging || want.Directory != ""):
		return "", "", huma.Error422UnprocessableEntity("ca names the certificate authority: leave out staging and directory")
	case want.Directory != "":
		// The directory of an authority the panel has the keys of: with them.
		return s.directoryCA(ctx, want.Directory)
	case want.Staging:
		name = caLetsEncryptStaging
	case name == "" && c != nil && c.Kind == store.CertKindACME:
		// A record without an authority is Let's Encrypt's: a test order
		// (staging) is followed by a real one.
		if name = c.CA; name == "" {
			name = caLetsEncrypt
		}
	case name == "":
		name = s.defaultCA(ctx)
	}
	switch name {
	case caLetsEncrypt:
		return "", acme.LetsEncrypt, nil
	case caLetsEncryptStaging:
		return "", acme.LetsEncryptStaging, nil
	}
	a, err := s.db.GetAuthority(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return "", "", huma.Error422UnprocessableEntity(fmt.Sprintf("unknown certificate authority %s: use letsencrypt or one of those added with their keys (mp ssl ca list)", shown(name)))
	}
	if err != nil {
		return "", "", err
	}
	return a.Name, a.DirectoryURL, nil
}

// directoryCA is the CA of an ACME directory given as such: the authority
// added with it, else the directory alone.
func (s *Server) directoryCA(ctx context.Context, directory string) (ca, dir string, err error) {
	found, err := s.authoritiesAt(ctx, directory)
	if err != nil {
		return "", "", err
	}
	switch len(found) {
	case 0:
		return "", directory, nil
	case 1:
		return found[0].Name, found[0].DirectoryURL, nil
	}
	names := make([]string, 0, len(found))
	for _, a := range found {
		names = append(names, a.Name)
	}
	return "", "", huma.Error422UnprocessableEntity(fmt.Sprintf("several subscriptions order at %s: name one with ca (%s)", directory, strings.Join(names, ", ")))
}

// authoritiesAt lists the authorities of an ACME directory.
func (s *Server) authoritiesAt(ctx context.Context, directory string) ([]*store.Authority, error) {
	list, err := s.db.ListAuthorities(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list, func(a *store.Authority) bool { return a.DirectoryURL != directory }), nil
}

// migratedAuthority is the authority here that renews a certificate the
// source orders with a subscription's keys: at the same directory, of the
// same name when there are several. nil when there is none, or nothing says
// which.
func (s *Server) migratedAuthority(ctx context.Context, mc apitypes.MigrationCert) *store.Authority {
	if mc.CA == "" {
		return nil
	}
	found, err := s.authoritiesAt(ctx, mc.DirectoryURL)
	if err != nil {
		return nil
	}
	if len(found) == 1 {
		return found[0]
	}
	for _, a := range found {
		if a.Name == mc.CA {
			return a
		}
	}
	return nil
}

// defaultCA names the CA of new certificates.
func (s *Server) defaultCA(ctx context.Context) string {
	name, err := s.db.GetSetting(ctx, settingACMECA)
	if err != nil || name == "" {
		return caLetsEncrypt
	}
	if _, err := s.db.GetAuthority(ctx, name); errors.Is(err, store.ErrNotFound) {
		return caLetsEncrypt
	}
	return name
}

// certEAB returns the keys a certificate's orders go out with: those of its
// authority, nil at a CA without them.
func (s *Server) certEAB(ctx context.Context, c *store.Certificate) (*acme.EAB, error) {
	if c.CA == "" {
		return nil, nil
	}
	a, err := s.db.GetAuthority(ctx, c.CA)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("the certificate authority %s is not in the panel any more; order from another one: %s --ca letsencrypt", c.CA, orderCommand(c))
	}
	if err != nil {
		return nil, err
	}
	if s.secrets == nil {
		return nil, errors.New("secret key unavailable")
	}
	key, err := s.secrets.Decrypt(a.EABKeyEnc)
	if err != nil {
		return nil, fmt.Errorf("the keys of the certificate authority %s cannot be read (enter them again: mp ssl ca keys %s): %w", a.Name, a.Name, err)
	}
	return &acme.EAB{KID: a.EABKeyID, HMAC: key}, nil
}

// explainCA puts what an authority's CA answered an order in words that say
// where to look: it issues for the names of a subscription, while that is
// paid. Anything else — a site that does not answer, the network — is told
// as it is.
func explainCA(c *store.Certificate, err error) error {
	if c.CA == "" {
		return err
	}
	if acme.CAAForbids(err) {
		return fmt.Errorf("a CAA record in the DNS of the domain does not let this certificate authority issue: allow it there (for Sectigo: 0 issue \"sectigo.com\"): %w", err)
	}
	why, refused := acme.Refused(err)
	if !refused {
		return err
	}
	return fmt.Errorf("the certificate authority %s refused the order: %s. It issues for the names of its subscription only, and while the subscription is paid: check both where its keys came from (other keys: mp ssl ca keys %s). To order from Let's Encrypt instead: %s --ca letsencrypt",
		c.CA, strings.TrimRight(why, ". "), c.CA, orderCommand(c))
}

// orderCommand is the command that orders a certificate again as it is.
func orderCommand(c *store.Certificate) string {
	cmd := issueCommand(c.Name, c.Names)
	if c.DNSProvider != "" {
		cmd += " --dns " + c.DNSProvider
	}
	return cmd
}

// authorityView is an authority as the API shows it: with what is ordered
// there.
func (s *Server) authorityView(ctx context.Context, a *store.Authority) (*apitypes.Authority, error) {
	names, err := s.authorityCerts(ctx, a.Name)
	if err != nil {
		return nil, err
	}
	return &apitypes.Authority{Authority: *a, Default: s.defaultCA(ctx) == a.Name, Certificates: names}, nil
}

// authorityCerts names the certificates ordered from an authority.
func (s *Server) authorityCerts(ctx context.Context, name string) ([]string, error) {
	certs, err := s.db.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, c := range certs {
		if c.CA == name {
			names = append(names, c.Name)
		}
	}
	return names, nil
}

// authorityDirectory checks the ACME directory of a new authority.
func authorityDirectory(directory string) (string, error) {
	directory = strings.TrimSpace(directory)
	if directory == "" {
		return acme.SectigoDV, nil
	}
	u, err := url.Parse(directory)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return "", huma.Error422UnprocessableEntity("the ACME directory (Server URL) is an https:// address, e.g. " + acme.SectigoDV)
	}
	if directory == acme.LetsEncrypt || directory == acme.LetsEncryptStaging {
		return "", huma.Error422UnprocessableEntity("Let's Encrypt is built in and needs no keys: order from it with ca=letsencrypt")
	}
	return directory, nil
}

// registerAuthority proves a subscription's keys: the panel's account at the
// CA is made with them. The answer of a CA that refuses them is the
// request's fault, no answer is not.
func (s *Server) registerAuthority(ctx context.Context, directory, email string, eab acme.EAB) (account string, err error) {
	contact := email
	if contact == "" {
		contact, _ = s.db.GetSetting(ctx, settingACMEEmail)
	}
	account, err = s.acmeRegister(directory, contact, eab)
	if err != nil {
		if why, refused := acme.Refused(err); refused {
			return "", huma.Error422UnprocessableEntity(fmt.Sprintf("the certificate authority does not take these keys: %s. Copy the EAB MAC ID and the EAB MAC key again, and check the Server URL (%s)", strings.TrimRight(why, ". "), directory))
		}
		return "", huma.Error502BadGateway(fmt.Sprintf("the certificate authority at %s could not be asked: %v", directory, err))
	}
	if email != "" {
		s.db.SetSetting(ctx, settingACMEEmail, email) //nolint:errcheck // the next order asks again
	}
	return account, nil
}

func (s *Server) createAuthority(ctx context.Context, req apitypes.AuthorityRequest) (*store.Authority, error) {
	if s.secrets == nil {
		return nil, huma.Error422UnprocessableEntity("secret key unavailable")
	}
	if slices.Contains(reservedCANames, req.Name) {
		return nil, huma.Error422UnprocessableEntity("the name " + req.Name + " is taken by the panel itself: choose another one, e.g. sectigo")
	}
	directory, err := authorityDirectory(req.DirectoryURL)
	if err != nil {
		return nil, err
	}
	eab, err := acme.ParseEAB(req.EABKeyID, req.EABKey)
	if err != nil {
		return nil, huma.Error422UnprocessableEntity(err.Error())
	}
	s.caMu.Lock()
	defer s.caMu.Unlock()
	list, err := s.db.ListAuthorities(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range list {
		if a.Name == req.Name {
			return nil, huma.Error409Conflict("a certificate authority " + a.Name + " is here already; to change its keys: mp ssl ca keys " + a.Name)
		}
		if a.DirectoryURL == directory && a.EABKeyID == eab.KID {
			return nil, huma.Error409Conflict("this subscription is here already, as " + a.Name)
		}
	}
	account, err := s.registerAuthority(ctx, directory, req.Email, eab)
	if err != nil {
		return nil, err
	}
	enc, err := s.secrets.Encrypt(eab.HMAC)
	if err != nil {
		return nil, err
	}
	a := &store.Authority{Name: req.Name, DirectoryURL: directory, EABKeyID: eab.KID, EABKeyEnc: enc, AccountURL: account}
	if err := s.db.CreateAuthority(ctx, a); err != nil {
		s.acme.Forget(directory, eab.KID) //nolint:errcheck // the error of the record is the one to tell
		return nil, err
	}
	if req.Default {
		if err := s.db.SetSetting(ctx, settingACMECA, a.Name); err != nil {
			return nil, err
		}
	}
	return a, nil
}

func (s *Server) changeAuthorityKeys(ctx context.Context, name string, req apitypes.AuthorityKeysRequest) (*store.Authority, error) {
	if s.secrets == nil {
		return nil, huma.Error422UnprocessableEntity("secret key unavailable")
	}
	eab, err := acme.ParseEAB(req.EABKeyID, req.EABKey)
	if err != nil {
		return nil, huma.Error422UnprocessableEntity(err.Error())
	}
	s.caMu.Lock()
	defer s.caMu.Unlock()
	a, err := s.db.GetAuthority(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("certificate authority not found")
	}
	if err != nil {
		return nil, err
	}
	same, err := s.authoritiesAt(ctx, a.DirectoryURL)
	if err != nil {
		return nil, err
	}
	for _, o := range same {
		if o.ID != a.ID && o.EABKeyID == eab.KID {
			return nil, huma.Error409Conflict("this subscription is here already, as " + o.Name)
		}
	}
	account, err := s.registerAuthority(ctx, a.DirectoryURL, req.Email, eab)
	if err != nil {
		return nil, err
	}
	enc, err := s.secrets.Encrypt(eab.HMAC)
	if err != nil {
		return nil, err
	}
	old := a.EABKeyID
	a.EABKeyID, a.EABKeyEnc, a.AccountURL = eab.KID, enc, account
	if err := s.db.UpdateAuthorityKeys(ctx, a); err != nil {
		return nil, err
	}
	if old != a.EABKeyID {
		if err := s.acme.Forget(a.DirectoryURL, old); err != nil {
			s.log.Warn("the account of the replaced keys is not removed", "ca", a.Name, "err", err)
		}
	}
	return a, nil
}

func (s *Server) deleteAuthority(ctx context.Context, name string) error {
	s.caMu.Lock()
	defer s.caMu.Unlock()
	a, err := s.db.GetAuthority(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return huma.Error404NotFound("certificate authority not found")
	}
	if err != nil {
		return err
	}
	err = s.db.DeleteAuthority(ctx, name)
	if errors.Is(err, store.ErrInUse) {
		certs, lerr := s.authorityCerts(ctx, name)
		if lerr != nil {
			return lerr
		}
		return huma.Error409Conflict(fmt.Sprintf("%s renews certificates of this server: %s; order them from another authority (mp ssl issue <name> --ca letsencrypt) or delete them first", name, strings.Join(certs, ", ")))
	}
	if err != nil {
		return err
	}
	if v, _ := s.db.GetSetting(ctx, settingACMECA); v == name {
		s.db.DeleteSetting(ctx, settingACMECA) //nolint:errcheck // a name that is gone counts as Let's Encrypt (defaultCA)
	}
	if err := s.acme.Forget(a.DirectoryURL, a.EABKeyID); err != nil {
		s.log.Warn("the account of a removed certificate authority is not removed", "ca", name, "err", err)
	}
	return nil
}

func (s *Server) registerSSLCA() {
	audit := func(ctx context.Context, action, target string, details map[string]any) {
		s.db.Audit(ctx, store.AuditEntry{Actor: principalFrom(ctx).Login, Action: action, Target: target, IP: requestInfo(ctx).IP, Details: details})
	}

	huma.Register(s.api, huma.Operation{
		OperationID: "ssl-authorities-list", Method: http.MethodGet, Path: "/ssl/authorities", Summary: "Certificate authorities added with the keys of a subscription, and the CA of new certificates", Tags: []string{"ssl"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, _ *struct{}) (*authoritiesOutput, error) {
		list, err := s.db.ListAuthorities(ctx)
		if err != nil {
			return nil, err
		}
		out := &authoritiesOutput{Body: apitypes.Authorities{Default: s.defaultCA(ctx), Authorities: []apitypes.Authority{}}}
		for _, a := range list {
			v, err := s.authorityView(ctx, a)
			if err != nil {
				return nil, err
			}
			out.Body.Authorities = append(out.Body.Authorities, *v)
		}
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "ssl-authorities-create", Method: http.MethodPost, Path: "/ssl/authorities", Summary: "Add a certificate authority with the keys of a subscription (ACME EAB); the panel makes its account there with them", Tags: []string{"ssl"},
		Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *authorityInput) (*authorityOutput, error) {
		// Whatever the client does meanwhile: the CA has an account of this
		// server once it answered.
		ctx = context.WithoutCancel(ctx)
		a, err := s.createAuthority(ctx, in.Body)
		if err != nil {
			return nil, err
		}
		audit(ctx, "ssl.ca.create", a.Name, map[string]any{"directory": a.DirectoryURL, "default": in.Body.Default})
		v, err := s.authorityView(ctx, a)
		if err != nil {
			return nil, err
		}
		return &authorityOutput{Status: http.StatusCreated, Body: v}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "ssl-authorities-default", Method: http.MethodPut, Path: "/ssl/authorities", Summary: "Choose where new certificates are ordered; those there are stay with their CA", Tags: []string{"ssl"},
		Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *authorityDefaultInput) (*authorityDefaultOutput, error) {
		name := in.Body.Default
		s.caMu.Lock()
		defer s.caMu.Unlock()
		if name != caLetsEncrypt {
			_, err := s.db.GetAuthority(ctx, name)
			if errors.Is(err, store.ErrNotFound) {
				return nil, huma.Error422UnprocessableEntity(fmt.Sprintf("unknown certificate authority %s: letsencrypt or one of those added with their keys (mp ssl ca list)", shown(name)))
			}
			if err != nil {
				return nil, err
			}
		}
		if err := s.db.SetSetting(ctx, settingACMECA, name); err != nil {
			return nil, err
		}
		audit(ctx, "ssl.ca.default", name, nil)
		return &authorityDefaultOutput{Body: in.Body}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "ssl-authorities-keys", Method: http.MethodPut, Path: "/ssl/authorities/{name}", Summary: "Put other keys in the place of an authority's; the panel makes a new account there with them", Tags: []string{"ssl"},
		Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *authorityKeysInput) (*authorityOutput, error) {
		ctx = context.WithoutCancel(ctx)
		a, err := s.changeAuthorityKeys(ctx, in.Name, in.Body)
		if err != nil {
			return nil, err
		}
		audit(ctx, "ssl.ca.keys", a.Name, nil)
		v, err := s.authorityView(ctx, a)
		if err != nil {
			return nil, err
		}
		return &authorityOutput{Status: http.StatusOK, Body: v}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "ssl-authorities-delete", Method: http.MethodDelete, Path: "/ssl/authorities/{name}", Summary: "Remove a certificate authority no certificate is ordered from", Tags: []string{"ssl"},
		Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, in *authorityNameInput) (*struct{}, error) {
		if err := s.deleteAuthority(ctx, in.Name); err != nil {
			return nil, err
		}
		audit(ctx, "ssl.ca.delete", in.Name, nil)
		return nil, nil
	})
}
