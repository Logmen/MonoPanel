package api

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

type certImportInput struct {
	Body apitypes.ImportCertificateRequest
}

type certImportOutput struct {
	Status int
	Body   *store.Certificate
}

// splitChain returns the leaf (first CERTIFICATE block) and the rest of a PEM bundle.
func splitChain(bundle []byte) (leaf, chain []byte) {
	rest := bundle
	first := true
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		enc := pem.EncodeToMemory(block)
		if first {
			leaf = enc
			first = false
		} else {
			chain = append(chain, enc...)
		}
	}
	return leaf, chain
}

// certHosts splits the names a certificate carries into those a site, the
// panel or its mail server can be called by and the rest. A SAN is whatever
// text its maker put there: one of the rest does not keep a certificate from
// being used for the others, and is not recorded among them — the names of
// records end up as directories and in the configuration of the web server.
func certHosts(info *acme.CertInfo) (hosts, rest []string) {
	all := info.Names
	if len(all) == 0 && info.Subject != "" {
		all = []string{acme.NormalizeName(info.Subject)}
	}
	for _, n := range all {
		if acme.ValidateCertName(n) == nil {
			hosts = append(hosts, n)
		} else {
			rest = append(rest, shown(n))
		}
	}
	return hosts, rest
}

func (s *Server) registerCertImport() {
	huma.Register(s.api, huma.Operation{
		OperationID: "certificates-import", Method: http.MethodPost, Path: "/certificates/import", Summary: "Install an existing certificate (PEM); Let's Encrypt certificates keep renewing via ACME", Tags: []string{"ssl"},
		Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *certImportInput) (*certImportOutput, error) {
		c, err := s.importCertificatePEM(ctx, principalFrom(ctx), in.Body)
		if err != nil {
			return nil, err
		}
		return &certImportOutput{Status: http.StatusCreated, Body: c}, nil
	})
}

// importCertificatePEM checks a certificate and key, writes the files and
// records the certificate; sites covered by it are re-applied and the panel
// reloads its own when the names include its hostname.
func (s *Server) importCertificatePEM(ctx context.Context, p *principal, req apitypes.ImportCertificateRequest) (*store.Certificate, error) {
	certPEM := []byte(strings.TrimSpace(req.Certificate) + "\n")
	keyPEM := []byte(strings.TrimSpace(req.PrivateKey) + "\n")
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return nil, huma.Error422UnprocessableEntity("certificate/key: " + err.Error())
	}
	info, err := acme.ParseCertificatePEM(certPEM)
	if err != nil {
		return nil, huma.Error422UnprocessableEntity(err.Error())
	}
	names, unusable := certHosts(info)
	if len(names) == 0 {
		if len(unusable) > 0 {
			return nil, huma.Error422UnprocessableEntity(fmt.Sprintf("the certificate has no hostname or IP address among its names: %q", unusable[:min(len(unusable), 3)]))
		}
		return nil, huma.Error422UnprocessableEntity("certificate has no DNS names")
	}
	name := acme.NormalizeName(req.Name)
	if name == "" {
		name = names[0]
		if info.Subject != "" && containsName(names, acme.NormalizeName(info.Subject)) {
			name = acme.NormalizeName(info.Subject)
		}
	}
	if err := acme.ValidateCertName(name); err != nil {
		return nil, huma.Error422UnprocessableEntity("name: " + err.Error())
	}
	if !certCovers(names, name) {
		return nil, huma.Error422UnprocessableEntity(fmt.Sprintf("certificate does not cover %s (names: %s)", name, strings.Join(names, ", ")))
	}
	if time.Now().After(info.NotAfter) {
		return nil, huma.Error422UnprocessableEntity("certificate expired on " + store.CertDay(info.NotAfter))
	}
	// The sites it is given by hand: checked before anything is written.
	var pinned []*store.Site
	for _, d := range req.Sites {
		site, err := s.db.GetSiteByDomain(ctx, acme.NormalizeName(d))
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("site " + d + " not found")
		}
		if err != nil {
			return nil, err
		}
		if !certCovers(names, site.Domain) {
			return nil, huma.Error422UnprocessableEntity(fmt.Sprintf("certificate does not cover the site %s (names: %s)", site.Domain, strings.Join(names, ", ")))
		}
		if site.Status == store.SiteDeleting {
			return nil, huma.Error409Conflict("site " + site.Domain + " is being deleted")
		}
		pinned = append(pinned, site)
	}
	isLE := strings.Contains(strings.ToLower(info.IssuerOrg), "let's encrypt")
	auto := isLE
	if req.AutoRenew != nil {
		auto = *req.AutoRenew
	}
	if auto && !isLE {
		return nil, huma.Error422UnprocessableEntity("auto_renew works only for Let's Encrypt certificates (issuer: " + info.IssuerOrg + " " + info.Issuer + ")")
	}
	// The minimum: a certificate the panel cannot order again (bought, or
	// one of Let's Encrypt's without auto-renew) has to come with a key of
	// at least ECDSA P-384 or RSA-3072. One the panel renews itself is
	// taken whatever its key: the renewal loop replaces it ahead of time.
	if !info.KeyOK && !auto {
		return nil, huma.Error422UnprocessableEntity(fmt.Sprintf("the certificate's key is %s, below the minimum of %s: have it reissued with an ECDSA P-384 or RSA-3072 (or larger) key", acme.KeyTypeText(info.Key), acme.Minimum))
	}
	leaf, chain := splitChain(certPEM)
	fullchain := append(append([]byte{}, leaf...), chain...)
	certPath, keyPath, chainPath, err := s.acme.WriteFiles(name, fullchain, keyPEM, chain)
	if err != nil {
		return nil, err
	}
	c, err := s.db.GetCertificateByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		c = &store.Certificate{Name: name}
	} else if err != nil {
		return nil, err
	}
	c.Names, c.KeyType, c.AutoRenew, c.DNSProvider, c.CA = names, importedKeyType(info.Key, auto), auto, "", ""
	if auto {
		c.Kind, c.DirectoryURL = store.CertKindACME, acme.LetsEncrypt
		if stagingIssuer(info) {
			c.DirectoryURL = acme.LetsEncryptStaging
		}
		c.Email, _ = s.db.GetSetting(ctx, settingACMEEmail)
	} else {
		c.Kind, c.DirectoryURL, c.Email = store.CertKindCustom, "", ""
	}
	now := time.Now()
	nb, na := info.NotBefore, info.NotAfter
	c.CertPath, c.KeyPath, c.ChainPath = certPath, keyPath, chainPath
	c.Issuer, c.Serial = info.Issuer, info.Serial
	c.NotBefore, c.NotAfter, c.LastAttempt = &nb, &na, &now
	c.Status, c.LastError = store.CertValid, ""
	c.UserID = nil // root at the console: the panel's own, like an administrator's
	if p.UserID != 0 {
		uid := p.UserID
		c.UserID = &uid
	}
	if err := s.db.UpsertCertificate(ctx, c); err != nil {
		return nil, err
	}
	for _, site := range pinned {
		was := site.Clone()
		id := c.ID
		site.CertificateID, site.CertPinned, site.SSL = &id, true, "auto"
		if err := s.db.UpdateSiteChanges(ctx, was, site); err != nil {
			return nil, err
		}
	}
	s.reapplySitesForCert(ctx, func(format string, args ...any) { s.log.Info(fmt.Sprintf(format, args...), "cert", name) }, c)
	if certCovers(c.Names, s.cfg.Web.Hostname) {
		if err := s.tls.Reload(); err != nil {
			s.log.Warn("panel certificate reload", "err", err)
		}
	}
	s.mailFollowsCert(ctx, c)
	details := map[string]any{"names": names, "issuer": info.Issuer, "auto_renew": auto, "sites": req.Sites}
	if len(unusable) > 0 {
		details["names_left_out"] = unusable[:min(len(unusable), 20)]
	}
	s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "cert.import", Target: name, IP: requestInfo(ctx).IP, Details: details})
	// The answer says which sites took it: a wildcard goes to the sites it
	// covers (reapplySitesForCert), not to every name under it.
	s.decorateCertUsage(ctx, []*store.Certificate{c})
	return c, nil
}
