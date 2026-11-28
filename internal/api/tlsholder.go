package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
	"monopanel/internal/config"
	"monopanel/internal/store"
)

// certHolder serves the panel's own TLS certificate and hot-swaps it: an
// issued certificate for web.hostname wins over the self-signed fallback.
type certHolder struct {
	cfg config.Config
	log *slog.Logger
	// mu makes a Reload one step: it may write the self-signed fallback
	// over its files, the key and then the certificate, and it is called
	// from the 12-hour tick, mp site move-ip, certificate jobs and requests,
	// possibly at once. Two at once would rename their keys and certificates
	// into place in turn (A's key, B's key, B's certificate, A's
	// certificate), leaving a pair that does not go together.
	mu   sync.Mutex
	cur  atomic.Pointer[tls.Certificate]
	info atomic.Pointer[apitypes.TLSInfo]
	// files are the certificate and key files served now.
	files atomic.Pointer[[2]string]
	// find names the files of a valid certificate that covers the hostname
	// when the panel has none under its own name (a wildcard: Server's
	// panelCoverFiles); set once, before the first Reload.
	find func() (certPath, keyPath string)
}

func newCertHolder(cfg config.Config, log *slog.Logger) *certHolder {
	return &certHolder{cfg: cfg, log: log}
}

// Reload picks the best certificate available right now: the one of the
// panel's own name, else one that covers it (a wildcard), else self-signed.
func (h *certHolder) Reload() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if name := acme.NormalizeName(h.cfg.Web.Hostname); name != "" {
		dir := filepath.Join(h.cfg.DataDir, "certs", name)
		if h.load(filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")) {
			return nil
		}
		if h.find != nil {
			if certPath, keyPath := h.find(); certPath != "" && h.load(certPath, keyPath) {
				return nil
			}
		}
	}
	certPath, keyPath := h.cfg.TLSCertPath(), h.cfg.TLSKeyPath()
	names := PanelNames(h.cfg)
	if created, err := acme.EnsureSelfSigned(certPath, keyPath, names); err != nil {
		return err
	} else if created {
		h.log.Info("generated self-signed certificate", "cert", certPath)
	} else if acme.SelfSignedFileStale(certPath, keyPath, names) {
		// One of the host's addresses or its name is missing from the
		// panel's own certificate (new.qaj.kz, 2026-11: after mp site
		// move-ip it named the address the host had given up, not the new
		// one, and https://<the new one>:8443 failed the name check even
		// for a client that trusts it): it is made again. Nobody else's
		// certificate is touched, and one that cannot be written keeps
		// being served.
		if err := acme.WriteSelfSigned(certPath, keyPath, names); err != nil {
			h.log.Warn("self-signed certificate: the host's names changed, but it could not be made again", "cert", certPath, "err", err)
		} else {
			h.log.Info("self-signed certificate made again for the host's names and addresses", "cert", certPath, "names", strings.Join(names, ", "))
		}
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	h.set(&cert, "selfsigned", certPath, keyPath)
	return nil
}

// load serves an issued certificate's files if they hold a valid one.
func (h *certHolder) load(certPath, keyPath string) bool {
	cert := validPair(certPath, keyPath)
	if cert == nil {
		return false
	}
	h.set(cert, "acme", certPath, keyPath)
	return true
}

// validPair is the pair of the files if they hold a certificate and its key
// and the certificate has not run out; nil otherwise.
func validPair(certPath, keyPath string) *tls.Certificate {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || !time.Now().Before(leaf.NotAfter) {
		return nil
	}
	cert.Leaf = leaf
	return &cert
}

// PanelServesIssued says whether the panel serves a certificate issued for
// its hostname rather than the self-signed fallback, as Reload picks it: a
// valid one under the hostname's own name, else one in db that covers it (a
// wildcard of an administrator's: systemCertIn) and whose files hold a valid
// pair. mp setup says that the fallback was made again only when it is the
// one served; db nil looks at the first alone.
func PanelServesIssued(ctx context.Context, cfg config.Config, db *store.DB) bool {
	name := acme.NormalizeName(cfg.Web.Hostname)
	if name == "" {
		return false
	}
	dir := filepath.Join(cfg.DataDir, "certs", name)
	if validPair(filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")) != nil {
		return true
	}
	if db == nil {
		return false
	}
	c := systemCertIn(ctx, db, name)
	return c != nil && validPair(c.CertPath, c.KeyPath) != nil
}

// Files are the certificate and key files the panel serves now.
func (h *certHolder) Files() (certPath, keyPath string) {
	if f := h.files.Load(); f != nil {
		return f[0], f[1]
	}
	return h.cfg.TLSCertPath(), h.cfg.TLSKeyPath()
}

func (h *certHolder) set(cert *tls.Certificate, source, path, keyPath string) {
	prev := h.info.Load()
	info := apitypes.TLSInfo{Hostname: h.cfg.Web.Hostname, Source: source}
	if i, err := acme.ParseCertificateFile(path); err == nil {
		info.Certificate = *i
	}
	h.cur.Store(cert)
	h.files.Store(&[2]string{path, keyPath})
	h.info.Store(&info)
	if prev == nil || prev.Source != source || prev.Certificate.Fingerprint != info.Certificate.Fingerprint {
		h.log.Info("panel certificate", "source", source, "subject", info.Certificate.Subject, "issuer", info.Certificate.Issuer, "expires", info.Certificate.NotAfter.Format(time.RFC3339), "sha256", info.Certificate.Fingerprint)
	}
}

// GetCertificate is the tls.Config callback.
func (h *certHolder) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := h.cur.Load(); c != nil {
		return c, nil
	}
	return nil, errors.New("no panel certificate loaded")
}

// Info describes the certificate currently served.
func (h *certHolder) Info() apitypes.TLSInfo {
	if i := h.info.Load(); i != nil {
		return *i
	}
	return apitypes.TLSInfo{Hostname: h.cfg.Web.Hostname}
}
