package api

import (
	"crypto/tls"
)

// panelTLSConfig is the TLS configuration of the panel's own HTTPS port. It
// leaves the key exchange to Go's crypto/tls, whose defaults put the hybrid
// post-quantum X25519MLKEM768 first (Go 1.24 and later) next to X25519 and
// the NIST curves. With mp ssl policy --pq off a connection gets a copy that
// offers the classical groups alone; the switch (tlsPQ) is read per
// connection, so no restart is needed. This is the only place in the panel
// that sets CurvePreferences (TestCurvePreferencesOnlyInPanelTLS): a client
// or server elsewhere that did would leave the hybrid out.
func (s *Server) panelTLSConfig() *tls.Config {
	base := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.tls.GetCertificate, NextProtos: []string{"h2", "http/1.1"}}
	classical := base.Clone()
	classical.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if s.tlsPQ.Load() {
			return nil, nil // the base configuration: Go's default groups
		}
		return classical, nil
	}
	return base
}
