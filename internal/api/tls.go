package api

import (
	"encoding/hex"
	"net"
	"os"
	"strconv"
	"strings"

	"monopanel/internal/acme"
)

// EnsureSelfSigned creates the panel's fallback certificate (see acme.EnsureSelfSigned).
func EnsureSelfSigned(certPath, keyPath string, names []string) (bool, error) {
	return acme.EnsureSelfSigned(certPath, keyPath, names)
}

// CertFingerprint returns the SHA-256 fingerprint of a PEM certificate.
func CertFingerprint(certPath string) (string, error) {
	info, err := acme.ParseCertificateFile(certPath)
	if err != nil {
		return "", err
	}
	return info.Fingerprint, nil
}

// LocalNames returns the host's names and addresses for the self-signed cert.
// Temporary IPv6 addresses (privacy extensions, which Ubuntu turns on) are
// left out: nobody reaches the panel at one, and they change every day —
// the certificate is made again whenever its names stop being these
// (acme.SelfSignedStale), so each one would bring a new fingerprint.
func LocalNames(extra ...string) []string {
	names := []string{}
	for _, e := range extra {
		if e != "" {
			names = append(names, e)
		}
	}
	if h, err := os.Hostname(); err == nil {
		names = append(names, h)
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		temporary := temporaryIPv6(procIfInet6)
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() && !temporary[ipn.IP.String()] {
				names = append(names, ipn.IP.String())
			}
		}
	}
	return names
}

// procIfInet6 lists the host's IPv6 addresses with their flags.
var procIfInet6 = "/proc/net/if_inet6"

// ifaFTemporary is IFA_F_TEMPORARY of <linux/if_addr.h>.
const ifaFTemporary = 0x01

// temporaryIPv6 reads the temporary IPv6 addresses from path (lines of
// "<32 hex digits> <ifindex> <prefix> <scope> <flags> <name>"); nothing
// when it cannot be read.
func temporaryIPv6(path string) map[string]bool {
	out := map[string]bool{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || len(f[0]) != 32 {
			continue
		}
		raw, err := hex.DecodeString(f[0])
		if err != nil {
			continue
		}
		flags, err := strconv.ParseUint(f[4], 16, 32)
		if err != nil || flags&ifaFTemporary == 0 {
			continue
		}
		out[net.IP(raw).String()] = true
	}
	return out
}
