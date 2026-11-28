package api

import (
	"encoding/hex"
	"net"
	"os"
	"strconv"
	"strings"

	"monopanel/internal/acme"
	"monopanel/internal/config"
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

// PanelNames are the names and addresses the panel's self-signed
// certificate carries: web.hostname, the address web.listen binds when it
// names one, and the host's (LocalNames). The listen address goes in
// whatever its interface: a panel bound to its WireGuard address (wg0,
// which LocalNames leaves out) is opened at that address and nowhere else.
func PanelNames(cfg config.Config) []string {
	return LocalNames(cfg.Web.Hostname, listenAddr(cfg.Web.Listen))
}

// listenAddr is the IP address of web.listen ("10.8.0.1:8443"), "" when it
// binds every address (":8443", "0.0.0.0:8443", "[::]:8443") or names none.
func listenAddr(listen string) string {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// LocalNames returns the host's names and addresses for the self-signed cert.
// Temporary IPv6 addresses (privacy extensions, which Ubuntu turns on) are
// left out: nobody reaches the panel at one, and they change every day —
// the certificate is made again whenever one of these is missing from it
// (acme.SelfSignedStale), so each one would bring a new fingerprint. So are
// the addresses of virtual interfaces (virtualIface): a container's bridge
// or a tunnel comes and goes, and nobody opens the panel at it (unless the
// panel listens on it: PanelNames).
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
	return append(names, hostAddrs(interfaceAddrs(), temporaryIPv6(procIfInet6))...)
}

// ifaceAddrs are the addresses of one network interface.
type ifaceAddrs struct {
	name  string
	addrs []net.Addr
}

// interfaceAddrs lists the host's interfaces with their addresses.
func interfaceAddrs() []ifaceAddrs {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]ifaceAddrs, 0, len(ifaces))
	for _, i := range ifaces {
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		out = append(out, ifaceAddrs{name: i.Name, addrs: addrs})
	}
	return out
}

// hostAddrs are the addresses of ifaces the panel's certificate names: not
// loopback, link-local or temporary ones, and none of a virtual interface.
func hostAddrs(ifaces []ifaceAddrs, temporary map[string]bool) []string {
	var out []string
	for _, i := range ifaces {
		if virtualIface(i.name) {
			continue
		}
		for _, a := range i.addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() && !temporary[ipn.IP.String()] {
				out = append(out, ipn.IP.String())
			}
		}
	}
	return out
}

// virtualIfacePrefixes start the names of interfaces that come and go with
// what runs on the host: Docker's bridges (docker0, br-<id> of a compose
// project) and veth pairs, the bridges of Podman, libvirt, LXC, LXD and
// Incus, the networks of Kubernetes and k3s (cni0, flannel.1, Calico's
// cali*, vxlan.calico, Cilium's, kube-ipvs0 with every service address),
// tunnels and VPNs (tun and Calico's tunl0, tap, WireGuard, Tailscale,
// ZeroTier). An address of one is no name of the host's: each time it
// appeared the panel's certificate was made again, and browsers that had
// accepted it warned again. Loopback is not here: its own addresses are left
// out as loopback, and another one bound to lo (a load balancer's VIP, a
// routed /32) is the host's like any other.
var virtualIfacePrefixes = []string{
	"docker", "br-", "veth", "virbr", "podman", "lxcbr", "lxdbr", "incusbr",
	"cni", "flannel", "cali", "vxlan", "cilium", "kube-ipvs",
	"tun", "tap", "wg", "tailscale", "zt",
}

func virtualIface(name string) bool {
	for _, p := range virtualIfacePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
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
