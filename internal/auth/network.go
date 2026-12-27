package auth

import "net/netip"

// LoopbackNetwork is Network of every address of the server's own loopback.
const LoopbackNetwork = "loopback"

// Network is what the sign-in limits count as one client, and what an
// account's usual places are remembered by: an IPv4 address as it is, the /64
// of an IPv6 one — whoever has one address of it has them all — and one name
// for the loopback, where a local process picks any source address of
// 127.0.0.0/8. "" for what is no address (the local socket has none).
func Network(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	addr = addr.WithZone("").Unmap()
	switch {
	case addr.IsLoopback():
		return LoopbackNetwork
	case addr.Is4():
		return addr.String()
	}
	// The error is one of a prefix too long for the address: 64 fits.
	p, err := addr.Prefix(64)
	if err != nil {
		return ""
	}
	return p.String()
}
