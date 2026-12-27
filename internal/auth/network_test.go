package auth

import "testing"

func TestNetwork(t *testing.T) {
	for ip, want := range map[string]string{
		"203.0.113.9":               "203.0.113.9",
		"::ffff:203.0.113.9":        "203.0.113.9",
		"2001:db8:1:2::1":           "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:1:2:3":   "2001:db8:1:2::/64",
		"2001:db8:1:3::1":           "2001:db8:1:3::/64",
		"fe80::1%eth0":              "fe80::/64",
		"127.0.0.1":                 LoopbackNetwork,
		"127.8.9.10":                LoopbackNetwork,
		"::1":                       LoopbackNetwork,
		"::ffff:127.0.0.1":          LoopbackNetwork,
		"local":                     "",
		"":                          "",
		"unknown":                   "",
		"203.0.113.9:443":           "",
		"2001:db8:1:2::1%eth0; ip=": "2001:db8:1:2::/64",
	} {
		if got := Network(ip); got != want {
			t.Errorf("Network(%q) = %q, want %q", ip, got, want)
		}
	}
}
