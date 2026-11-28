package systemd

import "testing"

// A name is completed with .service unless it ends in a unit type, as
// systemctl completes it: php8.4-fpm has a dot and no type, and went on as
// it was — systemd refused it, and journalctl's policy too.
func TestUnitName(t *testing.T) {
	for in, want := range map[string]string{
		"":                             "",
		"nginx":                        "nginx.service",
		"php8.4-fpm":                   "php8.4-fpm.service",
		"php8.4-fpm.service":           "php8.4-fpm.service",
		"php85-php-fpm":                "php85-php-fpm.service",
		"monopanel-api.socket":         "monopanel-api.socket",
		"monopanel-apache@alex":        "monopanel-apache@alex.service",
		"var-www-alex-data-x.mount":    "var-www-alex-data-x.mount",
		"multi-user.target":            "multi-user.target",
		"systemd-tmpfiles-clean.timer": "systemd-tmpfiles-clean.timer",
		"foo.bar":                      "foo.bar.service",
		"nginx.":                       "nginx..service",
	} {
		if got := UnitName(in); got != want {
			t.Errorf("UnitName(%q) = %q, want %q", in, got, want)
		}
	}
	for name, want := range map[string]bool{
		"php8.4-fpm.service": true, "monopanel-apache@alex.service": true, "nginx": false, "-nginx.service": false,
		"nginx .service": false, "a/b.service": false, ".service": false, "x.servicex": false,
	} {
		if got := ValidUnitName(name); got != want {
			t.Errorf("ValidUnitName(%q) = %v", name, got)
		}
	}
}
