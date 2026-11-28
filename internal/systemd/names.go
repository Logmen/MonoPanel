package systemd

import (
	"regexp"
	"strings"
)

// unitTypeNames are the suffixes that make a name a unit name: what systemd
// itself takes for the unit's type (systemd.unit(5)).
var unitTypeNames = []string{"service", "socket", "device", "mount", "automount", "swap", "target", "path", "timer", "slice", "scope"}

// unitNameRe is the shape of a unit name the panel passes on: a name of
// letters, digits and _ . @ : \ - (systemd escapes everything else in unit
// names as \xNN), starting with a letter, digit or _, and a type.
var unitNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:\\-]*\.(service|socket|device|mount|automount|swap|target|path|timer|slice|scope)$`)

// HasUnitType reports whether name ends in one of the unit types, as in
// nginx.service or monopanel-api.socket.
func HasUnitType(name string) bool {
	dot := strings.LastIndexByte(name, '.')
	if dot <= 0 {
		return false
	}
	suffix := name[dot+1:]
	for _, t := range unitTypeNames {
		if suffix == t {
			return true
		}
	}
	return false
}

// UnitName is a unit name the way systemctl completes what it is given:
// ".service" is added to a name that does not end in a unit type, dot or
// not — php8.4-fpm is php8.4-fpm.service, as `systemctl status php8.4-fpm`
// takes it, and nginx is nginx.service. A dot alone does not make a type: a
// test for one sent php8.4-fpm on as it was, and systemd refused it ("is
// neither a valid invocation ID nor unit name"). An empty name stays empty.
func UnitName(name string) string {
	if name == "" || HasUnitType(name) {
		return name
	}
	return name + ".service"
}

// ValidUnitName reports whether name is a full unit name of the shape the
// panel passes on (UnitName gives one for any name of these characters).
func ValidUnitName(name string) bool {
	return unitNameRe.MatchString(name)
}
