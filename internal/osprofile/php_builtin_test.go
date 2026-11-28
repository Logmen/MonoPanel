package osprofile

import (
	"slices"
	"testing"
)

// sodium is a package of its own in Sury for 7.0–7.2 only; from 7.3 it is
// compiled into php<v>-common, and php8.5-sodium, which the list used to
// offer for install, is in no repository. Remi compiles sockets in from 8.5
// (Debian's 8.5 still ships sockets.ini), opcache from 8.5 on both.
func TestPHPBuiltInExtensions(t *testing.T) {
	for v, want := range map[string]struct {
		sodiumPkg bool
		builtIn   []string
	}{
		"5.6": {false, nil},
		"7.0": {true, nil},
		"7.2": {true, nil},
		"7.3": {false, []string{"sodium"}},
		"8.4": {false, []string{"sodium"}},
		"8.5": {false, []string{"sodium", "opcache"}},
	} {
		l := suryLayout(v)
		if got := slices.Contains(l.ExtraPackages, "php"+v+"-sodium"); got != want.sodiumPkg {
			t.Errorf("sury %s: php%s-sodium among the packages: %v, want %v (%v)", v, v, got, want.sodiumPkg, l.ExtraPackages)
		}
		if !slices.Equal(l.BuiltInExtensions, want.builtIn) {
			t.Errorf("sury %s: built in %v, want %v", v, l.BuiltInExtensions, want.builtIn)
		}
	}
	for v, want := range map[string][]string{"7.4": nil, "8.4": nil, "8.5": {"opcache", "sockets"}} {
		if l := remiLayout(v); !slices.Equal(l.BuiltInExtensions, want) {
			t.Errorf("remi %s: built in %v, want %v", v, l.BuiltInExtensions, want)
		}
	}
}
