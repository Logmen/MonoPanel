package tui

import (
	"slices"
	"strings"
	"testing"
)

// An extension switched on whose module is gone (its package removed
// without its ini) is enabled again from the list, which installs the
// package; one without a package to install is only switched off, and one
// switched off without a package has no action at all.
func TestPHPExtMissingModuleActions(t *testing.T) {
	routes := apiRoutes()
	routes["/api/v1/php/versions/8.4/extensions"] = map[string]any{"version": "8.4", "extensions": []map[string]any{
		{"name": "imagick", "enabled": true, "installed": true},
		{"name": "ioncube", "enabled": true, "installed": false, "missing": "/x/ioncube.so"},
		{"name": "memcache", "enabled": true, "installed": false, "missing": "/x/memcache.so", "package": "php8.4-memcache"},
		{"name": "opcache", "enabled": true, "installed": true, "built_in": true},
		{"name": "redis", "enabled": false, "installed": false, "package": "php8.4-redis"},
		{"name": "xgone", "enabled": false, "installed": false, "missing": "/x/xgone.so"},
		{"name": "zip", "enabled": false, "installed": true},
	}}
	m, _ := newTestModel(t, "admin", routes)
	m.push(phpExtScreen(m, "8.4"))
	drive(m, m.loadTop())
	s, ok := m.top().(*listScreen)
	if !ok || len(s.visible()) != 7 {
		t.Fatalf("the extensions: %T", m.top())
	}
	want := map[string]string{"imagick": "php ext disable", "ioncube": "php ext disable", "memcache": "php ext enable", "opcache": "", "redis": "php ext enable", "xgone": "", "zip": "php ext enable"}
	for i, r := range s.visible() {
		s.cursor = i
		v := s.values(true)
		var acts []string
		for _, a := range s.acts {
			if a.key == "e" && a.when(v) {
				acts = append(acts, a.path)
			}
		}
		if w := want[r.cells[0]]; (w == "" && len(acts) > 0) || (w != "" && !slices.Equal(acts, []string{w})) {
			t.Errorf("%s: %v, want %q", r.cells[0], acts, w)
		}
		if r.cells[0] == "memcache" && (!strings.Contains(r.cells[1], "module missing") || !strings.Contains(r.cells[2], "php8.4-memcache")) {
			t.Errorf("memcache's row: %q", r.cells)
		}
	}
}
