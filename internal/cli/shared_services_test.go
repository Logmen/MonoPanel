package cli

import (
	"net/http"
	"strings"
	"testing"
)

// mp stack memcached shows who connects to the service besides its settings,
// --allow and --deny change that alone, and --json keeps the fields it had.
func TestSharedServiceCommands(t *testing.T) {
	access := map[string]any{"service": "memcached", "installed": true, "address": "127.0.0.1:11211", "accounts": []string{"alex", "bob"}, "others": []string{"carol"}, "table": "loaded", "refused": 3}
	routes := map[string]fakeResp{
		"GET /stack/memcached":        {body: map[string]any{"installed": true, "memory_mb": 128, "max_connections": 1024}},
		"PUT /stack/memcached":        {body: map[string]any{"installed": true, "memory_mb": 256, "max_connections": 1024}},
		"GET /stack/memcached/access": {body: access},
		"PUT /stack/memcached/access": {body: access},
		"GET /stack/sphinx/access":    {body: map[string]any{"service": "sphinx", "installed": true, "address": "127.0.0.1:9306", "accounts": []string{}, "others": []string{"alex"}, "table": "missing"}},
		"PUT /stack/sphinx/access":    {body: map[string]any{"service": "sphinx", "installed": true, "address": "127.0.0.1:9306", "accounts": []string{"alex"}, "others": []string{}, "table": "loaded"}},
	}
	has := func(what, out string, err error, want ...string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s does not say %q:\n%s", what, w, out)
			}
		}
	}
	f := newFakeAPI(t, routes)
	out, err := mp(t, "", "stack", "memcached")
	has("mp stack memcached", out, err, "128 MB", "accounts:    alex, bob\n", "refused:     carol\n", "read and change everything", "Refused since the table was loaded: 3")
	f.none(t, http.MethodPut, "/stack/memcached")
	f.none(t, http.MethodPut, "/stack/memcached/access")

	f = newFakeAPI(t, routes)
	out, err = mp(t, "", "stack", "memcached", "--allow", "carol", "--deny", "bob")
	has("--allow and --deny", out, err, "alex, bob")
	f.none(t, http.MethodPut, "/stack/memcached")
	wantBody(t, f.call(t, http.MethodPut, "/stack/memcached/access"), map[string]any{"allow": []any{"carol"}, "deny": []any{"bob"}})

	f = newFakeAPI(t, routes)
	out, err = mp(t, "", "stack", "memcached", "--memory-mb", "256")
	has("--memory-mb", out, err, "256 MB")
	f.none(t, http.MethodPut, "/stack/memcached/access")

	out, err = mp(t, "", "--json", "stack", "memcached")
	has("--json", out, err, `"memory_mb": 128`, `"access": {`)

	out, err = mp(t, "", "stack", "sphinx")
	has("mp stack sphinx", out, err, "installed, 127.0.0.1:9306", "accounts:    nobody\n", "WARNING", "systemctl reload-or-restart monopanel-guard")
	f = newFakeAPI(t, routes)
	out, err = mp(t, "", "stack", "sphinx", "--allow", "alex")
	has("mp stack sphinx --allow", out, err, "accounts:    alex\n")
	wantBody(t, f.call(t, http.MethodPut, "/stack/sphinx/access"), map[string]any{"allow": []any{"alex"}})

	// A panel of an older version has the settings alone.
	delete(routes, "GET /stack/memcached/access")
	newFakeAPI(t, routes)
	out, err = mp(t, "", "stack", "memcached")
	has("an older panel", out, err, "128 MB")
}
