package render

import (
	"strings"
	"testing"
)

// While a CMS is being installed the site answers nobody but the addresses
// given, whatever its block says of itself about access, and the block comes
// out as it was once the site is open again.
func TestClosed(t *testing.T) {
	const rules = "server {\n    # Closed to visitors until the CMS here is installed\n    allow 203.0.113.10;\n    allow 2001:db8::10;\n    deny all;\n    listen "
	for _, mode := range []string{"fpm", "apache"} {
		s := exampleSite(mode)
		s.AllowFrom = []string{"198.51.100.0/24"}
		s.RedirectHTTPS = true
		open := renderSite(t, s)
		closed := Closed(open, true, []string{"203.0.113.10", "2001:db8::10"})
		// The server on port 80 only sends its visitors to https.
		if n := strings.Count(closed, rules); n != 1 || !strings.Contains(closed, rules+"203.0.113.10:443 ssl;") {
			t.Errorf("%s: %d servers are closed, want the one with the files:\n%s", mode, n, closed)
		}
		if i, j := strings.Index(closed, "    deny all;"), strings.Index(closed, "allow 198.51.100.0/24;"); i < 0 || j < i {
			t.Errorf("%s: the site's own list comes first:\n%s", mode, closed)
		}
		if again := Closed(closed, true, []string{"203.0.113.10", "2001:db8::10"}); again != closed {
			t.Errorf("%s: closed twice:\n%s", mode, again)
		}
		if back := Closed(closed, false, nil); back != open {
			t.Errorf("%s: open again:\n%s", mode, back)
		}
		s.RedirectHTTPS = false
		if closed = Closed(renderSite(t, s), true, nil); strings.Count(closed, "server {\n    # Closed to visitors until the CMS here is installed\n    deny all;\n    listen ") != 2 {
			t.Errorf("%s: both servers serve the files:\n%s", mode, closed)
		}
	}
	// An override's block, as somebody else would write it.
	const own = "server { listen 203.0.113.10:80; root /srv/www; location / { satisfy any; } }\n"
	if got := Closed(own, true, nil); got != "server {\n    # Closed to visitors until the CMS here is installed\n    deny all; listen 203.0.113.10:80; root /srv/www; location / { satisfy any; } }\n" {
		t.Errorf("an override's: %q", got)
	}
}
