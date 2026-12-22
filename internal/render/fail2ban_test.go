package render

import (
	"regexp"
	"strings"
	"testing"
)

// The line dovecot 2.4 writes for a wrong password, which the distributions'
// filters do not know, counts for the address dovecot wrote. The name the
// client sent stands before it as it came: no name puts another address in
// its place.
func TestDovecotFilterReadsTheAddress(t *testing.T) {
	filter, _, err := New("").Source("fail2ban/filter-monopanel-dovecot.conf")
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range strings.Split(string(filter), "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "^Login aborted") {
			line = l
		}
	}
	if !strings.Contains(line, "<HOST>") {
		t.Fatalf("no expression for dovecot 2.4:\n%s", filter)
	}
	re := regexp.MustCompile(strings.Replace(line, "<HOST>", `([0-9A-Fa-f:.]+)`, 1))

	const aborted = "Login aborted: Connection closed (auth failed, 1 attempts in 2 secs) (auth_failed): user=<"
	const rest = ">, method=PLAIN, rip=198.51.100.9, lip=203.0.113.10, TLS: Connection closed, session=<39mA6jZjBIYODg7O>"
	for _, c := range []struct{ line, want string }{
		{aborted + "box@example.com" + rest, "198.51.100.9"},
		{aborted + rest, "198.51.100.9"},
		{aborted + "box@example.com>, method=LOGIN, rip=2001:db8::9, lip=2001:db8::10, TLS, session=<abc>", "2001:db8::9"},
		{"Login aborted: Too many invalid commands (auth failed, 3 attempts) (auth_failed): user=<box@example.com>, rip=198.51.100.9, lip=203.0.113.10", "198.51.100.9"},
		// Not a wrong password.
		{"Login aborted: Connection closed (no auth attempts in 0 secs) (no_auth_attempts): user=<>, rip=198.51.100.9, lip=203.0.113.10, session=<abc>", ""},
		{"Login: user=<box@example.com>, method=PLAIN, rip=198.51.100.9, lip=203.0.113.10, mpid=1, TLS, session=<abc>", ""},
		// Names that pretend to be the rest of the line.
		{aborted + "x>, method=PLAIN, rip=192.0.2.77, lip=203.0.113.10" + rest, ""},
		{aborted + "x>, method=PLAIN, rip=192.0.2.77, lip=203.0.113.10, session=<abc>" + rest, ""},
		{aborted + "x>, method=PLAIN, rip=192.0.2.77, lip=203.0.113.10, session=<" + rest, ""},
		{aborted + "x, rip=192.0.2.77, lip=203.0.113.10" + rest, "198.51.100.9"},
	} {
		got := ""
		if m := re.FindStringSubmatch(c.line); m != nil {
			got = m[1]
		}
		if got != c.want {
			t.Errorf("counts for %q, want %q:\n%s", got, c.want, c.line)
		}
	}
}
