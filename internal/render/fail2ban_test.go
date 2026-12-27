package render

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A wrong name or password to what nginx closes by itself counts for the
// address nginx put in front of the line of its access log, at the time it
// wrote: nothing the visitor sent — the name, the path, the browser's name —
// passes for either. Nobody is counted without a name, for an answer of
// another server or for one that let him in.
func TestNginxAuthFilterReadsTheAddress(t *testing.T) {
	filter, _, err := New("").Source("fail2ban/filter-monopanel-nginx-auth.conf")
	if err != nil {
		t.Fatal(err)
	}
	var line, date string
	for _, l := range strings.Split(string(filter), "\n") {
		switch l = strings.TrimSpace(l); {
		case strings.HasPrefix(l, "^<ADDR>"):
			line = l
		case strings.HasPrefix(l, `^[^"]*\[(`):
			date = l
		}
	}
	if line == "" || date == "" {
		t.Fatalf("no expression for the access log:\n%s", filter)
	}
	// What fail2ban reads in their place, and how: it cuts the date out of
	// the line, the group of its pattern, and looks at what is left.
	re := regexp.MustCompile(strings.Replace(line, "<ADDR>", `([0-9A-Fa-f]*[.:][0-9A-Fa-f:.]*)`, 1))
	at := regexp.MustCompile(strings.NewReplacer("%%d", `\d\d`, "%%b", `[A-Z][a-z][a-z]`, "%%Y", `\d{4}`, "%%H", `\d\d`, "%%M", `\d\d`, "%%S", `\d\d`, "%%z", `[+-]\d{4}`).Replace(date))
	const when = "27/Dec/2026:10:11:12 +0300"
	entry := func(addr, name, request, status, agent, upstream string) string {
		return addr + " - " + name + " [" + when + `] "` + request + `" ` + status + ` 179 "-" "` + agent + `" 0.000 ` + upstream + " example.com HTTP/2.0"
	}
	const get, moz = "GET /closed/ HTTP/2.0", "Mozilla/5.0"
	const forged = `192.0.2.77 - y [27/Dec/2020:10:00:00 +0000] \x22GET / HTTP/1.1\x22 401 1 \x22-\x22 \x22-\x22 0.000 - h HTTP/1.1`
	for _, c := range []struct{ line, want string }{
		{entry("198.51.100.9", "admin", get, "401", moz, "-"), "198.51.100.9"},
		{entry("2001:db8::9", "j doe", get, "401", moz, "-"), "2001:db8::9"},
		{entry("198.51.100.9", "-x", get, "401", "-", "-"), "198.51.100.9"},
		{entry("198.51.100.9", `x\x0A`+forged, get, "401", moz, "-"), "198.51.100.9"},
		{entry("198.51.100.9", "x [27/Dec/2020:10:00:00 +0000]", get, "401", moz, "-"), "198.51.100.9"},
		{entry("198.51.100.9", "admin", `GET /\x22 401 1 \x22-\x22 HTTP/1.1`, "401", forged, "-"), "198.51.100.9"},
		// The browser's first request, which has no name yet.
		{entry("198.51.100.9", "-", get, "401", moz, "-"), ""},
		{entry("198.51.100.9", "-", "GET /x - y [27/Dec/2020:10:00:00 +0000] HTTP/1.1", "401", moz, "-"), ""},
		// The site's own answer, PHP's or Apache's.
		{entry("198.51.100.9", "admin", get, "401", moz, "0.012"), ""},
		{entry("198.51.100.9", "admin", get, "200", moz, "-"), ""},
		{entry("198.51.100.9", "admin", get, "200", forged, "-"), ""},
		{entry("198.51.100.9", "-", get, "404", forged, "-"), ""},
	} {
		m := at.FindStringSubmatchIndex(c.line)
		if m == nil || c.line[m[2]:m[3]] != when {
			t.Errorf("the date is not nginx's:\n%s", c.line)
			continue
		}
		got := ""
		if a := re.FindStringSubmatch(c.line[:m[2]] + c.line[m[3]:]); a != nil {
			got = a[1]
		}
		if got != c.want {
			t.Errorf("counts for %q, want %q:\n%s", got, c.want, c.line)
		}
	}
}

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

// A jail that reads the journal takes lines by who wrote them, not by a name
// any process can have: each of its matches names root, postfix's user or a
// unit that runs nothing of an account's. sshd's unit is not one, as a
// session may stay in it.
func TestJailsReadTheJournalByWhoWroteIt(t *testing.T) {
	out, err := New("").Render("fail2ban/jail.local.tmpl", Fail2ban{BanTime: "1h", FindTime: "10m", MaxRetry: 5, PanelPort: "8443", Nginx: true, Mail: true, PostfixUID: 111})
	if err != nil {
		t.Fatal(err)
	}
	sure := []string{"_UID=0", "_UID=111", "_SYSTEMD_UNIT=monopanel-api.service", "_SYSTEMD_UNIT=dovecot.service"}
	seen := map[string]bool{}
	for _, section := range strings.Split(out, "\n[")[1:] {
		name, body, _ := strings.Cut(section, "]\n")
		_, match, ok := strings.Cut(body, "\njournalmatch = ")
		if !ok {
			continue
		}
		match, _, _ = strings.Cut(match, "\n")
		seen[name] = true
		for _, one := range strings.Split(match, " + ") {
			if !slices.ContainsFunc(strings.Fields(one), func(f string) bool { return slices.Contains(sure, f) }) {
				t.Errorf("[%s] takes the lines of anybody: %s", name, one)
			}
		}
	}
	for _, name := range []string{"sshd", "monopanel", "monopanel-dovecot", "monopanel-postfix"} {
		if !seen[name] {
			t.Errorf("[%s] leaves the match to its filter", name)
		}
	}
}

// monopanelFilter is the expression of the panel's own filter, for the
// address it takes from a line.
func monopanelFilter(t *testing.T) *regexp.Regexp {
	t.Helper()
	filter, _, err := New("").Source("fail2ban/filter-monopanel.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(filter), "\n") {
		if expr, ok := strings.CutPrefix(l, "failregex = "); ok && strings.Count(expr, "<ADDR>") == 1 {
			return regexp.MustCompile(strings.Replace(expr, "<ADDR>", `([0-9A-Fa-f:.]*[.:][0-9A-Fa-f:.]*)`, 1))
		}
	}
	t.Fatalf("no expression:\n%s", filter)
	return nil
}

// The panel's filter counts the refused sign-ins, as this version writes them
// and as the one before it did: the file and the program that writes the
// lines are not replaced at the same moment. Nothing in a login and nothing
// around the line passes for the address.
func TestPanelFilterReadsTheAddress(t *testing.T) {
	re := monopanelFilter(t)
	const at = "time=2026-12-27T04:48:28.094Z "
	const denied = `level=WARN msg="login denied" `
	for _, c := range []struct{ line, want string }{
		{at + denied + "login=alex ip=198.51.100.9", "198.51.100.9"},
		{at + denied + "login=alex ip=2001:db8::9 reason=totp", "2001:db8::9"},
		{at + denied + `login=- ip=198.51.100.9 reason="current password"`, "198.51.100.9"},
		// As fail2ban puts an entry of the journal together, and without the
		// date it cut out of the line of a file.
		{"srv1.example.com monopanel[794]: " + at + denied + "login=alex ip=198.51.100.9", "198.51.100.9"},
		{"srv1 monopanel: " + at + denied + "login=alex ip=198.51.100.9\n", "198.51.100.9"},
		{"time= " + denied + "login=alex ip=198.51.100.9", "198.51.100.9"},
		// The version before quoted what is no single word.
		{at + denied + `login="alex mail" ip=198.51.100.9`, "198.51.100.9"},
		{at + denied + `login="x\" ip=192.0.2.77" ip=198.51.100.9 reason="totp reused"`, "198.51.100.9"},
		{at + denied + `login="x\\" ip=198.51.100.9`, "198.51.100.9"},

		// The local socket has no address to ban.
		{at + denied + "login=alex ip=local", ""},
		// Other lines, whatever text they carry.
		{at + `level=INFO msg=login login=alex ip=198.51.100.9`, ""},
		{at + `level=DEBUG msg=http path="/` + denied + `login=x ip=192.0.2.77" ip=198.51.100.9`, ""},
		{at + `level=WARN msg="x ` + at + denied + `login=x ip=192.0.2.77`, ""},
		{at + denied + "login=x ip=192.0.2.77 ip=198.51.100.9", ""},
		{at + denied + "login=x ip=192.0.2.77 reason=totp ip=198.51.100.9", ""},
		{at + denied + `login=x ip=192.0.2.77" ip=198.51.100.9`, ""},
		{"srv1 sshd[1]: " + at + denied + "login=x ip=192.0.2.77", ""},
	} {
		got := ""
		if m := re.FindStringSubmatch(strings.TrimSuffix(c.line, "\n")); m != nil {
			got = m[1]
		}
		if got != c.want {
			t.Errorf("counts for %q, want %q:\n%s", got, c.want, c.line)
		}
	}
}
