package render

import (
	"strings"
	"testing"
)

// dovecotListeners reads the unix sockets a dovecot.conf configures: their
// settings by "service/socket".
func dovecotListeners(t *testing.T, conf string) map[string]map[string]string {
	t.Helper()
	out := map[string]map[string]string{}
	var service, socket string
	depth := 0
	for _, l := range strings.Split(conf, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "#") {
			continue
		}
		switch f := strings.Fields(l); {
		case strings.HasSuffix(l, "{"):
			depth++
			if depth == 1 && f[0] == "service" {
				service = f[1]
			}
			if depth == 2 && service != "" && f[0] == "unix_listener" {
				socket = service + "/" + f[1]
				out[socket] = map[string]string{}
			}
		case l == "}":
			depth--
			socket = ""
			if depth == 0 {
				service = ""
			}
		case socket != "":
			key, value, _ := strings.Cut(l, " = ")
			out[socket][key] = value
		}
	}
	if depth != 0 {
		t.Fatalf("unbalanced braces in:\n%s", conf)
	}
	return out
}

// Dovecot's run directory is open to every account of the server, and by
// dovecot's own defaults so are five of the sockets in it (dovecot 2.3.16
// to 2.4.2, doveconf -a). Each is closed here to all but the processes that
// have business with it: root for lmtp, which mail reaches through
// postfix's own listener, and the mail processes for the rest.
func TestDovecotClosesItsOwnSockets(t *testing.T) {
	for _, tmpl := range []string{"mail/dovecot.conf.tmpl", "mail/dovecot24.conf.tmpl"} {
		for name, edit := range map[string]func(*Dovecot){
			"all":                func(*Dovecot) {},
			"no POP3, no TLS":    func(d *Dovecot) { d.POP3, d.TLS = false, false },
			"on localhost alone": func(d *Dovecot) { d.Listen = "127.0.0.1, ::1" },
		} {
			d := exampleDovecot()
			edit(&d)
			conf, err := New("").Render(tmpl, d)
			if err != nil {
				t.Fatal(err)
			}
			got := dovecotListeners(t, conf)
			for socket, user := range map[string]string{
				"lmtp/lmtp":                       "", // root's, as dovecot makes it
				"dns-client/dns-client":           "vmail",
				"imap-urlauth-login/imap-urlauth": "vmail",
				"indexer/indexer":                 "vmail",
				"auth/auth-userdb":                "vmail",
			} {
				l, ok := got[socket]
				if !ok {
					t.Errorf("%s (%s): %s keeps dovecot's default, open to every account", tmpl, name, socket)
					continue
				}
				if l["mode"] != "0600" || l["user"] != user || l["group"] != "" {
					t.Errorf("%s (%s): %s is %v, want mode 0600 and the user %q", tmpl, name, socket, l, user)
				}
			}
			// Postfix's way in stays.
			if l := got["lmtp//var/spool/postfix/private/dovecot-lmtp"]; l["mode"] != "0600" || l["user"] != "postfix" {
				t.Errorf("%s (%s): postfix's LMTP listener is %v", tmpl, name, l)
			}
		}
	}
}
