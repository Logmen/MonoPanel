package api

import (
	"net/netip"
	"strings"
	"time"
)

// denialLine is the line the panel's fail2ban jail bans by
// (templates/fail2ban/filter-monopanel.conf). It has one form whatever
// log.format and log.level are: that of a warning in the text log, which the
// filter an older panel wrote, or an administrator's own one, matches too.
// The login is what a stranger typed: only characters of a login or a mail
// address stay, so nothing in it reads as another part of the line.
func denialLine(at time.Time, login, ip, reason string) string {
	line := "time=" + at.Format("2006-01-02T15:04:05.000Z07:00") + ` level=WARN msg="login denied" login=` + plainLogin(login) + " ip=" + plainAddr(ip)
	switch {
	case strings.Contains(reason, " "):
		line += ` reason="` + reason + `"`
	case reason != "":
		line += " reason=" + reason
	}
	return line + "\n"
}

func plainLogin(login string) string {
	plain := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("._-@+", r):
			return r
		}
		return '?'
	}, login)
	if plain == "" {
		return "-"
	}
	return plain[:min(len(plain), 64)]
}

// plainAddr is an address as fail2ban takes it: without a zone.
func plainAddr(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return plainLogin(ip)
}

// logDenied writes that line, and the warning itself where the log is JSON:
// whatever reads that one keeps its record. In the text log the line is the
// warning, and a second one would count twice.
func (s *Server) logDenied(login, ip, reason string) {
	s.denials.Write([]byte(denialLine(time.Now(), login, ip, reason))) //nolint:errcheck // the journal is what there is to tell about it
	if s.cfg.Log.Format == "json" {
		args := []any{"login", login, "ip", ip}
		if reason != "" {
			args = append(args, "reason", reason)
		}
		s.log.Warn("login denied", args...)
	}
}
