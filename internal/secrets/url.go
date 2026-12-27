package secrets

import (
	"regexp"
	"strings"
)

// Hidden stands where a secret was, in what is shown and logged.
const Hidden = "***"

// secretParam matches the names of query parameters whose values are secrets
// as a rule: token, access_token, api_key, sig, password, auth, …
var secretParam = regexp.MustCompile(`(?i)token|secret|passw|pwd|key|sig|auth|cred`)

// ShowURL is an address as it is shown and logged: the password in it, in an
// http(s) address a user name that stands alone before the @ (a token given as
// one), and the values of parameters named like a secret read ***. The rest
// stays as it was typed, restic's prefix before the scheme included.
// What is no URL with a host — a path, restic's sftp:user@host:/dir, which
// has no password — comes back as it is.
func ShowURL(raw string) string { return hideInURL(raw, false) }

// LogURL is ShowURL for logs, which more people read than the settings: the
// long random parts of the path go too, the way chat services put the token
// of an address there (/services/T00/B00/<token>, /bot<token>/sendMessage).
func LogURL(raw string) string { return hideInURL(raw, true) }

// InURL tells whether an address carries a secret ShowURL hides.
func InURL(raw string) bool { return ShowURL(raw) != raw }

func hideInURL(raw string, path bool) string {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return raw
	}
	// As url.Parse reads it: the authority ends at the first of these, and
	// the last @ in it ends the user name and the password.
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	host, tail := rest[:end], rest[end:]
	if at := strings.LastIndex(host, "@"); at >= 0 {
		user, pass, both := strings.Cut(host[:at], ":")
		switch {
		case both && pass != "":
			host = user + ":" + Hidden + host[at:]
		case user != "" && (strings.EqualFold(scheme, "https") || strings.EqualFold(scheme, "http")):
			host = Hidden + host[at:]
		}
	}
	tail, fragment, hasFragment := strings.Cut(tail, "#")
	dir, query, hasQuery := strings.Cut(tail, "?")
	if path {
		parts := strings.Split(dir, "/")
		for i, p := range parts {
			if longToken(p) {
				parts[i] = string([]rune(p)[:4]) + Hidden
			}
		}
		dir = strings.Join(parts, "/")
	}
	out := scheme + "://" + host + dir
	if hasQuery {
		params := strings.Split(query, "&")
		for i, p := range params {
			if name, value, _ := strings.Cut(p, "="); value != "" && secretParam.MatchString(name) {
				params[i] = name + "=" + Hidden
			}
		}
		out += "?" + strings.Join(params, "&")
	}
	if hasFragment {
		out += "#" + fragment
	}
	return out
}

// longToken tells a part of a path that reads like a random token from a
// word: 16 characters and more, letters and digits both.
func longToken(p string) bool {
	return len(p) >= 16 && strings.ContainsAny(p, "0123456789") && strings.ContainsFunc(p, func(r rune) bool {
		return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z'
	})
}
