package render

import (
	"errors"
	"regexp"
	"strings"
)

// A proxy site's backend goes into its server block as it is stored, as the
// one argument of proxy_pass: http://<address>:<port> of this host or of a
// private network, or http://unix:<socket>:, a plain path with nothing after
// the colon that ends it. nginx reads ; { } $ # and quotes as its own
// syntax, and a path after the colon as the URI it sends the backend; a
// socket's path has none of them. The API stores a backend in one of the two
// forms only (CheckBackend); a row an older panel stored may hold another,
// and the renderer leaves it out (RenderSet), so that the server block says
// nothing but what its template does.
var (
	backendTCPRe  = regexp.MustCompile(`^http://(127\.0\.0\.1|localhost|10\.[0-9.]+|192\.168\.[0-9.]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9.]+):[0-9]{2,5}$`)
	backendUnixRe = regexp.MustCompile(`^http://unix:(/[A-Za-z0-9._/@+-]+):$`)
)

// ErrBackend is CheckBackend's answer to a backend in neither form.
var ErrBackend = errors.New("a backend is http://<address>:<port> of this host or a private network (http://127.0.0.1:3000), or http://unix:<socket>: with a plain path of letters, digits and ._/@+- without \"..\" and nothing after the last colon (http://unix:/var/www/alex/data/app.sock:)")

// CheckBackend refuses a backend that is not in one of the two forms a
// server block may pass requests to.
func CheckBackend(backend string) error {
	if backendTCPRe.MatchString(backend) || BackendSocket(backend) != "" {
		return nil
	}
	return ErrBackend
}

// BackendSocket is the path of the unix socket a backend names, "" for a
// TCP one and for one in neither form.
func BackendSocket(backend string) string {
	m := backendUnixRe.FindStringSubmatch(backend)
	if m == nil || strings.Contains(m[1], "..") {
		return ""
	}
	return m[1]
}

// plainBackend leaves the backend of a site out of its render when it is in
// neither form, whichever template is asked for — an override too: the
// built-in one answers 503 then, and one that writes proxy_pass all the same
// writes it without a target, which nginx -t refuses.
func plainBackend(data any) any {
	switch s := data.(type) {
	case Site:
		if s.Backend != "" && CheckBackend(s.Backend) != nil {
			s.Backend = ""
		}
		return s
	case *Site:
		if s != nil && s.Backend != "" && CheckBackend(s.Backend) != nil {
			c := *s
			c.Backend = ""
			return &c
		}
	}
	return data
}
