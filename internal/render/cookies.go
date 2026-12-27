package render

import (
	"fmt"
	"regexp"
	"strings"
)

// CookieFilter is the Cookie header a server block hands to the PHP of one
// application: the cookies it names and none of the others the browser sends.
//
// A browser keeps cookies by host name, not by port or by application: what
// the panel, phpMyAdmin or another site of the same name set goes along with
// every request to it, and the application's PHP runs in a hosting account's
// pool. A list of what the application reads holds for the cookies nobody has
// thought of yet; a list of what to take out does not.
type CookieFilter struct {
	Var   string   // the nginx variable that holds the header, without "$"
	Names []string // the cookies the application gets
}

// cookieNameRe is a cookie's name in a filter: letters, digits, "_" and "-",
// which stand for themselves in the regex and the quotes they end up in.
var cookieNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// CookieNameOK says whether a filter can name the cookie.
func CookieNameOK(name string) bool { return cookieNameRe.MatchString(name) }

// cookieMapsNote opens the maps of a filter in a server block's file.
const cookieMapsNote = "# PHP gets these cookies alone; the others a browser sends to this name are not its own."

// Maps are the nginx maps that fill the variable; they stand outside of the
// server block. Every cookie has a map of its own, whose value is the cookie
// as it came with "; " after it, or nothing; the variable is all of them in a
// row. A cookie sent twice — one of a parent domain next to the host's own —
// passes twice: the application sees both, as it would without the filter
// (Roundcube tells the visitor to clear them). A header nginx cannot match
// gives no cookie at all.
func (f CookieFilter) Maps() string {
	var maps, all strings.Builder
	maps.WriteString(cookieMapsNote + "\n")
	for i, name := range f.Names {
		if !CookieNameOK(name) {
			continue
		}
		part := fmt.Sprintf("%s_%d", f.Var, i+1)
		fmt.Fprintf(&maps, `map $http_cookie $%[1]s {
    default "";
    "~(?:^|;\s*)(?<mp_cookie_a>%[2]s=[^;]*).*;\s*(?<mp_cookie_b>%[2]s=[^;]*)" "$mp_cookie_a; $mp_cookie_b; ";
    "~(?:^|;\s*)(?<mp_cookie_a>%[2]s=[^;]*)" "$mp_cookie_a; ";
}
`, part, name)
		all.WriteString("$" + part)
	}
	fmt.Fprintf(&maps, "map $http_cookie $%s {\n    default \"%s\";\n}\n", f.Var, all.String())
	return maps.String()
}

var (
	// fastcgiPassRe is a line of a server block that passes a request to
	// php-fpm, whatever stands before and after it on the line.
	fastcgiPassRe = regexp.MustCompile(`(?m)^([ \t]*)((?:[^#\n]*[\s{;])?)(fastcgi_pass[ \t]+[^;\n]+;)`)
	serverStartRe = regexp.MustCompile(`(?m)^[ \t]*server[ \t]*\{`)
)

// Apply is a server block whose PHP gets the header of the filter: the block
// as this version writes it stays as it is, one of an older version — on disk,
// or from an override copied from its template — gets the filter in place of
// what it had, or where it had none. apacheInclude is the file of an account's
// Apache that a block in Apache mode includes where it proxies there ("" for
// none). A block that passes nothing on, a suspended site's, needs no filter.
func (f CookieFilter) Apply(block, apacheInclude string) string {
	v := regexp.QuoteMeta(f.Var)
	// The lines that hand the variable on, wherever they stand in their
	// location, go and come back next to the pass they belong to: a level
	// that sets one proxy_set_header drops every inherited one, and the
	// include has the others of its level.
	uses := regexp.MustCompile(`(?:\n[ \t]*)?(?:fastcgi_param HTTP_COOKIE|proxy_set_header Cookie) \$` + v + `(?: if_not_empty)?;`)
	out := uses.ReplaceAllString(block, "")
	out = fastcgiPassRe.ReplaceAllString(out, "${1}${2}${3}\n${1}fastcgi_param HTTP_COOKIE $$"+f.Var+" if_not_empty;")
	if apacheInclude != "" {
		include := regexp.MustCompile(`(?m)^([ \t]*)(include[ \t]+` + regexp.QuoteMeta(apacheInclude) + `;)`)
		out = include.ReplaceAllString(out, "${1}${2}\n${1}proxy_set_header Cookie $$"+f.Var+";")
	}
	if !uses.MatchString(out) {
		return block
	}
	maps := regexp.MustCompile(`(?ms)^(?:` + regexp.QuoteMeta(cookieMapsNote) + `\n)?map \$http_cookie \$` + v + `(?:_\d+)? \{\n.*?^\}\n`)
	at := maps.FindStringIndex(out)
	out = maps.ReplaceAllString(out, "")
	if at == nil {
		if at = serverStartRe.FindStringIndex(out); at == nil {
			at = []int{0}
		}
	}
	return out[:at[0]] + f.Maps() + out[at[0]:]
}
