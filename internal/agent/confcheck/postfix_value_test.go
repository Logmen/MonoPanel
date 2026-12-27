package confcheck

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path"
	"strconv"
	"strings"
	"testing"
)

// cfExpand puts references in place the way postfix's mac_expand does, with
// the values of params: the text of a value is expanded in turn, a missing
// parameter is empty.
func cfExpand(params map[string]string, v string, depth int) (string, error) {
	if depth > 20 {
		return "", errors.New("a parameter that refers to itself")
	}
	var out strings.Builder
	for v != "" {
		if v[0] != '$' {
			out.WriteByte(v[0])
			v = v[1:]
			continue
		}
		if strings.HasPrefix(v, "$$") {
			out.WriteByte('$')
			v = v[2:]
			continue
		}
		v = v[1:]
		var expr string
		if v != "" && (v[0] == '{' || v[0] == '(') {
			end := map[byte]byte{'{': '}', '(': ')'}[v[0]]
			depth, i := 0, 0
			for ; i < len(v); i++ {
				if v[i] == v[0] {
					depth++
				} else if v[i] == end {
					if depth--; depth == 0 {
						break
					}
				}
			}
			if i == len(v) {
				return "", errors.New("truncated reference")
			}
			expr, v = v[1:i], v[i+1:]
		} else {
			i := 0
			for i < len(v) && (v[i] == '_' || v[i] >= '0' && v[i] <= '9' || v[i] >= 'a' && v[i] <= 'z') {
				i++
			}
			expr, v = v[:i], v[i:]
		}
		op := strings.IndexAny(expr, "?:")
		if op < 0 {
			s, err := cfExpand(params, params[expr], depth+1)
			if err != nil {
				return "", err
			}
			out.WriteString(s)
			continue
		}
		val, err := cfExpand(params, params[expr[:op]], depth+1)
		if err != nil {
			return "", err
		}
		then, other := expr[op+1:], ""
		if strings.HasPrefix(then, "{") {
			i := strings.IndexByte(then, '}')
			rest := then[i+1:]
			then = then[1:i]
			if strings.HasPrefix(rest, ":{") {
				other = rest[2 : len(rest)-1]
			}
		}
		if expr[op] == ':' {
			then, other = other, then
		}
		if val == "" {
			then = other
		}
		s, err := cfExpand(params, then, depth+1)
		if err != nil {
			return "", err
		}
		out.WriteString(s)
	}
	return out.String(), nil
}

// cfForbidden names the first word of an expanded list that opens a file or
// a table root alone may read. A table's name without a slash is a file of
// postfix's queue directory, where only postfix and root make any.
func cfForbidden(v string) string {
	for _, w := range strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(" ,{}", r) }) {
		t := postfixUnwrap(w)
		if strings.HasPrefix(t, "/") {
			p := path.Clean(t)
			if p != "/etc/mailname" && (!under(p, "/etc/postfix") || under(p, "/etc/postfix/monopanel") || p == "/etc/postfix/main.cf" || p == "/etc/postfix/master.cf") {
				return w
			}
		}
		typ, name, ok := strings.Cut(t, ":")
		if !ok || !strings.Contains(name, "/") {
			continue
		}
		p := path.Clean(name)
		if p == "/etc/postfix" || p == "/var/lib/postfix" {
			continue // a directory is no table
		}
		if postfixClientTables[typ] || (postfixFileTables[typ] && !under(p, "/etc/postfix") && !under(p, "/var/lib/postfix") && !strings.HasPrefix(p, "/etc/aliases")) {
			return w
		}
	}
	return ""
}

// Whatever pieces a main.cf is made of: when the check lets it pass, no list
// in it opens a table or a file it should not, once postfix has put the
// parameters' values in place.
func TestPostfixValuesExpanded(t *testing.T) {
	pieces := []string{
		"ci", "dr", "cidr", "cidr:", ":", "/etc/shadow", "/etc/shad", "ow", "/etc/", "shadow", "/", "..", ".", "x", "25", "!", "[", "]",
		",", " ", "{", "}", "proxy:", "debug:", "smtp:", "mysql:", "mys", "ql:", "/etc/postfix/x", "/etc/postfix/monopanel/x", "monopanel/x", "/etc/postfix/main", ".cf", "/etc/mail",
		"$a", "${a}", "$b", "$(b)", "${c}", "$mydomain", "${myhostname}", "$smtpd_tls_key_file", "$mail_name", "$$",
		"$data_directory", "${config_directory}", "${a?ci}", "${b:dr:}", "${a?{x}:{/etc/}}", "${c?$b}", "${mydomain?{cidr}:{}}", "${none?x}", "${none:}",
	}
	keys := []string{"a", "b", "c", "mydomain", "myhostname", "smtpd_tls_key_file", "mail_name"}
	n := 6000
	if s := os.Getenv("MP_TEST_POSTFIX_VALUES"); s != "" {
		n, _ = strconv.Atoi(s)
	}
	r := rand.New(rand.NewPCG(1, 2))
	value := func(max int) string {
		var b strings.Builder
		for range r.IntN(max + 1) {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		return trimBlanks(b.String())
	}
	passed := 0
	for range n {
		params := map[string]string{"data_directory": "/var/lib/postfix", "config_directory": "/etc/postfix"}
		var cf strings.Builder
		for _, k := range keys {
			if r.IntN(3) == 0 {
				continue
			}
			v := value(3)
			if Check(mainCf, []byte(k+" = "+v+"\n")) != nil {
				continue // the file would be refused for this line alone
			}
			params[k] = v
			fmt.Fprintf(&cf, "%s = %s\n", k, v)
		}
		for range 8 {
			v := value(5)
			full := cf.String() + "mynetworks = " + v + "\n"
			if Check(mainCf, []byte(full)) != nil {
				continue
			}
			got, err := cfExpand(params, v, 0)
			if err != nil {
				continue
			}
			passed++
			if w := cfForbidden(got); w != "" {
				t.Fatalf("passes, and mynetworks becomes %q with %q in it:\n%s", got, w, full)
			}
		}
	}
	if passed < n/2 {
		t.Errorf("only %d of the files passed: the pieces say little", passed)
	}
}
