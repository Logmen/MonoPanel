package confcheck

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// The values of main.cf and of master.cf's -o. Daemons open the tables
// ("type:name") and the files ("/file" in a list) a value names in their
// start-up, as root, and some report what they cannot parse: cidr and the
// address lists quote it into the mail log. postfix expands references to
// other parameters, of any name, before it looks at a value, so a table can
// be spelled out over several of them. The rule: a table and a file of a
// list lie where root alone writes, or are the panel's tables; the few
// parameters that take another path are known by name, and nothing may refer
// to them; a reference stands where, whatever its value, it cannot complete
// the name of a table or a file.

// postfixFileTables are the lookup table types that read a file of their
// own: it is in /etc/postfix, /etc/aliases or postfix's data directory, like
// the panel's.
var postfixFileTables = map[string]bool{
	"btree": true, "cdb": true, "cidr": true, "dbm": true, "hash": true, "lmdb": true, "pcre": true, "regexp": true,
	"sdbm": true, "texthash": true,
}

// postfixClientTables read a configuration file of their own and hand it
// to a client library (MySQL's option files load plugins); the panel uses
// none of them.
var postfixClientTables = map[string]bool{
	"ldap": true, "memcache": true, "mongodb": true, "mysql": true, "pgsql": true, "sqlite": true,
}

// postfixWrappers stand before a table's type and open that table.
var postfixWrappers = []string{"proxy:", "debug:"}

var (
	postfixTablePathRe = regexp.MustCompile(`^(/etc/postfix/[A-Za-z0-9_./-]+|/etc/aliases|/var/lib/postfix/[A-Za-z0-9_.-]+)$`)
	postfixListFileRe  = regexp.MustCompile(`^/etc/postfix/[A-Za-z0-9_./-]+$`)
	// postfixPathParamRe are the parameters of postfix whose value is a path
	// (or a socket) and nothing else: the certificates and keys lie where
	// the panel or the administrator keeps them.
	postfixPathParamRe = regexp.MustCompile(`^((smtpd|smtp|lmtp|tlsproxy)_tls|tlsproxy_client)_(d|ec)?(cert|key)_file$` +
		`|^((smtpd|smtp|lmtp|tlsproxy)_tls|tlsproxy_client)_(chain_files|cafile|capath|trust_anchor_file|dh512_param_file|dh1024_param_file)$` +
		`|^(smtpd|smtp|lmtp)_sasl_path$` +
		`|^(tls_random_source|tls_random_exchange_name|smtp_tlsrpt_socket_name)$` +
		// These have a rule of their own in postfixParam.
		`|^(virtual_mailbox_base|maillog_file|maillog_file_prefixes|tls_config_file|bounce_template_file)$`)
	postfixWordRe     = regexp.MustCompile(`^[A-Za-z0-9_]*$`)
	postfixPlainAltRe = regexp.MustCompile(`^[A-Za-z0-9_.-]*$`)
)

// postfixFixedDirs are postfix's own directories: main.cf may only repeat
// the distribution's value (postfixDistro) or not name them at all, so a
// reference to one is that path.
var postfixFixedDirs = map[string]string{
	"config_directory": postfixDir, "meta_directory": postfixDir, "data_directory": "/var/lib/postfix",
	"queue_directory": "/var/spool/postfix", "command_directory": "/usr/sbin",
}

// postfixTexts are the parameters postfix prints or takes character by
// character, never for a list or a table: a "$" or a "/" in them means
// nothing more.
var postfixTexts = map[string]bool{
	"smtpd_banner": true, "postscreen_greet_banner": true, "mail_name": true, "mail_version": true, "mail_release_date": true,
	"syslog_name": true, "smtpd_reject_footer": true, "postscreen_reject_footer": true, "default_rbl_reply": true,
	"undisclosed_recipients_header": true, "command_expansion_filter": true, "execution_directory_expansion_filter": true,
	"forward_expansion_filter": true, "smtpd_expansion_filter": true, "recipient_delimiter": true,
	"milter_macro_v": true, "milter_macro_daemon_name": true, "milter_macro_defaults": true,
}

// postfixHostNames are the parameters that may stand inside a longer word
// (localhost.$mydomain, [smtp.$mydomain]:587): postfixHostValue keeps their
// own values to plain names.
var postfixHostNames = map[string]bool{"myhostname": true, "mydomain": true}

// cfPart is a piece of a word of a postfix value: plain text, or a
// reference to another parameter.
type cfPart struct {
	text string   // plain text; for a reference, how it is written
	ref  bool     // a reference
	name string   // the parameter a plain reference names, in lower case
	alts []string // the texts a conditional reference may stand for
}

// cfWord is a word of a value as postfix splits it: at blanks, commas and
// the braces of inline:{…}, unionmap:{…} and pipemap:{…}. A reference's own
// braces stay in the word.
type cfWord struct {
	text  string // as it is written
	parts []cfPart
}

// spelled is the word with postfix's own directories in place.
func spelled(parts []cfPart) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.text)
	}
	return b.String()
}

// postfixWords splits a value into words. An error is a reference this check
// cannot read.
func postfixWords(v string) ([]cfWord, error) {
	var out []cfWord
	var cur cfWord
	var lit strings.Builder
	endLit := func() {
		if lit.Len() > 0 {
			cur.parts = append(cur.parts, cfPart{text: lit.String()})
			lit.Reset()
		}
	}
	flush := func() {
		endLit()
		if len(cur.parts) > 0 {
			out = append(out, cur)
		}
		cur = cfWord{}
	}
	for i := 0; i < len(v); {
		switch ch := v[i]; {
		case ch == ' ' || ch == '\t' || ch == ',' || ch == '{' || ch == '}':
			flush()
			i++
		case strings.HasPrefix(v[i:], "$$"):
			// "$$" is a plain "$".
			lit.WriteByte('$')
			cur.text += "$$"
			i += 2
		case ch == '$':
			p, n, err := postfixReference(v[i:])
			if err != nil {
				return nil, err
			}
			if dir := postfixFixedDirs[p.name]; dir != "" {
				lit.WriteString(dir)
			} else {
				endLit()
				p.text = v[i : i+n]
				cur.parts = append(cur.parts, p)
			}
			cur.text += v[i : i+n]
			i += n
		default:
			lit.WriteByte(ch)
			cur.text += v[i : i+1]
			i++
		}
	}
	flush()
	return out, nil
}

// postfixReference reads the reference v begins with: $name, ${name},
// $(name), and the conditional forms ${name?text}, ${name:text},
// ${name?{text}:{text}} and ${{a} == {b} ? {text} : {text}}, whose texts
// postfix expands in turn. n is its length.
func postfixReference(v string) (p cfPart, n int, err error) {
	p.ref = true
	if len(v) < 2 || (v[1] != '{' && v[1] != '(') {
		for n = 1; n < len(v) && postfixWordRe.MatchString(v[n:n+1]); n++ {
		}
		if n == 1 {
			return p, 0, fmt.Errorf("a \"$\" without a name: %w", errUnreadable)
		}
		p.name = strings.ToLower(v[1:n])
		return p, n, nil
	}
	inner, rest, ok := postfixBalanced(v[1:])
	if !ok {
		return p, 0, fmt.Errorf("a reference that does not end: %w", errUnreadable)
	}
	n = len(v) - len(rest)
	bad := fmt.Errorf("the reference %s: %w", printable(v[:n]), errUnreadable)
	inner = trimBlanks(inner)
	if inner != "" && postfixWordRe.MatchString(inner) {
		p.name = strings.ToLower(inner)
		return p, n, nil
	}
	if strings.HasPrefix(inner, "{") {
		// A comparison: only the texts it chooses between matter.
		_, after, ok := postfixBalanced(inner)
		if !ok {
			return p, 0, bad
		}
		i := strings.IndexByte(after, '{')
		if i < 0 {
			return p, 0, bad
		}
		if _, inner, ok = postfixBalanced(after[i:]); !ok {
			return p, 0, bad
		}
	} else {
		inner = strings.TrimLeft(inner, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
	}
	inner = trimBlanks(inner)
	if inner == "" || (inner[0] != '?' && inner[0] != ':') {
		return p, 0, bad
	}
	then := inner[0] == '?'
	text, after, ok := postfixAlternative(inner[1:])
	if !ok {
		return p, 0, bad
	}
	p.alts = []string{text, ""}
	if then && strings.HasPrefix(after, ":") {
		if p.alts[1], after, ok = postfixAlternative(after[1:]); !ok {
			return p, 0, bad
		}
	}
	if after != "" {
		return p, 0, bad
	}
	return p, n, nil
}

// postfixAlternative reads a text of a conditional reference: in braces, or
// everything to the end.
func postfixAlternative(s string) (text, rest string, ok bool) {
	t := trimBlanks(s)
	if !strings.HasPrefix(t, "{") {
		return s, "", true
	}
	text, rest, ok = postfixBalanced(t)
	return trimBlanks(text), trimBlanks(rest), ok
}

// postfixBalanced splits s, which begins with an opening brace or
// parenthesis, into what is between the pair and what follows it.
func postfixBalanced(s string) (inner, rest string, ok bool) {
	open, end := s[0], byte('}')
	if open == '(' {
		end = ')'
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case open:
			depth++
		case end:
			if depth--; depth == 0 {
				return s[1:i], s[i+1:], true
			}
		}
	}
	return "", "", false
}

// postfixOnePath reads a value that is one path or name: $data_directory and
// its like are put in place, any other reference is not followed.
func postfixOnePath(v string) (string, bool) {
	words, err := postfixWords(v)
	if err != nil || len(words) != 1 || words[0].text != v || len(words[0].parts) != 1 || words[0].parts[0].ref {
		return "", false
	}
	return words[0].parts[0].text, true
}

// postfixTakesPath reports whether the parameter key holds a path or a text
// for people: its value is not read as a list, so no reference may bring it
// into one.
func postfixTakesPath(key string) bool {
	_, distro := postfixDistro[key]
	return postfixTexts[key] || postfixPathParamRe.MatchString(key) ||
		((distro || postfixDenied[key] != "") && (strings.HasSuffix(key, "_directory") || strings.HasSuffix(key, "_path")))
}

// postfixValue checks the tables and files the value of key names.
func postfixValue(key, what, v string) error {
	words, err := postfixWords(v)
	if postfixTakesPath(key) {
		// A lone "$" is text there, and a path is what it takes.
		for _, w := range words {
			if err := postfixTable(what, w.text); err != nil {
				return err
			}
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if postfixHostNames[key] {
		return postfixHostValue(what, v, words)
	}
	for _, w := range words {
		if err := postfixWord(what, w); err != nil {
			return err
		}
	}
	return nil
}

// postfixHostValue keeps myhostname and mydomain plain names, which nothing
// can be made of where another value has them inside a word: one word, with
// no separator beside it.
func postfixHostValue(what, v string, words []cfWord) error {
	ok := v == "" || (len(words) == 1 && words[0].text == v)
	for _, w := range words {
		for _, p := range w.parts {
			ok = ok && (postfixHostNames[p.name] || (!p.ref && !strings.ContainsAny(p.text, ":/!$()")))
		}
	}
	if !ok {
		return notAllowed(fmt.Sprintf("%s = %s", what, v), "other values have the name inside their words; it is one plain name")
	}
	return nil
}

// postfixWord checks one word of a value.
func postfixWord(what string, w cfWord) error {
	// "!" excludes what follows in a list, and a wrapper opens the table
	// after it.
	parts := w.parts
	if !parts[0].ref {
		first := postfixUnwrap(parts[0].text)
		if parts = parts[1:]; first != "" {
			parts = append([]cfPart{{text: first}}, parts...)
		}
		if len(parts) == 0 {
			return nil
		}
	}
	text := spelled(parts)
	if err := postfixTable(what, text); err != nil {
		return err
	}
	if typ, _, ok := strings.Cut(text, ":"); ok && postfixFileTables[typ] {
		return nil // the whole of it has been read
	}
	refs := false
	for _, p := range parts {
		if !p.ref {
			continue
		}
		refs = true
		if p.name != "" && postfixTakesPath(p.name) {
			return notAllowed(fmt.Sprintf("%s: %s", what, w.text), "$%s is a path or a text of its own; as a part of another value it would be read as a list, and the file it names with it", p.name)
		}
		for _, alt := range p.alts {
			if err := postfixValue("", what, alt); err != nil {
				return err
			}
		}
	}
	switch {
	case !refs:
		if strings.HasPrefix(text, "/") && !postfixListFile(text) {
			return notAllowed(fmt.Sprintf("%s file %s", what, text), "the daemons read a file named in a list as root, with the tables it names in turn, and report what they cannot parse; such a file is root's own in %s, and the panel's tables there have their type before them", postfixDir)
		}
	case len(parts) == 1:
		// "$name" alone: the words of its value have been checked.
	case !postfixGlued(parts):
		return notAllowed(fmt.Sprintf("%s: %s", what, w.text), "with another parameter's value in it the word could name any table or file; \"$name\" stands alone there, $myhostname and $mydomain inside a name, and $data_directory/<name> after a table's type")
	}
	return nil
}

// postfixGlued reports whether a word of references and text cannot turn
// into a table or a file, whatever the references stand for.
func postfixGlued(parts []cfPart) bool {
	// A value of any words: what is before it must end the type already
	// (smtp:, [), and only a port or a closing bracket may follow it (:587,
	// ]:587) — text would complete the name of a file, and a path would be a
	// word of its own after a separator at the end of the value.
	for i, p := range parts {
		if !p.ref || postfixPlain(p) {
			continue
		}
		var before, after string
		for j, q := range parts {
			switch {
			case j == i:
			case q.ref:
				return false // two values next to each other can be anything
			case j < i:
				before += q.text
			default:
				after += q.text
			}
		}
		return !strings.HasPrefix(before, "/") && (before == "" || !postfixWordRe.MatchString(before)) &&
			(after == "" || after[0] == ':' || after[0] == ']') && !strings.Contains(after, "/")
	}
	// Plain names and nothing else: the word with them left out, and with
	// some in their place.
	const mark = "\x01"
	var empty, full string
	for _, p := range parts {
		if p.ref {
			full += mark
			continue
		}
		empty += p.text
		full += p.text
	}
	empty = postfixUnwrap(empty)
	typ, _, table := strings.Cut(empty, ":")
	if strings.HasPrefix(empty, "/") || (table && (postfixFileTables[typ] || postfixClientTables[typ])) {
		return false
	}
	typ, name, table := strings.Cut(full, ":")
	return !table || !strings.Contains(typ, mark) || !postfixWordRe.MatchString(strings.ReplaceAll(typ, mark, "")) || !strings.Contains(name, "/")
}

// postfixPlain reports whether a reference stands for a plain name: one of
// the host names, or a conditional between plain texts (${stress?10}).
func postfixPlain(p cfPart) bool {
	if p.name != "" {
		return postfixHostNames[p.name]
	}
	for _, alt := range p.alts {
		if !postfixPlainAltRe.MatchString(alt) {
			return false
		}
	}
	return true
}

// postfixUnwrap drops the "!" and the wrappers before a table.
func postfixUnwrap(t string) string {
	for {
		s := strings.TrimLeft(t, "!")
		for _, w := range postfixWrappers {
			s = strings.TrimPrefix(s, w)
		}
		if s == t {
			return t
		}
		t = s
	}
}

// postfixTable checks a word that spells out a table's type.
func postfixTable(what, t string) error {
	t = postfixUnwrap(t)
	typ, name, ok := strings.Cut(t, ":")
	switch {
	case !ok:
	case postfixClientTables[typ]:
		return notAllowed(fmt.Sprintf("%s table %s", what, t), "the %s client reads the table's configuration file and the options it names (plugins included)", typ)
	case postfixFileTables[typ]:
		if hasDotDot(name) || !postfixTablePathRe.MatchString(name) {
			return notAllowed(fmt.Sprintf("%s table %s", what, t), "the daemons open their tables as root and report lines they cannot parse; the tables are in /etc/postfix, /etc/aliases or the data directory")
		}
	}
	return nil
}

// postfixListFile allows the files a list may name: an administrator's own
// in /etc/postfix, and Debian's /etc/mailname. Not the panel's tables nor
// main.cf and master.cf: their text is the API's, and a list reads the
// tables a line of it names.
func postfixListFile(t string) bool {
	p := path.Clean(t)
	if p == "/etc/mailname" {
		return true
	}
	return !hasDotDot(t) && postfixListFileRe.MatchString(p) && !under(p, postfixDir+"/monopanel") && p != postfixDir+"/monopanel" &&
		p != postfixDir+"/main.cf" && p != postfixDir+"/master.cf"
}
