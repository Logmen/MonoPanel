package confcheck

import (
	"fmt"
	"path"
	"strings"
)

// Apache: the parent process runs as root. It loads modules and libraries,
// starts piped loggers and RewriteMap programs, opens the logs, writes the
// pid file, the scoreboard and the mutexes, and reads every Include. The
// panel writes the configuration of each account's Apache
// (apache_instance.go): its httpd.conf, the virtual hosts and the custom
// directives; administrators extend them through template overrides. Up to
// 0.8.19 it wrote a shared httpd.conf and its include for the distribution's
// Apache; what is left of them it only removes, and the agent writes nothing
// else in Apache's directories. Directives are case-insensitive, ${VAR} is
// expanded in the whole line before it is read, and a backslash at the end of
// a line joins the next one: the check reads the lines the same way.

// apacheRoot is the ServerRoot of an account's Apache.
const apacheRoot = "/etc/apache2"

func isApache(p string) bool { return underAny(p, apacheRoot, "/etc/httpd") }

// apacheDenied are directives that act as root in the parent, or make the
// children run as another account, and that nothing the panel writes uses.
var apacheDenied = map[string]string{
	"loadmodule":         "the root parent loads the module",
	"loadfile":           "the root parent loads the library",
	"serverroot":         "it moves every relative path, includes and logs included",
	"pidfile":            "root writes the pid file wherever it says",
	"scoreboardfile":     "root creates the scoreboard file wherever it says",
	"mutex":              "root creates the lock files wherever it says",
	"coredumpdirectory":  "the panel never sets it",
	"defaultruntimedir":  "root creates its files there",
	"chrootdir":          "the panel never sets it",
	"scriptsock":         "root removes and creates the socket wherever it says",
	"suexec":             "it switches users for CGI",
	"suexecusergroup":    "it runs CGI as the account it names",
	"assignuserid":       "mpm-itk serves requests as the account it names",
	"assignuseridexpr":   "mpm-itk serves requests as the account it names",
	"assigngroupidexpr":  "mpm-itk serves requests as the group it names",
	"limituidrange":      "mpm-itk lets requests run as other accounts",
	"limitgidrange":      "mpm-itk lets requests run as other groups",
	"enablecapabilities": "mpm-itk keeps root's capabilities",
	"ruidgid":            "mod_ruid2 serves requests as the account it names",
	"rgroups":            "mod_ruid2 adds groups to requests",
	"rdocumentchroot":    "mod_ruid2 chroots as root",
	"rmode":              "mod_ruid2 switches users",
	"rminuidgid":         "mod_ruid2 lowers the lowest account",
	"rdefaultuidgid":     "mod_ruid2 serves requests as the account it names",
	"sslcryptodevice":    "it loads an OpenSSL engine into the root parent",
	"use":                "mod_macro builds directives from arguments, a LoadModule included",
	// mod_ldap's shared cache: the root parent removes what is at the path
	// and creates its segment file there.
	"ldapsharedcachefile": "the root parent removes and creates the file it names",
	"phpinidir":           "mod_php reads its php.ini there as root, with the extensions it loads",
}

// apacheDeniedPrefixes are modules that run embedded code or programs as
// root or as accounts of their choosing (mod_md runs its notify commands and
// keeps its store where it says).
var apacheDeniedPrefixes = []string{"perl", "lua", "python", "wsgi", "passenger", "fcgid", "jk", "md"}

type apLine struct {
	n    int
	text string
}

func checkApache(c *checker, p string, content []byte) error {
	// The distribution's Apache, where an administrator runs one, has every
	// module of its packages and pools that run as its own account: a file
	// it reads could start a program with a plain ScriptAlias.
	if !under(p, ApacheInstanceRoot) {
		return notAllowed("writing "+p, "the panel writes the accounts' own Apaches alone, below %s; the distribution's Apache reads the files elsewhere", ApacheInstanceRoot)
	}
	if confDirBelow(p, apacheRoot) {
		return notAllowed("writing "+p, "a directory named *.conf matches the panel's IncludeOptional patterns, and Apache then reads every file in it as configuration")
	}
	// The READMEs the panel leaves next to the virtual hosts are read like
	// configuration too: an Include of a directory, or of a pattern that
	// matches one, makes Apache read every file in it, a README included.
	if !strings.HasSuffix(p, ".conf") && path.Base(p) != "README" {
		return notAllowed("writing "+p, "the panel writes *.conf files to Apache's directories; other files there (envvars, magic, *.load) are read or sourced as root")
	}
	inst, err := c.apacheInstance(p)
	if err != nil {
		return err
	}
	// The account's backend secret has one form (apache_backend.go).
	if inst.kind == instBackend {
		return checkApacheBackend(p, content)
	}
	// A README of an account's Apache is included by nothing; were it, it
	// would be read as custom directives, and is checked as those.
	if inst.kind == instReadme {
		inst.kind = instCustom
	}
	lines, err := apacheLines(content)
	if err != nil {
		return err
	}
	for _, l := range lines {
		if err := atLine(l.n, c.apacheLine(inst, l.text)); err != nil {
			return err
		}
	}
	if err := apacheLateIf(inst, lines); err != nil {
		return err
	}
	if err := apacheRewriteGuard(inst, lines); err != nil {
		return err
	}
	if inst.kind == instMain {
		return apacheMainBackend(inst, lines)
	}
	return nil
}

// apacheLines joins continuation lines the way ap_cfg_getline does (a
// backslash right before the line feed is dropped together with it) and
// drops blank lines and comments.
func apacheLines(content []byte) ([]apLine, error) {
	raw, err := textLines(content)
	if err != nil {
		return nil, err
	}
	var out []apLine
	for i := 0; i < len(raw); i++ {
		n := i + 1
		text := raw[i]
		// A line ends with a line feed unless it is the last one.
		for strings.HasSuffix(text, "\\") && i+1 < len(raw) {
			i++
			text = text[:len(text)-1] + raw[i]
		}
		// cfg_trim_line trims apr_isspace; textLines has refused every such
		// character but the space and the tab.
		text = trimBlanks(text)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		out = append(out, apLine{n: n, text: text})
	}
	return out, nil
}

// apName takes the first word off a line, the directive's name or a section's
// opening or closing tag. ap_build_config_sub drops a ">" that ends it, of any
// line but a closing tag, before it looks the directive up: "LoadModule>" is
// LoadModule, "<IfModule>" a section.
func apName(line *string) string {
	name := apWord(line)
	if len(name) < 2 || name[1] != '/' {
		name = strings.TrimSuffix(name, ">")
	}
	return name
}

func (c *checker) apacheLine(inst *apacheInst, line string) error {
	// Only an account's backend.conf tests the header nginx proves itself
	// with: set early, an <If> would find it there; unset early, every
	// request would be denied; copied into a log or a variable, the secret
	// would go where the account reads it.
	if namesBackendHeader(line) {
		return notAllowed("Apache line naming "+ApacheBackendHeader, "only the backend.conf of an account's Apache names it, which checks the secret nginx sends")
	}
	if strings.Contains(line, "${") {
		// apache2 -f reads no envvars: ${APACHE_LOG_DIR} would stay as it is
		// written, and a variable that is defined could only be one a
		// Define made, spelling whatever it was made to.
		return notAllowed("an Apache variable in "+inst.path, "an account's Apache reads no envvars and defines nothing")
	}
	rest := line
	name := apName(&rest)
	lname := strings.ToLower(name)
	what := fmt.Sprintf("Apache directive %q", name)
	switch {
	case strings.HasPrefix(lname, "</"):
		return nil
	case strings.HasPrefix(lname, "<"):
		section := strings.TrimPrefix(lname, "<")
		switch {
		case section == "macro":
			return notAllowed("Apache section <Macro>", "mod_macro builds directives from arguments, a LoadModule included")
		case section == "perl" || section == "lua":
			return notAllowed(fmt.Sprintf("Apache section <%s>", section), "it runs embedded code in the root parent")
		}
		return nil
	}
	args := apWords(rest)
	// The httpd.conf sets, with the exact values, what is refused everywhere
	// else (LoadModule, PidFile, Mutex, ServerRoot …); the logs go to the
	// account's own directory.
	if handled, err := c.apacheInstanceLine(inst, name, lname, args); handled {
		return err
	}
	if why, ok := apacheDenied[lname]; ok {
		return notAllowed(what, "%s", why)
	}
	for _, pre := range apacheDeniedPrefixes {
		if strings.HasPrefix(lname, pre) {
			return notAllowed(what, "the module runs embedded code or programs as root or as accounts of its choosing")
		}
	}
	for _, a := range args {
		// Piped logs of every module (mod_log_config, mod_log_forensic,
		// mod_security's SecAuditLog2, mod_jk) and SSLPassPhraseDialog start
		// the program behind "|" from the root parent; exec: does the same
		// for SSLPassPhraseDialog and SSLRandomSeed.
		if strings.HasPrefix(a, "|") {
			return notAllowed(fmt.Sprintf("%s %s", name, a), "a piped argument is a program the root parent starts")
		}
		if strings.HasPrefix(strings.ToLower(a), "exec:") {
			return notAllowed(fmt.Sprintf("%s %s", name, a), "exec: runs a program as root at start")
		}
	}
	switch lname {
	case "rewritemap":
		if len(args) >= 2 && strings.HasPrefix(strings.ToLower(args[1]), "prg:") {
			return notAllowed(fmt.Sprintf("RewriteMap %s %s", args[0], args[1]), "a prg: map is a program the root parent starts")
		}
		return nil
	case "sslpassphrasedialog":
		if len(args) == 1 && args[0] == "builtin" {
			return nil
		}
		return notAllowed(fmt.Sprintf("SSLPassPhraseDialog %s", strings.Join(args, " ")), "exec: and | run a program as root at start")
	case "sslrandomseed":
		for _, a := range args {
			if strings.HasPrefix(strings.ToLower(a), "exec:") {
				return notAllowed(fmt.Sprintf("SSLRandomSeed %s", a), "exec: runs a program as root at start")
			}
		}
		return nil
	case "typesconfig", "mimemagicfile", "remoteiptrustedproxylist", "remoteipinternalproxylist":
		// The root parent reads these files while it parses, and mod_remoteip
		// quotes the token it cannot read ("RemoteIP: Error parsing IP …")
		// into the error apachectl -t prints, which the agent hands back.
		if len(args) == 1 {
			v := args[0]
			if !strings.HasPrefix(v, "/") {
				v = apacheRoot + "/" + v
			}
			if p, ok := absPath(v); ok && (p == "/etc/mime.types" || under(p, apacheRoot)) {
				return nil
			}
		}
		return notAllowed(fmt.Sprintf("%s %s", name, strings.Join(args, " ")), "the root parent reads it and reports its lines")
	}
	// Shared-memory and DBM caches (SSL, sessions, authn, cache) are files
	// the root parent creates where they say.
	for _, a := range args {
		kind, rest, ok := strings.Cut(a, ":")
		switch strings.ToLower(kind) {
		case "shmcb", "dbm", "shm":
			if !ok {
				continue
			}
			p := rest
			if i := strings.IndexByte(p, '('); i >= 0 {
				p = p[:i]
			}
			if v, ok := absPath(p); !ok || !underAny(v, "/run/apache2", "/var/run/apache2") {
				return notAllowed(fmt.Sprintf("%s %s", name, a), "root creates the cache file; it belongs in the web server's run directory")
			}
		}
	}
	return nil
}

// apSpace is apr_isspace, which ap_getword_conf splits words at (textLines
// leaves only the space and the tab of it).
const apSpace = " \t\n\v\f\r"

// apWord is ap_getword_conf: a quoted or bare word, quotes and the
// backslashes before them removed.
func apWord(line *string) string {
	s := strings.TrimLeft(*line, apSpace)
	if s == "" {
		*line = ""
		return ""
	}
	var res string
	if q := s[0]; q == '"' || q == '\'' {
		end := 1
		for end < len(s) && s[end] != q {
			if s[end] == '\\' && end+1 < len(s) && (s[end+1] == q || s[end+1] == '\\') {
				end += 2
			} else {
				end++
			}
		}
		res = apSubstring(s[1:min(end, len(s))], q)
		if end < len(s) {
			end++
		}
		s = s[end:]
	} else {
		end := strings.IndexAny(s, apSpace)
		if end < 0 {
			end = len(s)
		}
		res = apSubstring(s[:end], 0)
		s = s[end:]
	}
	*line = strings.TrimLeft(s, apSpace)
	return res
}

// apSubstring is substring_conf: "\\" and, in quotes, the escaped quote
// lose their backslash.
func apSubstring(s string, q byte) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\\' || (q != 0 && s[i+1] == q)) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func apWords(s string) []string {
	var out []string
	for {
		w := apWord(&s)
		if w == "" && s == "" {
			return out
		}
		out = append(out, w)
	}
}
