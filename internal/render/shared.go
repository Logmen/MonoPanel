package render

import (
	"cmp"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// A shared folder is a folder of one account's site that another account
// writes to. Where it was given without PHP, the site's server block keeps
// three promises about it: PHP in it never runs, nobody but nginx opens what
// lies there, and nginx follows no symlink in it. The first is a rule of the
// templates (NoPHPRule). The other two are for the site's account: whoever
// may rename the entries of a folder may have a name lead elsewhere between
// a look at it and its opening. Apache looks first and opens afterwards, as
// the site's account, and so does nginx where it compares the owners of a
// link and of what it leads to (disable_symlinks if_not_owner); it opens
// every part of a path without following a link at all where it follows none
// (disable_symlinks on). SharedFolders writes the second and the third into
// a block as it was rendered, whatever template it comes of, and the first
// where an override's copy of an older template lacks it.

// NoPHPRule is the location that keeps PHP from running below a folder of
// the docroot.
func (s Site) NoPHPRule(folder string) string { return noPHPHead(folder) + " { return 403; }" }

func noPHPHead(folder string) string { return noPHPHeadOf(regexp.QuoteMeta(folder)) }

func noPHPHeadOf(quoted string) string {
	return "location ~ (?s)^/" + quoted + `/.*\.(?:php|phtml|phar)(?:/|$)`
}

// noPHPNote is the line above every such rule, which tells it from one of
// the site's own.
const noPHPNote = "    # Shared folder: files land here from another account, PHP in it never runs\n"

// sharedCode is the answer nginx gives itself in place of a file of a shared
// folder, to go on in the location that serves it, sharedName (error_page):
// for location /, and the codes and names after it for the others. Nobody
// else uses them.
const (
	sharedCode = 470
	sharedName = "@monopanel_shared"
)

var (
	// staticHeadRe is the head of a location of static files by extension.
	staticHeadRe = regexp.MustCompile(`^location ~\*? ["']?(?:\(\?[a-z]+\))?\\\.\(`)
	// sharedJumpRe is the way of a location to the shared folders' own.
	sharedJumpRe = regexp.MustCompile(`^if \(\$uri ~ "[^"]*"\)$`)
	sharedPageRe = regexp.MustCompile(`^error_page 47\d = ` + sharedName)
)

// SharedFolders is a site's server block in which the folders — absolute
// paths, home the site's account's — are nginx's alone: PHP in them does not
// run, their files are served without a look at any other server, and no
// symlink in them is followed. Which requests are the folders' is asked
// where a location is about to serve a file, so that a location of its own
// for a part of a folder — one that closes it, say — keeps its say. A block
// that has the lines comes out as it is, or with the folders of now; without
// folders it loses them, the rules against PHP among them.
//
// closed are those of the folders the site's Apache would not show to
// everyone: a .htaccess above them, which nginx does not read, asks for a
// password or lets nobody in. nginx answers 403 there, but for the static
// files it serves of every folder of the site.
func SharedFolders(block, home string, folders []string, closed ...string) string {
	var edits []edit
	for _, srv := range statements(block, 0, len(block)) {
		if srv.words == "server" && srv.close > 0 {
			edits = append(edits, sharedEdits(block, srv, path.Clean(home), folders, closed)...)
		}
	}
	return apply(block, edits)
}

// PHPDenied tells whether a site's server block keeps PHP from running in a
// folder (absolute): wherever it serves the folder, it has the rule.
func PHPDenied(block, folder string) bool {
	for _, srv := range statements(block, 0, len(block)) {
		if srv.words != "server" || srv.close == 0 {
			continue
		}
		body := statements(block, srv.open+1, srv.close)
		rel, served := below(rootOf(body), folder)
		if served && !hasNoPHPRule(block, body, rel) {
			return false
		}
	}
	return true
}

// SharedVhost is a site's virtual host in which Apache serves nothing of the
// site's shared folders: an override's copy of an older template lets it.
func (s Site) SharedVhost(vhost string) string {
	end := strings.LastIndex(vhost, "</VirtualHost>")
	if end < 0 {
		return vhost
	}
	var add strings.Builder
	for _, f := range s.NoPHPPaths {
		section := "    <Directory " + s.Docroot + "/" + f + ">\n        AllowOverride None\n        Require all denied\n    </Directory>\n"
		if !strings.Contains(vhost, section) {
			add.WriteString("    # Shared folder: another account writes here; nginx serves it by itself\n" + section)
		}
	}
	return vhost[:end] + add.String() + vhost[end:]
}

// sharedEdits are the changes of one server of the block.
func sharedEdits(block string, srv statement, home string, folders, closed []string) []edit {
	body := statements(block, srv.open+1, srv.close)
	root := rootOf(body)
	served := func(folders []string) (rels []string) {
		for _, f := range folders {
			if rel, ok := below(root, f); ok && !slices.Contains(rels, rel) {
				rels = append(rels, rel)
			}
		}
		return rels
	}
	rels := served(folders)
	var edits []edit
	// What an earlier call wrote goes; what stays is looked at below.
	var kept []statement
	for _, st := range body {
		if st.close > 0 && strings.HasPrefix(st.words, "location ") {
			if first := statements(block, st.open+1, st.close); len(first) > 0 && isSharedJump(block, first[0]) {
				edits = append(edits, edit{at: st.open + 1, end: first[0].end})
			}
		}
		if sharedPageRe.MatchString(st.words) || strings.HasPrefix(st.words, "location "+sharedName) {
			edits = append(edits, edit{at: lineBefore(block, st.start), end: st.end})
			continue
		}
		if from := lineStart(block, st.start); strings.HasSuffix(block[:from], noPHPNote) && strings.HasPrefix(st.words, "location ") &&
			!slices.ContainsFunc(rels, func(rel string) bool { return isNoPHPHead(st.words, rel) }) {
			edits = append(edits, edit{at: from - len(noPHPNote), end: lineEnd(block, st.end)})
			continue
		}
		kept = append(kept, st)
	}
	if len(rels) == 0 {
		return edits
	}

	// The rules against PHP that are missing go before the first location
	// after the site's own directives.
	at := srv.close
	for _, st := range kept {
		switch {
		case strings.HasPrefix(st.words, "include monopanel/sites/"):
			at = srv.close
		case strings.HasPrefix(st.words, "location ") && at == srv.close:
			at = st.start
		}
	}
	var rules strings.Builder
	for _, rel := range rels {
		if !hasNoPHPRule(block, kept, rel) {
			rules.WriteString(noPHPNote + "    " + Site{}.NoPHPRule(rel) + "\n")
		}
	}
	if rules.Len() > 0 {
		edits = append(edits, edit{at: lineStart(block, at), end: lineStart(block, at), text: rules.String()})
	}

	// The locations that serve the site's files hand the folders' over.
	answer := func(rels []string, code int) string {
		quoted := make([]string, len(rels))
		for i, rel := range rels {
			quoted[i] = regexp.QuoteMeta(rel)
		}
		return fmt.Sprintf(`if ($uri ~ "^/(?:%s)(?:/|$)") { return %d; }`, strings.Join(quoted, "|"), code)
	}
	shut := ""
	if rels := served(closed); len(rels) > 0 {
		shut = "        # A .htaccess above it closes it, and nginx reads none.\n        " + answer(rels, 403) + "\n"
	}
	var fence strings.Builder
	others := 0
	for _, st := range kept {
		if st.close == 0 {
			continue
		}
		inner := statements(block, st.open+1, st.close)
		if len(inner) > 0 && isSharedJump(block, inner[0]) {
			inner = inner[1:]
		}
		missing, ok := servesFiles(inner)
		static, dir := staticHeadRe.MatchString(st.words), prefixOf(st.words)
		if !ok || !static && !overlap(dir, rels) {
			continue
		}
		code, name := sharedCode, sharedName
		// A directory's index by hand: nginx's own would send the request
		// through location / once more.
		serve := "try_files $uri ${uri}index.html ${uri}index.htm $uri/ " + missing + ";"
		if static {
			name, serve = name+"_static", "try_files $uri =404;"
		} else if dir != "/" {
			name += "_dir"
		}
		if dir != "/" {
			if others++; others > 9 {
				break
			}
			if code += others; others > 1 {
				name += fmt.Sprint(others)
			}
		}
		sep := " "
		if strings.Contains(block[st.open:st.close], "\n") {
			sep = "\n        "
		}
		edits = append(edits, edit{at: st.open + 1, end: st.open + 1, text: sep + answer(rels, code)})
		fmt.Fprintf(&fence, "\n    error_page %d = %s;\n    location %s {\n", code, name, name)
		if code == sharedCode {
			fence.WriteString("        # Another account writes to these folders: nginx serves them by itself,\n        # files alone, and follows no symlink in them.\n")
		}
		if !static {
			fence.WriteString(shut)
		}
		fmt.Fprintf(&fence, "        disable_symlinks on from=%s;\n        %s\n", home, serve)
		for _, in := range inner {
			if !passesOn(in.words) {
				fence.WriteString("        " + block[in.start:in.end] + "\n")
			}
		}
		fence.WriteString("    }")
	}
	if fence.Len() > 0 {
		at := lineBefore(block, srv.close)
		edits = append(edits, edit{at: at, end: at, text: fence.String()})
	}
	return edits
}

// servesFiles tells whether a location with this body serves the site's
// files, or has the account's Apache serve them, and what answers for a file
// that is not there: the last argument of its try_files, where that is not
// Apache. One that closes something, passes to PHP or to an application
// serves none.
func servesFiles(body []statement) (missing string, ok bool) {
	missing = "=404"
	for _, st := range body {
		words := strings.Fields(st.words)
		switch words[0] {
		case "return", "deny", "internal", "fastcgi_pass", "alias", "root":
			return "", false
		case "try_files":
			if len(words) < 3 || words[1] != "$uri" {
				return "", false
			}
			ok = true
			if last := words[len(words)-1]; last != "@apache" {
				missing = last
			}
		case "include":
			if len(words) == 2 && strings.HasPrefix(words[1], "monopanel/apache/") {
				ok = true
			}
		}
	}
	return missing, ok
}

// passesOn tells whether a directive is about where a request goes on, or
// about what the shared folders' own location says otherwise.
func passesOn(words string) bool {
	name, args, _ := strings.Cut(words, " ")
	switch {
	case name == "try_files", name == "disable_symlinks":
		return true
	case name == "include":
		return strings.HasPrefix(args, "monopanel/apache/") || strings.Contains(args, "proxy") || strings.Contains(args, "fastcgi")
	}
	return strings.HasPrefix(name, "proxy_") || strings.HasPrefix(name, "fastcgi_")
}

// prefixOf is the prefix a location is for, "" for one that asks more of a
// request than how its path begins.
func prefixOf(words string) string {
	dir, _ := strings.CutPrefix(words, "location ")
	dir = strings.TrimPrefix(dir, "^~ ")
	if !strings.HasPrefix(dir, "/") || strings.Contains(dir, " ") {
		return ""
	}
	return dir
}

// overlap tells whether a location for the prefix dir may be asked for what
// lies in one of the folders.
func overlap(dir string, folders []string) bool {
	return dir != "" && slices.ContainsFunc(folders, func(f string) bool {
		return strings.HasPrefix("/"+f+"/", dir) || strings.HasPrefix(dir, "/"+f+"/")
	})
}

func isSharedJump(block string, st statement) bool {
	if st.close == 0 || !sharedJumpRe.MatchString(st.words) {
		return false
	}
	in := statements(block, st.open+1, st.close)
	return len(in) == 1 && strings.HasPrefix(in[0].words, "return 47")
}

// isNoPHPHead tells whether words are the head of the rule against PHP in a
// folder: as NoPHPRule writes it, or as the versions before did, whose dots
// stood for any character.
func isNoPHPHead(words, rel string) bool {
	return words == noPHPHead(rel) || words == noPHPHeadOf(rel)
}

// hasNoPHPRule tells whether a server's body has the rule against PHP in a
// folder.
func hasNoPHPRule(block string, body []statement, rel string) bool {
	return slices.ContainsFunc(body, func(st statement) bool {
		if st.close == 0 || !isNoPHPHead(st.words, rel) {
			return false
		}
		in := statements(block, st.open+1, st.close)
		return len(in) > 0 && in[0].words == "return 403"
	})
}

// rootOf is the root a server's own directives set, "" for none.
func rootOf(body []statement) string {
	for _, st := range body {
		if words := strings.Fields(st.words); len(words) == 2 && words[0] == "root" {
			return path.Clean(strings.Trim(words[1], `"'`))
		}
	}
	return ""
}

// below is a folder's path relative to root, when it lies below it.
func below(root, folder string) (string, bool) {
	if root == "" {
		return "", false
	}
	rel, ok := strings.CutPrefix(path.Clean(folder), strings.TrimSuffix(root, "/")+"/")
	return rel, ok && rel != ""
}

// statement is a directive in the text of an nginx configuration:
// text[start:end], with its semicolon or its block. words is what stands
// before those, its white space single spaces; open and close are the braces
// of its block, 0 without one.
type statement struct {
	start, end  int
	words       string
	open, close int
}

// statements are the directives of text[from:to], those inside a block not
// among them. Text nginx would not read either ends the list.
func statements(text string, from, to int) []statement {
	var out []statement
	for i := skipSpace(text, from, to); i < to; i = skipSpace(text, i, to) {
		end := directiveEnd(text, i, to)
		if end >= to || text[end] == '}' {
			return out
		}
		st := statement{start: i, words: strings.Join(strings.Fields(text[i:end]), " ")}
		if text[end] == '{' {
			st.open = end
			for depth := 1; depth > 0; {
				if end = directiveEnd(text, end+1, to); end >= to {
					return out
				}
				switch text[end] {
				case '{':
					depth++
				case '}':
					depth--
				}
			}
			st.close = end
		}
		st.end = end + 1
		if st.words != "" {
			out = append(out, st)
		}
		i = st.end
	}
	return out
}

// skipSpace is where the next directive begins: after white space and
// comments.
func skipSpace(text string, i, to int) int {
	for ; i < to; i++ {
		switch text[i] {
		case ' ', '\t', '\r', '\n':
		case '#':
			for i < to && text[i] != '\n' {
				i++
			}
		default:
			return i
		}
	}
	return to
}

// directiveEnd is the first ; { or } of nginx's own from i on: one outside
// quotes, comments, escapes and ${names}. to when there is none.
func directiveEnd(text string, i, to int) int {
	for start := true; i < to; i++ {
		c := text[i]
		switch {
		case c == '\\':
			i++
			start = false
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			start = true
		case c == ';' || c == '{' || c == '}' && start:
			return i
		case c == '#' && start:
			for i < to && text[i] != '\n' {
				i++
			}
		case (c == '"' || c == '\'') && start:
			for i++; i < to && text[i] != c; i++ {
				if text[i] == '\\' {
					i++
				}
			}
			start = false
		case c == '$' && i+1 < to && text[i+1] == '{':
			i++
			start = false
		default:
			start = false
		}
	}
	return to
}

// lineStart is where the line of a directive begins, or the directive itself
// when something stands before it on the line.
func lineStart(text string, at int) int {
	i := strings.LastIndexByte(text[:at], '\n') + 1
	if strings.TrimSpace(text[i:at]) != "" {
		return at
	}
	return i
}

// lineEnd is where the line after a directive's end begins, or that end
// itself when something follows it on the line.
func lineEnd(text string, end int) int {
	i := strings.IndexByte(text[end:], '\n')
	if i < 0 || strings.TrimSpace(text[end:end+i]) != "" {
		return end
	}
	return end + i + 1
}

// lineBefore is where the line before that of a directive ends.
func lineBefore(text string, at int) int {
	if i := lineStart(text, at); i > 0 && text[i-1] == '\n' {
		return i - 1
	}
	return at
}

// edit puts text in place of what lies between at and end.
type edit struct {
	at, end int
	text    string
}

func apply(text string, edits []edit) string {
	slices.SortStableFunc(edits, func(a, b edit) int { return cmp.Compare(a.at, b.at) })
	var out strings.Builder
	i := 0
	for _, e := range edits {
		if e.at > i {
			out.WriteString(text[i:e.at])
			i = e.at
		}
		out.WriteString(e.text)
		i = max(i, e.end)
	}
	out.WriteString(text[i:])
	return out.String()
}
