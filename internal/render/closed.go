package render

import (
	"regexp"
	"strings"
)

// closedNote is the line above the access rules Closed writes, which tells
// them from the site's own.
const closedNote = "\n    # Closed to visitors until the CMS here is installed\n"

var closedRe = regexp.MustCompile(regexp.QuoteMeta(closedNote) + `(?:    allow \S+;\n)*    deny all;`)

// Closed is a site's server block that answers nobody but the addresses in
// except: the site while a CMS is being installed in it, whose installer
// takes whoever opens it for its administrator. Every server of the block
// that serves the site's files gets the rules, ahead of all it says itself
// about who may come — nginx goes by the first rule that fits —, so that a
// block of an override is closed as well. A location with rules of its own
// keeps them: the certificate authorities' checks go on. Without closed the
// block loses the rules again.
func Closed(block string, closed bool, except []string) string {
	block = closedRe.ReplaceAllString(block, "")
	if !closed {
		return block
	}
	var rules strings.Builder
	rules.WriteString(closedNote)
	for _, addr := range except {
		rules.WriteString("    allow " + addr + ";\n")
	}
	rules.WriteString("    deny all;")
	var edits []edit
	for _, srv := range statements(block, 0, len(block)) {
		if srv.words == "server" && srv.close > 0 && rootOf(statements(block, srv.open+1, srv.close)) != "" {
			edits = append(edits, edit{at: srv.open + 1, end: srv.open + 1, text: rules.String()})
		}
	}
	return apply(block, edits)
}
