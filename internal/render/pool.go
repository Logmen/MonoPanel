package render

import (
	"regexp"
	"strings"
)

// quietPoolLines keep the messages of a pool's PHP from the web server.
const quietPoolLines = ";; PHP's messages go to its own error log, not to the web server's as well\nphp_admin_flag[fastcgi.logging] = off\n"

var (
	poolHeadRe    = regexp.MustCompile(`(?m)^[ \t]*\[([^\]\n]+)\][^\n]*(?:\n|\z)`)
	poolLoggingRe = regexp.MustCompile(`(?m)^[ \t]*php_admin_(?:flag|value)\[fastcgi\.logging\][ \t]*=[ \t]*"?([A-Za-z0-9]*)"?[ \t]*(?:;[^\n]*)?$`)
)

// QuietPool is a php-fpm configuration whose pools send nothing of what PHP
// has to say to the web server: nginx writes it into its own error log as it
// is, line breaks included, so that code of a site would write lines of its
// own there. PHP's error log (error_log) has the messages all the same. The
// built-in templates have the line; an override's copy of an older one gets
// it here, where php-fpm takes it before any other of the pool: of two it
// goes by the first.
func QuietPool(conf string) string {
	heads := poolHeadRe.FindAllStringSubmatchIndex(conf, -1)
	var edits []edit
	for i, h := range heads {
		end := len(conf)
		if i+1 < len(heads) {
			end = heads[i+1][0]
		}
		if strings.TrimSpace(conf[h[2]:h[3]]) == "global" {
			continue
		}
		if m := poolLoggingRe.FindStringSubmatch(conf[h[1]:end]); m != nil {
			switch strings.ToLower(m[1]) {
			case "off", "no", "false", "0":
				continue
			}
		}
		text := quietPoolLines
		if h[1] == len(conf) && !strings.HasSuffix(conf, "\n") {
			text = "\n" + text
		}
		edits = append(edits, edit{at: h[1], end: h[1], text: text})
	}
	return apply(conf, edits)
}
