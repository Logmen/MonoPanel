package web

// These tests read the web UI's sources the way a reviewer would, for the
// mistakes svelte-check cannot see: text that Svelte's compiler quietly
// changes, inputs that refuse a value without saying why, the server's
// default paths written into the page where the server may have others, raw
// UTC timestamps shown as local time, and the same field under two names.

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// sources are the files under src with the given suffixes, by their path
// relative to src.
func sources(t *testing.T, suffixes ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir("src", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		for _, s := range suffixes {
			if strings.HasSuffix(p, s) {
				b, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				rel, _ := filepath.Rel("src", p)
				out[filepath.ToSlash(rel)] = string(b)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatalf("no %v under src", suffixes)
	}
	return out
}

var hidden = regexp.MustCompile(`(?s)<script[^>]*>.*?</script>|<style[^>]*>.*?</style>|<!--.*?-->`)

// markup is a Svelte file with its scripts, styles and comments blanked out
// (every character but the line breaks a space): what is left is the
// template, at the same offsets.
func markup(src string) string {
	return hidden.ReplaceAllStringFunc(src, func(m string) string {
		return strings.Map(func(r rune) rune {
			if r == '\n' {
				return r
			}
			return ' '
		}, m)
	})
}

func lineAt(src string, off int) int { return strings.Count(src[:off], "\n") + 1 }

// closing finds the brace that closes the one at open, past nested braces
// and quoted strings.
func closing(src string, open int) int {
	depth := 0
	for i := open; i < len(src); i++ {
		switch c := src[i]; c {
		case '\'', '"', '`':
			if j := strings.IndexByte(src[i+1:], c); j >= 0 {
				i += j + 1
			}
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

var (
	blockOpen  = regexp.MustCompile(`\{(#if|:else|#each|#key|#await|:then|:catch|#snippet)\b`)
	blockClose = regexp.MustCompile(`\{(/if|/each|/key|/await|/snippet|:else|:then|:catch)\b`)
)

// Svelte 5 drops the whitespace at the start and the end of a block's
// content: "{t('a')}{#if b} <span>…" renders the two texts glued together
// (the schedule hint of the backups page read "…поднимется.Пояс сервера").
// A space meant to stay is written as {' '}.
func TestBlocksKeepTheirSpaces(t *testing.T) {
	for name, src := range sources(t, ".svelte") {
		m := markup(src)
		for _, loc := range blockOpen.FindAllStringIndex(m, -1) {
			end := closing(m, loc[0])
			if end < 0 {
				continue
			}
			rest := m[end+1:]
			if trimmed := strings.TrimLeft(rest, " \t"); len(trimmed) < len(rest) && trimmed != "" && trimmed[0] != '\n' && trimmed[0] != '\r' {
				t.Errorf("%s:%d: the space after %s is dropped by Svelte; write {' '} if it must stay", name, lineAt(m, loc[0]), m[loc[0]:end+1])
			}
		}
		for _, loc := range blockClose.FindAllStringIndex(m, -1) {
			before := m[:loc[0]]
			if trimmed := strings.TrimRight(before, " \t"); len(trimmed) < len(before) && trimmed != "" && !strings.HasSuffix(trimmed, "\n") {
				t.Errorf("%s:%d: the space before %s is dropped by Svelte; write {' '} if it must stay", name, lineAt(m, loc[0]), m[loc[0]:loc[1]])
			}
		}
	}
}

// inputTags are the <input …> tags of a template with their offsets.
func inputTags(m string) (tags []string, offs []int) {
	for i := 0; ; {
		j := strings.Index(m[i:], "<input")
		if j < 0 {
			return tags, offs
		}
		start := i + j
		end, depth := start, 0
		for ; end < len(m); end++ {
			c := m[end]
			if c == '{' {
				depth++
			} else if c == '}' {
				depth--
			} else if c == '"' && depth == 0 {
				if k := strings.IndexByte(m[end+1:], '"'); k >= 0 {
					end += k + 1
				}
			} else if c == '>' && depth == 0 {
				break
			}
		}
		tags, offs = append(tags, m[start:min(end+1, len(m))]), append(offs, start)
		i = end
	}
}

// A field with a pattern the browser checks says which values it takes: the
// browser shows the title beside its own "match the requested format", which
// on its own names nothing (the login and database name fields did that).
func TestPatternInputsSayWhatTheyTake(t *testing.T) {
	pattern := regexp.MustCompile(`\spattern=`)
	title := regexp.MustCompile(`\stitle=`)
	n := 0
	for name, src := range sources(t, ".svelte") {
		m := markup(src)
		tags, offs := inputTags(m)
		for i, tag := range tags {
			if !pattern.MatchString(tag) {
				continue
			}
			n++
			if !title.MatchString(tag) {
				t.Errorf("%s:%d: an input with a pattern and no title: %s", name, lineAt(m, offs[i]), tag)
			}
		}
	}
	if n == 0 {
		t.Fatal("no input with a pattern found: the scan is broken")
	}
}

// The server's directories are its configuration's — www_root, log_dir,
// log.audit_file — and the page shows what the API says: an account's home,
// a site's owner's home, the audit file. /var/www stays only as the last
// fallback of a value the API left out.
func TestNoDefaultServerPathsInThePages(t *testing.T) {
	fallback := regexp.MustCompile("\\|\\|\\s*[`'\"]$")
	for name, src := range sources(t, ".svelte", ".ts") {
		if strings.HasPrefix(name, "lib/i18n/") {
			continue
		}
		for i := 0; ; {
			j := strings.Index(src[i:], "/var/www")
			if j < 0 {
				break
			}
			at := i + j
			if !fallback.MatchString(src[max(0, at-8):at]) {
				t.Errorf("%s:%d: /var/www written into the page: take the path from the API (a home), keeping /var/www for a fallback after ||", name, lineAt(src, at))
			}
			i = at + 1
		}
	}
	for name, src := range sources(t, ".ts") {
		if strings.HasPrefix(name, "lib/i18n/msgs/") && strings.Contains(src, "/var/log/monopanel") {
			t.Errorf("%s names /var/log/monopanel: the log files are where the configuration puts them; take the path from the API", name)
		}
	}
}

// The API's times are UTC (RFC 3339 with Z); the pages show them in the
// browser's zone through when() or a Date. Cutting the string shows UTC as if
// it were local time (the file manager's Modified column did).
func TestTimesAreNotCutFromTheString(t *testing.T) {
	cut := regexp.MustCompile(`replace\('T', ' '\)|(mtime|_at|_until)\b[^;\n]{0,20}\.(slice|substring|substr)\(`)
	// The server's own clock, shown in the server's zone and labelled so.
	allowed := map[string]string{"routes/settings/+page.svelte": "serverTime"}
	for name, src := range sources(t, ".svelte", ".ts") {
		for _, loc := range cut.FindAllStringIndex(src, -1) {
			line := src[strings.LastIndexByte(src[:loc[0]], '\n')+1:]
			line = line[:strings.IndexByte(line+"\n", '\n')]
			if w, ok := allowed[name]; ok && strings.Contains(line, w) {
				continue
			}
			t.Errorf("%s:%d: a time cut from the API's string: %s", name, lineAt(src, loc[0]), strings.TrimSpace(line))
		}
	}
}

// A table cell whose text stays on one line (truncate, whitespace-nowrap) is
// as wide as its text up to its max-width: a max-w-md does not cut it at the
// width the card has left, the table grows past the card instead (Jobs and
// Audit did at 1280 px). Such a text may break at any character and is
// clamped to one line (line-clamp-1 break-all): the cell then has no minimum
// width of its own, and the table shares out what the card has.
func TestCappedCellsDoNotHoldTheirWidth(t *testing.T) {
	td := regexp.MustCompile(`<td\b[^>]*\bclass="[^"]*(^|\s)max-w-(xs|sm|md|lg|xl|[2-7]xl|\[[^\]]+\])(\s|")`)
	oneLine := regexp.MustCompile(`\b(truncate|whitespace-nowrap)\b`)
	n := 0
	for name, src := range sources(t, ".svelte") {
		m := markup(src)
		for _, loc := range td.FindAllStringIndex(m, -1) {
			n++
			cell := m[loc[0]:]
			if end := strings.Index(cell, "</td>"); end >= 0 {
				cell = cell[:end]
			}
			if oneLine.MatchString(cell) {
				t.Errorf("%s:%d: a cell with a max width keeps its text on one line: clamp it with line-clamp-1 break-all instead", name, lineAt(m, loc[0]))
			}
		}
	}
	if n == 0 {
		t.Fatal("no cell with a max width found: the scan is broken")
	}
}

// messages reads a dictionary fragment: its English and Russian messages.
func messages(t *testing.T, name string) (en, ru map[string]string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("src/lib/i18n/msgs", name))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	split := strings.Index(src, "\n  ru: {")
	if split < 0 {
		t.Fatalf("%s: no ru section", name)
	}
	entry := regexp.MustCompile(`'([\w.]+)':\s*('((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")`)
	read := func(s string) map[string]string {
		out := map[string]string{}
		for _, m := range entry.FindAllStringSubmatch(s, -1) {
			out[m[1]] = m[3] + m[4]
		}
		return out
	}
	return read(src[:split]), read(src[split:])
}

// The dashboard counts the jobs by their status codes and says them in
// words: every status the store knows has its word in both languages.
func TestDashboardNamesEveryJobStatus(t *testing.T) {
	b, err := os.ReadFile("../internal/store/jobs.go")
	if err != nil {
		t.Fatal(err)
	}
	statuses := regexp.MustCompile(`(?m)^\s*Job[A-Z]\w*\s*=\s*"([a-z]+)"`).FindAllStringSubmatch(string(b), -1)
	if len(statuses) < 5 {
		t.Fatalf("job statuses: %v", statuses)
	}
	en, ru := messages(t, "dashboard.ts")
	for _, s := range statuses {
		key := "dashboard.job" + strings.ToUpper(s[1][:1]) + s[1][1:]
		if en[key] == "" || ru[key] == "" {
			t.Errorf("job status %q has no %s in both languages", s[1], key)
		}
	}
	page, err := os.ReadFile("src/routes/+page.svelte")
	if err != nil {
		t.Fatal(err)
	}
	if m := markup(string(page)); strings.Contains(m, "CPU · uptime") || strings.Contains(m, "{k} {v}") {
		t.Error("the dashboard prints English or raw status codes past the dictionary")
	}
	if !strings.Contains(ru["dashboard.hostUp"], "работает") {
		t.Errorf("dashboard.hostUp in Russian: %q", ru["dashboard.hostUp"])
	}
}

// The token form of the Settings page and the one of an account's page ask
// for the same field: it has one name in each language.
func TestTokenScopesHaveOneName(t *testing.T) {
	sEn, sRu := messages(t, "settings.ts")
	uEn, uRu := messages(t, "users.ts")
	if sEn["settings.tokenScopes"] != uEn["users.tokenScopes"] || sRu["settings.tokenScopes"] != uRu["users.tokenScopes"] {
		t.Errorf("settings %q/%q, users %q/%q", sEn["settings.tokenScopes"], sRu["settings.tokenScopes"], uEn["users.tokenScopes"], uRu["users.tokenScopes"])
	}
	if strings.HasPrefix(sRu["settings.tokenFormHint"], "0 дней — бессрочный. Scope") {
		t.Errorf("the Russian hint calls them Scope: %q", sRu["settings.tokenFormHint"])
	}
}

// The deletion of an account takes the mail of its domains, which is not in
// the home and goes without the box too: the dialog says so in both
// languages.
func TestAccountDeletionNamesTheMail(t *testing.T) {
	en, ru := messages(t, "users.ts")
	for _, k := range []string{"users.deleteUserNote", "users.deleteUserNoteAdmin"} {
		if !strings.Contains(en[k], "mail") || !strings.Contains(ru[k], "почт") {
			t.Errorf("%s does not name the mail: %q / %q", k, en[k], ru[k])
		}
	}
	if !strings.Contains(en["users.purgeHint"], "/var/mail/monopanel") || !strings.Contains(ru["users.purgeHint"], "/var/mail/monopanel") {
		t.Errorf("the box's hint does not say the mail goes either way: %q / %q", en["users.purgeHint"], ru["users.purgeHint"])
	}
}

// The file manager's dialogs take a path the way a shell does: from the open
// folder, or from the home with a leading slash — and say so.
func TestFileManagerPathsStartAtTheOpenFolder(t *testing.T) {
	b, err := os.ReadFile("src/lib/components/FileManager.svelte")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{
		"const resolve = (v: string) => (v.startsWith('/') ? clean(v) : join(cwd, v));",
		"op: 'mv', path: join(cwd, e.name), dest: resolve(v)",
		"op: 'extract', path: join(cwd, e.name), dest: resolve(v)",
		"{when(e.mtime)}",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("FileManager.svelte lacks %s", want)
		}
	}
	if strings.Contains(src, "v.includes('/') ? clean(v)") {
		t.Error("a relative path with a slash is taken from the home again")
	}
	if got := strings.Count(src, "t('files.pathHint'"); got != 2 {
		t.Errorf("the path hint is shown by %d dialogs, want rename and extract", got)
	}
}

// A token revoked on an account's page takes its one-time box with it, as
// on the Settings page.
func TestRevokedTokenTakesItsBox(t *testing.T) {
	b, err := os.ReadFile("src/routes/users/TokensPanel.svelte")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{"created = { id: r.record?.id,", "if (created?.id === id) created = null;", "!items?.some((tk) => tk.id === created?.id)"} {
		if !strings.Contains(src, want) {
			t.Errorf("TokensPanel.svelte lacks %s", want)
		}
	}
	settings, err := os.ReadFile("src/routes/settings/+page.svelte")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(strings.Split(string(settings), "\n"), func(l string) bool { return strings.Contains(l, "newToken?.record?.id === id") }) {
		t.Error("the Settings page no longer drops the box of a revoked token")
	}
}

// A site whose certificate expired says so on the SSL page, as an error: an
// imported certificate nobody renews read as "awaiting certificate", as if
// an order were under way.
func TestSiteWithAnExpiredCertificateSaysSo(t *testing.T) {
	b, err := os.ReadFile("src/routes/ssl/+page.svelte")
	if err != nil {
		t.Fatal(err)
	}
	src := markup(string(b))
	for _, want := range []string{"c?.status === 'expired' ? 'tag-err' : 'tag-warn'", "c?.status === 'expired' ? t('common.expired') : t('ssl.awaitingCert')"} {
		if !strings.Contains(src, want) {
			t.Errorf("the Sites block of the SSL page lacks %s", want)
		}
	}
}

// The SSL page names what replaces a certificate below the minimum within
// the 30 days before its end — the ordinary renewal (renews_soon), not the
// early renewal, which leaves those to it — as mp ssl show and the doctor
// do; and an sshd that the panel's taking back of its list did not reach
// (reason not_reloaded) says so, rather than the bare "refused".
func TestSSLPageNamesWhatTakesTheCertificate(t *testing.T) {
	b, err := os.ReadFile("src/routes/ssl/+page.svelte")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{
		`{#if c.renews_soon}{' '}<span class="tag tag-muted" title={t('ssl.renewsSoonHint', { key: keyText(c.key_type) })}>{t('ssl.renewsSoon', { key: keyText(c.key_type) })}</span>{:else if c.early_renewal}`,
		`if (e.reason === 'not_reloaded') return t('ssl.epNotReloaded');`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("the SSL page lacks %s", want)
		}
	}
	b, err = os.ReadFile("src/lib/i18n/msgs/ssl.ts")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"'ssl.renewsSoon': 'renews within 30 days with {key}'", "'ssl.renewsSoon': 'продлится в ближайшие 30 дней с ключом {key}'",
		`'ssl.epNotReloaded': "not reloaded: sshd still offers the panel's list`, "'ssl.epNotReloaded': 'не перезагружен: sshd всё ещё предлагает список панели"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the SSL messages lack %s", want)
		}
	}
}

// The restore dialog takes one path a line, as mp backup restore takes one
// path an --include: a ticked file whose name holds a comma (a,b.txt) stays
// whole, where splitting on commas made two paths of it and refused one.
func TestRestorePathsAreOneALine(t *testing.T) {
	b, err := os.ReadFile("src/routes/backups/+page.svelte")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if !strings.Contains(src, "rest.include.split('\\n')") || strings.Contains(src, "split(/[\\n,]+/)") {
		t.Error("the restore paths are not split on line breaks alone")
	}
	for _, want := range []string{": [...includes, p]).join('\\n');", "rest.include = [...includes, p].join('\\n');"} {
		if !strings.Contains(src, want) {
			t.Errorf("the ticked or added paths are not joined with line breaks: %s", want)
		}
	}
}

// An alias's recipients are listed once on the mail page, as in the CLI and
// the TUI: a row 0.9.13 saved may repeat one (box@d, box@d).
func TestAliasRecipientsListedOnce(t *testing.T) {
	b, err := os.ReadFile("src/routes/mail/+page.svelte")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{"if (seen.has(k)) return false;", "{recipientList(a.destination).join(', ')}", "destinations: recipientList(a.destination).join('\\n')"} {
		if !strings.Contains(src, want) {
			t.Errorf("the mail page lacks %s", want)
		}
	}
	if strings.Contains(src, "{addressList(a.destination)") {
		t.Error("the alias table splits the stored recipients itself again")
	}
}

// A one-column field of the new-site form's four-column grid is about 24
// characters of the monospace font wide at 1280 px, a number field two less
// for its spinner: a longer placeholder was cut off ("8; 1С-Битрикс — по
// памяти" of max_children, "the server's first address" of the IPv4
// address). Every value a placeholder there can show — a literal or a
// dictionary message, in both languages — fits.
func TestNewSitePlaceholdersFit(t *testing.T) {
	b, err := os.ReadFile("src/routes/sites/+page.svelte")
	if err != nil {
		t.Fatal(err)
	}
	m := markup(string(b))
	en, ru := messages(t, "sites.ts")
	cell := regexp.MustCompile(`<div><label class="label" for="\w+">[^<]*</label>$`)
	placeholder := regexp.MustCompile(`\splaceholder=(\{[^}]*\}|"[^"]*")`)
	message := regexp.MustCompile(`\bt\('([\w.]+)'\)`)
	literal := regexp.MustCompile(`'([^']*)'`)
	n := 0
	tags, offs := inputTags(m)
	for i, tag := range tags {
		ph := placeholder.FindStringSubmatch(tag)
		if ph == nil || !cell.MatchString(m[max(0, offs[i]-200):offs[i]]) {
			continue
		}
		limit := 24
		if strings.Contains(tag, `type="number"`) {
			limit = 22
		}
		expr := ph[1]
		if strings.HasPrefix(expr, `"`) {
			expr = "{'" + strings.Trim(expr, `"`) + "'}"
		}
		var values []string
		for _, k := range message.FindAllStringSubmatch(expr, -1) {
			if en[k[1]] == "" || ru[k[1]] == "" {
				t.Errorf("line %d: no message %s in both languages", lineAt(m, offs[i]), k[1])
			}
			values = append(values, en[k[1]], ru[k[1]])
		}
		for _, lit := range literal.FindAllStringSubmatch(message.ReplaceAllString(expr, ""), -1) {
			values = append(values, lit[1])
		}
		for _, v := range values {
			n++
			if len([]rune(v)) > limit {
				t.Errorf("line %d: the placeholder %q is cut off in a one-column field (%d characters fit)", lineAt(m, offs[i]), v, limit)
			}
		}
	}
	if n < 4 {
		t.Fatalf("%d placeholders of one-column fields found: the scan is broken", n)
	}
}

// The jobs table's message column gives up its width first, and the header
// "Requested by" broke into two lines at 1280 px for it.
func TestJobsHeaderStaysOnOneLine(t *testing.T) {
	b, err := os.ReadFile("src/routes/jobs/+page.svelte")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(markup(string(b)), `<th class="whitespace-nowrap">{t('jobs.colWho')}</th>`) {
		t.Error("the jobs table's 'Requested by' header may wrap: keep it whitespace-nowrap")
	}
}

// nodeReadsTypeScript says whether a node version runs a .ts file as it is:
// 22.18, 23.6 and later strip the types themselves.
func nodeReadsTypeScript(version string) bool {
	f := strings.Split(strings.TrimPrefix(strings.TrimSpace(version), "v"), ".")
	if len(f) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(f[0])
	minor, err2 := strconv.Atoi(f[1])
	return err1 == nil && err2 == nil && (major > 23 || major == 23 && minor >= 6 || major == 22 && minor >= 18)
}

// The firewall page compares a typed address with the stored rules and the
// trusted list through canonicalAddr (src/lib/addr.ts), which writes it as
// the API stores it — Go's net.IP and net.IPNet — the way mp compares it. Run
// by node, where there is one that reads TypeScript.
func TestCanonicalAddrIsTheAPIs(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node")
	}
	if v, err := exec.Command(node, "--version").Output(); err != nil || !nodeReadsTypeScript(string(v)) {
		t.Skipf("node %s does not run TypeScript (22.18 does)", strings.TrimSpace(string(v)))
	}
	inputs := []string{
		"198.51.100.7", " 198.51.100.7 ", "198.51.100.7/24", "198.51.100.7/32", "0.0.0.0/0", "10.1.2.3/8", "1.2.3.4/024",
		"198.051.100.7", "256.1.1.1", "1.2.3", "1.2.3.4.5", "1..2.3", "1.2.3.4/33", "1.2.3.4/", "1.2.3.4/-1", "1.2.3.4/+8", "1.2.3.4:80", "abc", "",
		"2001:DB8::1", "2001:db8:0:0:1:0:0:1", "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::/32", "2001:db8::1/64", "::/0",
		"::", "::1", "1::", "1:0:0:2:0:0:0:3", "0:0:1:0:0:1:0:0", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8",
		"::ffff:198.51.100.7", "::FFFF:198.51.100.7/120", "::ffff:198.51.100.7/100", "::ffff:198.51.100.7/96", "::ffff:198.51.100.7/90", "::198.51.100.7", "64:ff9b::198.51.100.7",
		"1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4", "1.2.3.4::", "::1.2.3.4:5",
		"1:2:3:4:5:6:7:8::", "::1:2:3:4:5:6:7:8", "1::2::3", ":::", ":1::2", "1::2:", "12345::1", "fe80::1%eth0", "fe80::1/64%eth0", "::/129", "g::1",
	}
	want := make([]any, len(inputs))
	for i, in := range inputs {
		// normalizeSource (internal/api) and normalizeAddr (internal/cli).
		v := strings.TrimSpace(in)
		switch ip, _, err := net.ParseCIDR(v); {
		case net.ParseIP(v) != nil:
			want[i] = net.ParseIP(v).String()
		case err == nil && ip != nil:
			_, n, _ := net.ParseCIDR(v)
			want[i] = n.String()
		}
	}
	lib, err := filepath.Abs("src/lib/addr.ts")
	if err != nil {
		t.Fatal(err)
	}
	script := `import { canonicalAddr } from ` + strconv.Quote("file://"+filepath.ToSlash(lib)) + `;
let input = ''; for await (const c of process.stdin) input += c;
console.log(JSON.stringify(JSON.parse(input).map(canonicalAddr)));`
	cmd := exec.Command(node, "--input-type=module", "-e", script)
	in, _ := json.Marshal(inputs)
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, stderr.String())
	}
	var got []any
	if err := json.Unmarshal(out, &got); err != nil || len(got) != len(inputs) {
		t.Fatalf("node said %q: %v", out, err)
	}
	for i := range inputs {
		if got[i] != want[i] {
			t.Errorf("%q: canonicalAddr gives %v, the API %v", inputs[i], got[i], want[i])
		}
	}
}

// The editor is a trimmed build of Monaco: a chunk that one of its files loads
// by name and that was left out answers 404 only when somebody opens a file of
// that language. basic-languages names the modes of every language there is;
// only those the file manager opens files with have to be here.
func TestEditorChunksAreAllThere(t *testing.T) {
	root := filepath.Join("static", "monaco", "vs")
	named := regexp.MustCompile(`"(\.{1,2}/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+-[A-Za-z0-9_-]{8})"`)
	fm, err := os.ReadFile(filepath.Join("src", "lib", "components", "FileManager.svelte"))
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)const languages: Record<string, string> = \{(.*?)\n  \};`).FindSubmatch(fm)
	if block == nil {
		t.Fatal("the file manager's table of languages was not found")
	}
	used := map[string]bool{}
	for _, m := range regexp.MustCompile(`: '([a-z]+)'`).FindAllSubmatch(block[1], -1) {
		used[string(m[1])] = true
	}
	mode := regexp.MustCompile(`^\.\./([a-z0-9]+)-`)
	seen := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".js") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range named.FindAllSubmatch(b, -1) {
			if l := mode.FindSubmatch(m[1]); l != nil && filepath.Base(filepath.Dir(p)) == "basic-languages" && !used[string(l[1])] {
				continue
			}
			seen++
			if _, err := os.Stat(filepath.Join(filepath.Dir(p), string(m[1])+".js")); err != nil {
				t.Errorf("%s loads %s, which is not there", p, m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 20 {
		t.Fatalf("only %d chunk names found: has the way Monaco names them changed?", seen)
	}
}
