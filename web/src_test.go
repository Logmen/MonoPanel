package web

// These tests read the web UI's sources the way a reviewer would, for the
// mistakes svelte-check cannot see: text that Svelte's compiler quietly
// changes, inputs that refuse a value without saying why, the server's
// default paths written into the page where the server may have others, raw
// UTC timestamps shown as local time, and the same field under two names.

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
