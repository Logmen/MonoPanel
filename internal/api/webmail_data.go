package api

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"monopanel/internal/store"
)

// The tables the webmail takes along into an account of its own were open to
// whatever ran in the account it leaves. The contacts and identities in them
// are content, and come as they are. Other parts tell the webmail itself what
// to do: Roundcube reads its caches, the saved searches and the settings of
// its users with PHP's unserialize, which makes objects as readily as plain
// values, lays the settings of a user over its whole configuration, the server
// the password goes to included, and puts signatures and canned responses that
// are HTML into its page. Of those only what Roundcube itself writes comes
// along, in tables that are made as it makes them.

// webmailRefills are the tables Roundcube fills again by itself: the
// sessions, which are encrypted with the key the other account could read and
// of no use without it — everybody signs in once more —, what was attached in
// those sessions to messages not sent yet, which names a file of the server
// for each, and the caches.
var webmailRefills = []string{"session", "uploads", "cache", "cache_shared", "cache_index", "cache_thread", "cache_messages"}

// webmailOwnTables are the tables Roundcube makes (SQL/mysql.initial.sql).
// Where somebody goes through the rows of one by their number, the panel or
// Roundcube's washer, the column that holds it is named.
var webmailOwnTables = map[string]string{
	"users": "user_id", "searches": "search_id", "identities": "identity_id", "responses": "response_id",
	"session": "", "uploads": "", "cache": "", "cache_shared": "", "cache_index": "", "cache_thread": "", "cache_messages": "",
	"contacts": "", "contactgroups": "", "contactgroupmembers": "", "collected_addresses": "", "dictionary": "", "filestore": "", "system": "",
}

var (
	// webmailSettings are the settings Roundcube saves for a user: from its
	// settings pages, as they sort and unfold their lists, and for the
	// plugins it comes with. A text among them is a word, a number, the
	// format of a date or the * of a search in every field (webmailWordRe).
	webmailSettings = strings.Fields(`
		language timezone date_format time_format date_short date_long prettydate display_next
		refresh_interval standard_windows skin
		layout mail_read_time autoexpand_threads check_all_folders mail_pagesize list_cols
		message_sort_col message_sort_order
		message_extwin message_show_email prefer_html inline_images show_images mdn_requests default_charset
		compose_extwin htmleditor draft_autosave mime_param_folding force_7bit mdn_default dsn_default
		keep_formatting_default reply_same_folder spellcheck_before_send spellcheck_ignore_syms
		spellcheck_ignore_nums spellcheck_ignore_caps show_sig reply_mode enable_autolink sig_below
		strip_existing_sig sig_separator default_font default_font_size reply_all_mode forward_attachment
		compose_save_localstorage last_message_time
		autocomplete_single addressbook_sort_col addressbook_name_listing addressbook_pagesize
		addressbook_search_mods contact_form_mode
		read_when_deleted skip_deleted flag_for_deletion delete_junk logout_purge logout_expunge
		show_real_foldernames lock_special_folders namespace_fixed mailvelope_main_keyring client_hash
		archive_type read_on_archive
		newmail_notifier_basic newmail_notifier_desktop newmail_notifier_desktop_timeout newmail_notifier_sound
		acl_advanced_mode attachment_reminder emoticons_compose emoticons_display hide_blockquote_limit
		newuserdialog newuserpassword use_subscriptions
		enigma_attach_pubkey enigma_decryption enigma_encrypt_all enigma_encryption enigma_password_time
		enigma_sign_all enigma_signatures`)
	// webmailNamingSettings hold names that the user or the mail server gave,
	// of folders and address books: any text.
	webmailNamingSettings = strings.Fields(`
		drafts_mbox sent_mbox junk_mbox trash_mbox archive_mbox message_threading search_mods
		collapsed_folders collapsed_abooks default_addressbook collected_recipients collected_senders`)
	webmailWordRe = regexp.MustCompile(`^[A-Za-z0-9_., :/+*-]*$`)
)

const (
	// webmailValueMax is more than anybody's settings take: a longer value
	// is not read.
	webmailValueMax = 64 << 10
	// webmailPageMax is how much of a column one query reads: the answer has
	// two digits for a byte, and the agent returns 512 KiB of one.
	webmailPageMax = 200 << 10
	// webmailPasswords is what to do when somebody wrote into the tables.
	webmailPasswords = "change the passwords of the mailboxes that signed in through the webmail"
)

// webmailTablesAsMade answers which of Roundcube's tables db has — an older
// Roundcube has fewer — and refuses them when one is not as Roundcube makes
// it. What was done to a table comes along with it and goes on working once
// its rows have been gone through: a default is given to everybody who signs
// in for the first time, a computed column and a foreign key into another
// database change what is in a row, and another engine may keep the rows
// elsewhere. Nor would all of them be gone through: a text in another
// character set reads otherwise in the webmail than here, and rows that share
// a number, or have one below zero, are passed over (eachWebmailValue).
func (s *Server) webmailTablesAsMade(ctx context.Context, db string) ([]string, error) {
	var names []string
	for _, name := range slices.Sorted(maps.Keys(webmailOwnTables)) {
		names = append(names, sqlString(name))
	}
	where := fmt.Sprintf("_SCHEMA = %s AND TABLE_NAME IN (%s);\n", sqlString(db), strings.Join(names, ", "))
	// The agent returns the end of a long answer: the first line tells that
	// this is all of it.
	out, err := s.mysqlExec(ctx, "SELECT 'Roundcube';\n"+
		"SELECT 'table', TABLE_NAME, TABLE_TYPE, ENGINE FROM information_schema.TABLES WHERE TABLE"+where+
		"SELECT 'key', TABLE_NAME, UNIQUE_CONSTRAINT_SCHEMA FROM information_schema.REFERENTIAL_CONSTRAINTS WHERE CONSTRAINT"+where+
		"SELECT 'column', TABLE_NAME, COLUMN_NAME, DATA_TYPE, LOCATE('unsigned', COLUMN_TYPE) > 0, COLUMN_KEY, CHARACTER_SET_NAME, EXTRA, LEFT(COLUMN_DEFAULT, 8) FROM information_schema.COLUMNS WHERE TABLE"+where)
	if err != nil {
		return nil, err
	}
	lines, whole := strings.CutPrefix(out, "Roundcube\n")
	if !whole {
		return nil, fmt.Errorf("mysql: an answer the panel cannot read about the tables of %s", db)
	}
	var have, odd []string
	numbers := map[string][]string{} // table → the columns of its primary key
	for _, line := range strings.Split(strings.TrimSuffix(lines, "\n"), "\n") {
		switch f := strings.Split(line, "\t"); {
		case f[0] == "table" && len(f) == 4:
			have = append(have, f[1])
			if f[2] != "BASE TABLE" || !strings.EqualFold(f[3], "InnoDB") {
				odd = append(odd, fmt.Sprintf("%s (%s, %s)", f[1], strings.ToLower(f[2]), f[3]))
			}
		case f[0] == "key" && len(f) == 3:
			if f[2] != db {
				odd = append(odd, fmt.Sprintf("%s (a foreign key into %s)", f[1], shown(f[2])))
			}
		case f[0] == "column" && len(f) == 9:
			name, kind, unsigned, key, charset, extra, byDefault := f[1]+"."+shown(f[2]), f[3], f[4], f[5], f[6], strings.ToUpper(f[7]), f[8]
			switch {
			case strings.Contains(extra, "VIRTUAL") || strings.Contains(extra, "STORED") || strings.Contains(extra, "PERSISTENT"):
				odd = append(odd, name+" (computed)")
			case charset == "NULL": // no text
			case !strings.HasPrefix(charset, "utf8"):
				odd = append(odd, fmt.Sprintf("%s (in %s)", name, charset))
			case byDefault != "NULL" && byDefault != "" && byDefault != "''": // MariaDB answers with SQL
				odd = append(odd, name+" (a default)")
			}
			if key == "PRI" {
				if !strings.HasSuffix(kind, "int") || unsigned != "1" {
					f[2] = ""
				}
				numbers[f[1]] = append(numbers[f[1]], f[2])
			}
		case line != "":
			return nil, fmt.Errorf("mysql: an answer the panel cannot read about the tables of %s: %s", db, shown(line))
		}
	}
	for _, table := range have {
		if id := webmailOwnTables[table]; id != "" && !slices.Equal(numbers[table], []string{id}) {
			odd = append(odd, fmt.Sprintf("%s (not numbered by %s)", table, id))
		}
	}
	if len(odd) > 0 {
		return nil, fmt.Errorf("tables of %s are not as Roundcube makes them: %s; make them as SQL/mysql.initial.sql in the webmail's directory has them, then run this again", db, strings.Join(shortList(odd, 8), ", "))
	}
	return have, nil
}

// cleanWebmailData leaves behind what the webmail would obey and Roundcube
// did not write (see above): the sessions and caches as a whole, the settings
// Roundcube does not save, and settings and saved searches that are not plain
// data. A run that goes on from here does it again.
func (s *Server) cleanWebmailData(ctx context.Context, logf func(string, ...any), db string) error {
	// Once more, now that nobody else can change them (webmailTables).
	have, err := s.webmailTablesAsMade(ctx, db)
	if err != nil {
		return err
	}
	// A table of a plugin's may refer to one of them, and MySQL would empty
	// neither then.
	sql := "SET SESSION lock_wait_timeout = 60;\nSET SESSION foreign_key_checks = 0;\n"
	for _, t := range webmailRefills {
		if slices.Contains(have, t) {
			// Not row by row: a cache can hold every message anybody opened.
			sql += fmt.Sprintf("TRUNCATE TABLE `%s`.`%s`;\n", db, t)
		}
	}
	if _, err := s.mysqlExec(ctx, sql); err != nil {
		return err
	}
	var users, unread, searches int
	odd := map[string]bool{}
	// Said of a run that stops here as well: the next one finds less.
	defer func() {
		if users > 0 {
			logf("warning: %d users had settings that Roundcube does not save, at least not like that, and those stay behind: %s; a plugin added by hand leaves its own there, but if a server, a path or a command of the configuration is among them, somebody has written it into the old database: %s then", users, strings.Join(shortList(slices.Sorted(maps.Keys(odd)), 8), ", "), webmailPasswords)
		}
		if unread+searches > 0 {
			logf("warning: the settings of %d users and %d saved searches are not what Roundcube writes, and start anew: unless the old database was damaged, somebody has written into it: %s", unread, searches, webmailPasswords)
		}
	}()
	if slices.Contains(have, "users") {
		if err := s.eachWebmailValue(ctx, db, "users", "user_id", "preferences", func(id, saved string) string {
			kept, dropped, ok := keptWebmailSettings(saved)
			value := "X'" + hex.EncodeToString([]byte(kept)) + "'"
			switch {
			case !ok:
				unread++
				value = "NULL"
			case len(dropped) == 0:
				return ""
			default:
				users++
				for _, name := range dropped {
					odd[shown(name)] = true
				}
			}
			return fmt.Sprintf("UPDATE `%s`.`users` SET `preferences` = %s WHERE `user_id` = %s;\n", db, value, id)
		}); err != nil {
			return err
		}
	}
	if slices.Contains(have, "searches") {
		if err := s.eachWebmailValue(ctx, db, "searches", "search_id", "data", func(id, saved string) string {
			if n, err := phpValue(saved, func(string) {}); err == nil && n == len(saved) {
				return ""
			}
			searches++
			return fmt.Sprintf("DELETE FROM `%s`.`searches` WHERE `search_id` = %s;\n", db, id)
		}); err != nil {
			return err
		}
	}
	return nil
}

// webmailWashPHP has Roundcube wash the signatures and canned responses that
// are HTML, as it does when one is saved; what it would have saved so stays
// to the byte. One longer than anybody writes, which PHP might not have the
// memory for, goes on as plain text. For php -r, in Roundcube's directory.
const webmailWashPHP = `
define('INSTALL_PATH', getcwd() . '/');
require INSTALL_PATH . 'program/include/clisetup.php';
$fail = function ($why) {
    fwrite(STDERR, "Error: $why\n");
    exit(1);
};
if (!is_callable(['rcmail_action_settings_index', 'wash_html'])) {
    $fail('this Roundcube has no wash_html()');
}
$db = $rcmail->get_dbh();
$sql = function (...$query) use ($db, $fail) {
    $answer = $db->query(...$query);
    if ($db->is_error()) {
        $fail($db->is_error());
    }
    return $answer;
};
$have = $db->list_tables();
$washed = 0;
foreach ([['identities', 'identity_id', 'signature', 'html_signature'], ['responses', 'response_id', 'data', 'is_html']] as [$table, $id, $text, $html]) {
    if (!in_array($table, $have)) {
        continue;
    }
    $rows = [];
    $answer = $sql("SELECT $id FROM $table WHERE $html <> 0 AND $text <> ''");
    while ($row = $db->fetch_array($answer)) {
        $rows[] = $row[0];
    }
    foreach ($rows as $row) {
        $is = $db->fetch_array($sql("SELECT IF(LENGTH($text) > 1048576, NULL, $text) FROM $table WHERE $id = ?", $row))[0];
        if ($is === null) {
            $sql("UPDATE $table SET $html = 0 WHERE $id = ?", $row);
        } elseif (($clean = rcmail_action_settings_index::wash_html($is)) !== $is) {
            $sql("UPDATE $table SET $text = ? WHERE $id = ?", $clean, $row);
        } else {
            continue;
        }
        $washed++;
    }
}
echo "\nwashed $washed\n";
`

// washWebmailHTML runs webmailWashPHP as the webmail's account, whose
// configuration names the database, with the site's PHP: Roundcube knows
// best what it lets into its page. A database without tables has nothing to
// wash, and tells that it could be done.
func (s *Server) washWebmailHTML(ctx context.Context, logf func(string, ...any), owner *store.User, l *siteLayout) error {
	const what = "Roundcube does not go through the signatures and canned responses"
	if l.php == nil {
		return errors.New(what + ": no PHP layout for this OS")
	}
	out, err := s.fsop(ctx, owner, nil, "run", "--cwd", strings.TrimPrefix(l.siteRoot, l.home+"/"), "--", l.php.CLIBinary, "-d", "memory_limit=512M", "-r", webmailWashPHP)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	// Its last line, after whatever PHP had to say before.
	var n int
	last := strings.TrimSpace(string(out))
	if _, err := fmt.Sscanf(last[strings.LastIndex(last, "\n")+1:], "washed %d", &n); err != nil {
		return fmt.Errorf("%s: PHP answered %s", what, shown(last))
	}
	if n > 0 {
		logf("warning: %d signatures and canned responses held HTML that Roundcube does not save, at least not like that; it is taken out, and the rest of them stays: unless an older Roundcube saved them, somebody has written into the old database: %s", n, webmailPasswords)
	}
	return nil
}

// eachWebmailValue goes through the values of a column that are not empty, by
// the row's id, and runs what change returns for them; a value that is too
// long to be read is "" to it.
func (s *Server) eachWebmailValue(ctx context.Context, db, table, id, column string, change func(id, value string) string) error {
	for last := "0"; ; {
		// As many rows as fit into one answer, and in hex: the client would
		// escape what is in a text.
		out, err := s.mysqlExec(ctx, fmt.Sprintf("SELECT id, IF(size > %[6]d, '', HEX(value)) FROM"+
			" (SELECT id, value, LENGTH(value) AS size, SUM(LEAST(LENGTH(value), %[6]d)) OVER (ORDER BY id) AS upto FROM"+
			" (SELECT `%[3]s` AS id, `%[4]s` AS value FROM `%[1]s`.`%[2]s` WHERE `%[3]s` > %[5]s AND `%[4]s` <> '' ORDER BY `%[3]s` LIMIT 500) AS next)"+
			" AS page WHERE upto <= %[7]d ORDER BY id;\n", db, table, id, column, last, webmailValueMax, webmailPageMax))
		if err != nil {
			return err
		}
		if strings.TrimSpace(out) == "" {
			return nil
		}
		var sql strings.Builder
		for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			row, value, ok := strings.Cut(line, "\t")
			if _, err := strconv.ParseUint(row, 10, 63); !ok || err != nil {
				return fmt.Errorf("mysql: an answer the panel cannot read about %s.%s", table, column)
			}
			raw, err := hex.DecodeString(value)
			if err != nil {
				return fmt.Errorf("mysql: an answer the panel cannot read about %s.%s: %w", table, column, err)
			}
			sql.WriteString(change(row, string(raw)))
			last = row
		}
		if sql.Len() > 0 {
			// Together: one by one, MySQL waits for the disk with each.
			if _, err := s.mysqlExec(ctx, "START TRANSACTION;\n"+sql.String()+"COMMIT;\n"); err != nil {
				return err
			}
		}
	}
}

// keptWebmailSettings is what comes along of a user's saved settings, those
// Roundcube saves, exactly as they are, and the names of the others. ok is
// false for what is not an array of plain data.
func keptWebmailSettings(saved string) (kept string, dropped []string, ok bool) {
	head := phpArrayRe.FindStringSubmatch(saved)
	if head == nil {
		return "", nil, false
	}
	var out strings.Builder
	n, pos := 0, len(head[0])
	for count, _ := strconv.Atoi(head[1]); count > 0; count-- {
		start := pos
		name := ""
		size, err := phpKey(saved[pos:], func(s string) { name = s })
		if err != nil {
			return "", nil, false
		}
		pos += size
		words := true
		if size, err = phpValue(saved[pos:], func(s string) { words = words && webmailWordRe.MatchString(s) }); err != nil {
			return "", nil, false
		}
		pos += size
		if slices.Contains(webmailNamingSettings, name) || words && slices.Contains(webmailSettings, name) {
			out.WriteString(saved[start:pos])
			n++
		} else {
			dropped = append(dropped, cmp.Or(name, "one without a name"))
		}
	}
	if saved[pos:] != "}" {
		return "", nil, false
	}
	return fmt.Sprintf("a:%d:{%s}", n, out.String()), dropped, true
}

// What PHP's serialize writes for plain data: nothing, true and false,
// numbers, a text with its length, an array with its count.
var (
	phpPlainRe = regexp.MustCompile(`^(?:N|b:[01]|i:-?[0-9]{1,20}|d:(?:-?INF|NAN|-?[0-9.]{1,40}(?:E[+-]?[0-9]{1,4})?));`)
	phpTextRe  = regexp.MustCompile(`^s:([0-9]{1,8}):"`)
	phpArrayRe = regexp.MustCompile(`^a:([0-9]{1,8}):\{`)

	errNotPlainPHP = errors.New("not plain data of PHP's")
)

// phpDepthMax is deeper than Roundcube nests its arrays.
const phpDepthMax = 8

// phpValue is the length of the value in begins with, plain data that PHP
// serialized; text sees every text in it, the keys of arrays too. Anything
// else — an object, a reference — is an error: Roundcube saves none.
func phpValue(in string, text func(string)) (int, error) { return phpNested(in, text, phpDepthMax) }

func phpNested(in string, text func(string), depth int) (int, error) {
	if n := len(phpPlainRe.FindString(in)); n > 0 {
		return n, nil
	}
	head := phpArrayRe.FindStringSubmatch(in)
	if head == nil {
		return phpText(in, text)
	}
	if depth == 0 {
		return 0, errNotPlainPHP
	}
	pos := len(head[0])
	for count, _ := strconv.Atoi(head[1]); count > 0; count-- {
		n, err := phpKey(in[pos:], text)
		if err != nil {
			return 0, err
		}
		pos += n
		if n, err = phpNested(in[pos:], text, depth-1); err != nil {
			return 0, err
		}
		pos += n
	}
	if !strings.HasPrefix(in[pos:], "}") {
		return 0, errNotPlainPHP
	}
	return pos + 1, nil
}

// phpKey is phpValue for the key of an array: a number or a text.
func phpKey(in string, text func(string)) (int, error) {
	if n := len(phpPlainRe.FindString(in)); n > 0 && in[0] == 'i' {
		return n, nil
	}
	return phpText(in, text)
}

func phpText(in string, text func(string)) (int, error) {
	head := phpTextRe.FindStringSubmatch(in)
	if head == nil {
		return 0, errNotPlainPHP
	}
	n, _ := strconv.Atoi(head[1])
	from, to := len(head[0]), len(head[0])+n
	if to > len(in) || !strings.HasPrefix(in[to:], `";`) {
		return 0, errNotPlainPHP
	}
	text(in[from:to])
	return to + 2, nil
}
