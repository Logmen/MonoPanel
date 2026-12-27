package api

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/agent/agenttest"
	"monopanel/internal/store"
)

// serialized is a value as PHP's serialize writes it, or something like it.
type serialized string

// phpArray is an array of these keys and values: a key, its value, the next
// key.
func phpArray(kv ...any) serialized {
	var out strings.Builder
	fmt.Fprintf(&out, "a:%d:{", len(kv)/2)
	for _, v := range kv {
		switch v := v.(type) {
		case nil:
			out.WriteString("N;")
		case bool:
			fmt.Fprintf(&out, "b:%d;", map[bool]int{true: 1}[v])
		case int:
			fmt.Fprintf(&out, "i:%d;", v)
		case float64:
			fmt.Fprintf(&out, "d:%v;", v)
		case string:
			out.WriteString("s:" + strconv.Itoa(len(v)) + `:"` + v + `";`)
		case serialized:
			out.WriteString(string(v))
		default:
			panic(fmt.Sprintf("%T", v))
		}
	}
	return serialized(out.String() + "}")
}

const phpObject = serialized(`O:8:"stdClass":0:{}`)

// webmailUsersSettings are a user's as Roundcube saves them, of every kind
// there is.
var webmailUsersSettings = string(phpArray(
	"timezone", "Asia/Almaty", "date_format", "d.m.Y", "time_format", "H:i", "date_long", "d.m.Y H:i", "date_short", "D H:i",
	"refresh_interval", 60, "prettydate", false, "skin", "elastic", "logout_purge", "30", "default_font", "Times New Roman",
	"list_cols", phpArray(0, "threads", 1, "subject", 2, "fromto"),
	"message_threading", phpArray("INBOX", true, "INBOX/Счета & \"акты\" <2026>", false),
	"search_mods", phpArray("*", phpArray("subject", 1, "from", 1)),
	"collapsed_folders", "&INBOX&&Bob's;O:1:\"x\":0:{}&", "sent_mbox", "Отправленные", "default_addressbook", "0",
	"client_hash", "a1B2c3D4e5F6g7H8", "last_message_time", 1798300000, "newmail_notifier_desktop", true, "namespace_fixed", true,
	"mail_read_time", 0.5, "mdn_requests", nil,
	"addressbook_search_mods", phpArray("*", 1, "name", 1),
))

// Of a user's settings those come along that Roundcube saves, to the byte;
// what is no array of plain data comes not at all.
func TestKeptWebmailSettings(t *testing.T) {
	for _, c := range []struct {
		name, saved, kept string
		dropped           []string
	}{
		{name: "as Roundcube saves them", saved: webmailUsersSettings, kept: webmailUsersSettings},
		{name: "none", saved: "a:0:{}", kept: "a:0:{}"},
		{
			name: "options of the configuration",
			saved: string(phpArray("skin", "elastic", "smtp_host", "tls://192.0.2.1", "timezone", "auto", "im_convert_path", "/usr/bin/convert",
				"plugins", phpArray(0, "archive"), "Skin", "elastic", 7, "x", "htmleditor", 4)),
			kept:    string(phpArray("skin", "elastic", "timezone", "auto", "htmleditor", 4)),
			dropped: []string{"smtp_host", "im_convert_path", "plugins", "Skin", "one without a name"},
		},
		{
			name: "a setting's name with a text its page does not take",
			saved: string(phpArray("date_format", `\<\b\>`, "time_format", "H:i", "list_cols", phpArray(0, "subject", 1, `"x"`, 2, "from"),
				"addressbook_search_mods", phpArray("<b>", 1), "trash_mbox", "<b>")),
			kept:    string(phpArray("time_format", "H:i", "trash_mbox", "<b>")),
			dropped: []string{"date_format", "list_cols", "addressbook_search_mods"},
		},
	} {
		kept, dropped, ok := keptWebmailSettings(c.saved)
		if !ok || kept != c.kept || !slices.Equal(dropped, c.dropped) {
			t.Errorf("%s: %t, without %q\n%s\nwant\n%s", c.name, ok, dropped, kept, c.kept)
		}
	}

	nested := serialized(`i:1;`)
	for range phpDepthMax + 1 {
		nested = phpArray(0, nested)
	}
	for name, saved := range map[string]string{
		"nothing":                       "",
		"no array":                      `s:4:"skin";`,
		"false":                         "b:0;",
		"an object":                     string(phpObject),
		"an object among them":          string(phpArray("skin", "elastic", "timezone", phpObject)),
		"an object in a folder's":       string(phpArray("search_mods", phpArray("INBOX", phpObject))),
		"an object under another name":  string(phpArray("x", phpObject)),
		"an object for a key":           string(phpArray(phpObject, 1)),
		"an array for a key":            string(phpArray(phpArray(), 1)),
		"an object that reads itself":   `a:1:{s:4:"skin";C:11:"ArrayObject":21:{x:i:0;a:0:{};m:a:0:{}}}`,
		"a case of an enumeration":      `a:1:{s:4:"skin";E:7:"Suit:Up";}`,
		"a reference":                   `a:2:{s:4:"skin";s:1:"a";s:6:"layout";R:2;}`,
		"a text with escapes":           `a:1:{s:4:"skin";S:7:"elasti\63";}`,
		"a text longer than it is":      `a:1:{s:4:"skin";s:8:"elastic";}`,
		"a text shorter than it is":     `a:1:{s:4:"skin";s:6:"elastic";}`,
		"a text without its end":        `a:1:{s:4:"skin";s:7:"elastic,,}`,
		"an array without its end":      `a:1:{s:9:"list_cols";a:1:{i:0;s:4:"from";]}`,
		"fewer than it counts":          `a:2:{s:4:"skin";s:7:"elastic";}`,
		"more than it counts":           `a:1:{s:4:"skin";s:7:"elastic";s:6:"layout";s:4:"list";}`,
		"something after them":          `a:1:{s:4:"skin";s:7:"elastic";}` + string(phpObject),
		"cut off":                       webmailUsersSettings[:len(webmailUsersSettings)-9],
		"cut off before the last brace": webmailUsersSettings[:len(webmailUsersSettings)-1],
		"deeper than Roundcube's":       string(phpArray("search_mods", nested)),
	} {
		if kept, _, ok := keptWebmailSettings(saved); ok {
			t.Errorf("%s: comes along as %s", name, kept)
		}
	}
}

// PHP reads what comes along just as the panel does.
func TestKeptWebmailSettingsInPHP(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("no php here")
	}
	kept, dropped, ok := keptWebmailSettings(strings.Replace(webmailUsersSettings, "a:23:{", `a:25:{s:9:"smtp_host";s:3:"a:b";s:7:"plugins";a:1:{i:0;s:1:"x";}`, 1))
	if !ok || len(dropped) != 2 {
		t.Fatalf("%t %q", ok, dropped)
	}
	read := func(value string) map[string]any {
		cmd := exec.Command(php, "-n", "-r", `echo json_encode(unserialize(stream_get_contents(STDIN)), JSON_THROW_ON_ERROR);`)
		cmd.Stdin = strings.NewReader(value)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return got
	}
	got, want := read(kept), read(webmailUsersSettings)
	if len(want) != 23 || want["collapsed_folders"] != `&INBOX&&Bob's;O:1:"x":0:{}&` || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("PHP reads %v, want %v", got, want)
	}
}

// The webmail takes along what Roundcube wrote for its users, however many
// they are, and nothing else that would tell it what to do: whatever ran in
// the account it leaves could write into these tables.
func TestWebmailMoveTakesRoundcubesSettingsAlone(t *testing.T) {
	f, my, home := newWebmailAccounts(t)
	was := movable(t, f, my, home)
	old, _ := f.db.GetSiteByDomain(f.ctx, "webmail.example.com")
	search := string(phpArray("type", "mail", "search", phpArray("OR HEADER SUBJECT", "счёт")))
	long := strings.Repeat("&INBOX/Архив&", 2800) // of 50 KiB: a few of them fill an answer
	my.with(func(m *accountsMySQL) {
		users := m.rows["users"]
		users[2] = string(phpArray("skin", "elastic", "smtp_host", "tls://192.0.2.1", "im_convert_path", "/x"))
		users[3] = string(phpArray("skin", phpObject))
		users[4] = string(phpArray("collapsed_folders", strings.Repeat("&INBOX&", webmailValueMax/6)))
		for id := 11; id < 20; id++ {
			users[id] = string(phpArray("collapsed_folders", long, "smtp_host", "a"))
		}
		for id := 101; id < 1200; id++ {
			users[id] = string(phpArray("smtp_host", "a", "layout", "list"))
		}
		m.rows["searches"] = map[int]string{1: search, 2: string(phpObject), 3: string(phpArray("search", phpObject)), 4: search + string(phpObject)}
	})
	_, job := webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "own_account": true})
	movedWebmail(t, f, my, was, old)
	my.with(func(m *accountsMySQL) {
		users := m.rows["users"]
		if want := string(phpArray("skin", "elastic")); users[2] != want {
			t.Errorf("the settings with a server among them: %s", users[2])
		}
		if users[3] != "" || users[4] != "" {
			t.Errorf("settings that are none of Roundcube's: %.80q %.80q", users[3], users[4])
		}
		for id := 11; id < 20; id++ {
			if users[id] != string(phpArray("collapsed_folders", long)) {
				t.Errorf("the long settings of user %d: %.80q", id, users[id])
			}
		}
		for id := 101; id < 1200; id++ {
			if users[id] != string(phpArray("layout", "list")) {
				t.Fatalf("the settings of user %d: %s", id, users[id])
			}
		}
		if s := m.rows["searches"]; len(s) != 1 || s[1] != search {
			t.Errorf("the saved searches: %v", s)
		}
		// The agent returns the end of a longer answer.
		if m.longest > 512<<10 {
			t.Errorf("an answer of %d bytes", m.longest)
		}
		// Nothing is written over what stays as it is.
		if all := strings.Join(m.batches, "\n"); strings.Contains(all, "WHERE `user_id` = 1;") || strings.Contains(all, "WHERE `search_id` = 1;") {
			t.Error("the settings that stay are written again")
		}
	})
	for _, want := range []string{
		"1109 users had settings that Roundcube does not save, at least not like that, and those stay behind: im_convert_path, smtp_host;",
		"the settings of 2 users and 3 saved searches are not what Roundcube writes, and start anew:",
	} {
		if !strings.Contains(job.Log, want) {
			t.Errorf("the log does not say %q:\n%s", want, job.Log)
		}
	}
}

// An older Roundcube's database lacks a table or two.
func TestWebmailMoveOfAnOlderDatabase(t *testing.T) {
	f, my, home := newWebmailAccounts(t)
	was := movable(t, f, my, home)
	old, _ := f.db.GetSiteByDomain(f.ctx, "webmail.example.com")
	my.with(func(m *accountsMySQL) {
		delete(m.dbs["alex_roundcube"], "searches")
		delete(m.dbs["alex_roundcube"], "cache_messages")
	})
	webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "own_account": true})
	if site, err := f.db.GetSiteByDomain(f.ctx, "webmail.example.com"); err != nil || site.Login != "webmail" || site.Status != store.SiteActive || site.ID != old.ID || was.desKey == "" {
		t.Errorf("the site: %+v %v", site, err)
	}
}

// What was done to a table itself would go on working in the new account,
// whatever its rows hold. A table that is not as Roundcube makes it keeps the
// webmail where it is.
func TestWebmailMoveTakesRoundcubesTablesAlone(t *testing.T) {
	const domain = "webmail.example.com"
	for _, c := range []struct{ name, remade, says string }{
		{"a default, as MariaDB has it", "column\tusers\tpreferences\tlongtext\t0\t\tutf8mb4\t\t'a:1:{s:", "users.preferences (a default)"},
		{"a default, as MySQL has it", "column\tidentities\tbcc\tvarchar\t0\t\tutf8mb4\t\ta@exampl", "identities.bcc (a default)"},
		{"a default that is worked out", "column\tusers\tpreferences\tlongtext\t0\t\tutf8mb4\tDEFAULT_GENERATED\t_utf8mb4", "users.preferences (a default)"},
		{"a computed column", "column\tusers\tpreferences\tlongtext\t0\t\tutf8mb4\tVIRTUAL GENERATED\tNULL", "users.preferences (computed)"},
		{"a computed column that is stored", "column\tidentities\tcreated\tdatetime\t0\t\tNULL\tSTORED GENERATED\tNULL", "identities.created (computed)"},
		{"a computed column of an older MariaDB", "column\tusers\tpreferences\tlongtext\t0\t\tutf8mb4\tPERSISTENT\tNULL", "users.preferences (computed)"},
		{"another character set", "column\tusers\tpreferences\tlongtext\t0\t\tlatin1\t\tNULL", "users.preferences (in latin1)"},
		{"numbers below zero", "column\tusers\tuser_id\tint\t0\tPRI\tNULL\tauto_increment\tNULL", "users (not numbered by user_id)"},
		{"numbers that are texts", "column\tidentities\tidentity_id\tvarchar\t0\tPRI\tutf8mb4\t\tNULL", "identities (not numbered by identity_id)"},
		{"rows that share a number", "column\tsearches\tsearch_id\tint\t1\tMUL\tNULL\t\tNULL", "searches (not numbered by search_id)"},
		{"a number of two columns", "column\tsearches\tpreferences\tlongtext\t0\tPRI\tutf8mb4\t\tNULL", "searches (not numbered by search_id)"},
		{"a foreign key into another database", "key\tidentities\talex_shop", "identities (a foreign key into alex_shop)"},
		{"rows kept elsewhere", "table\tusers\tBASE TABLE\tMRG_MyISAM", "users (base table, MRG_MyISAM)"},
		{"no table", "table\tcontacts\tSYSTEM VERSIONED\tInnoDB", "contacts (system versioned, InnoDB)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, my, home := newWebmailAccounts(t)
			was := movable(t, f, my, home)
			my.with(func(m *accountsMySQL) {
				m.dbs["alex_roundcube"]["identities"], m.remade = "everybody's", []string{c.remade}
			})
			_, job := webmailRan(t, f, home, map[string]any{"domain": domain, "own_account": true})
			if job.Status != store.JobFailed || !strings.Contains(job.Error, c.says) || !strings.Contains(job.Error, "SQL/mysql.initial.sql") || !strings.HasSuffix(job.Error, "; the webmail stays where it is") {
				t.Fatalf("%s: %s\n%s", job.Status, job.Error, job.Log)
			}
			if site, _ := f.db.GetSiteByDomain(f.ctx, domain); site.Login != "alex" || my.tables("alex_roundcube")["contacts"] != "everybody's" || configured(t, f, webmailConfig("alex", domain)).dbPassword != was.dbPassword {
				t.Errorf("the webmail is %s's, his database %v", site.Login, my.tables("alex_roundcube"))
			}
			if _, err := f.db.GetSetting(f.ctx, settingWebmailMove); err == nil || len(home.ran()) != 0 {
				t.Errorf("a move is recorded, or PHP ran: %v %v", err, home.ran())
			}
		})
	}
}

// Whatever ran in the old account could make a table over until the last
// moment. They are looked at again once it has no way to them, and until
// they are in order the webmail does not go there.
func TestWebmailMoveLooksAtTheTablesOnceTheyAreItsOwn(t *testing.T) {
	const domain = "webmail.example.com"
	f, my, home := newWebmailAccounts(t)
	was := movable(t, f, my, home)
	old, _ := f.db.GetSiteByDomain(f.ctx, domain)
	f.agent.SetBefore(func(p string, body []byte) {
		if p == "/v1/tool" && strings.Contains(string(body), "RENAME TABLE") {
			my.with(func(m *accountsMySQL) {
				m.remade = []string{"column\tusers\tpreferences\tlongtext\t0\t\tutf8mb4\t\t'a:1:{s:"}
			})
		}
	})
	own := map[string]any{"domain": domain, "own_account": true}
	_, job := webmailRan(t, f, home, own)
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "tables of webmail_roundcube are not as Roundcube makes them: users.preferences (a default)") || !strings.Contains(job.Error, "run mp mail webmail "+domain+" --own-account again") {
		t.Fatalf("%s: %s\n%s", job.Status, job.Error, job.Log)
	}
	if site, _ := f.db.GetSiteByDomain(f.ctx, domain); site.Login != "alex" {
		t.Errorf("the site is %s's", site.Login)
	}
	f.agent.SetBefore(nil)
	my.with(func(m *accountsMySQL) { m.remade = nil })
	webmailDone(t, f, home, own)
	movedWebmail(t, f, my, was, old)
}

// The agent returns the end of an answer that is too long. One about the
// tables that lacks its beginning is not taken for all there is: the tables
// it leaves out would come along unseen, or stay behind.
func TestWebmailMoveNeedsTheWholeAnswer(t *testing.T) {
	for name, c := range map[string]struct{ asks, says string }{
		"how they are made": {"SELECT 'Roundcube';\n", "an answer the panel cannot read about the tables of alex_roundcube"},
		"which there are":   {"SELECT COUNT(*) FROM information_schema.TABLES", "it holds too many of them to list"},
	} {
		t.Run(name, func(t *testing.T) {
			f, my, home := newWebmailAccounts(t)
			movable(t, f, my, home)
			f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
				res := my.hook(req)
				if req.Name == "mysql" && strings.HasPrefix(batchSQL(req), c.asks) {
					_, res.Output, _ = strings.Cut(res.Output, "\n")
				}
				return res
			}
			_, job := webmailRan(t, f, home, map[string]any{"domain": "webmail.example.com", "own_account": true})
			if job.Status != store.JobFailed || !strings.Contains(job.Error, c.says) {
				t.Fatalf("%s: %s", job.Status, job.Error)
			}
			if my.tables("alex_roundcube")["contacts"] != "everybody's" {
				t.Errorf("alex's database: %v", my.tables("alex_roundcube"))
			}
		})
	}
}

// What was attached to messages not sent yet belongs to sessions that are
// over, and names files of the server. A table of a plugin's that refers to
// one that is emptied does not stop the move half way.
func TestWebmailMoveEmptiesWhatRoundcubeFillsAgain(t *testing.T) {
	f, my, home := newWebmailAccounts(t)
	was := movable(t, f, my, home)
	old, _ := f.db.GetSiteByDomain(f.ctx, "webmail.example.com")
	my.with(func(m *accountsMySQL) {
		m.dbs["alex_roundcube"]["uploads"], m.dbs["alex_roundcube"]["ours_log"] = "a file of the server", "of the sessions"
		m.parents = []string{"session"}
	})
	webmailDone(t, f, home, map[string]any{"domain": "webmail.example.com", "own_account": true})
	movedWebmail(t, f, my, was, old)
	if tables := my.tables("webmail_roundcube"); tables["uploads"] != "" || tables["ours_log"] != "of the sessions" {
		t.Errorf("the webmail's tables: %v", tables)
	}
}

// Signatures and canned responses that are HTML go into the webmail's page as
// they are: Roundcube washes them once more before the site is the new
// account's, as that account, and has shown before the tables moved that it
// can.
func TestWebmailMoveWashesWhatIsHTML(t *testing.T) {
	const domain = "webmail.example.com"
	own := map[string]any{"domain": domain, "own_account": true}
	f, my, home := newWebmailAccounts(t)
	was := movable(t, f, my, home)
	old, _ := f.db.GetSiteByDomain(f.ctx, domain)
	home.with(func(o *ownerSide) { o.washed = []string{"washed 0", "washed 3"} })
	from := len(f.agent.Calls())
	_, job := webmailDone(t, f, home, own)
	movedWebmail(t, f, my, was, old)
	want := []string{"webmail", "run", "--cwd", "data/www/" + domain, "--", "/usr/bin/php8.4", "-d", "memory_limit=512M", "-r", webmailWashPHP}
	if runs := home.ran(); len(runs) != 2 || !slices.Equal(runs[0], want) || !slices.Equal(runs[1], want) {
		t.Errorf("PHP ran as %q", runs)
	}
	if !strings.Contains(job.Log, "warning: 3 signatures and canned responses held HTML that Roundcube does not save") || !strings.Contains(job.Log, "change the passwords of the mailboxes") {
		t.Errorf("the log:\n%s", job.Log)
	}
	sql := func(what string) func(c agenttest.Call) bool {
		return func(c agenttest.Call) bool { return c.Path == "/v1/tool" && strings.Contains(string(c.Body), what) }
	}
	php := func(c agenttest.Call) bool {
		return c.Path == "/v1/runas" && strings.Contains(string(c.Body), "wash_html")
	}
	first, rename, clean := f.callAt(from, php), f.callAt(from, sql("RENAME TABLE")), f.callAt(from, sql("TRUNCATE TABLE"))
	second := f.callAt(first+1, php)
	served := f.callAt(from, func(c agenttest.Call) bool {
		req, ok := applyOf(c)
		return ok && slices.ContainsFunc(req.Files, func(s agent.FileSpec) bool { return strings.Contains(s.Content, "\nuser  = \"webmail\"\n") })
	})
	if first < 0 || rename < first || clean < rename || second < clean || served < second {
		t.Errorf("PHP %d, the tables %d, the clean-up %d, PHP %d, the site %d", first, rename, clean, second, served)
	}

	for _, c := range []struct {
		name   string
		washed []string
		says   []string
		moved  bool
	}{
		{"PHP does not run there", []string{"Error: no driver for the database"}, []string{"Roundcube does not go through the signatures and canned responses", "no driver for the database"}, false},
		{"it stops half way", []string{"washed 0", "Error: the server has gone away"}, []string{"the server has gone away", "run mp mail webmail " + domain + " --own-account again"}, true},
		{"it does not get to its end", []string{"washed 0", "washed"}, []string{"PHP answered PHP Deprecated", "run mp mail webmail " + domain + " --own-account again"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, my, home := newWebmailAccounts(t)
			was := movable(t, f, my, home)
			old, _ := f.db.GetSiteByDomain(f.ctx, domain)
			home.with(func(o *ownerSide) { o.washed = c.washed })
			_, job := webmailRan(t, f, home, own)
			if job.Status != store.JobFailed || slices.ContainsFunc(c.says, func(s string) bool { return !strings.Contains(job.Error, s) }) {
				t.Fatalf("%s: %s", job.Status, job.Error)
			}
			if site, _ := f.db.GetSiteByDomain(f.ctx, domain); site.Login != "alex" || (my.tables("alex_roundcube")["contacts"] == "") != c.moved {
				t.Errorf("the site is %s's, his database %v", site.Login, my.tables("alex_roundcube"))
			}
			if _, err := f.db.GetSetting(f.ctx, settingWebmailMove); (err == nil) != c.moved {
				t.Errorf("the move is recorded: %v", err)
			}
			webmailDone(t, f, home, own)
			movedWebmail(t, f, my, was, old)
		})
	}
}

// roundcubeForWashing is Roundcube as far as webmailWashPHP knows it: a
// database of two tables that takes its statements and no other, and a washer.
const roundcubeForWashing = `<?php
class rcmail_action_settings_index {
    public static function wash_html($html) { return preg_replace('/ on[a-z]+="[^"]*"/', '', $html); }
}
class tables {
    public $of;
    private $error = false;
    public function __construct() { $this->of = %s; }
    public function list_tables() { return array_keys($this->of); }
    public function is_error() { return $this->error; }
    public function fetch_array($rows) { return $rows->valid() ? [$rows->current(), $rows->next()][0] : false; }
    public function query($sql, ...$values) {
        foreach ($this->of as $table => &$rows) {
            [$id, $text, $html] = ['identities' => ['identity_id', 'signature', 'html_signature'], 'responses' => ['response_id', 'data', 'is_html']][$table];
            switch ($sql) {
            case "SELECT $id FROM $table WHERE $html <> 0 AND $text <> ''":
                return new ArrayIterator(array_map(fn ($n) => [$n], array_keys(array_filter($rows, fn ($r) => $r[0] && $r[1] !== ''))));
            case "SELECT IF(LENGTH($text) > 1048576, NULL, $text) FROM $table WHERE $id = ?":
                return new ArrayIterator([[strlen($rows[$values[0]][1]) > 1048576 ? null : $rows[$values[0]][1]]]);
            case "UPDATE $table SET $html = 0 WHERE $id = ?":
                $rows[$values[0]][0] = 0;
                return true;
            case "UPDATE $table SET $text = ? WHERE $id = ?":
                $rows[$values[1]][1] = $values[0];
                return true;
            }
        }
        $this->error = "no such statement: $sql";
        return false;
    }
}
class app { public $db; public function get_dbh() { return $this->db ??= new tables(); } }
$rcmail = new app();
register_shutdown_function(function () use ($rcmail) {
    foreach ($rcmail->get_dbh()->of as $table => $rows) {
        foreach ($rows as $n => $r) { file_put_contents('after', "$table $n $r[0] " . (strlen($r[1]) > 99 ? 'long' : $r[1]) . "\n", FILE_APPEND); }
    }
});
`

// The program PHP is given does what it is to do: what Roundcube would save
// as it is stays, the rest is washed, one that is too long is plain text from
// then on, and texts are nobody's business.
func TestWebmailWashPHP(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("no php here")
	}
	for _, c := range []struct{ name, tables, says, after string }{
		{"both tables", `['identities' => [1 => [1, '<p>A</p>'], 2 => [1, '<p onclick="x()">B</p>'], 3 => [0, '<p onclick="x()">C</p>'], 4 => [1, ''], 5 => [1, str_repeat('a', 1048577)]], 'responses' => [7 => [1, '<b onmouseover="x()">D?</b>']]]`,
			"washed 3", "identities 1 1 <p>A</p>\nidentities 2 1 <p>B</p>\nidentities 3 0 <p onclick=\"x()\">C</p>\nidentities 4 1 \nidentities 5 0 long\nresponses 7 1 <b>D?</b>\n"},
		{"an older Roundcube without canned responses", `['identities' => [1 => [1, '<p onclick="x()">B</p>']]]`, "washed 1", "identities 1 1 <p>B</p>\n"},
		{"an empty database", `[]`, "washed 0", ""},
	} {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "program", "include"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "program", "include", "clisetup.php"), []byte(strings.Replace(roundcubeForWashing, "%s", c.tables, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(php, "-n", "-d", "memory_limit=512M", "-r", webmailWashPHP)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		after, _ := os.ReadFile(filepath.Join(dir, "after"))
		if err != nil || strings.TrimSpace(string(out)) != c.says || string(after) != c.after {
			t.Errorf("%s: %v %s\n%s", c.name, err, out, after)
		}
	}
	// A Roundcube that has its washer elsewhere is not taken for a clean one.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "program", "include"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "program", "include", "clisetup.php"), []byte("<?php\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(php, "-n", "-r", webmailWashPHP)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "Error: this Roundcube has no wash_html()") {
		t.Errorf("without a washer: %v %s", err, out)
	}
}

// The webmail's database is its account's, to do with it as it likes. A view
// in the place of a table would have MySQL's root run what the account wrote
// into it: root reads and changes tables there, and nothing else.
func TestWebmailRunsNothingOfTheAccountsAsRoot(t *testing.T) {
	const domain = "webmail.example.com"
	for _, view := range []string{"system", "users"} {
		t.Run(view, func(t *testing.T) {
			f, my, home := newWebmailAccounts(t)
			webmailDone(t, f, home, map[string]any{"domain": domain, "user": "alex"})
			before := configured(t, f, webmailConfig("alex", domain))
			my.with(func(m *accountsMySQL) {
				if view != "system" {
					delete(m.dbs["alex_roundcube"], view)
				}
				m.views["alex_roundcube"] = []string{view}
			})
			// The mail server is localhost for the webmail from now on.
			if err := f.db.DeleteCertificate(f.ctx, func() int64 { c, _ := f.db.GetCertificateByName(f.ctx, "mail.example.com"); return c.ID }()); err != nil {
				t.Fatal(err)
			}
			_, job := webmailRan(t, f, home, map[string]any{"domain": domain, "user": "alex"})
			my.with(func(m *accountsMySQL) {
				if len(m.asRoot) != 0 {
					t.Errorf("root went through the account's view %v", m.asRoot)
				}
			})
			if job.Status != store.JobFailed || !strings.Contains(job.Error, "Key 'PRIMARY' doesn't exist in table '"+view+"'") {
				t.Errorf("%s: %s", job.Status, job.Error)
			}
			if after := configured(t, f, webmailConfig("alex", domain)); after.imapHost != before.imapHost || after.dbPassword != before.dbPassword {
				t.Errorf("the configuration changed: %+v, was %+v", after, before)
			}
		})
	}
}

// Nor does root fill the database: it may be one the account has made before,
// and has a way into. An account that has this database alone loads the
// schema, and is gone afterwards, whatever came of it.
func TestRoundcubesSchemaIsNotLoadedAsRoot(t *testing.T) {
	for _, swapped := range []bool{false, true} {
		t.Run(fmt.Sprintf("a view in the table's place: %t", swapped), func(t *testing.T) {
			f, my, home := newWebmailAccounts(t)
			if swapped {
				my.with(func(m *accountsMySQL) { m.swapped = []string{"system"} })
			}
			_, job := webmailRan(t, f, home, map[string]any{"domain": "webmail.example.com", "user": "alex"})
			if want := map[bool]string{false: store.JobDone, true: store.JobFailed}[swapped]; job.Status != want || swapped != strings.Contains(job.Error, "Roundcube schema: mysql: ERROR 1142") {
				t.Errorf("%s: %s", job.Status, job.Error)
			}
			var schema []string
			for _, call := range f.agent.Tools() {
				if call.Name == "mysql" && strings.Contains(call.Stdin, "CREATE TABLE") {
					schema = append(schema, call.Args...)
				}
			}
			if len(schema) != 4 || !strings.HasPrefix(schema[3], "--user=mpimp_") {
				t.Errorf("the schema was loaded with %q", schema)
			}
			my.with(func(m *accountsMySQL) {
				if len(m.asRoot) != 0 {
					t.Errorf("root went through the account's view %v", m.asRoot)
				}
				for name := range m.accounts {
					if strings.HasPrefix(name, "mpimp_") {
						t.Errorf("the account %s stays", name)
					}
				}
				for name, db := range m.grants {
					if db != "alex_roundcube" {
						t.Errorf("%s was given %s", name, db)
					}
				}
			})
		})
	}
}
