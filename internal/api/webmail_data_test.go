package api

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"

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
	kept, dropped, ok := keptWebmailSettings(strings.Replace(webmailUsersSettings, "a:22:{", `a:24:{s:9:"smtp_host";s:3:"a:b";s:7:"plugins";a:1:{i:0;s:1:"x";}`, 1))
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
	if len(want) != 22 || want["collapsed_folders"] != `&INBOX&&Bob's;O:1:"x":0:{}&` || fmt.Sprint(got) != fmt.Sprint(want) {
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
