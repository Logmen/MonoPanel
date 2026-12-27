package termsafe

import "testing"

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"\x1b[31mred\x1b[0m":         "red",
		"\u009b31mred":               "red",
		"\x1b]52;c;ZWNobw==\x07text": "text",
		"\u009d0;title\u009ctext":    "text",
		"a\u0085b\x07c":              "abc",
		"tab\there":                  "tab    here",
		"bad \xff byte":              "bad � byte",
		"plain текст\nnext":          "plain текст\nnext",
		"\x1b]8;;http://x\x1b\\link": "link",
		"\x1bcreset":                 "reset",
		"cr\rhide":                   "crhide",
		"adm\u202enimda":             `adm\u202enimda`,
		"a\u200b\u2066b\u2069\ufeff": `a\u200b\u2066b\u2069\ufeff`,
		"one\u2028two\u2029three":    `one\u2028two\u2029three`,
		"soft\u00adhyphen":           `soft\u00adhyphen`,
		"filler\u3164":               `filler\u3164`,
		"tag\U000e0041":              `tag\U000e0041`,
		"\u202e\x1b[31mred":          `\u202ered`,
		"heart \u2764\ufe0f é 日本 ع":  "heart \u2764\ufe0f é 日本 ع",
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Line("a\nb\x1b[2Jc"); got != "a bc" {
		t.Errorf("Line: %q", got)
	}
}
