package auth

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCheckPassword(t *testing.T) {
	for _, c := range []struct{ login, password, why string }{
		{"alex", "1234567", "fewer than 8"},
		{"alex", "йцукенг", "fewer than 8"},
		{"alex", "        ", "blanks"},
		{"alex", " \t \u00a0 \u200b \u2003 ", "blanks"},
		{"alex", "aaaaaaaa", "one character"},
		{"alex", "AaAaAaAaAa", "one character"},
		{"alex", "ЯЯЯЯЯЯЯЯ", "one character"},
		{"alexander", "alexander", "the login"},
		{"alexander", "Alexander", "the login"},
		{"alex", "alexalex", "the login"},
		{"alex", "alexALEXalex", "the login"},
		{"alex", "12345678", "commonest"},
		{"alex", "PassWord", "commonest"},
		{"alex", "P@ssw0rd", "commonest"},
		{"alex", "Пароль123", "commonest"},
		{"", "qwertyuiop", "commonest"},
	} {
		if err := CheckPassword(c.login, c.password); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%q for %s: %v, want %q", c.password, c.login, err, c.why)
		}
		if err := CheckPassword(c.login, c.password); err != nil && strings.Contains(err.Error(), c.password) {
			t.Errorf("the refusal repeats the password: %v", err)
		}
	}
	for _, c := range []struct{ login, password string }{
		{"alex", "alex-password"},
		{"alex", "alexalex1"},
		{"alex", "secret-password"},
		{"alex", "aaaaaaab"},
		{"alex", " a a a a "},
		{"alex", "correct horse battery staple"},
		{"alex", "длинный пароль"},
		{"", "monopanel-demo"},
	} {
		if err := CheckPassword(c.login, c.password); err != nil {
			t.Errorf("%q for %s: %v", c.password, c.login, err)
		}
	}
	for p := range commonPasswords {
		if utf8.RuneCountInString(p) < MinPassword || strings.ToLower(p) != p {
			t.Errorf("%q on the list never matches", p)
		}
	}
	for range 50 {
		p, err := NewPassword(MinPassword)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckPassword("alex", p); err != nil {
			t.Errorf("a generated one: %v", err)
		}
	}
}
