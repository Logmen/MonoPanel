package api

import "testing"

// The short tags of a file about to be replaced stay, and nothing else of it
// does; a value written otherwise with the same meaning is no change.
func TestKeepShortOpenTag(t *testing.T) {
	for _, c := range []struct {
		cur, next, want string
		kept            bool
	}{
		{"short_open_tag = Off\na = 1\n", "x = 2\nshort_open_tag = On\ny = 3\n", "x = 2\nshort_open_tag = Off\ny = 3\n", true},
		{"short_open_tag=1\n", "short_open_tag = Off\n", "short_open_tag = 1\n", true},
		{"short_open_tag = 0\n", "short_open_tag = Off\n", "short_open_tag = Off\n", false},
		{"", "short_open_tag = On\n", "short_open_tag = On\n", false},
		{"; short_open_tag = Off\n", "short_open_tag = On\n", "short_open_tag = On\n", false},
		{"short_open_tag = Off\n", "; mine\n", "; mine\n", false},
	} {
		if got, kept := keepShortOpenTag(c.cur, c.next); got != c.want || kept != c.kept {
			t.Errorf("keepShortOpenTag(%q, %q) = %q, %v; want %q, %v", c.cur, c.next, got, kept, c.want, c.kept)
		}
	}
}

func TestIniLast(t *testing.T) {
	const text = "; opcache.enable = 0\nopcache.enable=1\r\n[opcache]\nopcache.enable = \"0\" ; off\nopcache.enable_cli = 1\nempty =\n"
	for key, want := range map[string]string{"opcache.enable": "0", "opcache.enable_cli": "1", "empty": ""} {
		if got, ok := iniLast(text, key); !ok || got != want {
			t.Errorf("iniLast(%s) = %q, %v; want %q", key, got, ok, want)
		}
	}
	if got, ok := iniLast(text, "opcache"); ok {
		t.Errorf("iniLast of a key that is not there: %q", got)
	}
}
