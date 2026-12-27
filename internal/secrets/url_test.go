package secrets

import "testing"

func TestAddressesAsShown(t *testing.T) {
	for _, c := range []struct{ in, show, log string }{
		{"https://hooks.example.com/panel?from=mp#top", "", ""},
		{"https://user:pw@hooks.example.com:8443/x", "https://user:***@hooks.example.com:8443/x", ""},
		{"https://us:er:p@w@hooks.example.com/x", "https://us:***@hooks.example.com/x", ""},
		{"https://token123@hooks.example.com", "https://***@hooks.example.com", ""},
		{"HTTP://token123:@hooks.example.com?a=1", "HTTP://***@hooks.example.com?a=1", ""},
		{"https://h.example.com/in?id=7&access_token=abc&X-Sig=d%20e&empty_key=", "https://h.example.com/in?id=7&access_token=***&X-Sig=***&empty_key=", ""},
		{"https://h.example.com/in?note=me@home:1", "", ""},
		{"rest:https://alex:pw@backup.example.com/alex/", "rest:https://alex:***@backup.example.com/alex/", ""},
		{"rest:https://alex@backup.example.com/", "", ""},
		{"sftp://backup@box.example.com:2222//srv/x", "", ""},
		{"sftp:backup@box.example.com:/srv/x", "", ""},
		{"s3:https://s3.example.com/bucket", "", ""},
		{"/srv/backups/a@b:c", "", ""},
		{"", "", ""},
		{"https://hooks.slack.example/services/T00000000/B00000000/Xa1Xb2Xc3Xd4Xe5Xf6Xg7Xh8", "-", "https://hooks.slack.example/services/T00000000/B00000000/Xa1X***"},
		{"https://api.telegram.example/bot123456:ABC-DEF1234ghIkl/sendMessage", "-", "https://api.telegram.example/bot1***/sendMessage"},
		{"https://h.example.com/шлюз-a1b2c3d4e5f6", "-", "https://h.example.com/шлюз***"},
		{"https://h.example.com/перенаправление-2026/monopanel-webhooks", "", ""},
	} {
		want := c.show
		if want == "" || want == "-" {
			want = c.in
		}
		if got := ShowURL(c.in); got != want {
			t.Errorf("ShowURL(%s) = %s, want %s", c.in, got, want)
		}
		if InURL(c.in) != (want != c.in) {
			t.Errorf("InURL(%s) = %v", c.in, InURL(c.in))
		}
		if c.log != "" {
			want = c.log
		}
		if got := LogURL(c.in); got != want {
			t.Errorf("LogURL(%s) = %s, want %s", c.in, got, want)
		}
	}
}
