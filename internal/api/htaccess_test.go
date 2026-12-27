package api

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/agent"
)

// nginx serves the static files of a site in Apache mode itself and does not
// read .htaccess: where one asks for a password the doctor says so, and the
// apply's log names every folder one closes. A site that leaves its files to
// Apache, or has no .htaccess at all, is not even looked at.
func TestHtaccessThatNginxDoesNotRead(t *testing.T) {
	f := newApacheFixture(t)
	for domain, more := range map[string]map[string]any{
		"a.example.com": {"mode": "apache", "docroot": "public"},
		"b.example.com": {"mode": "apache"},
		"c.example.com": {"mode": "apache", "static_by_nginx": false},
		"d.example.com": {},
	} {
		body := map[string]any{"domain": domain, "user": "alex", "php_version": "8.4", "ssl": "none"}
		for k, v := range more {
			body[k] = v
		}
		f.createSite(body)
	}
	answers := map[string]string{
		"/var/www/alex/data/www/a.example.com/public": `{"password":["/","/x\ny"],"denied":["/cache"]}`,
		"/var/www/alex/data/www/b.example.com":        `{"password":[],"denied":["/cache"]}`,
	}
	var looked []string
	f.agent.RunAsHook = func(req agent.RunAsUserRequest) *agent.RunAsUserResponse {
		if req.Login != "alex" || len(req.Args) != 2 || req.Args[0] != "htaccess" {
			return nil
		}
		looked = append(looked, req.Args[1])
		if out, ok := answers[req.Args[1]]; ok {
			return &agent.RunAsUserResponse{StdoutBase64: base64.StdEncoding.EncodeToString([]byte(out + "\n"))}
		}
		return &agent.RunAsUserResponse{ExitCode: 1, Stderr: "Error: no answer"}
	}
	if c := f.doctorCheck("htaccess"); !strings.HasPrefix(c, "warn: ") || !strings.Contains(c, `: a.example.com (/, "/x\ny"); mp site set <site> --static-by-nginx=false`) || strings.Contains(c, "b.example.com") {
		t.Errorf("the doctor: %q", c)
	}
	slices.Sort(looked)
	if want := []string{"/var/www/alex/data/www/a.example.com/public", "/var/www/alex/data/www/b.example.com"}; !slices.Equal(looked, want) {
		t.Errorf("looked at %v, want %v", looked, want)
	}

	apply := func(domain string) string {
		t.Helper()
		f.siteJob(http.MethodPost, "/sites/"+domain+"/apply", nil)
		return f.lastJobLog("site.apply")
	}
	if log := apply("a.example.com"); !strings.Contains(log, `cover such files: /, "/x\ny" (a password), /cache (no access); mp site set a.example.com --static-by-nginx=false`) {
		t.Errorf("the log of a.example.com:\n%s", log)
	}
	if log := apply("b.example.com"); !strings.Contains(log, `cover such files: /cache (no access); mp site set b.example.com `) {
		t.Errorf("the log of b.example.com:\n%s", log)
	}
	for _, domain := range []string{"c.example.com", "d.example.com"} {
		if log := apply(domain); strings.Contains(log, ".htaccess") {
			t.Errorf("the log of %s:\n%s", domain, log)
		}
	}
	// No answer is no failure of the apply, and no line of the doctor.
	clear(answers)
	if log := apply("a.example.com"); strings.Contains(log, ".htaccess") {
		t.Errorf("without an answer:\n%s", log)
	}
	if c := f.doctorCheck("htaccess"); c != "" {
		t.Errorf("without an answer: %q", c)
	}
}
