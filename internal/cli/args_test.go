package cli

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// Every command checks its positional arguments: cobra itself does only at
// the root, and below it took any word and dropped it. A command whose Use
// names arguments sets Args itself; strictArgs gives the rest theirs.
func TestEveryCommandChecksItsArgs(t *testing.T) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.HasParent() && c.Args == nil && !c.DisableFlagParsing {
			t.Errorf("mp %s (Use %q) checks no arguments: give it Args", strings.TrimPrefix(c.CommandPath(), "mp "), c.Use)
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(newRoot())
}

// A word after a group that is none of its commands is an unknown command,
// exit 1 as at the root — not the group's help with exit 0 (mp service
// list, mp config get), nor the group's own run with the word dropped (mp
// update bogus showed the update status). The group alone still prints its
// help.
func TestUnknownSubcommandOfAGroupFails(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{}) // nothing may reach it
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"service", "list"}, `unknown command "list" for "mp service"`},
		{[]string{"firewall", "list"}, `unknown command "list" for "mp firewall"`},
		{[]string{"job", "bogus"}, `unknown command "bogus" for "mp job"`},
		{[]string{"web", "show"}, `unknown command "show" for "mp web"`},
		{[]string{"config", "get", "web.hostname"}, `unknown command "get" for "mp config"`},
		{[]string{"update", "bogus"}, `unknown command "bogus" for "mp update"`},
		{[]string{"db", "config", "bogus"}, `unknown command "bogus" for "mp db config"`},
		{[]string{"--json", "mail", "--insecure", "domian"}, `unknown command "domian" for "mp mail"`},
		{[]string{"firewall", "statu"}, "Did you mean this?\n\tstatus"},
	} {
		_, err := mp(t, "", c.args...)
		if err == nil || exitCode(err) != 1 || !strings.Contains(err.Error(), c.want) {
			t.Errorf("mp %s: exit %d, %v; want exit 1 and %q", strings.Join(c.args, " "), exitCode(err), err, c.want)
		}
	}
	for _, args := range [][]string{{"service"}, {"firewall", "--json"}, {"firewall", "--help"}, {"help", "service"}} {
		out, err := mp(t, "", args...)
		if err != nil || !strings.Contains(out, "Usage:") {
			t.Errorf("mp %s: %v, %q", strings.Join(args, " "), err, out)
		}
	}
}

// A list takes no positional argument: `mp cron list nosuchuser` listed
// every account's jobs, exit 0, to an administrator who meant --user. Now it
// is an error that points at the flag where the command has one.
func TestListRefusesAPositionalArgument(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{})
	for _, c := range []struct {
		args []string
		user bool
	}{
		{[]string{"cron", "list", "nosuchuser"}, true},
		{[]string{"valkey", "list", "nosuchuser"}, true},
		{[]string{"app", "list", "nosuchuser"}, true},
		{[]string{"db", "list", "nosuchuser"}, false},
		{[]string{"site", "list", "nosuch"}, false},
		{[]string{"doctor", "now"}, false},
	} {
		_, err := mp(t, "", c.args...)
		if err == nil || exitCode(err) != 1 || !strings.Contains(err.Error(), "takes no arguments") || !strings.Contains(err.Error(), `"`+c.args[len(c.args)-1]+`"`) {
			t.Errorf("mp %s: exit %d, %v", strings.Join(c.args, " "), exitCode(err), err)
			continue
		}
		if got := strings.Contains(err.Error(), "--user <login>"); got != c.user {
			t.Errorf("mp %s: the --user hint %v, want %v: %v", strings.Join(c.args, " "), got, c.user, err)
		}
	}
}

func appStatusBody(status, lastError string) map[string]any {
	return map[string]any{
		"app":     map[string]any{"id": 1, "login": "alex", "name": "loop", "command": "/bin/sleep 1000", "workdir": "/var/www/alex/data", "env": []string{}, "restart": "always", "enabled": true, "status": status, "last_error": lastError},
		"service": map[string]any{"unit": "monopanel-app-alex-loop.service", "load_state": "loaded", "active_state": status, "sub_state": "running", "unit_file_state": "enabled"},
	}
}

// --env takes each value whole: pflag's string slice read every flag as a
// CSV line, so BAR=a,b came out as BAR=a and b (an error) and A=x,B=y as two
// variables, silently.
func TestAppEnvKeepsCommas(t *testing.T) {
	api := newFakeAPI(t, map[string]fakeResp{
		"POST /users/alex/apps":       {status: http.StatusCreated, body: appStatusBody("active", "")},
		"PATCH /users/alex/apps/loop": {body: appStatusBody("active", "")},
	})
	if _, err := mp(t, "", "app", "add", "loop", "--user", "alex", "--command", "/bin/sleep 1000", "--env", "BAR=a,b", "--env", "A=x,B=y"); err != nil {
		t.Fatal(err)
	}
	if env := api.call(t, http.MethodPost, "/users/alex/apps").body(t)["env"]; !slices.Equal(strs(env), []string{"BAR=a,b", "A=x,B=y"}) {
		t.Errorf("add sent env %v", env)
	}
	if _, err := mp(t, "", "app", "set", "loop", "--user", "alex", "--env", "ALLOWED_HOSTS=a.com,b.com"); err != nil {
		t.Fatal(err)
	}
	if env := api.call(t, http.MethodPatch, "/users/alex/apps/loop").body(t)["env"]; !slices.Equal(strs(env), []string{"ALLOWED_HOSTS=a.com,b.com"}) {
		t.Errorf("set sent env %v", env)
	}
}

func strs(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// An app the panel started that did not stay running is saved, but the
// command says so and exits 1: it used to print "active (running)", exit 0.
func TestAppAddReportsAStartThatDidNotLast(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{
		"POST /users/alex/apps":            {status: http.StatusCreated, body: appStatusBody("failed", "the service stopped right after its start (failed, failed): see mp app logs loop")},
		"POST /users/alex/apps/loop/start": {body: appStatusBody("active", "")},
	})
	_, err := mp(t, "", "app", "add", "loop", "--user", "alex", "--command", "/bin/false")
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "stopped right after its start") {
		t.Errorf("add of a command that exits at once: exit %d, %v", exitCode(err), err)
	}
	if _, err := mp(t, "", "app", "start", "loop", "--user", "alex"); err != nil {
		t.Errorf("a start that lasts: %v", err)
	}
}

// mp service status <unit> reads like the list; a unit the host does not
// have is an error, exit 1, not an answer with a 0001-01-01 date. --json
// prints the answer, without the date.
func TestServiceStatusOfOneUnit(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{
		"GET /services/nginx":  {body: map[string]any{"unit": "nginx.service", "load_state": "loaded", "active_state": "active", "sub_state": "running", "unit_file_state": "enabled", "active_since": "2026-11-28T21:09:12Z"}},
		"GET /services/nosuch": {body: map[string]any{"unit": "nosuch.service", "load_state": "not-found", "active_state": "inactive", "sub_state": "dead", "unit_file_state": "", "active_since": "0001-01-01T00:00:00Z"}},
	})
	out, err := mp(t, "", "service", "status", "nginx")
	if err != nil || strings.HasPrefix(strings.TrimSpace(out), "{") || !strings.Contains(out, "nginx.service") || !strings.Contains(out, "active (running)") || !strings.Contains(out, "2026-11-") {
		t.Errorf("status of nginx: %v\n%s", err, out)
	}
	out, err = mp(t, "", "service", "status", "nosuch")
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "nosuch.service: no such unit") || out != "" {
		t.Errorf("status of a unit the host lacks: exit %d, %v, %q", exitCode(err), err, out)
	}
	out, err = mp(t, "", "--json", "service", "status", "nosuch")
	if err != nil || !strings.Contains(out, `"load_state": "not-found"`) || strings.Contains(out, "0001") || strings.Contains(out, "active_since") {
		t.Errorf("--json status of a unit the host lacks: %v\n%s", err, out)
	}
}

// mp app-exec --expand does what systemd does to an ExecStart= line, with
// the env file's variables too. The cases of the second half are what
// systemd 257 (AlmaLinux 10) made of the same arguments in a unit with the
// same Environment=: it leaves ${NAME:-default} and ${NAME:+alt} as they are
// (a shell then expands them), splits $NAME at whitespace but not in quotes,
// and drops a reference that is no variable name.
func TestAppExecExpandsAsSystemdDoes(t *testing.T) {
	env := []string{"FOO=hello", "PORT=5000", "ARGS=--a  --b", "EMPTY=", "FOO=fromfile", "WORKERS=4"}
	got, unset, invalid := expandCommand([]string{"-c", "echo A=$FOO B=${FOO} C=$${FOO} D=${NOPE} E=$", "$ARGS", "--port=${PORT}", "$PORT", "$NOPE", "$EMPTY", "${PORT", "100%", "$$", "$1",
		"exec node app.js --port ${PORT:-3000} -w ${WORKERS:-2} ${NOPE:+x}"}, env)
	want := []string{"-c", "echo A=$FOO B=fromfile C=${FOO} D= E=$", "--a", "--b", "--port=5000", "5000", "${PORT", "100%", "$",
		"exec node app.js --port ${PORT:-3000} -w ${WORKERS:-2} ${NOPE:+x}"}
	if !slices.Equal(got, want) {
		t.Errorf("expanded\n%q\nwant\n%q", got, want)
	}
	if !slices.Equal(unset, []string{"NOPE"}) || !slices.Equal(invalid, []string{"1"}) {
		t.Errorf("reported: unset %q, invalid %q", unset, invalid)
	}

	env = []string{"FOO=hello", `ARGS=--title "a b" c'd e'`, "EMPTY=", `V1=a\ b "x"y '' z`, `V2='unclosed x`, `V3=back\`, `V4="in\"q" 's\q'`}
	got, unset, invalid = expandCommand([]string{"${FOO:-dflt}", "${BAR:-dflt}", "${FOO:+alt}", "x${FOO}y", "${FOO-x}", "${A:-${FOO}}", "$ARGS", "${}", "${1x}", "${EMPTY:-e}", "$EMPTY", "$$X",
		"$FOO-bar", "$", "$V1", "--", "$V2", "--", "$V3", "--", "$V4"}, env)
	want = []string{"${FOO:-dflt}", "${BAR:-dflt}", "${FOO:+alt}", "xhelloy", "", "${A:-hello}", "--title", "a b", "cd e", "", "", "${EMPTY:-e}", "$X",
		"a b", "xy", "", "z", "--", "unclosed x", "--", "back", "--", `in"q`, "sq"}
	if !slices.Equal(got, want) {
		t.Errorf("expanded\n%q\nwant\n%q", got, want)
	}
	slices.Sort(invalid)
	if len(unset) != 0 || !slices.Equal(invalid, []string{"", "1x", "FOO-bar", "FOO-x"}) {
		t.Errorf("reported: unset %q, invalid %q", unset, invalid)
	}
}

// The env file's variable replaces one of the same name from Environment=
// for the program itself: getenv() takes the first of two entries.
func TestAppExecEnvFileWins(t *testing.T) {
	got := mergeEnv([]string{"FOO=hello", "PATH=/bin"}, []string{"FOO=fromfile", "BAR=1", "BAR=2"})
	if want := []string{"PATH=/bin", "FOO=fromfile", "BAR=2"}; !slices.Equal(got, want) {
		t.Errorf("env %q, want %q", got, want)
	}
}
