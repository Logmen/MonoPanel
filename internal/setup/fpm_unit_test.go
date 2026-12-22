package setup

import (
	"strings"
	"testing"

	"monopanel/internal/osprofile"
)

// fpmTemplates are the names of the accounts' php-fpm templates, in the
// order mp setup writes them.
func fpmTemplates() []string {
	var out []string
	for _, u := range accountFPMUnits() {
		out = append(out, u.name)
	}
	return out
}

// An account's php-fpm runs what the panel writes and checks for it
// (osprofile.OfAccount), and follows the branch's unit: what restarts, stops,
// starts or reloads that one does it to this one.
func TestAccountFPMUnitIsTheLayouts(t *testing.T) {
	rel, err := osprofile.ParseOSRelease(strings.NewReader("ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := osprofile.FromRelease(rel)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range osprofile.FPMAccountVersions() {
		branch := osprofile.PHP(p, v)
		if branch.OfAccount("%i") != nil || branch.OfAccount("root") != nil {
			t.Fatal("a php-fpm of its own for what is no account's login")
		}
		own := branch.OfAccount("alex")
		if own == nil {
			t.Fatalf("no php-fpm of an account's own on PHP %s", v)
		}
		text := strings.ReplaceAll(accountFPMUnit(v), "%i", "alex")
		if own.FPMService != strings.Replace(osprofile.FPMAccountTemplate(v), "@", "@alex", 1) {
			t.Errorf("PHP %s: unit %s of the template %s", v, own.FPMService, osprofile.FPMAccountTemplate(v))
		}
		for _, line := range []string{
			"PartOf=" + branch.FPMService, "ReloadPropagatedFrom=" + branch.FPMService, "WantedBy=multi-user.target " + branch.FPMService,
			"ConditionPathExists=" + own.FPMConf, "ExecStart=" + own.FPMBinary + " --nodaemonize --fpm-config " + own.FPMConf, "ExecReload=/bin/kill -USR2 $MAINPID",
			"Type=notify", "StartLimitIntervalSec=0", "RestartSec=2",
		} {
			if !strings.Contains(text, "\n"+line+"\n") {
				t.Errorf("PHP %s: the unit lacks %q", v, line)
			}
		}
		if strings.Contains(text, "NoNewPrivileges") || strings.Contains(text, "{") {
			t.Errorf("PHP %s: sendmail's set-gid helper would not work, or a branch is not filled in:\n%s", v, text)
		}
	}
}
