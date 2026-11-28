package api

import (
	"strings"
	"testing"
	"time"
)

// A configuration check that hangs (nginx -t waiting for DNS while the
// network is down) takes its own limit, not the doctor's whole budget: it is
// a warning that says why, and the checks after it still run.
func TestDoctorConfigCheckHasItsOwnLimit(t *testing.T) {
	f := newSiteFixture(t)
	f.s.doctorCheckLimit = 200 * time.Millisecond
	f.agent.SetBefore(func(p string, body []byte) {
		if p == "/v1/config/apply" && strings.Contains(string(body), `"origin":"doctor"`) && strings.Contains(string(body), "nginx") {
			time.Sleep(time.Second)
		}
	})
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	d := f.s.doctor(f.ctx)
	nginx, later := false, 0
	for _, c := range d.Checks {
		switch {
		case c.Name == "config nginx":
			nginx = c.Status == "warn" && strings.Contains(c.Detail, "did not finish in 200ms")
		case nginx && !strings.Contains(c.Detail, "timed out"):
			later++
		}
	}
	if !nginx || later == 0 {
		t.Errorf("nginx %v, %d checks after it: %+v", nginx, later, d.Checks)
	}
}

// A check that fails at once is a failure with the validator's output, not
// a check that "did not finish" (the doctor read its own cancelled context):
// a table nft refuses, which monopanel-firewall.service would load at boot.
func TestDoctorFailedConfigCheckFails(t *testing.T) {
	f := newSiteFixture(t)
	if err := f.db.SetSetting(f.ctx, settingFirewall, "yes"); err != nil {
		t.Fatal(err)
	}
	f.agent.CheckFails = map[string]string{"/usr/sbin/nft": "Error: Service out of range", "/usr/sbin/nginx": "nginx: [emerg] unknown directive"}
	d := f.s.doctor(f.ctx)
	got := map[string]string{}
	for _, c := range d.Checks {
		got[c.Name] = c.Status + " " + c.Detail
	}
	for _, name := range []string{"config nft", "config nginx"} {
		if !strings.HasPrefix(got[name], "fail ") || strings.Contains(got[name], "did not finish") {
			t.Errorf("%s: %q", name, got[name])
		}
	}
	if !strings.Contains(got["config nft"], "Service out of range") {
		t.Errorf("config nft: %q", got["config nft"])
	}
}
