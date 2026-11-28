package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// An account removed without --purge leaves its home and site logs to root
// (the agent's retireKept), and the job log says so. An account made again
// under the login gets both back: the agent hands the kept tree to it before
// the layout gives the home its owner and mode, and its kept site logs are
// adopted. An account made over no kept home is not walked.
func TestAccountMadeAgainGetsTheKeptHome(t *testing.T) {
	f := newSiteFixture(t)
	var ref apitypes.JobRef
	f.call(http.MethodDelete, "/users/alex", nil, http.StatusAccepted, &ref)
	job := f.waitJob(ref.JobID)
	if job.Status != store.JobDone {
		t.Fatalf("DELETE /users/alex: %s %s", job.Status, job.Error)
	}
	for _, w := range []string{"files kept in /var/www/alex, now root's (root:root, mode 0700): an account made again as alex gets them back", "site logs kept in /var/log/monopanel/sites/alex, now root's"} {
		if !strings.Contains(job.Log, w) {
			t.Errorf("no %q in the log of the removal:\n%s", w, job.Log)
		}
	}

	f.agent.KeptHomes["/var/www/alex"] = true
	n := len(f.agent.Calls())
	var created struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/users", map[string]any{"login": "alex", "password": "alex-password-1", "role": "user"}, http.StatusAccepted, &created)
	job = f.waitJob(created.JobID)
	if job.Status != store.JobDone {
		t.Fatalf("POST /users alex again: %s %s", job.Status, job.Error)
	}
	chown, layout, adopt := -1, -1, false
	for i, c := range f.agent.Calls()[n:] {
		switch c.Path {
		case "/v1/chown":
			var req agent.ChownRequest
			if json.Unmarshal(c.Body, &req) == nil && req.Path == "/var/www/alex" {
				if !req.Recursive || req.Owner != "alex" || req.Group != "alex" {
					t.Errorf("the kept home handed over as %+v", req)
				}
				chown = i
			}
		case "/v1/dirs/ensure":
			if layout < 0 && strings.Contains(string(c.Body), `"/var/www/alex/data"`) {
				layout = i
			}
		case "/v1/sitelogs/ensure":
			var req agent.SiteLogsRequest
			if json.Unmarshal(c.Body, &req) == nil && req.Login == "alex" && req.Adopt {
				adopt = true
			}
		}
	}
	if chown < 0 || layout < chown {
		t.Errorf("the kept home was not handed over before the layout (chown #%d, layout #%d)", chown, layout)
	}
	if !adopt {
		t.Error("the kept site logs were not adopted")
	}
	if !strings.Contains(job.Log, "the home /var/www/alex kept from an earlier account alex is this account's again") {
		t.Errorf("the log says nothing of the kept home:\n%s", job.Log)
	}

	n = len(f.agent.Calls())
	f.call(http.MethodPost, "/users", map[string]any{"login": "irina", "password": "irina-password-1", "role": "user"}, http.StatusAccepted, &created)
	if job = f.waitJob(created.JobID); job.Status != store.JobDone {
		t.Fatalf("POST /users irina: %s %s", job.Status, job.Error)
	}
	for _, c := range f.agent.Calls()[n:] {
		if c.Path == "/v1/chown" && strings.Contains(string(c.Body), `"/var/www/irina"`) {
			t.Errorf("a new account's own home was walked: %s", c.Body)
		}
	}
}
