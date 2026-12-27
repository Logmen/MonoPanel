package cli

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestJobCancel(t *testing.T) {
	f := newFakeAPI(t, map[string]fakeResp{
		"POST /jobs/7/cancel": {body: map[string]any{"id": 7, "type": "site.fix", "status": "cancelled", "error": "cancelled by alex"}},
		"POST /jobs/8/cancel": {status: http.StatusConflict, body: map[string]any{"status": 409, "title": "Conflict", "detail": "job #8 runs already"}},
	})
	out, err := mp(t, "", "job", "cancel", "7")
	if err != nil || !strings.Contains(out, "#7") || !strings.Contains(out, "site.fix") {
		t.Fatalf("%q %v", out, err)
	}
	f.call(t, http.MethodPost, "/jobs/7/cancel")
	if _, err := mp(t, "", "job", "cancel", "8"); exitCode(err) == 0 || !strings.Contains(err.Error(), "runs already") {
		t.Fatalf("a job that runs: %v", err)
	}
	if _, err := mp(t, "", "job", "cancel", "x"); exitCode(err) != 2 {
		t.Fatalf("not a number: %v", err)
	}
}

// A command that waits for its job ends when the job is cancelled, and does
// not report the work as done.
func TestWaitingForACancelledJob(t *testing.T) {
	gone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := strings.TrimPrefix(r.URL.Path, "/api/v1"); p {
		case "/sites/example.com/fix":
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprint(w, `{"site":{"domain":"example.com"},"job_id":7}`)
		case "/jobs/7/events":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: snapshot\ndata: {\"job\":{\"id\":7,\"status\":\"queued\"}}\n\nevent: cancelled\ndata: {\"job_id\":7,\"type\":\"cancelled\",\"error\":\"cancelled by admin\"}\n\n")
			w.(http.Flusher).Flush()
			select { // the stream stays open: the client leaves on the event
			case <-r.Context().Done():
			case <-gone:
			}
		case "/jobs/7":
			fmt.Fprint(w, `{"id":7,"type":"site.fix","status":"cancelled","error":"cancelled by admin"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(gone) })
	t.Setenv("MP_SERVER", srv.URL)
	t.Setenv("MP_TOKEN", "test-token")
	for _, args := range [][]string{{"site", "fix", "example.com"}, {"job", "wait", "7"}} {
		end := make(chan error, 1)
		go func() {
			_, err := mp(t, "", args...)
			end <- err
		}()
		select {
		case err := <-end:
			if exitCode(err) != 3 || !strings.Contains(err.Error(), "cancelled by admin") {
				t.Fatalf("mp %s: exit %d, %v", strings.Join(args, " "), exitCode(err), err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("mp %s goes on waiting", strings.Join(args, " "))
		}
	}
}
