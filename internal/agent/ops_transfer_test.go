package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// transfers are file transfers whose helper is a shell script. Those that stall
// for longer than stall end; the real limit without one.
func transfers(t *testing.T, wait time.Duration, script string, stall ...time.Duration) *httptest.Server {
	t.Helper()
	tr := &Transfers{wait: wait, stall: append(stall, 0)[0], Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Helper: func(ctx context.Context, login string, args ...string) (*exec.Cmd, error) {
		if login == "root" {
			return nil, &Error{Status: http.StatusBadRequest, Message: "unknown user root"}
		}
		if at, limited := ctx.Deadline(); limited {
			t.Errorf("a transfer of %q ends at %v, however large the file and slow the line", args, at)
		}
		return exec.CommandContext(ctx, "/bin/sh", append([]string{"-c", script, "fsop"}, args...)...), nil
	}}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/files/read", tr.Read)
	mux.HandleFunc("/v1/files/write", tr.Write)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func readOf(t *testing.T, srv *httptest.Server, ctx context.Context, login string, by ...string) (*http.Response, string) {
	t.Helper()
	body, _ := json.Marshal(FileTransferRequest{Login: login, Path: "a b", By: strings.Join(by, "")})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v1/files/read", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode == http.StatusOK {
		return res, ""
	}
	defer res.Body.Close()
	var e Error
	if err := json.NewDecoder(res.Body).Decode(&e); err != nil {
		t.Fatal(err)
	}
	return res, e.Message + ": " + e.Output
}

// Each transfer holds a process for as long as its client takes. One account
// has a few of them, the server some more, and the next is told to wait — but
// only after it waited a little itself, for the short ones to end.
func TestTransfersAreLimited(t *testing.T) {
	srv := transfers(t, 100*time.Millisecond, `echo 100000; head -c 50000 /dev/zero; exec sleep 60`)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	start := func(login string, by ...string) (end func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(ctx)
		if res, why := readOf(t, srv, ctx, login, by...); res.StatusCode != http.StatusOK {
			t.Fatalf("%s %s: %s %s", login, by, res.Status, why)
		}
		return cancel
	}
	var end func()
	for range maxAccountTransfers {
		end = start("alex")
	}
	if res, why := readOf(t, srv, ctx, "alex"); res.StatusCode != http.StatusTooManyRequests || !strings.Contains(why, "4 file transfers of alex are running") {
		t.Errorf("one more for the account: %s %s", res.Status, why)
	}
	// An administrator gets at the account's files all the same, with as many
	// places, whosever files they are; and leaves the accounts theirs.
	for _, login := range []string{"alex", "alex", "bob", "carol"} {
		start(login, "boss")
	}
	if res, why := readOf(t, srv, ctx, "dave", "boss"); res.StatusCode != http.StatusTooManyRequests || !strings.Contains(why, "4 file transfers of boss are running") {
		t.Errorf("one more for the administrator: %s %s", res.Status, why)
	}
	for i := 2 * maxAccountTransfers; i < maxTransfers; i++ {
		start([]string{"bob", "carol"}[i%2])
	}
	if res, why := readOf(t, srv, ctx, "zoe"); res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(why, "16 file transfers are running on this server") {
		t.Errorf("one more for the server: %s %s", res.Status, why)
	}
	// A client that goes away gives its place back, helper and all.
	end()
	for range 100 {
		res, why := readOf(t, srv, ctx, "alex")
		if res.StatusCode == http.StatusOK {
			return
		}
		if res.StatusCode != http.StatusTooManyRequests && res.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%s %s", res.Status, why)
		}
	}
	t.Error("a transfer that ended keeps its place")
}

// One that finds no place takes the next that is given back.
func TestTransfersWaitForAPlace(t *testing.T) {
	srv := transfers(t, time.Minute, `echo 5; sleep 0.1; printf hello`)
	const n = 3 * maxAccountTransfers
	errs := make(chan error, n)
	for range n {
		go func() {
			body, _ := json.Marshal(FileTransferRequest{Login: "alex", Path: "a"})
			res, err := http.Post(srv.URL+"/v1/files/read", "application/json", bytes.NewReader(body))
			if err == nil {
				var b []byte
				b, err = io.ReadAll(res.Body)
				res.Body.Close()
				if err == nil && string(b) != "hello" {
					err = fmt.Errorf("%s %q", res.Status, b)
				}
			}
			errs <- err
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

// The helper runs as the account, which may have a hand in what it says: it
// is taken for no more than a size and that many bytes.
func TestTransfersTrustNoHelper(t *testing.T) {
	for script, want := range map[string]struct {
		status int
		text   string
	}{
		`echo "error: a b: permission denied" >&2; exit 1`: {http.StatusUnprocessableEntity, "a b: permission denied"},
		`echo -5; exec sleep 60`:                           {http.StatusInternalServerError, "file helper: "},
		`echo five; exec sleep 60`:                         {http.StatusInternalServerError, "file helper: "},
		`exec cat /dev/zero`:                               {http.StatusInternalServerError, "file helper: "},
		`exit 0`:                                           {http.StatusInternalServerError, "ended before its time"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		if res, why := readOf(t, transfers(t, 0, script), ctx, "alex"); res.StatusCode != want.status || !strings.Contains(why, want.text) {
			t.Errorf("%s: %s %s", script, res.Status, why)
		}
		cancel()
	}
	// More than it announced is not passed on, less is no whole file.
	res, _ := readOf(t, transfers(t, 0, `echo 5; exec cat /dev/zero`), t.Context(), "alex")
	if b, err := io.ReadAll(res.Body); err != nil || len(b) != 5 {
		t.Errorf("more than announced: %d bytes, %v", len(b), err)
	}
	res, _ = readOf(t, transfers(t, 0, `echo 100000; head -c 50000 /dev/zero`), t.Context(), "alex")
	if b, err := io.ReadAll(res.Body); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("less than announced: %d bytes, %v", len(b), err)
	}
	if res, why := readOf(t, transfers(t, 0, `echo 0`), t.Context(), "root"); res.StatusCode != http.StatusBadRequest || !strings.Contains(why, "unknown user") {
		t.Errorf("not an account of the panel's: %s %s", res.Status, why)
	}

	write := func(script string) (int, string) {
		t.Helper()
		spec, _ := json.Marshal(FileTransferRequest{Login: "alex", Path: "a b", Size: 5})
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, transfers(t, 0, script).URL+"/v1/files/write", strings.NewReader("hello"))
		req.Header.Set("X-Stream-Spec", base64.StdEncoding.EncodeToString(spec))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	// The arguments, and the end mark that says that all of it came.
	if code, body := write(`[ "$*" = "receive --size 5 -- a b" ] || { echo "$*" >&2; exit 1; }; echo ready; [ "$(cat | od -An -c | tr -d ' \n')" = '5\r\nhello\r\n0\r\n' ]`); code != http.StatusOK || strings.TrimSpace(body) != `{"bytes":5}` {
		t.Errorf("an upload: %d %s", code, body)
	}
	if code, body := write(`echo ready; echo "error: a b: no space left on device" >&2; exit 1`); code != http.StatusUnprocessableEntity || !strings.Contains(body, "no space left on device") {
		t.Errorf("a helper that gave up: %d %s", code, body)
	}
	if code, body := write(`exit 0`); code != http.StatusInternalServerError || !strings.Contains(body, "ended before its time") {
		t.Errorf("a helper that did nothing: %d %s", code, body)
	}
}

// A helper can wait for good: for a file system its account mounted and does
// not answer for, for a file server that is gone. A transfer in which nothing
// moves any more ends, saying so, and gives its place back; one that moves,
// however slowly, goes on to its end.
func TestStuckTransfersEnd(t *testing.T) {
	const stall = 300 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	write := func(srv *httptest.Server, content io.Reader) (int, string) {
		t.Helper()
		spec, _ := json.Marshal(FileTransferRequest{Login: "alex", Path: "a"})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v1/files/write", content)
		req.Header.Set("X-Stream-Spec", base64.StdEncoding.EncodeToString(spec))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	const why = "nothing has moved for 300ms: the file system it is on does not answer"
	stuck := transfers(t, 0, `exec sleep 60`, stall)
	for range maxAccountTransfers + 1 { // more than there are places
		if res, said := readOf(t, stuck, ctx, "alex"); res.StatusCode != http.StatusInternalServerError || !strings.Contains(said, why) {
			t.Fatalf("before its first word: %s %s", res.Status, said)
		}
	}
	res, _ := readOf(t, transfers(t, 0, `echo 200000; head -c 100000 /dev/zero; exec sleep 60`, stall), ctx, "alex")
	if n, err := io.Copy(io.Discard, res.Body); !errors.Is(err, io.ErrUnexpectedEOF) || n > 100000 {
		t.Errorf("a download half-way: %d %v", n, err)
	}
	for script, what := range map[string]string{
		`exec sleep 60`:                              "before its first word",
		`echo ready; exec sleep 60`:                  "half-way",
		`echo ready; cat > /dev/null; exec sleep 60`: "on the disk",
	} {
		if code, said := write(transfers(t, 0, script, stall), io.LimitReader(ones{}, 1<<20)); code != http.StatusInternalServerError || !strings.Contains(said, why) {
			t.Errorf("an upload %s: %d %s", what, code, said)
		}
	}
	res, _ = readOf(t, transfers(t, 0, `echo 6; for i in 1 2 3 4 5 6; do sleep 0.1; printf x; done`, stall), ctx, "alex")
	if b, err := io.ReadAll(res.Body); err != nil || string(b) != "xxxxxx" {
		t.Errorf("a slow download: %q %v", b, err)
	}
	if code, said := write(transfers(t, 0, `echo ready; exec cat > /dev/null`, stall), &slowReader{n: 6, every: stall / 3}); code != http.StatusOK || strings.TrimSpace(said) != `{"bytes":6}` {
		t.Errorf("a slow upload: %d %s", code, said)
	}
}

// slowReader gives n bytes, one at a time.
type slowReader struct {
	n     int
	every time.Duration
}

func (r *slowReader) Read(p []byte) (int, error) {
	if r.n == 0 {
		return 0, io.EOF
	}
	time.Sleep(r.every)
	r.n--
	p[0] = 'x'
	return 1, nil
}

// The JSON of a request is held in memory, so it has a limit; the content of
// a file never comes that way, nor through fsop's own transfer commands.
func TestRequestsAreBounded(t *testing.T) {
	s, _ := testServer(t, t.TempDir())
	h := s.Handler()
	for _, path := range []string{"/v1/runas", "/v1/stream/out", "/v1/files/read"} {
		w := httptest.NewRecorder()
		body := io.MultiReader(strings.NewReader(`{"login":"`), io.LimitReader(ones{}, maxRequest+1))
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, body))
		if w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "larger than 32 MB") {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	for _, cmd := range []string{"send", "receive"} {
		if _, err := s.runAsUser(t.Context(), &RunAsUserRequest{Login: "alex", Args: []string{cmd, "x"}}); err == nil || err.(*Error).Status != http.StatusForbidden {
			t.Errorf("runas %s: %v", cmd, err)
		}
	}
}

type ones struct{}

func (ones) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = '1'
	}
	return len(p), nil
}
