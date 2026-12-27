package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/auth"
	"monopanel/internal/store"
)

// noise is n bytes that repeat nowhere.
func noise(n int64) io.Reader { return io.LimitReader(rand.NewChaCha8([32]byte{1}), n) }

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// eachProtocol runs a test over HTTP/1.1, as the CLI and a proxy speak to the
// panel, and over HTTP/2, as browsers do: deadlines and broken-off bodies are
// different things there. The administrator signs in over each: a cookie need
// not be good for both.
func (f *siteFixture) eachProtocol(test func(t *testing.T, do func(ctx context.Context, method, path string, body io.Reader, size int64) (*http.Response, error))) {
	h2 := httptest.NewUnstartedServer(f.s.Handler())
	h2.EnableHTTP2 = true
	h2.StartTLS()
	f.t.Cleanup(h2.Close)
	for proto, srv := range map[string]*httptest.Server{"HTTP/1.1": f.ts, "HTTP/2.0": h2} {
		f.t.Run(proto, func(t *testing.T) {
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			browser := *srv.Client()
			browser.Jar = jar
			res, err := browser.Post(srv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"login":"admin","password":"secret-password"}`))
			if body := text(t, res, err); res.StatusCode != http.StatusOK {
				t.Fatalf("sign-in: %s %s", res.Status, body)
			}
			test(t, func(ctx context.Context, method, path string, body io.Reader, size int64) (*http.Response, error) {
				req, err := http.NewRequestWithContext(ctx, method, srv.URL+"/api/v1"+path, body)
				if err != nil {
					t.Fatal(err)
				}
				if body != nil {
					req.ContentLength = size
				}
				req.Header.Set("Content-Type", "application/octet-stream")
				res, err := browser.Do(req)
				if err == nil && res.Proto != proto {
					t.Fatalf("spoke %s", res.Proto)
				}
				return res, err
			})
		})
	}
}

// text is the whole of an answer.
func text(t *testing.T, res *http.Response, err error) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// 300 MB go through the panel in both directions, and it holds none of it: a
// download was in its memory several times over, an upload as well.
func TestFileTransfersStream(t *testing.T) {
	// Less than the file itself, all that was ever allocated counted: some
	// 10 MB, and more under the race detector, where buffers are not reused.
	const size, bound = 300 << 20, 250 << 20
	f := newSiteFixture(t)
	want := sha256.New()
	io.Copy(want, noise(size)) //nolint:errcheck // a hash takes all
	got := sha256.New()
	f.agent.FileReadHook = func(req agent.FileTransferRequest) (io.Reader, int64, *agent.Error) {
		if req.Login != "alex" || req.Path != "data/big one.bin" || req.By != "admin" {
			t.Errorf("asked for %+v", req)
		}
		return noise(size), size, nil
	}
	f.agent.FileWriteHook = func(req agent.FileTransferRequest, content io.Reader) (int64, *agent.Error) {
		if req.Login != "alex" || req.Path != "data/big one.bin" || req.By != "admin" || req.Size != size {
			t.Errorf("sent %+v", req)
		}
		n, err := io.Copy(got, content)
		if err != nil {
			t.Error(err)
		}
		return n, nil
	}
	allocated := func(do func()) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		do()
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	const path = "/files/content?user=alex&path=data%2Fbig%20one.bin"
	f.eachProtocol(func(t *testing.T, do func(context.Context, string, string, io.Reader, int64) (*http.Response, error)) {
		got.Reset()
		if n := allocated(func() {
			res, err := do(t.Context(), http.MethodGet, path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != http.StatusOK || res.ContentLength != size || res.Header.Get("Content-Disposition") != `attachment; filename="big one.bin"` {
				t.Errorf("%s, %d bytes, %q", res.Status, res.ContentLength, res.Header.Get("Content-Disposition"))
			}
			if res.Header.Get("X-Accel-Buffering") != "no" {
				t.Error("an nginx in front keeps the file in one of its own, and the panel waiting")
			}
			if _, err := io.Copy(got, res.Body); err != nil {
				t.Error(err)
			}
		}); n > bound {
			t.Errorf("a download of %d MB allocated %d MB", size>>20, n>>20)
		}
		if !slices.Equal(got.Sum(nil), want.Sum(nil)) {
			t.Error("another file came down")
		}
		got.Reset()
		if n := allocated(func() {
			res, err := do(t.Context(), http.MethodPut, path, noise(size), size)
			if body := text(t, res, err); res.StatusCode != http.StatusOK || !strings.Contains(body, fmt.Sprintf(`"value":%d`, size)) {
				t.Errorf("%s %s", res.Status, body)
			}
		}); n > bound {
			t.Errorf("an upload of %d MB allocated %d MB", size>>20, n>>20)
		}
		if !slices.Equal(got.Sum(nil), want.Sum(nil)) {
			t.Error("another file went up")
		}
	})
	log, err := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "files.upload"})
	if err != nil || len(log) != 2 || log[0].Target != "alex:data/big one.bin" || log[0].Details["bytes"] != float64(size) {
		t.Errorf("the audit log: %+v %v", log, err)
	}
	// The administrator's transfers above had places of their own; those of
	// the account take the account's.
	h, _ := auth.HashPassword("alex-password-1")
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err == nil {
		err = f.db.SetUserPassword(f.ctx, alex.ID, h)
	}
	if err != nil {
		t.Fatal(err)
	}
	f.loginAs("alex", "alex-password-1")
	f.agent.FileReadHook = func(req agent.FileTransferRequest) (io.Reader, int64, *agent.Error) {
		if req.Login != "alex" || req.By != "" {
			t.Errorf("the account asked for %+v", req)
		}
		return noise(1), 1, nil
	}
	if code, body, err := f.send(http.MethodGet, "/files/content?path=a", nil); err != nil || code != http.StatusOK || len(body) != 1 {
		t.Errorf("the account's own download: %d %q %v", code, body, err)
	}
}

// A download that breaks off on the way does not look like a whole file to
// whoever receives it, and one that fails before it began is an ordinary
// answer with the helper's words.
func TestFileDownloadBreaksOffAudibly(t *testing.T) {
	f := newSiteFixture(t)
	f.agent.FileReadHook = func(req agent.FileTransferRequest) (io.Reader, int64, *agent.Error) {
		switch req.Path {
		case "short":
			return noise(1 << 20), 2 << 20, nil
		case "d":
			return nil, 0, &agent.Error{Status: http.StatusUnprocessableEntity, Message: "the file helper failed", Output: "error: d is a directory"}
		case "many":
			return nil, 0, &agent.Error{Status: http.StatusTooManyRequests, Message: "4 file transfers of alex are running already"}
		case "full":
			return nil, 0, &agent.Error{Status: http.StatusServiceUnavailable, Message: "16 file transfers are running on this server already"}
		}
		return nil, 0, &agent.Error{Status: http.StatusInternalServerError, Message: "file helper: signal: killed"}
	}
	f.agent.FileWriteHook = func(req agent.FileTransferRequest, content io.Reader) (int64, *agent.Error) {
		_, _, refusal := f.agent.FileReadHook(req)
		return 0, refusal
	}
	f.eachProtocol(func(t *testing.T, do func(context.Context, string, string, io.Reader, int64) (*http.Response, error)) {
		res, err := do(t.Context(), http.MethodGet, "/files/content?user=alex&path=short", nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if err == nil || res.StatusCode != http.StatusOK || res.ContentLength != 2<<20 || n >= 2<<20 {
			t.Errorf("half a file: %s, %d of %d bytes, %v", res.Status, n, res.ContentLength, err)
		}
		for path, want := range map[string]struct {
			status int
			text   string
		}{
			"d":     {http.StatusUnprocessableEntity, `"detail":"d is a directory"`},
			"many":  {http.StatusTooManyRequests, "4 file transfers of alex"},
			"full":  {http.StatusServiceUnavailable, "16 file transfers are running on this server"},
			"other": {http.StatusBadGateway, "signal: killed"},
		} {
			for _, method := range []string{http.MethodGet, http.MethodPut} {
				var body io.Reader
				if method == http.MethodPut {
					body = noise(8 << 20) // more than the sockets take: the answer comes first
				}
				res, err := do(t.Context(), method, "/files/content?user=alex&path="+path, body, 8<<20)
				if got := text(t, res, err); res.StatusCode != want.status || !strings.Contains(got, want.text) {
					t.Errorf("%s %s: %s %s", method, path, res.Status, got)
				}
				if again := res.Header.Get("Retry-After") != ""; again != (want.status == http.StatusTooManyRequests || want.status == http.StatusServiceUnavailable) {
					t.Errorf("%s %s: Retry-After %q", method, path, res.Header.Get("Retry-After"))
				}
			}
		}
	})
}

// What an upload may be: up to a stated size, empty when it says so, and
// never half of what was sent.
func TestFileUploadBounds(t *testing.T) {
	f := newSiteFixture(t)
	type upload struct {
		size, n int64
		err     error
	}
	uploads := make(chan upload, 8)
	f.agent.FileWriteHook = func(req agent.FileTransferRequest, content io.Reader) (int64, *agent.Error) {
		n, err := io.Copy(io.Discard, content)
		uploads <- upload{req.Size, n, err}
		if err != nil {
			return 0, &agent.Error{Status: http.StatusBadRequest, Message: "the upload broke off"}
		}
		return n, nil
	}
	// one is what the agent got, none that it was not asked.
	one := func(t *testing.T) upload {
		t.Helper()
		select {
		case u := <-uploads:
			return u
		case <-time.After(10 * time.Second):
			t.Error("the agent got nothing")
			return upload{}
		}
	}
	none := func(t *testing.T) {
		t.Helper()
		if len(uploads) > 0 {
			t.Errorf("the agent was asked: %+v", <-uploads)
		}
	}
	const path = "/files/content?user=alex&path=a.txt"
	f.eachProtocol(func(t *testing.T, do func(context.Context, string, string, io.Reader, int64) (*http.Response, error)) {
		// Refused by its length alone: hardly any of it is ever sent.
		res, err := do(t.Context(), http.MethodPut, path, noise(uploadMax+1), uploadMax+1)
		if body := text(t, res, err); res.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(body, "10 GB at most: larger files go over SFTP") {
			t.Errorf("larger than the limit: %s %s", res.Status, body)
		}
		none(t)
		res, err = do(t.Context(), http.MethodPut, path, http.NoBody, 0)
		if body := text(t, res, err); res.StatusCode != http.StatusOK || !strings.Contains(body, `"value":0`) || one(t) != (upload{}) {
			t.Errorf("an empty file: %s %s", res.Status, body)
		}
		// One whose sender does not know how long it is.
		res, err = do(t.Context(), http.MethodPut, path, noise(1<<20), -1)
		if body := text(t, res, err); res.StatusCode != http.StatusOK || one(t) != (upload{n: 1 << 20}) {
			t.Errorf("of unknown length: %s %s", res.Status, body)
		}
		// A sender that goes away in the middle: the agent hears of it.
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sent := 0
		if res, err := do(ctx, http.MethodPut, path, readerFunc(func(p []byte) (int, error) {
			if sent += len(p); sent > 1<<20 {
				cancel()
			}
			return len(p), nil
		}), 100<<20); err == nil {
			res.Body.Close()
			t.Errorf("an upload that was called off: %s", res.Status)
		}
		if u := one(t); u.err == nil {
			t.Errorf("the agent took a part for the whole: %+v", u)
		}
	})
	// A request that forgot its body is no empty file.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/v1"+path, nil)
	req.AddCookie(f.cookie)
	if f.s.Handler().ServeHTTP(w, req); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "request body is required") {
		t.Errorf("no body: %d %s", w.Code, w.Body)
	}
	none(t)
	// The limit counts what comes, whatever was announced.
	body := &uploadBody{r: noise(100), max: 10, pace: pace{patience: time.Minute, deadline: func(time.Time) error { return nil }}}
	if _, err := io.Copy(io.Discard, body); !errors.Is(err, errUploadTooLarge) || !errors.Is(body.err, errUploadTooLarge) {
		t.Errorf("more than the limit: %v", err)
	}
}

// A client that stops in the middle gives its place back after a while, one
// that is only slow does not lose it, and a slow disk is nobody's fault.
func TestStalledFileTransfersEnd(t *testing.T) {
	f := newSiteFixture(t)
	f.s.transferPatience = 400 * time.Millisecond
	const path = "/files/content?user=alex&path="
	ended := make(chan error, 1)
	// Less than the patience, but several of them are more.
	slow := func(r io.Reader, pause time.Duration, pieces int) io.Reader {
		return readerFunc(func(p []byte) (int, error) {
			if pieces--; pieces >= 0 {
				time.Sleep(pause)
			}
			return io.ReadFull(r, p[:min(len(p), 32<<10)])
		})
	}
	f.agent.FileReadHook = func(req agent.FileTransferRequest) (io.Reader, int64, *agent.Error) {
		if req.Path == "disk" {
			return slow(noise(8<<20), 900*time.Millisecond, 2), 8 << 20, nil
		}
		n := int64(0)
		return readerFunc(func(p []byte) (int, error) {
			n += int64(len(p))
			return len(p), nil
		}), 1 << 40, nil
	}
	f.agent.FileWriteHook = func(req agent.FileTransferRequest, content io.Reader) (int64, *agent.Error) {
		if req.Path == "disk" {
			time.Sleep(900 * time.Millisecond)
			content = slow(content, 900*time.Millisecond, 1)
		}
		n, err := io.Copy(io.Discard, content)
		if req.Path == "stall" {
			ended <- err
		}
		if err != nil {
			return 0, &agent.Error{Status: http.StatusBadRequest, Message: "the upload broke off"}
		}
		return n, nil
	}
	f.eachProtocol(func(t *testing.T, do func(context.Context, string, string, io.Reader, int64) (*http.Response, error)) {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		// An upload that stops.
		first := true
		release := make(chan struct{})
		res, err := do(ctx, http.MethodPut, path+"stall", readerFunc(func(p []byte) (int, error) {
			if first {
				first = false
				return len(p), nil
			}
			<-release
			return 0, errors.New("gone")
		}), 1<<30)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != http.StatusRequestTimeout || !strings.Contains(string(body), "the upload stopped coming, nothing was saved") {
			t.Errorf("an upload that stopped: %s %s %v", res.Status, body, err)
		}
		close(release) // before the answer is closed: HTTP/2 waits for the sender
		res.Body.Close()
		select {
		case err := <-ended:
			if err == nil {
				t.Error("the agent took it for the whole")
			}
		case <-ctx.Done():
			t.Error("the agent still waits for it")
		}
		// One that is slow, and comes.
		res, err = do(ctx, http.MethodPut, path+"slow", io.LimitReader(slow(noise(1<<20), 150*time.Millisecond, 6), 1<<20), 1<<20)
		if body := text(t, res, err); res.StatusCode != http.StatusOK {
			t.Errorf("a slow upload: %s %s", res.Status, body)
		}
		// A disk that takes its time, both ways.
		res, err = do(ctx, http.MethodPut, path+"disk", noise(8<<20), 8<<20)
		if body := text(t, res, err); res.StatusCode != http.StatusOK {
			t.Errorf("an upload to a slow disk: %s %s", res.Status, body)
		}
		res, err = do(ctx, http.MethodGet, path+"disk", nil, 0)
		if body := text(t, res, err); res.StatusCode != http.StatusOK || !bytes.Equal([]byte(body[:16]), first16()) || len(body) != 8<<20 {
			t.Errorf("a download from a slow disk: %s, %d bytes", res.Status, len(body))
		}
		// A download nobody takes: it ends instead of going on for ever.
		res, err = do(ctx, http.MethodGet, path+"endless", nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		time.Sleep(3 * f.s.transferPatience)
		if n, err := io.Copy(io.Discard, res.Body); err == nil || ctx.Err() != nil {
			t.Errorf("a download nobody took: %d bytes, %v", n, err)
		}
	})
}

// An upload nobody wants any more is taken back at once, also from a read
// that begins at that very moment and sets a deadline of its own.
func TestUploadIsTakenBackAtOnce(t *testing.T) {
	b := &uploadBody{max: 1 << 20, pace: pace{patience: 5 * time.Second}}
	var mu sync.Mutex
	var until time.Time
	deadline := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return until
	}
	stopped := make(chan struct{})
	var begun atomic.Bool
	b.pace.deadline = func(at time.Time) error {
		if begun.CompareAndSwap(false, true) {
			// The read's own deadline comes first, and stop sets one just
			// before it.
			go func() {
				b.stop()
				close(stopped)
			}()
			for deadline().IsZero() {
				time.Sleep(time.Millisecond)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		until = at
		return nil
	}
	// A client that sends nothing: the read lasts until its deadline.
	b.r = readerFunc(func([]byte) (int, error) {
		for {
			if at := deadline(); !at.IsZero() && !time.Now().Before(at) {
				return 0, os.ErrDeadlineExceeded
			}
			time.Sleep(time.Millisecond)
		}
	})
	start := time.Now()
	if _, err := b.Read(make([]byte, 10)); err == nil {
		t.Error("a read of a body that was taken back succeeded")
	}
	<-stopped
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("it took %v", took)
	}
	if b.err != nil {
		t.Errorf("the client is said to have failed: %v", b.err)
	}
}

func first16() []byte {
	b := make([]byte, 16)
	io.ReadFull(noise(16), b) //nolint:errcheck // it has them
	return b
}
