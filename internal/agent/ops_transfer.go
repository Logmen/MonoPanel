package agent

import (
	"bufio"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// File transfers. The file manager moves files of any size between an
// account's home and a client of the panel, so their content passes through
// here as it comes: the body of the request or of the answer on one side, a
// pipe to monopanel fsop — which runs as the account — on the other, and
// never more of it in memory than a buffer. /v1/runas stays for what is
// answered from memory: a listing, a configuration file, the output of an
// installer.

// FileTransferRequest names the file of an account's home that is read
// (/v1/files/read) or written (/v1/files/write).
type FileTransferRequest struct {
	Login string `json:"login"`
	// Path lies below the account's home, as monopanel fsop takes it.
	Path string `json:"path"`
	// Size is what an upload is going to bring, 0 when its sender does not
	// know: one the disk has no room for is refused before it begins.
	Size int64 `json:"size,omitempty"`
	// By is who moves the file, when it is not the account itself: the
	// administrator, by login. Their transfers take places of their own
	// (maxAccountTransfers), so that an account's downloads do not keep the
	// administrator out of its files, nor the other way round.
	By string `json:"by,omitempty"`
}

// FileWriteResponse says how much an upload brought.
type FileWriteResponse struct {
	Bytes int64 `json:"bytes"`
}

// How many file transfers run at a time. Each holds a process and its pipes
// for as long as its client takes, and one account must not hold them all.
// One that finds no place waits a little before it is refused: a script that
// moves many small files side by side gets through as it always did.
//
// None has a time limit: a large file over a slow line takes hours. It is the
// API that ends one whose client has stopped (its transferPatience), after a
// minute. One in which nothing has moved for much longer than that waits for
// its file: the file system may be one the account mounted itself, or a file
// server that is gone, and would keep a place and a process for good. How much
// longer is for a large file that has come whole and is on its way to a slow
// disk.
const (
	maxTransfers        = 16
	maxAccountTransfers = 4
	transferWait        = 10 * time.Second
	transferStall       = 30 * time.Minute
)

// Transfers serves the file transfers.
type Transfers struct {
	// Helper is the command that runs monopanel fsop with args as the
	// account login, which it checks: the privilege-dropping helper here,
	// fsop as it is in the demo.
	Helper func(ctx context.Context, login string, args ...string) (*exec.Cmd, error)
	Log    *slog.Logger

	wait  time.Duration // for a place; transferWait when 0
	stall time.Duration // without a movement; transferStall when 0

	mu      sync.Mutex
	running int
	byWhom  map[string]int
	freed   chan struct{} // closed when a transfer ends
}

// enter takes a place for a transfer, which leave gives back.
func (t *Transfers) enter(ctx context.Context, req *FileTransferRequest) (leave func(), err error) {
	who := cmp.Or(req.By, req.Login)
	patience := time.NewTimer(cmp.Or(t.wait, transferWait))
	defer patience.Stop()
	for {
		freed, refused := t.take(who)
		if refused == nil {
			return func() { t.leave(who) }, nil
		}
		select {
		case <-freed:
		case <-patience.C:
			return nil, refused
		case <-ctx.Done():
			return nil, refused
		}
	}
}

// take takes a place at once, or says why there is none and what to wait for.
func (t *Transfers) take(who string) (freed <-chan struct{}, refused error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.freed == nil {
		t.freed, t.byWhom = make(chan struct{}), map[string]int{}
	}
	switch {
	case t.byWhom[who] >= maxAccountTransfers:
		return t.freed, &Error{Status: http.StatusTooManyRequests, Message: fmt.Sprintf("%d file transfers of %s are running already: wait for one of them to end", maxAccountTransfers, who)}
	case t.running >= maxTransfers:
		return t.freed, &Error{Status: http.StatusServiceUnavailable, Message: fmt.Sprintf("%d file transfers are running on this server already: try again in a minute", maxTransfers)}
	}
	t.running++
	t.byWhom[who]++
	return nil, nil
}

func (t *Transfers) leave(who string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.running--
	if t.byWhom[who]--; t.byWhom[who] == 0 {
		delete(t.byWhom, who)
	}
	close(t.freed)
	t.freed = make(chan struct{})
}

// watch is the context a transfer's helper runs in: it ends once nothing has
// moved for transferStall. The transfer calls moved whenever something did.
func (t *Transfers) watch(parent context.Context) (ctx context.Context, moved, cancel func()) {
	stall := cmp.Or(t.stall, transferStall)
	ctx, end := context.WithCancelCause(parent)
	timer := time.AfterFunc(stall, func() {
		end(fmt.Errorf("nothing has moved for %s: the file system it is on does not answer", stall))
	})
	return ctx, func() { timer.Reset(stall) }, func() { timer.Stop(); end(nil) }
}

// Read streams a file out. fsop send says how long the file is before its
// first byte: what it refuses (no such file, a directory, a FIFO) is still an
// ordinary error answer, and the answer says what is to come. One that breaks
// off half-way ends the connection short of that, which no receiver takes for
// a whole file.
func (t *Transfers) Read(w http.ResponseWriter, r *http.Request) {
	var req FileTransferRequest
	if err := decodeRequest(w, r, &req); err != nil {
		writeStreamErr(w, err)
		return
	}
	leave, err := t.enter(r.Context(), &req)
	if err != nil {
		writeStreamErr(w, err)
		return
	}
	defer leave()
	ctx, moved, cancel := t.watch(r.Context())
	defer cancel()
	cmd, err := t.Helper(ctx, req.Login, "send", "--", req.Path)
	if err != nil {
		writeStreamErr(w, err)
		return
	}
	stderr := &tailBuffer{max: 32 * 1024}
	cmd.Stderr = stderr
	out, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		writeErr(w, &Error{Status: http.StatusInternalServerError, Message: "file helper: " + err.Error()})
		return
	}
	in := bufio.NewReaderSize(out, 64*1024)
	size, err := sentSize(in)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			cancel() // it says something else and may go on for long
		}
		writeErr(w, helperFailed(ctx, cmd.Wait(), stderr))
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	n, copyErr := io.CopyN(w, &watchedReader{r: in, moved: moved}, size)
	// Nobody waits for more than it announced.
	out.Close() //nolint:errcheck // the reading end of a pipe
	waitErr := cmd.Wait()
	if n == size {
		return
	}
	// A receiver that went away is no news; a helper that gave less than it
	// announced is.
	if errors.Is(copyErr, io.EOF) {
		t.Log.Warn("a file transfer broke off", "login", req.Login, "path", req.Path, "sent", n, "size", size, "err", cmp.Or(stalled(ctx), waitErr), "helper", strings.TrimSpace(stderr.String()))
	}
	panic(http.ErrAbortHandler)
}

// sentSize reads the line fsop send begins with: how many bytes follow it.
func sentSize(r *bufio.Reader) (int64, error) {
	line, err := r.ReadSlice('\n')
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSuffix(string(line), "\n"), 10, 64)
	if err == nil && n < 0 {
		err = errors.New("a negative size")
	}
	return n, err
}

// Write streams a file in. What it is travels in a header (X-Stream-Spec, as
// for /v1/stream/in), the body is the content. Nothing of the body is read
// before fsop receive has a file to write into, so a sender that asks first
// (Expect: 100-continue, as Client.FileWrite does) learns of a refusal
// without having sent anything.
//
// A pipe that closes says nothing about why. The content therefore goes to
// the helper in HTTP's chunked coding: only a body that came to its end gets
// the end mark, and without it the helper drops what it has.
func (t *Transfers) Write(w http.ResponseWriter, r *http.Request) {
	var req FileTransferRequest
	if err := decodeSpec(r, &req); err != nil {
		writeStreamErr(w, err)
		return
	}
	leave, err := t.enter(r.Context(), &req)
	if err != nil {
		writeStreamErr(w, err)
		return
	}
	defer leave()
	ctx, moved, cancel := t.watch(r.Context())
	defer cancel()
	args := []string{"receive"}
	if req.Size > 0 {
		args = append(args, "--size", strconv.FormatInt(req.Size, 10))
	}
	cmd, err := t.Helper(ctx, req.Login, append(args, "--", req.Path)...)
	if err != nil {
		writeStreamErr(w, err)
		return
	}
	stderr := &tailBuffer{max: 32 * 1024}
	ready := &firstWord{said: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = ready, stderr
	stdin, err := cmd.StdinPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		writeErr(w, &Error{Status: http.StatusInternalServerError, Message: "file helper: " + err.Error()})
		return
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	select {
	case <-ready.said:
	case err := <-ended:
		writeErr(w, helperFailed(ctx, err, stderr))
		return
	}
	body := &watchedReader{r: r.Body, moved: moved}
	pipe := bufio.NewWriterSize(stdin, 64*1024)
	chunks := httputil.NewChunkedWriter(pipe)
	n, err := io.Copy(chunks, body)
	if err == nil {
		err = chunks.Close()
	}
	if err == nil {
		err = pipe.Flush()
	}
	stdin.Close() //nolint:errcheck // the helper judges by the end mark
	waitErr := <-ended
	switch {
	case body.err != nil:
		writeErr(w, &Error{Status: http.StatusBadRequest, Message: "the upload broke off", Output: body.err.Error()})
	case waitErr != nil:
		writeErr(w, helperFailed(ctx, waitErr, stderr))
	case err != nil:
		writeErr(w, &Error{Status: http.StatusInternalServerError, Message: "file helper: " + err.Error()})
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&FileWriteResponse{Bytes: n})
	}
}

// decodeSpec reads the description of a stream that comes in, which travels
// in a header beside it.
func decodeSpec(r *http.Request, req any) error {
	raw, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Stream-Spec"))
	if err == nil {
		err = json.Unmarshal(raw, req)
	}
	if err != nil {
		return &Error{Status: http.StatusBadRequest, Message: "X-Stream-Spec: " + err.Error()}
	}
	return nil
}

// stalled is why a transfer was ended in which nothing moved, nil when it was
// not.
func stalled(ctx context.Context) error {
	if why := context.Cause(ctx); !errors.Is(why, ctx.Err()) {
		return why
	}
	return nil
}

// helperFailed is the answer for a file helper that did not do its work: 422
// with its own words, which the file manager shows.
func helperFailed(ctx context.Context, err error, stderr *tailBuffer) *Error {
	if why := stalled(ctx); why != nil {
		return &Error{Status: http.StatusInternalServerError, Message: "file helper: " + why.Error()}
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.Exited() {
		return &Error{Status: http.StatusUnprocessableEntity, Message: "the file helper failed", Output: strings.TrimSpace(stderr.String()), ExitCode: ee.ExitCode()}
	}
	why := "it ended before its time"
	if err != nil {
		why = err.Error()
	}
	return &Error{Status: http.StatusInternalServerError, Message: "file helper: " + why, Output: strings.TrimSpace(stderr.String())}
}

// firstWord is the output of fsop receive: the first of it says that the
// helper has a file to write into and waits for the content.
type firstWord struct {
	said chan struct{}
	once sync.Once
}

func (f *firstWord) Write(p []byte) (int, error) {
	f.once.Do(func() { close(f.said) })
	return len(p), nil
}

// watchedReader is what a transfer moves: it says whenever some of it did,
// and remembers why it ended, when not by its end — a copy that failed does
// not say which of its two sides did.
type watchedReader struct {
	r     io.Reader
	moved func()
	err   error
}

func (b *watchedReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.moved()
	if err != nil && !errors.Is(err, io.EOF) {
		b.err = err
	}
	return n, err
}
