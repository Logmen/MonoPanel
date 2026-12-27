package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// Downloads and uploads of the file manager. A file of any size goes from
// the agent to the client, or back, through a buffer: neither process holds
// it (agent.Transfers, which also says how many run at a time).

const (
	// uploadMax is the largest upload. It is no longer memory that sets it,
	// but the disk, which one request must not fill for everybody.
	uploadMax = 10 << 30
	// transferStep is the piece of a transfer the client has a minute for
	// (Server.transferPatience).
	transferStep            = 64 << 10
	transferPatienceDefault = time.Minute
)

var errUploadTooLarge = fmt.Errorf("an upload may have %d GB at most: larger files go over SFTP", uploadMax>>30)

type fileContentInput struct {
	User string `query:"user"`
	Path string `query:"path" minLength:"1"`
}

type fileUploadInput struct {
	User string `query:"user"`
	Path string `query:"path" minLength:"1"`

	req huma.Context
}

// Resolve keeps the request for the handler, which reads the body itself: a
// RawBody would be the whole file in memory.
func (in *fileUploadInput) Resolve(ctx huma.Context) []error {
	in.req = ctx
	return nil
}

// fileSchema is the content of a file in the OpenAPI document.
func fileSchema() map[string]*huma.MediaType {
	return map[string]*huma.MediaType{"application/octet-stream": {Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}}}
}

func (s *Server) registerFileTransfers() {
	huma.Register(s.api, huma.Operation{
		OperationID: "files-download", Method: http.MethodGet, Path: "/files/content", Summary: "Download a file", Tags: []string{"files"}, Security: secured,
		Description: "A regular file of any size, streamed. Content-Length says how long it is; a download that ends before that broke off. 429: the account has too many transfers running, 503: the server has.",
		Responses:   map[string]*huma.Response{"200": {Description: "The file", Content: fileSchema()}},
	}, func(ctx context.Context, in *fileContentInput) (*huma.StreamResponse, error) {
		u, err := s.filesOwner(ctx, in.User)
		if err != nil {
			return nil, err
		}
		f, err := s.agent.FileRead(ctx, fileTransfer(ctx, u, in.Path))
		if err != nil {
			return nil, transferRefused(err)
		}
		return &huma.StreamResponse{Body: func(hctx huma.Context) { s.sendFile(hctx, u.Login, in.Path, f) }}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "files-upload", Method: http.MethodPut, Path: "/files/content", Summary: "Upload a file (raw body)", Tags: []string{"files"}, Security: secured,
		Description: fmt.Sprintf("The body is the file, up to %d GB. An existing file keeps its permissions, a symbolic link is written through; an upload that breaks off changes nothing. 429: the account has too many transfers running, 503: the server has.", uploadMax>>30),
		RequestBody: &huma.RequestBody{Required: true, Content: fileSchema()},
	}, func(ctx context.Context, in *fileUploadInput) (*filesOpOutput, error) {
		u, err := s.filesOwner(ctx, in.User)
		if err != nil {
			return nil, err
		}
		n, err := s.receiveFile(ctx, in.req, fileTransfer(ctx, u, in.Path))
		if err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: principalFrom(ctx).Login, Action: "files.upload", Target: u.Login + ":" + in.Path, IP: requestInfo(ctx).IP, Details: map[string]any{"bytes": n}})
		return &filesOpOutput{Body: apitypes.FileOpResult{OK: true, Value: &n}}, nil
	})
}

// fileTransfer names a file of the account u for the agent, and who moves it
// when that is an administrator: their transfers are counted apart.
func fileTransfer(ctx context.Context, u *store.User, name string) *agent.FileTransferRequest {
	req := &agent.FileTransferRequest{Login: u.Login, Path: name}
	if p := principalFrom(ctx); p.Login != u.Login {
		req.By = p.Login
	}
	return req
}

// sendFile answers with a file of the account's. Its length goes first, and
// one that cannot be sent to its end breaks the connection (or the HTTP/2
// stream) off: a browser then shows a failed download, not a short file.
func (s *Server) sendFile(hctx huma.Context, login, name string, f *agent.FileContent) {
	defer f.Close() //nolint:errcheck // the agent's answer
	_, w := humachi.Unwrap(hctx)
	hctx.SetHeader("Content-Type", "application/octet-stream")
	hctx.SetHeader("Content-Disposition", fmt.Sprintf("attachment; filename=%q", path.Base(name)))
	hctx.SetHeader("Content-Length", strconv.FormatInt(f.Size, 10))
	// An nginx in front of the panel reads ahead of its client into a
	// temporary file, and once that is full (1 GB) it reads nothing until the
	// client had all of it: for longer than the patience, unless told to pass
	// the file on as it comes.
	hctx.SetHeader("X-Accel-Buffering", "no")
	hctx.SetStatus(http.StatusOK)
	out := &pacedWriter{w: hctx.BodyWriter(), pace: s.newPace(http.NewResponseController(w).SetWriteDeadline)}
	n, err := io.Copy(out, f)
	if err == nil && n == f.Size {
		// The last of it still lies in the server's buffer.
		out.pace.deadline(time.Now().Add(out.pace.patience)) //nolint:errcheck // as in pace.wait
		return
	}
	if out.err == nil && hctx.Context().Err() == nil { // not the client's doing
		s.log.Warn("a download broke off", "login", login, "path", name, "sent", n, "size", f.Size, "err", err)
	}
	panic(http.ErrAbortHandler)
}

// receiveFile saves the body of a request as the file of the account's that
// to names, and tells its size. Nothing changes on the disk unless all of it
// came.
func (s *Server) receiveFile(ctx context.Context, hctx huma.Context, to *agent.FileTransferRequest) (int64, error) {
	r, w := humachi.Unwrap(hctx)
	switch {
	case r.ContentLength > uploadMax:
		return 0, huma.Error413RequestEntityTooLarge(errUploadTooLarge.Error())
	case r.ContentLength == 0 && r.Header.Get("Content-Length") == "":
		// An empty file says that it is one (Content-Length: 0). A request
		// that forgot its body does not empty the file.
		return 0, huma.Error400BadRequest("request body is required")
	}
	body := &uploadBody{r: r.Body, max: uploadMax, pace: s.newPace(http.NewResponseController(w).SetReadDeadline)}
	to.Size = max(r.ContentLength, 0)
	res, err := s.agent.FileWrite(ctx, to, body)
	// The transport may still wait in a read of it, and the body is the
	// server's again once this handler returns.
	body.stop()
	switch {
	case errors.Is(body.err, errUploadTooLarge):
		return 0, huma.Error413RequestEntityTooLarge(errUploadTooLarge.Error())
	case errors.Is(body.err, os.ErrDeadlineExceeded):
		return 0, huma.NewError(http.StatusRequestTimeout, "the upload stopped coming, nothing was saved")
	case body.err != nil:
		return 0, huma.Error400BadRequest("the upload broke off, nothing was saved")
	case err != nil:
		return 0, transferRefused(err)
	}
	return res.Bytes, nil
}

// transferRefused is the answer for a transfer the agent refused.
func transferRefused(err error) error {
	var ae *agent.Error
	if errors.As(err, &ae) {
		switch ae.Status {
		case http.StatusUnprocessableEntity:
			return huma.Error422UnprocessableEntity(helperWords(ae.Output))
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			return huma.ErrorWithHeaders(huma.NewError(ae.Status, ae.Message), http.Header{"Retry-After": {"30"}})
		}
	}
	return huma.Error502BadGateway(err.Error())
}

// helperWords is the message of the file helper's error output, without
// cobra's word before it.
func helperWords(stderr string) string {
	for _, pre := range []string{"Error: ", "error: "} {
		if i := strings.LastIndex(stderr, pre); i >= 0 {
			stderr = stderr[i+len(pre):]
		}
	}
	return strings.TrimSpace(stderr)
}

// pace keeps a transfer from waiting for its client for ever. Every
// transferStep bytes have the patience to go in, counted only while the
// transfer waits for the client: a slow disk is not the client's fault. A
// client that stops, or comes to a trickle, ends with an
// os.ErrDeadlineExceeded and gives its place to another.
type pace struct {
	patience time.Duration
	deadline func(time.Time) error
	moved    int
	waited   time.Duration
}

func (s *Server) newPace(deadline func(time.Time) error) pace {
	return pace{patience: s.transferPatience, deadline: deadline}
}

func (p *pace) wait(io func() (int, error)) (int, error) {
	start := time.Now()
	// A connection that knows no deadlines (a test's recorder) does without.
	p.deadline(start.Add(p.patience - p.waited)) //nolint:errcheck // see above
	n, err := io()
	// Not while the disk has its turn: a deadline ends an HTTP/2 stream
	// whether anybody waits for it or not. And once a body has come to its
	// end, the server watches the connection itself, and would take a
	// deadline left on it for a client that went away.
	p.deadline(time.Time{}) //nolint:errcheck // see above
	p.waited += time.Since(start)
	if p.moved += n; p.moved >= transferStep {
		p.moved, p.waited = 0, 0
	}
	return n, err
}

// pacedWriter is the client's side of a download.
type pacedWriter struct {
	w    io.Writer
	pace pace
	err  error
}

func (p *pacedWriter) Write(b []byte) (int, error) {
	n, err := p.pace.wait(func() (int, error) { return p.w.Write(b) })
	if err != nil {
		p.err = err
	}
	return n, err
}

// uploadBody is the client's side of an upload.
type uploadBody struct {
	r    io.Reader
	max  int64
	pace pace

	mu   sync.Mutex // held while a read waits for the client
	n    int64
	end  error // what reads return from now on, once it ended
	err  error // why it ended, when neither by its end nor by stop
	done atomic.Bool
	// stopped: nobody wants the rest of it.
	stopped atomic.Bool
}

func (b *uploadBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.end != nil {
		return 0, b.end
	}
	n, err := b.pace.wait(func() (int, error) {
		// Asked once the deadline of this read is set: it takes the place of
		// the one stop sets to wake a read, and stop says so before.
		if b.stopped.Load() {
			return 0, http.ErrBodyReadAfterClose
		}
		return b.r.Read(p)
	})
	if b.n += int64(n); b.n > b.max {
		err = errUploadTooLarge
	}
	b.end = err
	switch {
	case err == nil:
	case errors.Is(err, io.EOF):
		b.done.Store(true)
	case !b.stopped.Load():
		b.err = err
	}
	return n, err
}

// stop takes the body back from whoever may still read it.
func (b *uploadBody) stop() {
	if b.done.Load() {
		return
	}
	b.stopped.Store(true)
	b.pace.deadline(time.Now()) //nolint:errcheck // as in pace.wait
	b.mu.Lock()
	if b.end == nil {
		b.end = http.ErrBodyReadAfterClose
	}
	b.mu.Unlock()
	// The server reads on for a moment, for a client that sends all it has
	// before it looks at the answer.
	b.pace.deadline(time.Now().Add(5 * time.Second)) //nolint:errcheck // as above
}
