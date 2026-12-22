package api

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
)

// How the two panels of a move tell a whole stream from a broken one. tar and
// mysqldump may fail long after the first gigabyte went out with a 200, so
// the end of the answer has to say it:
//
//   - the source keeps the last bytes of a stream back until its tool has
//     ended well: the end mark of an archive or of a dump never leaves a
//     source whose tool failed;
//   - a receiver that takes trailers (TE: trailers, as this one asks) gets the
//     tool's exit code and last words there; for any other the source breaks
//     the answer off, and it reads an unexpected end instead of a clean one;
//   - the receiver looks for the end mark itself (migrate_tar.go,
//     migrate_dump.go): a source of 0.9.16 or older ends every stream cleanly,
//     whatever its tool did.

// tarChanged is the exit code of GNU tar for files that changed or went away
// while it read them: a live site, the archive is whole.
const tarChanged = 1

// streamTail is how much of a stream's end the source keeps back. GNU tar
// fills the record its two closing zero blocks stand in up to 10240 bytes, so
// they begin less than two records before the end.
const streamTail = 2 * 10240

// tailHolder passes a stream on and keeps its last streamTail bytes.
type tailHolder struct {
	w   io.Writer
	buf []byte
	// sent: something went out, so the answer has its status.
	sent bool
}

func (t *tailHolder) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if n := len(t.buf) - streamTail; n > 0 {
		t.sent = true
		if _, err := t.w.Write(t.buf[:n]); err != nil {
			return 0, err
		}
		t.buf = append(t.buf[:0], t.buf[n:]...)
	}
	return len(p), nil
}

// release sends what was kept back: the tool ended well.
func (t *tailHolder) release() error {
	t.sent = true
	_, err := t.w.Write(t.buf)
	t.buf = nil
	return err
}

// streamToReceiver answers with what a tool of this server writes. A tool that
// failed before anything went out is an ordinary error answer; one that failed
// later leaves the answer without its end.
func (s *Server) streamToReceiver(ctx context.Context, hctx huma.Context, contentType string, req *agent.StreamRequest, logAs string, attrs ...any) {
	out := &tailHolder{w: hctx.BodyWriter()}
	trailers := strings.Contains(strings.ToLower(hctx.Header("TE")), "trailers")
	hctx.SetHeader("Content-Type", contentType)
	err := s.agent.StreamOut(ctx, req, out)
	code := 0
	var ae *agent.Error
	if errors.As(err, &ae) && req.Name == "tar" && ae.ExitCode == tarChanged {
		s.log.Warn(logAs+": files changed while tar read them", append(attrs, "err", err)...)
		code, err = tarChanged, nil
	}
	if err == nil {
		// Before the last bytes: an answer that is one short write gets its
		// headers, and with them whether it has a trailer, right there.
		if trailers {
			hctx.SetHeader(http.TrailerPrefix+"X-Exit-Code", strconv.Itoa(code))
		}
		if err = out.release(); err == nil {
			return
		}
	}
	s.log.Error(logAs, append(attrs, "err", err)...)
	why := toolOutput(err.Error())
	if !out.sent {
		huma.WriteErr(s.api, hctx, http.StatusBadGateway, why) //nolint:errcheck // the receiver is gone: nobody to tell
		return
	}
	// What went out is on its way before the rest is decided: the receiver
	// sees an answer cut short, not a source that is unreachable, and net/http
	// does not make a short one whole with a Content-Length.
	if f, ok := hctx.BodyWriter().(http.Flusher); ok {
		f.Flush()
	}
	if trailers {
		if ae != nil && ae.ExitCode != 0 {
			code = ae.ExitCode
		} else {
			code = -1
		}
		hctx.SetHeader(http.TrailerPrefix+"X-Exit-Code", strconv.Itoa(code))
		hctx.SetHeader(http.TrailerPrefix+"X-Error", why)
		return
	}
	panic(http.ErrAbortHandler)
}

// emptyArchive answers with an archive of nothing: a mail domain no message
// ever came to has no directory, which is not a failure of tar.
func emptyArchive(hctx huma.Context) {
	hctx.SetHeader("Content-Type", "application/x-tar")
	tar.NewWriter(hctx.BodyWriter()).Close() //nolint:errcheck // the receiver is gone: nobody to tell
}

// sourceTool is a stream of a source that knows how the tool behind it ended,
// once it was read to its end.
type sourceTool interface {
	// changed: tar ended with tarChanged.
	changed() bool
}

// migrateBody is the answer of a MonoPanel source with a stream in it. Its
// end is a clean one only when the source did not say otherwise.
type migrateBody struct {
	res    *http.Response
	tool   string
	warn   bool
	closed atomic.Bool
}

func (b *migrateBody) Read(p []byte) (int, error) {
	n, err := b.res.Body.Read(p)
	switch {
	case err == nil, errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return n, err
	case b.closed.Load():
		// Closed here while a read was waiting (the agent or mysql gave up):
		// what the read ends with is no word of the source's.
		return n, io.ErrClosedPipe
	case !errors.Is(err, io.EOF):
		return n, fmt.Errorf("the source broke the stream off (%w): its %s failed or the connection was lost; the source's log has the reason (journalctl -u monopanel-api)", err, b.tool)
	}
	// The trailer is there once the body is read to its end. None: a source
	// of 0.9.16 or older, or a proxy in between.
	switch code := b.res.Trailer.Get("X-Exit-Code"); {
	case code == "" || code == "0":
		return n, err
	case b.tool == "tar" && code == strconv.Itoa(tarChanged):
		b.warn = true
		return n, err
	default:
		why := toolOutput(b.res.Trailer.Get("X-Error"))
		if why == "" {
			why = b.tool + " exited with " + shown(code)
		}
		return n, errors.New("on the source " + why)
	}
}

func (b *migrateBody) Close() error {
	b.closed.Store(true)
	return b.res.Body.Close()
}

func (b *migrateBody) changed() bool { return b.warn }
