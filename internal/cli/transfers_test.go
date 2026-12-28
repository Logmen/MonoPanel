package cli

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/config"
	"monopanel/internal/demo"
)

// asHelperEnv makes the test binary monopanel itself: the file helper the
// agent starts. helperMemoryEnv names a file it adds what it allocated to.
const (
	asHelperEnv     = "MP_TEST_AS_HELPER"
	helperMemoryEnv = "MP_TEST_HELPER_MEMORY"
)

func TestMain(m *testing.M) {
	if os.Getenv(asHelperEnv) == "" {
		os.Exit(m.Run())
	}
	code := Main(os.Args[1:])
	if name := os.Getenv(helperMemoryEnv); name != "" {
		// Not the largest size the system knows for the process: a new one
		// begins with that of the process it was started from.
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err == nil {
			_, err = fmt.Fprintf(f, "%s %d\n", os.Args[2], mem.TotalAlloc)
		}
		if err != nil {
			code = 99
		}
	}
	os.Exit(code)
}

// fileAgent is the agent's end of the file transfers over a socket, with the
// real helper behind it. end stops it once its helpers are done.
func fileAgent(t *testing.T) (c *agent.Client, home string, end func()) {
	t.Helper()
	home = t.TempDir()
	tr := &agent.Transfers{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Helper: func(ctx context.Context, login string, args ...string) (*exec.Cmd, error) {
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"fsop"}, args...)...)
		cmd.Env = []string{asHelperEnv + "=1", helperMemoryEnv + "=" + home + ".memory", "HOME=" + home, "MP_LANG=en"}
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		return cmd, nil
	}}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/files/read", tr.Read)
	mux.HandleFunc("/v1/files/write", tr.Write)
	run, err := os.MkdirTemp("", "mpf") // a socket's path has to be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	ln, err := net.Listen("unix", filepath.Join(run, "a.sock"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux} //nolint:gosec // a test's
	go srv.Serve(ln)                  //nolint:errcheck // until Close
	t.Cleanup(func() { srv.Close() })
	return agent.NewClient(ln.Addr().String()), home, func() {
		if err := srv.Shutdown(t.Context()); err != nil {
			t.Error(err)
		}
	}
}

// noise is n bytes that repeat nowhere.
func noise(n int64) io.Reader {
	return io.LimitReader(rand.NewChaCha8([32]byte{1}), n)
}

// allocated is how much f allocates on the heap in all: what is streamed
// takes a buffer, however much it is.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// 300 MB go in and out again through the agent and the helper, and neither
// holds them: a download used to be in the agent's memory several times over,
// which took it — and the databases next to it — down.
func TestFileTransfersHoldNothingInMemory(t *testing.T) {
	const size, bound = 300 << 20, 32 << 20
	c, home, end := fileAgent(t)
	ctx := t.Context()
	sent, got := sha256.New(), sha256.New()
	if n := allocated(func() {
		res, err := c.FileWrite(ctx, &agent.FileTransferRequest{Login: "alex", Path: "data/../big.bin", Size: size}, io.TeeReader(noise(size), sent))
		if err != nil {
			t.Fatal(err)
		}
		if res.Bytes != size {
			t.Errorf("%d bytes written", res.Bytes)
		}
	}); n > bound {
		t.Errorf("an upload of %d MB allocated %d MB", size>>20, n>>20)
	}
	if st, err := os.Stat(filepath.Join(home, "big.bin")); err != nil || st.Size() != size {
		t.Fatalf("the file: %v %v", st, err)
	}
	if n := allocated(func() {
		f, err := c.FileRead(ctx, &agent.FileTransferRequest{Login: "alex", Path: "big.bin"})
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if n, err := io.Copy(got, f); err != nil || n != size || f.Size != size {
			t.Errorf("%d of %d bytes read: %v", n, f.Size, err)
		}
	}); n > bound {
		t.Errorf("a download of %d MB allocated %d MB", size>>20, n>>20)
	}
	if !slices.Equal(sent.Sum(nil), got.Sum(nil)) {
		t.Error("what came out is not what went in")
	}
	end()
	raw, err := os.ReadFile(home + ".memory")
	if err != nil {
		t.Fatal(err)
	}
	var took []string
	for line := range strings.Lines(string(raw)) {
		var op string
		var n uint64
		if _, err := fmt.Sscan(line, &op, &n); err != nil || n > bound {
			t.Errorf("fsop %s allocated %d MB (%v)", op, n>>20, err)
		}
		took = append(took, op)
	}
	if !slices.Equal(took, []string{"receive", "send"}) {
		t.Errorf("the helpers: %q", took)
	}
}

// What the helper refuses is an answer with its words, before a byte of the
// content went either way.
func TestFileTransferRefusals(t *testing.T) {
	c, home, _ := fileAgent(t)
	ctx := t.Context()
	if err := os.Mkdir(filepath.Join(home, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(home, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	refused := func(what string, err error, want string) {
		t.Helper()
		var ae *agent.Error
		if !errors.As(err, &ae) || ae.Status != http.StatusUnprocessableEntity || !strings.Contains(ae.Output, want) {
			t.Errorf("%s: %+v, want %q", what, err, want)
		}
	}
	for path, want := range map[string]string{"d": "is a directory", "fifo": "is not a regular file", "gone": "no such file", "-x": "no such file"} {
		_, err := c.FileRead(ctx, &agent.FileTransferRequest{Login: "alex", Path: path})
		refused("reading "+path, err, want)
	}
	asked := false
	src := readerFunc(func([]byte) (int, error) { asked = true; return 0, io.EOF })
	for path, want := range map[string]string{"d": "is a directory", "fifo": "is not a regular file", "gone/x": "no such file"} {
		_, err := c.FileWrite(ctx, &agent.FileTransferRequest{Login: "alex", Path: path}, src)
		refused("writing "+path, err, want)
	}
	_, err := c.FileWrite(ctx, &agent.FileTransferRequest{Login: "alex", Path: "x", Size: 1 << 60}, src)
	refused("more than the disk holds", err, "not enough space")
	if asked {
		t.Error("the content of a refused upload was read")
	}
	if got := names(t, home); !slices.Equal(got, []string{"d", "fifo"}) {
		t.Errorf("left behind: %v", got)
	}
}

// An upload that does not come to its end changes nothing and leaves nothing;
// one that does may be empty.
func TestFileUploadThatBreaksOff(t *testing.T) {
	c, home, _ := fileAgent(t)
	p := filepath.Join(home, "index.php")
	writeMode(t, p, "before", 0o640)
	req := &agent.FileTransferRequest{Login: "alex", Path: "index.php"}
	broken := errors.New("the client went away")
	if _, err := c.FileWrite(t.Context(), req, io.MultiReader(noise(1<<20), iotest.ErrReader(broken))); err == nil {
		t.Error("an upload that broke off passed for a whole one")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	left := 1 << 20
	if _, err := c.FileWrite(ctx, req, readerFunc(func(p []byte) (int, error) {
		if left -= len(p); left < 0 {
			cancel()
		}
		clear(p)
		return len(p), nil
	})); err == nil {
		t.Error("an upload that was called off passed for a whole one")
	}
	eventually(t, "the helpers' temporary files are gone", func() bool { return slices.Equal(names(t, home), []string{"index.php"}) })
	wantFile(t, p, "before", 0o640)
	if res, err := c.FileWrite(t.Context(), req, strings.NewReader("")); err != nil || res.Bytes != 0 {
		t.Errorf("an empty upload: %+v %v", res, err)
	}
	wantFile(t, p, "", 0o640)
}

// A download that breaks off is an error where it ends, not the end of a
// file: Content-Length says what was to come.
func TestFileDownloadThatBreaksOff(t *testing.T) {
	c, home, _ := fileAgent(t)
	p := filepath.Join(home, "site.tar")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const size = 16 << 20
	if _, err := io.Copy(f, noise(size)); err != nil {
		t.Fatal(err)
	}
	in, err := c.FileRead(t.Context(), &agent.FileTransferRequest{Login: "alex", Path: "site.tar"})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if _, err := io.CopyN(io.Discard, in, 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(8 << 20); err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, in)
	if !errors.Is(err, io.ErrUnexpectedEOF) || in.Size != size || n+1<<20 >= size {
		t.Errorf("%d bytes of %d and %v", n+1<<20, in.Size, err)
	}
}

// eventually waits for what happens a moment later in another process.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Errorf("not so: %s", what)
}

// The demo's pretend agent has the same helper work in the accounts' real
// directories: files go up and come down there as on a server, and an app may
// name a program that only the pretend server has.
func TestDemoAgentRunsTheHelper(t *testing.T) {
	dir := t.TempDir()
	run, err := os.MkdirTemp("", "mpd") // the path of a socket is a short one
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	me, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(dir, "monopanel")
	// Built with coverage, as in CI, the binary says so on stderr when it has
	// no directory for what it counted.
	if err := os.WriteFile(self, []byte("#!/bin/sh\nGOCOVERDIR='"+t.TempDir()+"' "+asHelperEnv+"=1 exec '"+me+"' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.RunDir, cfg.WWWRoot, cfg.LogDir, cfg.DataDir = run, filepath.Join(dir, "www"), filepath.Join(dir, "log"), filepath.Join(dir, "lib")
	srv := &http.Server{Handler: demo.NewAgent(cfg, self, slog.New(slog.NewTextHandler(io.Discard, nil))).Handler(), ReadHeaderTimeout: time.Minute}
	ln, err := net.Listen("unix", filepath.Join(run, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln) //nolint:errcheck // ends with the test
	t.Cleanup(func() { srv.Close() })
	c, home := agent.NewClient(ln.Addr().String()), filepath.Join(cfg.WWWRoot, "alex")
	if _, err := c.EnsureUnixUser(t.Context(), &agent.EnsureUnixUserRequest{Login: "alex", Home: home, CreateHome: true}); err != nil {
		t.Fatal(err)
	}

	const text = "Hello from the demo\n"
	if res, err := c.FileWrite(t.Context(), &agent.FileTransferRequest{Login: "alex", Path: "a.txt", Size: int64(len(text))}, strings.NewReader(text)); err != nil || res.Bytes != int64(len(text)) {
		t.Fatalf("up: %+v %v", res, err)
	}
	wantFile(t, filepath.Join(home, "a.txt"), text, 0o644)
	down, err := c.FileRead(t.Context(), &agent.FileTransferRequest{Login: "alex", Path: "a.txt"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(down)
	if down.Close(); err != nil || string(b) != text || down.Size != int64(len(text)) {
		t.Errorf("down: %q %v", b, err)
	}
	var refused *agent.Error
	if _, err := c.FileRead(t.Context(), &agent.FileTransferRequest{Login: "alex", Path: "gone.txt"}); !errors.As(err, &refused) || refused.Status != http.StatusUnprocessableEntity {
		t.Errorf("a file that is not there: %v", err)
	}

	program := "/etc/monopanel/x"
	if _, err := c.ApplyConfigSet(t.Context(), &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: program, Content: "x", Mode: 0o755}}}); err != nil {
		t.Fatal(err)
	}
	for want, args := range map[string][]string{
		"": {"app-paths", program, home},
		"error: command: /etc/monopanel/y: no such program, or the account cannot reach it": {"app-paths", "/etc/monopanel/y", home},
		"error: workdir: " + home + "/x: no such directory, or the account cannot reach it": {"app-paths", program, home + "/x"},
	} {
		if res, err := c.RunAsUser(t.Context(), &agent.RunAsUserRequest{Login: "alex", Args: args}); err != nil || res.Stderr != want || (res.ExitCode == 0) != (want == "") {
			t.Errorf("%q: %+v %v", args, res, err)
		}
	}
}
