package cli

import (
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// panelFiles is a panel with the content of one file: what it sends, cut
// after so many bytes, and what it was sent.
type panelFiles struct {
	mu        sync.Mutex
	size, cut int64
	got       []upload
	busy      int  // so many transfers more find no place
	late      bool // which is said once their content came, as behind a proxy that keeps requests
	closed    bool // a proxy in front is closed for maintenance
}

// refused answers a transfer the panel has no place for.
func (p *panelFiles) refused(w http.ResponseWriter, r *http.Request) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		w.Header().Set("Retry-After", "3600")
		http.Error(w, "<html>back in an hour</html>", http.StatusServiceUnavailable)
		return true
	}
	if p.busy == 0 {
		return false
	}
	p.busy--
	if p.late {
		io.Copy(io.Discard, r.Body) //nolint:errcheck // test server
	}
	w.Header().Set("Retry-After", "30")
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusTooManyRequests)
	w.Write([]byte(`{"status":429,"detail":"4 file transfers of alex are running already"}`)) //nolint:errcheck // test server
	return true
}

func (p *panelFiles) sends(size, cut int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.size, p.cut = size, cut
}

func (p *panelFiles) uploads() []upload {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.got)
}

type upload struct {
	length int64 // as announced
	n      int64
	sum    [sha256.Size]byte
}

func servePanelFiles(t *testing.T) *panelFiles {
	t.Helper()
	p := &panelFiles{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/files/content" || r.URL.Query().Get("user") != "alex" {
			http.NotFound(w, r)
			return
		}
		if p.refused(w, r) {
			return
		}
		if r.Method == http.MethodPut {
			h := sha256.New()
			n, err := io.Copy(h, r.Body)
			if err != nil {
				return
			}
			p.mu.Lock()
			p.got = append(p.got, upload{r.ContentLength, n, [sha256.Size]byte(h.Sum(nil))})
			p.mu.Unlock()
			w.Write([]byte(`{"ok":true,"value":` + strconv.FormatInt(n, 10) + `}`)) //nolint:errcheck // test server
			return
		}
		p.mu.Lock()
		size, cut := p.size, p.cut
		p.mu.Unlock()
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		io.Copy(w, noise(size-cut)) //nolint:errcheck // test server
		if cut > 0 {
			panic(http.ErrAbortHandler)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("MP_SERVER", srv.URL)
	t.Setenv("MP_TOKEN", "test-token")
	return p
}

func sumOf(r io.Reader) [sha256.Size]byte {
	h := sha256.New()
	io.Copy(h, r) //nolint:errcheck // a hash takes all
	return [sha256.Size]byte(h.Sum(nil))
}

// mp files get writes what comes as it comes, and a download that breaks off
// leaves nothing that looks like the file: it used to be read into memory
// whole, and written whatever had come of it.
func TestFilesGet(t *testing.T) {
	umask(t, 0o022)
	const size = 64 << 20
	p := servePanelFiles(t)
	p.sends(size, 0)
	dir := t.TempDir()
	local := filepath.Join(dir, "site.tar")
	if n := allocated(func() {
		if _, err := mp(t, "", "files", "get", "data/site.tar", local, "--user", "alex"); err != nil {
			t.Fatal(err)
		}
	}); n > 24<<20 {
		t.Errorf("a download of %d MB allocated %d MB", size>>20, n>>20)
	}
	f, err := os.Open(local)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if sumOf(f) != sumOf(noise(size)) {
		t.Error("another file came down")
	}
	if st, _ := f.Stat(); st.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", st.Mode())
	}

	p.sends(1<<20, 1<<10)
	for _, args := range [][]string{{filepath.Join(dir, "new")}, {"-"}, {local, "--force"}, {os.DevNull, "--force"}} {
		if _, err := mp(t, "", append([]string{"files", "get", "data/site.tar", "--user", "alex"}, args...)...); err == nil || !strings.Contains(err.Error(), "broke off") {
			t.Errorf("%v: half a file passed for a whole one: %v", args, err)
		}
	}
	if st, err := os.Stat(local); err != nil || st.Size() != size {
		t.Errorf("the file of before: %v %v", st, err)
	}
	if got := names(t, dir); !slices.Equal(got, []string{"site.tar"}) {
		t.Errorf("left behind: %v", got)
	}

	// One that is there is replaced only when asked, and stays what it was.
	p.sends(5, 0)
	own := filepath.Join(dir, "own")
	writeMode(t, own, "mine", 0o600)
	if err := os.Symlink("own", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := mp(t, "", "files", "get", "own", own, "--user", "alex"); exitCode(err) != 2 || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("over an existing file: %v", err)
	}
	wantFile(t, own, "mine", 0o600)
	want, _ := io.ReadAll(noise(5))
	if _, err := mp(t, "", "files", "get", "own", filepath.Join(dir, "link"), "--user", "alex", "--force"); err != nil {
		t.Error(err)
	}
	wantFile(t, own, string(want), 0o600)
	if out, err := mp(t, "", "files", "get", "own", "-", "--user", "alex"); err != nil || out != string(want) {
		t.Errorf("to stdout: %q %v", out, err)
	}
	// A link whose file is gone is there as well: whoever put it into the
	// directory does not choose where the download goes.
	if err := os.Symlink("elsewhere", filepath.Join(dir, "gone")); err != nil {
		t.Fatal(err)
	}
	if _, err := mp(t, "", "files", "get", "own", filepath.Join(dir, "gone"), "--user", "alex"); exitCode(err) != 2 {
		t.Errorf("over a link: %v", err)
	}
	if got := names(t, dir); !slices.Equal(got, []string{"gone", "link", "own", "site.tar"}) {
		t.Errorf("made: %v", got)
	}
}

// mp files put sends a file as it reads it, with its length; what comes from
// a pipe has none.
func TestFilesPut(t *testing.T) {
	const size = 64 << 20
	p := servePanelFiles(t)
	dir := t.TempDir()
	local := filepath.Join(dir, "site.tar")
	f, err := os.Create(local)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := io.Copy(f, noise(size)); err != nil {
		t.Fatal(err)
	}
	put := func(from string) string {
		t.Helper()
		out, err := mp(t, "from stdin", "files", "put", from, "data/x", "--user", "alex")
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	var out string
	if n := allocated(func() { out = put(local) }); n > 24<<20 {
		t.Errorf("an upload of %d MB allocated %d MB", size>>20, n>>20)
	}
	if !strings.Contains(out, "uploaded 67108864 bytes → data/x") {
		t.Errorf("%q", out)
	}
	put("-")
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	go os.WriteFile(fifo, []byte("from a pipe"), 0o600) //nolint:errcheck // what comes of it is seen below
	put(fifo)
	want := []upload{{size, size, sumOf(noise(size))}, {-1, 10, sumOf(strings.NewReader("from stdin"))}, {-1, 11, sumOf(strings.NewReader("from a pipe"))}}
	if got := p.uploads(); !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
	if _, err := mp(t, "", "files", "put", dir, "data/x", "--user", "alex"); err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("a directory: %v", err)
	}
}

// A script moves more files side by side than the panel does at a time: each
// waits for its turn, and then goes through whole.
func TestFilesWaitForAPlace(t *testing.T) {
	p := servePanelFiles(t)
	old := placeAgain
	placeAgain = time.Millisecond
	t.Cleanup(func() { placeAgain = old })
	dir := t.TempDir()
	big, small := filepath.Join(dir, "big"), filepath.Join(dir, "small")
	for name, size := range map[string]int64{big: 3 << 20, small: 10} {
		b, err := io.ReadAll(noise(size))
		if err == nil {
			err = os.WriteFile(name, b, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) string {
		t.Helper()
		p.mu.Lock()
		p.busy = 3
		p.mu.Unlock()
		_, said, err := mpBoth(t, "from stdin", append(append([]string{"files"}, args...), "--user", "alex")...)
		if err != nil {
			t.Errorf("%s: %v", args, err)
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.busy != 0 {
			t.Errorf("%s: gave up", args)
		}
		return said
	}
	for _, from := range []string{big, small, "-"} {
		if said := run("put", from, "data/x"); strings.Count(said, "waiting for a turn: 4 file transfers of alex are running already") != 1 {
			t.Errorf("%s waited and said %q", from, said)
		}
	}
	want := []upload{{3 << 20, 3 << 20, sumOf(noise(3 << 20))}, {10, 10, sumOf(noise(10))}, {-1, 10, sumOf(strings.NewReader("from stdin"))}}
	if got := p.uploads(); !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
	// Refused after it was sent: a file goes once more from its beginning.
	// Stdin has none, and what is left of it is not the file.
	p.mu.Lock()
	p.late, p.got = true, nil
	p.mu.Unlock()
	run("put", big, "data/x")
	p.mu.Lock()
	p.busy = 1
	p.mu.Unlock()
	if _, _, err := mpBoth(t, "from stdin", "files", "put", "-", "data/x", "--user", "alex"); err == nil || !strings.Contains(err.Error(), "running already") {
		t.Errorf("stdin that was read before the refusal: %v", err)
	}
	if got := p.uploads(); !slices.Equal(got, want[:1]) {
		t.Errorf("sent %v, want %v", got, want[:1])
	}
	p.sends(5, 0)
	got := filepath.Join(dir, "got")
	run("get", "data/x", got)
	if b, err := os.ReadFile(got); err != nil || len(b) != 5 {
		t.Errorf("got %q %v", b, err)
	}
	// The word of a proxy in front is not the panel's: there is no turn to
	// wait for.
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	if _, said, err := mpBoth(t, "", "files", "get", "data/x", got+"2", "--user", "alex"); err == nil || !strings.Contains(err.Error(), "503") || said != "" {
		t.Errorf("behind a closed proxy: %v, said %q", err, said)
	}
}
