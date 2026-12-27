package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"monopanel/internal/config"
)

const mib = 1 << 20

// excessBed is a web root and a mail store with a room of 64 MiB: a home or a
// mail domain may have a backup read that much more than there is of it, and
// 16 MiB more than planned.
type excessBed struct {
	*testing.T
	s          *Server
	root, mail string
}

func newExcessBed(t *testing.T) *excessBed {
	t.Helper()
	base := realTempDir(t)
	cfg := config.Default()
	cfg.WWWRoot, cfg.Agent.StateDir = filepath.Join(base, "www"), filepath.Join(base, "agent")
	b := &excessBed{T: t, root: cfg.WWWRoot, mail: filepath.Join(base, "mail")}
	for _, d := range []string{b.root, b.mail} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b.s = &Server{cfg: cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil)), rootUID: os.Geteuid(),
		excessRoom: 64 * mib, excessTime: time.Hour, excessLook: 20 * time.Millisecond, mailDir: b.mail}
	return b
}

// realTempDir is a temporary directory that no symlink leads to.
func realTempDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// path is a path below the web root, or below the mail store: mail/….
func (b *excessBed) path(rel string) string {
	if m, ok := strings.CutPrefix(rel, "mail/"); ok {
		return filepath.Join(b.mail, m)
	}
	return filepath.Join(b.root, rel)
}

// rel is path the other way round.
func (b *excessBed) rel(p string) string {
	return strings.TrimPrefix(strings.TrimPrefix(p, b.root+"/"), filepath.Dir(b.mail)+"/")
}

// file makes a file of size bytes of which the first data bytes are written.
func (b *excessBed) file(rel string, size int64, data int) string {
	b.Helper()
	p := b.path(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(p, bytes.Repeat([]byte("x"), data), 0o644); err != nil {
		b.Fatal(err)
	}
	if err := os.Truncate(p, size); err != nil {
		b.Fatal(err)
	}
	return p
}

func (b *excessBed) links(p string, n int) {
	b.Helper()
	for i := range n {
		if err := os.Link(p, p+"."+strconv.Itoa(i)); err != nil {
			b.Fatal(err)
		}
	}
}

// ran is what restic was started with, and what the API hears.
type ran struct {
	runs [][]string // the --exclude= of each run, without the trees' own paths
	left []leftOut
	line string
}

// backup runs the plan of a backup of paths with a restic that does nothing.
func (b *excessBed) backup(run toolRun, paths ...string) ran {
	b.Helper()
	if run == nil {
		run = func([]string, io.Writer) (int, error) { return 0, nil }
	}
	return b.with(&toolPlan{}, run, paths...)
}

// with is backup with a plan the restic of the test knows.
func (b *excessBed) with(plan *toolPlan, run toolRun, paths ...string) ran {
	b.Helper()
	var r ran
	plan.args = append([]string{"backup", "--json", "--tag", "monopanel", "--tag", "scope=server"}, paths...)
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	code, err := b.s.excessRun(plan, paths)(ctx, func(args []string, w io.Writer) (int, error) {
		var ex []string
		for _, a := range args {
			if p, ok := strings.CutPrefix(a, "--exclude="); ok {
				ex = append(ex, b.rel(p))
			}
		}
		slices.Sort(ex)
		r.runs = append(r.runs, ex)
		return run(args, w)
	}, &out)
	if err != nil || code != 0 {
		b.Fatalf("the backup: %d %v\n%s", code, err, out.String())
	}
	for _, l := range strings.Split(out.String(), "\n") {
		var line leftOutLine
		if json.Unmarshal([]byte(l), &line) == nil && line.MessageType == "left_out" {
			r.left, r.line = line.LeftOut, l
			last := r.runs[len(r.runs)-1]
			whole := len(slices.DeleteFunc(slices.Clone(last), func(e string) bool { return !strings.HasSuffix(e, "/*") }))
			if line.Count != len(last) || line.Whole != whole {
				b.Errorf("the API hears of %d paths left out, %d of them whole, restic of %q", line.Count, line.Whole, last)
			}
		}
	}
	return r
}

func (b *excessBed) want(what string, got ran, ex ...string) {
	b.Helper()
	slices.Sort(ex)
	if last := got.runs[len(got.runs)-1]; !slices.Equal(last, ex) {
		b.Errorf("%s: left out %q, want %q", what, last, ex)
	}
	if len(got.left) != min(len(ex), leftOutNamed) {
		b.Errorf("%s: the API hears of %+v", what, got.left)
	}
}

// A file of holes takes nothing of the disk and hours of restic: what a home
// has too much of is left out, by name, and nothing of anybody else's.
func TestBackupLeavesHolesOut(t *testing.T) {
	b := newExcessBed(t)
	b.file("alex/data/www/index.php", 40, 40)
	b.file("alex/log/sparse.log", 50*mib, 3*mib) // within the room
	b.want("within the room", b.backup(nil, b.root))

	b.file("bob/data/a*[b]", 1<<40, 0)
	b.file("bob/data/b", 40*mib, 0)
	b.file("carl/x/y/z/huge", 1<<43, mib)
	b.file("top", 1<<40, 0) // a file in the web root itself
	got := b.backup(nil, b.root)
	b.want("two homes", got, `bob/data/a\*\[b]`, "carl/x/y/z/huge", "top")
	if i := slices.IndexFunc(got.left, func(l leftOut) bool { return l.Path == filepath.Join(b.root, "carl/x/y/z/huge") }); i < 0 || got.left[i].Bytes != 1<<43-mib {
		t.Errorf("the API hears of %+v", got.left)
	}
	// A backup of one of them alone, and of a site in it.
	b.want("one home", b.backup(nil, filepath.Join(b.root, "carl")), "carl/x/y/z/huge")
	b.want("a site", b.backup(nil, filepath.Join(b.root, "carl/x/y")), "carl/x/y/z/huge")
	// What lies outside the web root is the panel's own.
	b.want("the panel's own", b.backup(nil, "/etc/monopanel"))
}

// The sizes of two files may add up to more than an int64 holds.
func TestBackupExcessDoesNotOverflow(t *testing.T) {
	b := newExcessBed(t)
	const most = 1<<63 - 4096
	for i := range 3 {
		p := filepath.Join(b.root, "bob", strconv.Itoa(i))
		os.MkdirAll(filepath.Dir(p), 0o755) //nolint:errcheck // the next line says so
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(p, most); err != nil {
			t.Skipf("no file of 8 EiB here: %v", err)
		}
	}
	got := b.backup(nil, b.root)
	b.want("three files of 8 EiB", got, "bob/0", "bob/1", "bob/2")
	if addExcess(most, most) <= 0 {
		t.Error("a sum came out negative")
	}
}

// A file is read again under each of its names, and a home that needs too many
// of them left out goes where they come together.
func TestBackupLeavesHardLinksOut(t *testing.T) {
	b := newExcessBed(t)
	b.links(b.file("alex/www/logo.png", mib, mib), 60) // 60 MiB again: within the room
	b.want("within the room", b.backup(nil, b.root))

	b.file("bob/www/index.php", 40, 40)
	b.links(b.file("bob/pile/f", 3*mib, 3*mib), 400)
	b.want("a pile of names", b.backup(nil, b.root), "bob/pile")

	// Copies of a site made with cp -al: the oldest go, the newest and the
	// site stay — as many as fit.
	for i := range 5 {
		p := b.file(fmt.Sprintf("carl/site/f%d", i), 4*mib, 4*mib)
		for d := range 6 {
			q := filepath.Join(b.root, "carl/daily", strconv.Itoa(d), filepath.Base(p))
			os.MkdirAll(filepath.Dir(q), 0o755) //nolint:errcheck // the next line says so
			if err := os.Link(p, q); err != nil {
				t.Fatal(err)
			}
		}
	}
	got := b.backup(nil, filepath.Join(b.root, "carl"))
	sum := int64(0)
	for _, l := range got.left {
		if l.Path == filepath.Join(b.root, "carl/site") || !strings.HasPrefix(l.Path, b.root+"/carl/daily/") {
			t.Errorf("left out: %+v", got.left)
		}
		sum += l.Bytes
	}
	if over := int64(6*20*mib - 64*mib); sum < over || sum > over+20*mib {
		t.Errorf("left out %d MiB of copies, %d MiB are too many: %+v", sum/mib, over/mib, got.left)
	}

	// Names alone cost restic time, whatever the file holds.
	b.s.excessRoom = 10 * mib
	b.links(b.file("dave/n/f", 0, 0), 200)
	b.want("names of an empty file", b.backup(nil, filepath.Join(b.root, "dave")), "dave/n")
}

// A clone has all its blocks and takes none: what a home has of them counts
// like another name of the file. Files that merely lie on such a file system
// do not.
func TestBackupLeavesClonesOut(t *testing.T) {
	b := newExcessBed(t)
	clones := func(rel string, data []byte, n int) {
		t.Helper()
		src := b.file(rel+"/f", 0, 0)
		if err := os.WriteFile(src, data, 0o644); err != nil {
			t.Fatal(err)
		}
		in, err := os.Open(src)
		if err != nil {
			t.Fatal(err)
		}
		defer in.Close()
		for i := range n {
			out, err := os.Create(src + "." + strconv.Itoa(i))
			if err != nil {
				t.Fatal(err)
			}
			err = unix.IoctlFileClone(int(out.Fd()), int(in.Fd()))
			out.Close()
			if err != nil {
				t.Skipf("no clones on this file system: %v", err)
			}
		}
	}
	data := make([]byte, 10*mib)
	rand.NewChaCha8([32]byte{}).Read(data) //nolint:errcheck // never fails
	clones("alex/copies", data, 5)         // 50 MiB again: within the room
	b.want("within the room", b.backup(nil, b.root))
	for i := range 12 { // as many bytes, each file its own
		if err := os.WriteFile(b.file("alex/own/"+strconv.Itoa(i), 0, 0), data[i:], 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b.want("files of their own", b.backup(nil, b.root))

	for _, c := range []struct {
		what string
		data []byte
	}{{"bob", data}, {"carl", bytes.Repeat([]byte("well compressed "), 10*mib/16)}} {
		clones(c.what+"/copies", c.data, 10)
		got := b.backup(nil, filepath.Join(b.root, c.what))
		sum := int64(0)
		for _, l := range got.left {
			sum += l.Bytes
		}
		if len(got.left) == 0 || len(got.left) > 6 || sum < 36*mib {
			t.Errorf("%s: 100 MiB of clones, left out %+v", c.what, got.left)
		}
	}
}

// Blocks count once each, however the pieces of the files lie across them.
func TestSharedBlocks(t *testing.T) {
	b := sharedBlocks{}
	const k = 1 << blockShift
	for _, c := range []struct {
		what        string
		at, n, seen uint64
	}{
		{"new", 10 * k, 100 * k, 0},
		{"the same", 10 * k, 100 * k, 100 * k},
		{"half of it", 60 * k, 100 * k, 50 * k},
		{"none of it", 1000 * k, k, 0},
		{"across two pieces", (1<<pieceBits - 3) * k, 6 * k, 0},
		{"again", (1<<pieceBits - 4) * k, 8 * k, 6 * k},
		{"a part of a block", 1000*k + 100, 10, k},
		{"a large one", 0, 3 << (pieceBits + blockShift), (150 + 1 + 6 + 2) * k},
	} {
		if seen := b.again(c.at, c.n); seen != int64(c.seen) {
			t.Errorf("%s: %d blocks seen before, want %d", c.what, seen/k, c.seen/k)
		}
	}
}

// A home full of traps goes as a whole — its directory stays, a backup of
// nothing is refused — and a folder shared into a home is its owner's doing:
// it is judged on its own and takes nothing of the home with it.
func TestBackupLeavesAHomeOut(t *testing.T) {
	b := newExcessBed(t)
	b.file("alex/www/index.php", 40, 40)
	for i := range 70 {
		b.file(fmt.Sprintf("bob/d%d/f", i), 10*mib, 0)
		b.file(fmt.Sprintf("alex/www/shared/d%d/f", i), 10*mib, 0)
	}
	was := mountPoints
	t.Cleanup(func() { mountPoints = was })
	mountPoints = func() []string { return []string{"/", b.root + "/alex/www/shared", "/var/lib/elsewhere"} }
	b.file("carl/data/huge", 1<<40, 0)
	got := b.backup(nil, b.root)
	b.want("a home, and a folder of another's in one", got, "bob/*", "alex/www/shared/*", "carl/data/huge")
	if l := got.left; len(l) != 3 || !l[0].Whole || !l[1].Whole || l[2].Whole {
		t.Errorf("those that are out as a whole are not named first: %+v", l)
	}
}

// A home that cannot be looked through in time is out, with all that lies in
// it, and nobody else's is.
func TestBackupGoesOnPastAHomeItCannotLookThrough(t *testing.T) {
	b := newExcessBed(t)
	b.file("alex/www/index.php", 40, 40)
	b.file("alex/www/shared/huge", 1<<30, 0)
	if err := os.Mkdir(b.path("bob"), 0o755); err != nil {
		t.Fatal(err)
	}
	was := mountPoints
	t.Cleanup(func() { mountPoints = was })
	mountPoints = func() []string { return []string{"/", b.root + "/alex/www/shared"} }
	b.s.excessTime = time.Nanosecond
	units, apart := b.s.excessUnits([]string{b.root})
	left, plans, err := b.s.excessPlan(t.Context(), units, apart, map[string]leftOut{})
	if err != nil {
		t.Fatal(err)
	}
	if want := []leftOut{{Path: b.path("alex"), Why: whyBusy, Whole: true}}; !slices.Equal(left, want) {
		t.Errorf("left out %+v, want %+v", left, want)
	}
	if _, ok := plans[b.path("bob")]; !ok || len(plans) != 1 {
		t.Errorf("planned: %+v", plans)
	}
}

// The names left out are the accounts' own, and as many and as long as they
// like: neither the command line nor the snapshot, which keeps them, nor the
// line for the API may take that from them. Whoever has too long a list goes
// as a whole; a short one stays by name.
func TestBackupKeepsTheListsShort(t *testing.T) {
	b := newExcessBed(t)
	for i := range 10 {
		b.file("carl/"+strings.Repeat("*", 240)+strconv.Itoa(i), 1<<40, 0)
	}
	b.want("one with a long list, alone", b.backup(nil, b.root), "carl/*")
	// Where they lie together the directory goes, not the home: the daily
	// copies of a site, say.
	b.file("erin/www/index.php", 40, 40)
	for i := range 45 {
		b.file(fmt.Sprintf("erin/www/backups/%s-%d/x", strings.Repeat("d", 110), i), 100*mib, 0)
	}
	b.want("many copies with long names", b.backup(nil, b.path("erin")), "erin/www/backups")
	if err := os.RemoveAll(b.path("erin")); err != nil {
		t.Fatal(err)
	}
	for u := range 100 { // each has a list of its own, and all of them one too long
		for i := range 20 {
			b.file(fmt.Sprintf("u%d/%s%d", u, strings.Repeat("\x01", 30), i), 100*mib, 0)
		}
	}
	b.file("alex/www/one.log", 1<<40, 0)
	got := b.backup(nil, b.root)
	n := 0
	for _, a := range got.runs[0] {
		n += len(a)
	}
	if n > excessArgs+101*len("u99/*") || n < excessArgs/4 || !slices.Contains(got.runs[0], "alex/www/one.log") || !slices.Contains(got.runs[0], "carl/*") {
		t.Errorf("%d paths, %d bytes of patterns", len(got.runs[0]), n)
	}
	if len(got.left) != leftOutNamed || len(got.line) > 32<<10 {
		t.Errorf("a line of %d bytes with %d paths for the API", len(got.line), len(got.left))
	}
	b.file("dave/"+strings.Repeat("d", 200)+"/"+strings.Repeat("e", 200), 15<<40, 0)
	if p := b.backup(nil, b.path("dave")).left[0].Path; len(p) > leftOutName+3 || !strings.HasSuffix(p, "e…") && !strings.HasSuffix(p, "d…") {
		t.Errorf("a path of %d bytes for the API: %s", len(p), p)
	}
	if p := clipName(strings.Repeat("я", leftOutName)); len(p) > leftOutName+3 || !strings.HasSuffix(p, "я…") {
		t.Errorf("clipped to %q", p)
	}
}

// A file that lacks a little is not opened for it; very many of them add up all
// the same, and are looked at then.
func TestBackupCountsSmallHoles(t *testing.T) {
	b := newExcessBed(t)
	b.file("alex/www/index.php", 40, 40)
	for i := range 50 { // 50 MiB of holes: within the room
		b.file(fmt.Sprintf("alex/db/%d", i), mib, 0)
	}
	for i := range 700 {
		b.file(fmt.Sprintf("bob/pile/%d", i), mib, 0)
	}
	b.file("bob/www/index.php", 40, 40)
	b.want("many small holes", b.backup(nil, b.root), "bob/pile")
	units, apart := b.s.excessUnits([]string{b.root})
	_, plans, err := b.s.excessPlan(t.Context(), units, apart, map[string]leftOut{})
	if err != nil {
		t.Fatal(err)
	}
	if p := plans[b.path("bob")]; p.data != 40 || p.excess != 0 || p.names != 703 {
		t.Errorf("what is planned of the home: %+v", p)
	}
	// Each a little less than its part, and all of them together too much.
	b = newExcessBed(t)
	for u := range 10 {
		b.files(fmt.Sprintf("u%d/real", u), 1, 40)
		for i := range 60 {
			b.file(fmt.Sprintf("u%d/pile/%d", u, i), mib, 0)
		}
	}
	got := b.backup(nil, b.root).runs[0]
	if len(got) == 0 || slices.ContainsFunc(got, func(g string) bool { return !strings.Contains(g, "/pile") }) {
		t.Errorf("600 MiB of small holes in ten homes: left out %q", got)
	}
}

// The mail store is written by whoever has a mailbox: each domain answers for
// itself, like a home.
func TestBackupJudgesMailDomains(t *testing.T) {
	b := newExcessBed(t)
	b.file("alex/www/index.php", 40, 40)
	b.links(b.file("mail/good.example/info/cur/1", 100<<10, 100<<10), 20)
	b.links(b.file("mail/bad.example/me/cur/1", mib, mib), 200)
	b.file("mail/bad.example/you/cur/1", 100, 100)
	b.want("a server", b.backup(nil, b.root, b.mail), "mail/bad.example/me/cur")
	b.want("without the mail", b.backup(nil, b.root))
}

// Whoever has many homes, mail domains and shares has no more of restic for
// it: together they stay within four rooms, and those with little keep it all.
func TestBackupSharesTheRoom(t *testing.T) {
	b := newExcessBed(t)
	var want []string
	b.file("mail/small.example/f", 5*mib, 0)
	for i := range 10 {
		for j := range 3 { // 60 MiB each: less than the room of one
			b.file(fmt.Sprintf("mail/d%d.example/%d", i, j), 20*mib, 0)
		}
		want = append(want, fmt.Sprintf("mail/d%d.example/", i))
	}
	got := b.backup(nil, b.root, b.mail).runs[0]
	stays := 10 * 3 * 20
	for _, p := range want {
		n := 0
		for _, g := range got {
			if strings.HasPrefix(g, p) {
				n++
			}
		}
		if n == 0 || n == 3 {
			t.Errorf("%d of the three files of %s are left out", n, p)
		}
		stays -= n * 20
	}
	if stays > excessShares*64 || slices.ContainsFunc(got, func(g string) bool { return strings.Contains(g, "small") }) {
		t.Errorf("%d MiB stay, left out %q", stays, got)
	}

	// Where there is much, a quarter of it comes on top.
	b = newExcessBed(t)
	b.s.excessRoom = 4 * mib
	for i := range 30 { // 3.75 MiB for each of ten
		b.file(fmt.Sprintf("mail/d%d.example/%d", i/3, i), 5*mib/4, 0)
	}
	if n := len(b.backup(nil, b.root, b.mail).runs[0]); n != 20 {
		t.Errorf("%d files of 30 are left out where there is nothing else, want 20", n)
	}
	f, err := os.OpenFile(b.file("alex/www/data", 0, 0), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := unix.Fallocate(int(f.Fd()), 0, 0, 64*mib); err != nil {
		t.Skipf("the file system of the test does not take blocks in advance: %v", err)
	}
	if n := len(b.backup(nil, b.root, b.mail).runs[0]); n != 10 {
		t.Errorf("%d files of 30 are left out beside 64 MiB of data, want 10", n)
	}

	for _, c := range []struct {
		have        []int64
		most, total int64
		want        int64
	}{
		{nil, 10, 100, 10},
		{[]int64{1, 2, 3}, 10, 100, 10},
		{[]int64{10, 10, 10}, 10, 30, 10},
		{[]int64{10, 1, 10}, 10, 11, 5},
		{[]int64{0, 0, 9}, 10, 4, 4},
	} {
		if got := fairRoom(slices.Clone(c.have), c.most, c.total); got != c.want {
			t.Errorf("fairRoom(%v, %d, %d) = %d, want %d", c.have, c.most, c.total, got, c.want)
		}
	}
}

// A look counts how far restic has come in a file since the last one. One that
// is opened again under another of its names is read from its beginning; and
// what is in restic's own directories is nobody's, whoever's the file is.
func TestWatchCountsWhatIsRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("what is root's is restic's own")
	}
	b := newExcessBed(t)
	large := b.file("alex/data/large", 1<<40, 0)
	b.s.ownerHome, b.s.resticCache = func(uint32) string { return b.path("alex") }, filepath.Join(filepath.Dir(b.root), "cache")
	pack := filepath.Join(b.s.resticCacheDir(), "pack")
	if err := os.MkdirAll(filepath.Dir(pack), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pack, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(pack, 1<<40); err != nil {
		t.Fatal(err)
	}
	units, _ := b.s.excessUnits([]string{b.root})
	plans := map[string]unitPlan{}
	for _, u := range units {
		plans[u.path] = unitPlan{}
	}
	w := b.s.newExcessWatch(t.Context(), &toolPlan{}, units, plans, []string{b.root}, 1)
	at := map[string]*os.File{}
	for _, p := range []string{large, pack} {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		at[p] = f
	}
	want := int64(0)
	for _, c := range []struct {
		what   string
		of     string
		to, is int64 // in GiB
	}{
		{"opened", large, 70, 70}, {"read on", large, 100, 30}, {"left alone", large, 100, 0},
		{"opened again", large, 20, 20}, {"restic's own", pack, 200, 0}, {"read on", pack, 300, 0},
	} {
		if _, err := at[c.of].Seek(c.to<<30, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		w.sample(os.Getpid(), time.Millisecond)
		// The test has a log of its own open, a small one.
		if want += c.is; w.moved[b.path("alex")]>>30 != want || w.moved[partyNone]>>30 != 0 {
			t.Errorf("%s: %d GiB read, and %d of nobody's, want %d", c.what, w.moved[b.path("alex")]>>30, w.moved[partyNone]>>30, want)
		}
	}
}

// Restic has the next file under the number of the last one at once. What it
// has read of one home's file must not be taken for another's: a look at a
// descriptor is several, and the next file, or a directory, may be there
// between two of them.
func TestWatchIsNotTakenInByADescriptorUsedAgain(t *testing.T) {
	const large = 1 << 40
	b := newExcessBed(t)
	type opened struct {
		path string
		at   int64
	}
	var files []opened
	for i := range 1000 {
		files = append(files, opened{b.file(fmt.Sprintf("alex/www/%d", i), 10, 10), 10}, opened{b.file(fmt.Sprintf("bob/data/%d", i), large, 0), large})
	}
	units, _ := b.s.excessUnits([]string{b.root})
	plans := map[string]unitPlan{}
	for _, u := range units {
		plans[u.path] = unitPlan{}
	}
	w := b.s.newExcessWatch(t.Context(), &toolPlan{}, units, plans, []string{b.root}, 1)
	looks := int64(0)
	for range 10 {
		over := make(chan struct{})
		go func() {
			defer close(over)
			for _, o := range files {
				f, err := os.Open(o.path)
				if err != nil {
					continue
				}
				f.Seek(o.at, io.SeekStart) //nolint:errcheck // a file
				for t := time.Now(); time.Since(t) < 20*time.Microsecond; {
				}
				f.Close()
			}
		}()
		for going := true; going; looks++ {
			w.sample(os.Getpid(), time.Millisecond)
			select {
			case <-over:
				going = false
			default:
			}
		}
	}
	if n := w.moved[b.path("alex")]; n > 10*looks {
		t.Errorf("%d bytes were read of files of 10, in %d looks", n, looks)
	}
	if n := w.moved[b.path("bob")]; n < large {
		t.Errorf("%d bytes were read of the large files, in %d looks", n, looks)
	}
}

// Where a thread sleeps the kernel says, or it does not: then one that sleeps in
// the same call twice, and not for the disk, waits for somebody.
func TestWaitsForSomebody(t *testing.T) {
	for _, c := range []struct {
		wchan, stat string
		again, want bool
	}{
		{"wait_for_partner", "", false, true},
		{"__break_lease", "", false, true},
		{"rwsem_down_read_slowpath", "7 (restic) S 1", true, false},
		{"0", "7 (restic) S 1", true, true},
		{"0", "7 (restic) S 1", false, false},
		{"0", "7 (restic) D 1", true, false},
		{"0", "7 (a) S (b) R 1", true, false},
		{"", "7 (restic) S 1", true, true},
	} {
		task := t.TempDir()
		for name, s := range map[string]string{"wchan": c.wchan, "stat": c.stat} {
			if err := os.WriteFile(filepath.Join(task, name), []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got := waitsForSomebody(task, c.again); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// TestExcessReader is no test: it is the restic of the tests below, a process
// that does with a file, or with the files of a directory, what EXCESS_READER
// says and ends at an interrupt.
func TestExcessReader(t *testing.T) {
	what, p, _ := strings.Cut(os.Getenv("EXCESS_READER"), " ")
	if what == "" {
		t.Skip("run by the tests of the watch")
	}
	c := make(chan os.Signal, 1)
	signal.Notify(c, unix.SIGINT)
	go func() { <-c; os.Exit(130) }()
	must := func(err error) {
		if err != nil {
			os.Exit(1)
		}
	}
	other := os.Getenv("EXCESS_READER_OTHER") // open from the start, or what goes on beside
	if other != "" && what != "beside" && what != "slowly" {
		f, err := os.Open(other)
		must(err)
		defer f.Close()
	}
	read := func(p string, size int, after func(b []byte)) {
		f, err := os.Open(p)
		must(err)
		defer f.Close()
		if what == "moved" {
			must(os.Rename(p, os.Getenv("EXCESS_READER_TO")))
		}
		buf := make([]byte, size)
		for {
			n, err := f.Read(buf)
			if err != nil {
				return
			}
			after(buf[:n])
		}
	}
	slow := func([]byte) { time.Sleep(2 * time.Millisecond) }
	// Many small files: those of a directory, again and again, as if each were
	// a new one. It has them open while it looks for the ends of its chunks.
	each := func(dir string) {
		names, err := filepath.Glob(dir + "/*")
		must(err)
		for i := 0; ; i++ {
			read(names[i%len(names)], 4*mib, func([]byte) { time.Sleep(200 * time.Microsecond) })
		}
	}
	switch what {
	case "read", "moved":
		read(p, 4*mib, slow)
	case "again":
		each(p)
	case "packs": // as restic does with new data
		pack, err := os.CreateTemp("", "pack")
		must(err)
		os.Remove(pack.Name()) //nolint:errcheck // the next run has another
		null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		must(err)
		back := make([]byte, 4*mib)
		read(p, 4*mib, func(b []byte) {
			pack.WriteAt(b, 0)            //nolint:errcheck // the numbers count
			pack.ReadAt(back[:len(b)], 0) //nolint:errcheck // as above
			pack.ReadAt(back[:len(b)], 0) //nolint:errcheck // as above
			null.Write(b)                 //nolint:errcheck // as above
			slow(b)
		})
	case "busy":
		for range 4 {
			go each(p)
		}
		select {}
	case "beside": // a large file, and small ones beside it
		go each(other)
		read(p, 4*mib, slow)
	case "slowly": // after another, which goes by at once
		read(other, 4*mib, func([]byte) {})
		read(p, 1, func([]byte) { time.Sleep(time.Millisecond) })
	case "pipes": // each lets it go before long
		go func() {
			for {
				time.Sleep(15 * time.Millisecond)
				if f, err := os.OpenFile(p, os.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
					f.Close()
				}
			}
		}()
		for {
			f, err := os.Open(p)
			must(err)
			f.Close()
		}
	case "rest":
		select {}
	}
	os.Exit(0)
}

// reader is a restic that does what with the file of each run. other is another
// one it has open meanwhile.
func (b *excessBed) reader(plan *toolPlan, what string, other string, file func(args []string) string) toolRun {
	return func(args []string, _ io.Writer) (int, error) {
		p := file(args)
		if p == "" {
			return 0, nil // left out
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestExcessReader$")
		cmd.Env = append(os.Environ(), "EXCESS_READER="+what+" "+p, "EXCESS_READER_OTHER="+other, "EXCESS_READER_TO="+filepath.Join(filepath.Dir(b.root), "away"))
		if err := cmd.Start(); err != nil {
			return 0, err
		}
		plan.started(cmd.Process)
		return exitCode(cmd.Wait())
	}
}

// unless is the file p, until a run goes without it.
func (b *excessBed) unless(p string, ex ...string) func(args []string) string {
	return func(args []string) string {
		for _, e := range ex {
			if slices.Contains(args, "--exclude="+b.path(e)) {
				return ""
			}
		}
		return p
	}
}

// files makes n files of size bytes in a directory, each its own.
func (b *excessBed) files(rel string, n, size int) string {
	b.Helper()
	for i := range n {
		b.file(rel+"/"+strconv.Itoa(i), int64(size), size)
	}
	return b.path(rel)
}

// One may have restic read, work and wait only so much beyond what the plan
// says of it, and all of them together not that much each.
func TestWatchKnowsWhoIsTooMuch(t *testing.T) {
	const gib = 1 << 30
	b := newExcessBed(t)
	b.s.excessLook = excessLook
	plans := map[string]unitPlan{}
	var units []excessUnit
	for _, u := range []string{"a", "b", "c", "d", "e"} {
		plans[u] = unitPlan{data: 100 * mib, excess: 10 * mib, names: 10_000}
		units = append(units, excessUnit{path: u, home: u, root: "/"})
	}
	plans["m"] = unitPlan{data: 400 * gib, names: 1_200_000} // eleven hours of the processor, and ten minutes for the names
	plans["n"] = unitPlan{data: mib, names: 10_000_000}      // names of nothing
	plans["k"] = unitPlan{data: 8 * gib, names: 1_200_000}   // a quarter of an hour, and ten minutes for the names
	plans["z"] = unitPlan{excess: 200 * gib, names: 1}       // one file of holes
	for _, u := range []string{"m", "n", "k", "z"} {
		units = append(units, excessUnit{path: u, home: u, root: "/"})
	}
	b.s.excessRoom = 256 * mib
	each := func(units string, t unitDid) map[string]*unitDid {
		did := map[string]*unitDid{"": {read: 500 * gib, busy: 100 * time.Hour, held: time.Minute}, "?": {read: 1 << 50, waited: time.Hour}}
		for i, u := range strings.Split(units, "") {
			d := t
			d.read, d.busy = d.read+int64(i), d.busy+time.Duration(i)
			did[u] = &d
		}
		return did
	}
	for _, c := range []struct {
		name     string
		did      map[string]*unitDid
		who, why string
		again    int
	}{
		{"as planned, and a quarter more", each("abcde", unitDid{read: 135 * mib, busy: time.Minute}), "", "", 1},
		{"one within what one may", each("a", unitDid{read: 198 * mib}), "", "", 1},
		{"one beyond it", each("a", unitDid{read: 200 * mib}), "a", whyGrew, 1},
		{"four with a little less", each("abcd", unitDid{read: 195 * mib}), "", "", 1},
		{"five of them", each("abcde", unitDid{read: 195 * mib}), "e", whyGrew, 1},
		{"what was read of anybody's small files", each("a", unitDid{read: 100 * mib, other: 100 * gib}), "", "", 1},
		{"one that takes less than a third of the time", each("a", unitDid{busy: 20 * time.Minute}), "", "", 1},
		{"one that takes more", each("a", unitDid{busy: 21 * time.Minute}), "a", whyBusy, 1},
		{"two that take less than half of it", each("ab", unitDid{busy: 15 * time.Minute}), "", "", 1},
		{"three that take more", each("abc", unitDid{busy: 15 * time.Minute}), "c", whyBusy, 1},
		{"much that is new takes its time", each("m", unitDid{read: 400 * gib, busy: 11 * time.Hour}), "", "", 1},
		{"but not without end", each("m", unitDid{read: 400 * gib, busy: 12 * time.Hour}), "m", whyBusy, 1},
		{"its names take some of it", each("m", unitDid{read: 400 * gib, busy: 42500 * time.Second}), "", "", 1},
		{"names of nothing explain nothing", each("n", unitDid{busy: 21 * time.Minute}), "n", whyBusy, 1},
		{"a third for the first", each("a", unitDid{busy: 6 * time.Minute}), "", "", 2},
		{"less for the next", each("a", unitDid{busy: 6 * time.Minute}), "a", whyBusy, 3},
		{"never less than so much", each("a", unitDid{busy: 2 * time.Minute}), "", "", 40},
		{"an accident", each("a", unitDid{waited: time.Minute}), "", "", 1},
		{"no accident", each("a", unitDid{waited: time.Minute + 1}), "a", whyWaits, 1},
	} {
		b.s.excessTime = time.Hour
		w := b.s.newExcessWatch(t.Context(), &toolPlan{}, units, plans, nil, c.again)
		w.did = c.did
		got := leftOut{}
		if f := w.tooMuch(); len(f) == 1 {
			got = f[0]
		}
		if got.Path != c.who || got.Why != c.why || got.Whole != (c.who != "") {
			t.Errorf("%s: %+v, want %q %q", c.name, got, c.who, c.why)
		}
	}
	w := b.s.newExcessWatch(t.Context(), &toolPlan{}, units, plans, nil, 1)
	w.did = each("ab", unitDid{waited: 2 * time.Minute})
	if f := w.tooMuch(); len(f) != 2 {
		t.Errorf("two that have it wait: %+v", f)
	}

	// Who a run is too long for: more time than what was read explains, or the
	// most of it when nobody stands out.
	did := func(held time.Duration, read int64) *unitDid { return &unitDid{held: held, read: read} }
	for _, c := range []struct {
		name string
		did  map[string]*unitDid
		who  string
	}{
		{"little read for long", map[string]*unitDid{"a": did(25*time.Minute, mib), "m": did(35*time.Minute, 200*gib)}, "a"},
		{"more than was planned explains nothing", map[string]*unitDid{"a": did(25*time.Minute, 300*gib), "m": did(35*time.Minute, 200*gib)}, "a"},
		{"small files count", map[string]*unitDid{"a": did(20*time.Minute, mib), "m": {held: 40 * time.Minute, other: 200 * gib}}, "a"},
		{"on a slow disk", map[string]*unitDid{"a": did(15*time.Minute, 10*mib), "b": did(45*time.Minute, 100*mib)}, "a"},
		{"simply too much", map[string]*unitDid{"": did(10*time.Minute, 100*gib), "a": did(time.Minute, 0), "m": did(49*time.Minute, 390*gib)}, "m"},
		{"many files beside a large one", map[string]*unitDid{"k": did(25*time.Minute, 0), "z": did(35*time.Minute, 200*gib)}, "z"},
		{"but not without end", map[string]*unitDid{"k": did(27*time.Minute, 0), "z": did(33*time.Minute, 200*gib)}, "k"},
		{"nor names of nothing", map[string]*unitDid{"n": did(10*time.Minute, 0), "z": did(50*time.Minute, 200*gib)}, "n"},
		{"somebody's nobody knows", map[string]*unitDid{"?": did(50*time.Minute, 1<<50), "a": did(4*time.Minute, 100*mib)}, "?"},
		{"nobody's", map[string]*unitDid{"": did(time.Hour, 100*gib)}, ""},
	} {
		w := b.s.newExcessWatch(t.Context(), &toolPlan{}, units, plans, nil, 1)
		w.did = c.did
		if c.who == "?" {
			c.did["?"].read = 0
		}
		got := ""
		if f := w.toBlame(); len(f) == 1 {
			got = f[0].Path
		}
		if c.who == "?" && got == "" && w.unknown() != "" {
			continue
		}
		if got != c.who || w.unknown() != "" {
			t.Errorf("%s: %q goes, want %q; %s", c.name, got, c.who, w.unknown())
		}
	}
	// A home alone is not left out for its own backup, a folder in it is.
	units = []excessUnit{{path: "a", home: "a", root: "/"}, {path: "a/b", home: "a", root: "/"}}
	plans = map[string]unitPlan{"a": {data: gib}, "a/b": {data: gib}}
	for who, want := range map[string]int{"a": 0, "a/b": 1} {
		w := b.s.newExcessWatch(t.Context(), &toolPlan{}, units, plans, nil, 1)
		w.did = map[string]*unitDid{who: did(time.Hour, 0)}
		if f := w.toBlame(); len(f) != want {
			t.Errorf("the backup of a home, too long for %s: %+v", who, f)
		}
	}

	// restic from 0.14 on, before that, and with nothing new.
	for _, c := range []struct{ read, written, want int64 }{{3600, 2400, 1200}, {2400, 2400, 800}, {3000, 0, 3000}} {
		if got := (toil{read: c.read, written: c.written}).content(); got != c.want {
			t.Errorf("%d read and %d written are %d of the files, want %d", c.read, c.written, got, c.want)
		}
	}
	// RESTIC_COMPRESSION=max takes twenty times as long for the same.
	for env, want := range map[string]int64{"RESTIC_COMPRESSION=max": excessPace / excessSlow, "RESTIC_COMPRESSION=auto": excessPace} {
		if got := b.s.newExcessWatch(t.Context(), &toolPlan{env: []string{env}}, nil, nil, nil, 1).pace; got != want {
			t.Errorf("%s: a pace of %d, want %d", env, got, want)
		}
	}
}

// What a look saw goes to whom it was for: the processor time first to those
// whose bytes explain it, the rest to those with small files open.
func TestWatchSharesOut(t *testing.T) {
	b := newExcessBed(t)
	b.s.excessLook = excessLook
	w := b.s.newExcessWatch(t.Context(), &toolPlan{}, nil, nil, nil, 1)
	is := func(what, party string, want unitDid) {
		t.Helper()
		if got := *w.of(party); got != want {
			t.Errorf("%s, %q: %+v, want %+v", what, party, got, want)
		}
	}
	// 100 MiB new explain ten seconds of it: more than there were.
	w.moved = map[string]int64{"big": 100 * mib}
	w.at, w.small = shares{"big": 1500 * time.Millisecond, "small": 500 * time.Millisecond}, shares{"small": time.Second}
	w.settle(toil{read: 310 * mib, written: 200 * mib, busy: 4 * time.Second})
	is("beside a large file", "big", unitDid{read: 100 * mib, busy: 4 * time.Second, held: 1500 * time.Millisecond})
	is("beside a large file", "small", unitDid{other: 10 * mib, held: 500 * time.Millisecond})
	// 10 MiB explain one second of four.
	w.moved = map[string]int64{"big": 10 * mib}
	w.at, w.small = shares{"big": time.Second, "small": time.Second}, shares{"small": time.Second}
	w.settle(toil{read: 10 * mib, busy: 4 * time.Second})
	is("beside a slow one", "big", unitDid{read: 110 * mib, busy: 5 * time.Second, held: 2500 * time.Millisecond})
	is("beside a slow one", "small", unitDid{other: 10 * mib, busy: 3 * time.Second, held: 1500 * time.Millisecond})
	// Restic has read no more than the kernel says it has.
	w.moved = map[string]int64{"other": math.MaxInt64 - 5, "another": 30 * mib}
	w.settle(toil{read: 20 * mib, busy: 2 * time.Second})
	is("a look gone wrong", "other", unitDid{read: 20 * mib, busy: 2 * time.Second})
	is("a look gone wrong", "another", unitDid{})
	w.at, w.small = shares{"small": 0}, shares{"small": time.Second}
	w.settle(toil{})
	// Nobody was seen: whoever it was the last time, as long as restic works.
	w.blank = time.Second
	w.settle(toil{busy: time.Second})
	is("nobody seen", "small", unitDid{other: 10 * mib, busy: 4 * time.Second, held: 2500 * time.Millisecond})
	w.blank = time.Second
	w.settle(toil{busy: 10 * time.Millisecond})
	is("nothing done", "small", unitDid{other: 10 * mib, busy: 4*time.Second + 10*time.Millisecond, held: 2500 * time.Millisecond})
}

// What somebody makes of a home once the backup has begun is found by what
// restic reads: the run ends and begins again, without what is too much of it
// by then, and the API hears of it. Whoever does it once more is left out.
func TestBackupWatchesWhatIsRead(t *testing.T) {
	b := newExcessBed(t)
	b.file("alex/www/index.php", 40, 40)
	bait := b.file("bob/bait", 4096, 4096)
	run := func(what string, file func(args []string) string) ran {
		plan := &toolPlan{}
		return b.with(plan, b.reader(plan, what, "", file), b.root)
	}
	grow := func(args []string) string {
		if b.unless(bait, "bob/bait", "bob/*")(args) == "" {
			return ""
		}
		if err := os.Truncate(bait, 1<<40); err != nil { // the moment it is opened
			t.Error(err)
		}
		return bait
	}
	got := run("read", grow)
	b.want("it stays large", got, "bob/bait")
	if len(got.runs) != 2 {
		t.Errorf("it stays large: %d runs", len(got.runs))
	}

	// Small again whenever somebody looks.
	small := func() {
		if err := os.Truncate(bait, 4096); err != nil {
			t.Fatal(err)
		}
	}
	small()
	runs := 0
	plan := &toolPlan{}
	inner := b.reader(plan, "read", "", grow)
	got = b.with(plan, func(args []string, w io.Writer) (int, error) {
		runs++
		defer small()
		return inner(args, w)
	}, b.root)
	b.want("it hides", got, "bob/*")
	if runs != 3 || got.left[0].Why != whyGrew || got.left[0].Bytes < 16*mib || got.left[0].Bytes > 1<<40 {
		t.Errorf("it hides: %d runs, %+v", runs, got.left)
	}

	// Many small files, each gone before the next.
	got = run("again", b.unless(b.files("bob/pieces", 16, mib/4), "bob/*"))
	b.want("many small files", got, "bob/*")

	// A file that is all there is read to its end, however large, and new
	// data goes by five times.
	real := b.file("alex/www/real.iso", 200*mib, 200*mib)
	for _, what := range []string{"read", "packs"} {
		if got := run(what, func([]string) string { return real }); len(got.runs) != 1 || len(got.left) != 0 {
			t.Errorf("a real file, %s: %d runs, left out %+v", what, len(got.runs), got.left)
		}
	}
}

// The folder others have a share of answers for itself: the home it lies in
// stays in the backup when a guest makes it grow.
func TestBackupKeepsTheHomeOfAShare(t *testing.T) {
	b := newExcessBed(t)
	b.file("alex/www/index.php", 40, 40)
	pieces := b.files("alex/www/shop/shared/pieces", 16, mib/4)
	share := func(what string) {
		t.Helper()
		where := filepath.Join(b.root, "guest", filepath.Base(what))
		if err := os.MkdirAll(filepath.Dir(where), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := b.s.writeShareRecord(shareRecord{What: what, Where: where}); err != nil {
			t.Fatal(err)
		}
	}
	share(filepath.Dir(pieces))
	plan := &toolPlan{}
	got := b.with(plan, b.reader(plan, "again", "", b.unless(pieces, "alex/www/shop/shared/*", "alex/*")), b.root)
	b.want("a guest", got, "alex/www/shop/shared/*")
	// Whoever fills it before the run has it left out by name, there too.
	b.file("alex/www/shop/shared/hole", 1<<40, 0)
	b.want("a hole of the guest's", b.backup(nil, b.root), "alex/www/shop/shared/hole")

	// Many folders are no more beginnings: after the third time they all go,
	// the home stays.
	b = newExcessBed(t)
	b.file("alex/www/index.php", 40, 40)
	var folders []string
	for i := range 6 {
		folders = append(folders, b.files(fmt.Sprintf("alex/www/f%d/pieces", i), 16, mib/4))
		share(filepath.Dir(folders[i]))
	}
	plan, runs := &toolPlan{}, 0
	got = b.with(plan, b.reader(plan, "again", "", func(args []string) string {
		runs++
		for i := range folders { // whichever is not left out, in turn
			if f := (runs - 1 + i) % len(folders); !slices.Contains(args, "--exclude="+filepath.Dir(folders[f])+"/*") {
				return folders[f]
			}
		}
		return ""
	}), b.root)
	b.want("six folders", got, "alex/www/f0/*", "alex/www/f1/*", "alex/www/f2/*", "alex/www/f3/*", "alex/www/f4/*", "alex/www/f5/*")
	if runs != 4 {
		t.Errorf("six folders: %d runs", runs)
	}
}

// Whoever moves a file out of the home once restic has it open is found by
// whose it is: none of the others answers for it, though their files are the
// only ones restic has open besides.
func TestBackupFollowsAFileMovedAway(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("what is root's is restic's own")
	}
	b := newExcessBed(t)
	other := b.file("alex/www/index.php", 40, 40)
	b.file("bob/www/index.php", 40, 40)
	b.s.ownerHome = func(uid uint32) string {
		if uid != uint32(os.Geteuid()) {
			t.Errorf("asked for the home of %d", uid)
		}
		return b.path("bob")
	}
	plan := &toolPlan{}
	bait := func(args []string) string {
		if b.unless("bob", "bob/*")(args) == "" {
			return ""
		}
		return b.file("bob/www/bait", 1<<40, 4096)
	}
	got := b.with(plan, b.reader(plan, "moved", other, bait), b.root)
	b.want("moved away", got, "bob/*")
	if len(got.runs) != 3 || got.left[0].Why != whyGrew {
		t.Errorf("moved away: %d runs, %+v", len(got.runs), got.left)
	}

	// Of somebody the server does not know: nobody is left out for it, and the
	// end of the run says what it was.
	b.s.ownerHome, b.s.excessTime = func(uint32) string { return "/home/elsewhere" }, 2*time.Second
	var out bytes.Buffer
	plan = &toolPlan{args: []string{"backup"}}
	runs := 0
	inner := b.reader(plan, "moved", other, bait)
	code, err := b.s.excessRun(plan, []string{b.root})(t.Context(), func(args []string, w io.Writer) (int, error) {
		runs++
		return inner(args, w)
	}, &out)
	if err != nil || code != 130 || runs != 1 || !strings.Contains(out.String(), "more than 2s, ") || !strings.Contains(out.String(), "cannot be told whose") {
		t.Errorf("of nobody known: %d runs, %d %v %s", runs, code, err, out.String())
	}
}

// restic reads two files at a time: a large one is not held against whoever
// has the small ones beside it.
func TestBackupDoesNotTakeOneForAnother(t *testing.T) {
	b := newExcessBed(t)
	small := b.files("alex/www", 60, 4000)
	dump := filepath.Join(filepath.Dir(b.root), "run-1", "shop.sql")
	if err := os.Mkdir(filepath.Dir(dump), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dump, make([]byte, 200*mib), 0o600); err != nil {
		t.Fatal(err)
	}
	for what, large := range map[string]string{
		"a dump of the panel's":     dump,
		"another home's file":       b.file("bob/real.iso", 200*mib, 200*mib),
		"another's allowed holes":   b.file("carl/sparse.log", 60*mib, 4096),
		"a file of the same home's": b.file("alex/large/real.iso", 100*mib, 100*mib),
	} {
		plan := &toolPlan{}
		got := b.with(plan, b.reader(plan, "beside", small, func([]string) string { return large }), b.root, filepath.Dir(dump))
		if len(got.runs) != 1 || len(got.left) != 0 {
			t.Errorf("beside %s: %d runs, left out %+v", what, len(got.runs), got.left)
		}
	}
}

// Files made ahead of restic and removed behind it may be empty: what they
// take is its time.
func TestBackupWatchesTheTime(t *testing.T) {
	b := newExcessBed(t)
	b.file("alex/www/index.php", 40, 40)
	empty := b.files("bob/empty", 64, 0)
	b.s.excessTime = 6 * time.Second // two of them are too many
	plan := &toolPlan{}
	got := b.with(plan, b.reader(plan, "busy", "", b.unless(empty, "bob/*")), b.root)
	b.want("empty files", got, "bob/*")
	if len(got.runs) != 2 || got.left[0].Why != whyBusy {
		t.Errorf("%d runs, %+v", len(got.runs), got.left)
	}

	// There are more ways to hold it up. A run that takes too long goes on
	// without the one it was at for no reason that can be seen, not without the
	// one of whom most was read.
	b.s.excessTime = 2 * time.Second
	held := b.file("bob/held", mib, mib)
	plan = &toolPlan{}
	got = b.with(plan, b.reader(plan, "slowly", b.file("alex/www/real.iso", 100*mib, 100*mib), b.unless(held, "bob/*")), b.root)
	b.want("held up", got, "bob/*")
	if len(got.runs) != 2 || got.left[0].Why != whyBusy {
		t.Errorf("held up: %d runs, %+v", len(got.runs), got.left)
	}

	// Nobody's doing: a run that takes too long ends, and says so.
	b.s.excessTime = time.Second
	own := filepath.Join(filepath.Dir(b.root), "etc")
	if err := os.Mkdir(own, 0o755); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	plan = &toolPlan{args: []string{"backup"}}
	code, err := b.s.excessRun(plan, []string{b.root, own})(t.Context(), b.reader(plan, "rest", own, func([]string) string { return empty }), &out)
	if err != nil || code != 130 || !strings.Contains(out.String(), "more than 1s\n") {
		t.Errorf("a run without an end: %d %v %s", code, err, out.String())
	}

	// And when there is no time left to begin again, whoever it was.
	ctx, cancel := context.WithTimeout(t.Context(), 1200*time.Millisecond)
	defer cancel()
	b.s.excessTime = 30 * time.Second
	out.Reset()
	plan = &toolPlan{args: []string{"backup"}}
	if code, err := b.s.excessRun(plan, []string{b.root})(ctx, b.reader(plan, "slowly", held, func([]string) string { return held }), &out); err != nil || code != 130 || !strings.Contains(out.String(), "more than 1s\n") {
		t.Errorf("the end of the call: %d %v %s", code, err, out.String())
	}
	ctx, cancel = context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	b.s.excessTime = time.Hour
	out.Reset()
	plan, runs := &toolPlan{args: []string{"backup"}}, 0
	reader := b.reader(plan, "read", "", func(args []string) string {
		if b.unless("there", "bob/log", "bob/*")(args) == "" {
			return ""
		}
		return b.file("bob/log", 1<<40, 4096) // made after the look at what there is
	})
	code, err = b.s.excessRun(plan, []string{b.root})(ctx, func(args []string, w io.Writer) (int, error) {
		runs++
		return reader(args, w)
	}, &out)
	if err != nil || code != 130 || runs != 1 || !strings.Contains(out.String(), "/bob\" kept it busy (grew), and there is no time left to begin again\n") {
		t.Errorf("too late to begin again: %d runs, %d %v %s", runs, code, err, out.String())
	}
}

// A pipe in the place of a file has restic wait for good. It goes on once the
// file is back, and a home that does it all the time is left out.
func TestBackupDoesNotWaitAtAPipe(t *testing.T) {
	b := newExcessBed(t)
	other := b.file("alex/www/index.php", 40, 40)
	pipe := filepath.Join(b.root, "bob", "file")
	mkfifo := func() {
		t.Helper()
		os.Remove(pipe) //nolint:errcheck // not there the first time
		os.MkdirAll(filepath.Dir(pipe), 0o755)
		if err := unix.Mkfifo(pipe, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mkfifo()
	// One that stays, and many that are let go before long: none of the waits
	// is as long as a look.
	for _, how := range []string{"read", "pipes"} {
		plan := &toolPlan{}
		got := b.with(plan, b.reader(plan, how, other, b.unless(pipe, "bob/*")), b.root)
		b.want("a pipe, "+how, got, "bob/*")
		if len(got.runs) != 2 || got.left[0].Why != whyWaits {
			t.Errorf("a pipe, %s: %d runs, %+v", how, len(got.runs), got.left)
		}
	}

	mkfifo()
	file := b.file("bob/other", 40, 40)
	go func() {
		time.Sleep(100 * time.Millisecond)
		os.Rename(file, pipe) //nolint:errcheck // the run says so: it never ends
	}()
	plan := &toolPlan{}
	if got := b.with(plan, b.reader(plan, "read", other, func([]string) string { return pipe }), b.root); len(got.runs) != 1 || len(got.left) != 0 {
		t.Errorf("a file that came back: %d runs, %+v", len(got.runs), got.left)
	}
}

// Every beginning costs the others their backup's time: after two of them
// nobody gets a second look.
func TestBackupBeginsAgainWithoutMercy(t *testing.T) {
	b := newExcessBed(t)
	var pieces []string
	for _, u := range []string{"bob", "carl", "dave"} {
		pieces = append(pieces, b.files(u+"/pieces", 16, mib/4))
	}
	plan := &toolPlan{}
	runs := 0
	got := b.with(plan, b.reader(plan, "again", "", func(args []string) string {
		runs++
		for i := range pieces { // whoever is not left out, in turn
			p := pieces[(runs-1+i)%len(pieces)]
			if !slices.Contains(args, "--exclude="+filepath.Dir(p)+"/*") {
				return p
			}
		}
		return ""
	}), b.root)
	b.want("three of them", got, "bob/*", "carl/*", "dave/*")
	if runs != 6 {
		t.Errorf("%d runs", runs)
	}
}

// Files of an account that runs containers are of ids of its own.
func TestSubuidOf(t *testing.T) {
	const list = "alex:100000:65536\nbob:165536:65536\n\nbroken:1\ncarl:x:10\n1003:300000:1\n"
	for uid, want := range map[uint32]string{100000: "alex", 165535: "alex", 165536: "bob", 231072: "", 300000: "1003", 300001: "", 5: ""} {
		if got := subuidOf(list, uid); got != want {
			t.Errorf("%d belongs to %q, want %q", uid, got, want)
		}
	}
	if u := ownerHome(0); u != "/root" {
		t.Errorf("root's home is %q", u)
	}
	if u := ownerHome(4_000_000_000); u != "" {
		t.Errorf("nobody's home is %q", u)
	}
}
