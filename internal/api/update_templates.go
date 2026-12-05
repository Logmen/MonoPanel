package api

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"monopanel/internal/buildinfo"
	"monopanel/internal/jobs"
	"monopanel/internal/render"
	"monopanel/internal/updater"
)

// The check of the template overrides before an update. An override in
// templates_dir replaces a built-in template whole; the release the update
// installs may have renamed or removed a field the override still asks for
// (0.9.0 renamed Postfix.Milter to Milters), and then every render of it
// fails after the install — in the background, for ever, with the
// subsystem left on the previous version's configuration. So before the
// package goes to the agent, the binary in it reads the overrides with its
// own templates and models (`monopanel config templates verify`), and the
// update stops when one does not fit. The check never blocks an update by
// failing itself: a package the binary cannot be taken out of, or a binary
// that does not know the check (an older release), is logged and the
// install goes on.

// templatesVerifyLimit bounds the new binary's check.
var templatesVerifyLimit = time.Minute

// panelBinaryInPackage is where the packages carry the panel's binary.
const panelBinaryInPackage = "usr/bin/monopanel"

// extractPanelBinary takes the panel's binary out of a release package into
// dst; tests replace it.
var extractPanelBinary = extractBinary

// updateRefusal is the release the check refused last: the overrides that
// do not fit it.
type updateRefusal struct {
	Version  string    `json:"version"`
	At       time.Time `json:"at"`
	Problems []string  `json:"problems"`
	// Overrides is the fingerprint of the overrides the check read
	// (render.OverridesSum). Once they change — ported, removed, another
	// added — the refusal says nothing about them any more: the next check
	// tells (standingRefusal).
	Overrides string `json:"overrides,omitempty"`
}

// checkTemplatesFor runs the check for the package of rel at pkg and
// returns the job's error when an override does not fit the release.
func (s *Server) checkTemplatesFor(ctx context.Context, jc *jobs.Context, c updateConfig, rel *updater.Release, pkg string, p panelUpdatePayload) error {
	list, _, err := s.render.Overrides()
	if err != nil {
		jc.Logf("template overrides: %s cannot be read (%v); they are not checked against %s", s.cfg.TemplatesDir, err, rel.Version)
		return nil
	}
	if len(list) == 0 {
		// Nothing to refuse for: a refusal of before is history.
		s.recordRefusal(ctx, nil)
		return nil
	}
	if p.ForceTemplates {
		jc.Logf("template overrides (%d): not checked against %s (--force-templates); what does not fit it fails to render after the install: mp doctor names it", len(list), rel.Version)
		s.recordRefusal(ctx, nil)
		return nil
	}
	sum := s.render.OverridesSum()
	jc.Progress(60, "checking the template overrides")
	report, why := s.verifyTemplatesWith(ctx, pkg)
	if why != "" {
		jc.Logf("template overrides: not checked against %s (%s); installing", rel.Version, why)
		return nil
	}
	// An override that does not fit this version either fails every render
	// of it already: the release breaks nothing more there, and keeping it
	// (and what it fixes) from the host would protect nothing. The log and
	// mp doctor name it; it is no reason to refuse.
	already := map[string]bool{}
	for _, o := range list {
		if len(o.Problems) > 0 {
			already[o.Name] = true
		}
	}
	var misfits []render.Override
	for _, o := range report.Misfits() {
		if already[o.Name] {
			jc.Logf("%s (override %s) does not fit %s, nor %s, the version that runs (%s): it fails to render already, which the install does not change; mp doctor names it", o.Name, o.Path, rel.Version, buildinfo.Version, strings.Join(o.Problems, "; "))
			continue
		}
		misfits = append(misfits, o)
	}
	if len(misfits) == 0 {
		if len(report.Misfits()) == 0 {
			jc.Logf("template overrides: the %d in %s fit %s", len(report.Overrides), s.cfg.TemplatesDir, rel.Version)
		}
		s.recordRefusal(ctx, nil)
		return nil
	}
	var problems []string
	for _, o := range misfits {
		for _, pr := range o.Problems {
			jc.Logf("%s (override %s) does not fit %s: %s", o.Name, o.Path, rel.Version, pr)
			// A problem names its file, which is the override's own but for
			// one in a file of its set (a preset, the upstream block).
			if !strings.HasPrefix(pr, o.Name+":") {
				pr = o.Name + ": " + pr
			}
			problems = append(problems, pr)
		}
		if c.API == "" && rel.Tag != "" {
			jc.Logf("the built-in %s of %s: https://github.com/%s/blob/%s/templates/%s", o.Name, rel.Version, c.repo(), rel.Tag, o.Name)
		}
	}
	s.recordRefusal(ctx, &updateRefusal{Version: rel.Version, At: time.Now().UTC(), Problems: problems, Overrides: sum})
	force := "mp update apply --force-templates"
	if p.Version != "" {
		force = "mp update apply --version " + p.Version + " --force-templates"
	}
	first := misfits[0]
	return fmt.Errorf("%s is not installed: the template override %s does not fit it (%s)%s; port the override (mp config templates diff %s) or install anyway: %s",
		rel.Version, first.Path, first.Problems[0], moreMisfits(misfits), first.Name, force)
}

// moreMisfits names the other overrides that do not fit, briefly.
func moreMisfits(list []render.Override) string {
	if len(list) < 2 {
		return ""
	}
	var names []string
	for _, o := range list[1:] {
		names = append(names, o.Name)
	}
	return ", nor do " + strings.Join(shortList(names, 5), ", ")
}

// recordRefusal stores the release the check refused (nil: none), for the
// status, the doctor and the web UI's "install anyway".
func (s *Server) recordRefusal(ctx context.Context, r *updateRefusal) {
	c := s.loadUpdateConfig(ctx)
	if c.Refused == nil && r == nil {
		return
	}
	c.Refused = r
	if err := s.saveUpdateConfig(ctx, c); err != nil {
		s.log.Error("save update settings", "err", err)
	}
}

// refusedRelease is a refusal for a release newer than the running
// version.
func refusedRelease(c updateConfig) *updateRefusal {
	if c.Refused == nil || !updater.Newer(buildinfo.Version, c.Refused.Version) {
		return nil
	}
	return c.Refused
}

// standingRefusal is the refusal that still stands: for a release newer
// than the running version, while the overrides are what the check read.
// The status, the doctor and the web UI's "install anyway" show it; the
// automatic update leaves its release alone (updateTick).
func (s *Server) standingRefusal(c updateConfig) *updateRefusal {
	r := refusedRelease(c)
	if r == nil || r.Overrides == "" || r.Overrides != s.render.OverridesSum() {
		return nil
	}
	return r
}

// verifyTemplatesWith runs the check with the binary of the package at pkg.
// why says why it could not run; the report is then empty.
func (s *Server) verifyTemplatesWith(ctx context.Context, pkg string) (report render.VerifyReport, why string) {
	// A private directory in the API's state directory, which it may write
	// (ProtectSystem=strict) and run a binary from; gone afterwards.
	dir, err := os.MkdirTemp(s.cfg.DataDir, ".update-check-")
	if err != nil {
		return report, "no directory for the new binary: " + err.Error()
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			s.log.Warn("update: the new binary's directory is not removed", "dir", dir, "err", err)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, templatesVerifyLimit)
	defer cancel()
	bin := filepath.Join(dir, "monopanel")
	if err := extractPanelBinary(ctx, pkg, bin); err != nil {
		return report, "the binary cannot be taken out of " + filepath.Base(pkg) + ": " + err.Error()
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "config", "templates", "verify", "--dir", s.cfg.TemplatesDir, "--json")
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "MP_LANG=en", "NO_COLOR=1", "HOME=" + dir}
	cmd.Stdout, cmd.Stderr = &limitedBuffer{buf: &stdout, max: 4 << 20}, &limitedBuffer{buf: &stderr, max: 64 << 10}
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		msg := oneLine(stderr.String(), 200)
		if msg == "" {
			msg = err.Error()
		}
		return report, "the new binary has no check of its own (an older release?): " + msg
	}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil || report.Version == "" {
		return render.VerifyReport{}, "the new binary's answer is not a report: " + oneLine(stdout.String(), 120)
	}
	return report, ""
}

// extractBinary takes usr/bin/monopanel out of a .deb (dpkg-deb
// --fsys-tarfile: the data as a plain tar) or an .rpm (rpm2cpio: the
// payload as a plain cpio archive) into dst, as the user the API runs as.
// The package tools do the decompression (xz, zstd); both come with the
// package manager of their distribution, and need no root to read a file.
func extractBinary(ctx context.Context, pkg, dst string) error {
	var argv []string
	switch {
	case strings.HasSuffix(pkg, ".deb"):
		argv = []string{"dpkg-deb", "--fsys-tarfile", pkg}
	case strings.HasSuffix(pkg, ".rpm"):
		argv = []string{"rpm2cpio", pkg}
	default:
		return fmt.Errorf("not a .deb or .rpm package")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 16 << 10}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	var found error
	if argv[0] == "dpkg-deb" {
		found = fromTar(out, dst)
	} else {
		found = fromCpio(out, dst)
	}
	_, _ = io.Copy(io.Discard, out)
	werr := cmd.Wait()
	if found != nil {
		if werr != nil {
			return fmt.Errorf("%s: %v %s", argv[0], werr, oneLine(stderr.String(), 200))
		}
		return found
	}
	return nil
}

// errNoBinary: the archive has no usr/bin/monopanel.
var errNoBinary = errors.New("the package has no " + panelBinaryInPackage)

// isPanelBinary tells an archive's path of the binary: ./usr/bin/monopanel
// in dpkg-deb's tar, /usr/bin/monopanel in rpm2cpio's cpio of the panel's
// rpm (nfpm writes the payload's names absolute).
func isPanelBinary(name string) bool {
	return strings.TrimPrefix(path.Clean("/"+name), "/") == panelBinaryInPackage
}

// fromTar writes the binary out of a tar stream.
func fromTar(r io.Reader, dst string) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return errNoBinary
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg && isPanelBinary(h.Name) {
			return writeBinary(tr, h.Size, dst)
		}
	}
}

// fromCpio writes the binary out of a cpio stream in the "new" ASCII
// format (070701, and 070702 with checksums), which rpm2cpio writes.
func fromCpio(r io.Reader, dst string) error {
	br := bufio.NewReader(r)
	hdr := make([]byte, 110)
	for {
		if _, err := io.ReadFull(br, hdr); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return errNoBinary
			}
			return err
		}
		magic := string(hdr[:6])
		if magic != "070701" && magic != "070702" {
			return fmt.Errorf("not a cpio archive in the new ASCII format (magic %q)", magic)
		}
		field := func(i int) (int64, error) { return strconv.ParseInt(string(hdr[6+8*i:14+8*i]), 16, 64) }
		mode, err1 := field(1)
		size, err2 := field(6)
		nameSize, err3 := field(11)
		if err := errors.Join(err1, err2, err3); err != nil || nameSize <= 0 || nameSize > 4096 || size < 0 {
			return fmt.Errorf("a cpio header that does not parse")
		}
		name := make([]byte, nameSize)
		if _, err := io.ReadFull(br, name); err != nil {
			return err
		}
		if _, err := br.Discard(pad4(110 + nameSize)); err != nil {
			return err
		}
		n := string(bytes.TrimRight(name, "\x00"))
		if n == "TRAILER!!!" {
			return errNoBinary
		}
		if mode&0o170000 == 0o100000 && isPanelBinary(n) {
			return writeBinary(br, size, dst)
		}
		if _, err := br.Discard(int(size) + pad4(size)); err != nil {
			return err
		}
	}
}

// pad4 is the padding to the next multiple of four.
func pad4(n int64) int { return int((4 - n%4) % 4) }

// writeBinary writes size bytes of r into dst, runnable by its owner alone.
func writeBinary(r io.Reader, size int64, dst string) error {
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	if _, err := io.CopyN(f, r, size); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
