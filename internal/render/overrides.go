package render

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"monopanel/templates"
)

// An override replaces a built-in template whole, and so freezes it at the
// version it was copied from: whatever the built-in gains later — a fix, a
// field of the model renamed — never reaches it. mp config templates copy
// starts an override with a line that says what it was copied from, a
// template comment text/template leaves out of the rendered file:
//
//	{{/* monopanel-base: mail/main.cf.tmpl 0.9.16 sha256:<hex> */ -}}
//
// A static file (registry.go: a snippet, the fail2ban filter) is written as
// it is, never rendered, and a template comment would reach nginx or
// fail2ban word for word: its line is a comment of the file's own, which
// every static file's format takes (staticComment):
//
//	# monopanel-base: nginx/snippets/ssl.conf 0.9.16 sha256:<hex>
//
// The sha256 is the built-in's, so the panel can tell when the built-in has
// changed since (mp config templates diff shows how).

// Base is what an override was copied from: its monopanel-base line.
type Base struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// Line is the base line as copy writes it into an override of a template,
// with its line break: the comment's -}} takes the break out of the
// rendered file too.
func (b Base) Line() string {
	return fmt.Sprintf("{{/* monopanel-base: %s %s sha256:%s */ -}}\n", b.Name, b.Version, b.SHA256)
}

// StaticLine is the base line of an override of a static file: a comment
// of the file's own format, which the file keeps.
func (b Base) StaticLine() string {
	return fmt.Sprintf("%s monopanel-base: %s %s sha256:%s\n", staticComment, b.Name, b.Version, b.SHA256)
}

var (
	baseLine       = regexp.MustCompile(`^\{\{-?\s*/\*\s*monopanel-base:\s+(\S+)\s+(\S+)\s+sha256:([0-9a-f]{64})\s*\*/\s*-?\}\}[ \t]*\r?\n?`)
	staticBaseLine = regexp.MustCompile(`^` + staticComment + `[ \t]*monopanel-base:[ \t]+(\S+)[ \t]+(\S+)[ \t]+sha256:([0-9a-f]{64})[ \t]*\r?\n?`)
)

// ParseBase reads the base line at the start of an override, in either
// form; nil when it has none.
func ParseBase(src []byte) *Base {
	m := baseLine.FindSubmatch(src)
	if m == nil {
		m = staticBaseLine.FindSubmatch(src)
	}
	if m == nil {
		return nil
	}
	return &Base{Name: string(m[1]), Version: string(m[2]), SHA256: string(m[3])}
}

// StripBase is src without its base line.
func StripBase(src []byte) []byte {
	for _, re := range []*regexp.Regexp{baseLine, staticBaseLine} {
		if loc := re.FindIndex(src); loc != nil {
			return src[loc[1]:]
		}
	}
	return src
}

// Builtin is the template shipped with this version.
func (r *Renderer) Builtin(name string) ([]byte, error) { return r.builtin(name) }

func (r *Renderer) builtin(name string) ([]byte, error) {
	if name == "" || strings.HasSuffix(name, ".go") || strings.Contains(name, "..") {
		return nil, fmt.Errorf("template %s: %w", name, fs.ErrNotExist)
	}
	b, err := fs.ReadFile(templates.FS, name)
	if err != nil {
		return nil, fmt.Errorf("template %s: %w", name, err)
	}
	return b, nil
}

// BuiltinSum is the sha256 of the template shipped with this version.
func (r *Renderer) BuiltinSum(name string) (string, error) {
	b, err := r.builtin(name)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// CopyOf is a new override of name: its base line for version (a comment
// of the file's own format for a static file), then this version's
// built-in.
func (r *Renderer) CopyOf(name, version string) ([]byte, error) {
	b, err := r.builtin(name)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	base := Base{Name: name, Version: version, SHA256: hex.EncodeToString(sum[:])}
	line := base.Line()
	if isStatic(name) {
		line = base.StaticLine()
	}
	return append([]byte(line), b...), nil
}

// staticProblems are what keeps an override of a static file from working:
// a template's base line, which reaches the file as it is (an override
// copied by a build that wrote one, or by hand).
func staticProblems(name string, src []byte) []Problem {
	if baseLine.Match(src) {
		return []Problem{{File: name, Line: 1, Msg: "starts with a template comment ({{/* monopanel-base … */}}), which reaches the file as it is: the panel writes " + name + " without rendering it; a fresh copy (mp config templates copy " + name + " --force) starts with a " + staticComment + " line instead"}}
	}
	return nil
}

// Override is a file in the override directory that replaces a built-in
// template, and how it fits this version. Its JSON is what
// `monopanel config templates verify --json` prints, which the update reads
// from the binary of the version it is about to install: fields are only
// ever added.
type Override struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// Problems say why it does not fit this version; none: it fits.
	Problems []string `json:"problems,omitempty"`
	// Base is its monopanel-base line, nil when it has none ("base unknown").
	Base *Base `json:"base,omitempty"`
	// BaseChanged: the built-in it was copied from is not this version's.
	BaseChanged bool `json:"base_changed,omitempty"`
	// Unreadable is why the panel cannot read it: then the built-in is used.
	Unreadable string `json:"unreadable,omitempty"`
}

// Overrides lists the override files that replace a built-in template, by
// name, and how each fits this version; unused are the other files of the
// directory, which match no template and are never read.
func (r *Renderer) Overrides() (list []Override, unused []string, err error) {
	if r.overrideDir == "" {
		return nil, nil, nil
	}
	// A directory the panel cannot read is no "no overrides": Source falls
	// back to the built-ins without a word, whatever the files in it say.
	dir, err := os.Open(r.overrideDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	_, err = dir.Readdirnames(1)
	dir.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, fmt.Errorf("%s: %w", r.overrideDir, err)
	}
	// So is a directory in it (mail/, nginx/presets/): its files cannot be
	// told from none.
	if err := filepath.WalkDir(r.overrideDir, func(_ string, _ fs.DirEntry, err error) error { return err }); err != nil {
		return nil, nil, err
	}
	names, err := r.List()
	if err != nil {
		return nil, nil, err
	}
	known := map[string]bool{}
	checked := map[string][]Problem{} // per root template, its whole set
	for _, name := range names {
		known[name] = true
		p := r.overridePath(name)
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		o := Override{Name: name, Path: p}
		src, err := os.ReadFile(p)
		if err != nil {
			o.Unreadable = err.Error()
			list = append(list, o)
			continue
		}
		if o.Base = ParseBase(src); o.Base != nil {
			sum, _ := r.BuiltinSum(name)
			o.BaseChanged = o.Base.SHA256 != sum
		}
		if isStatic(name) {
			for _, pr := range staticProblems(name, src) {
				o.Problems = append(o.Problems, pr.String())
			}
		}
		for _, root := range rootsOf(name) {
			ps, ok := checked[root]
			if !ok {
				if ps, err = r.checkRoot(root); err != nil {
					return nil, nil, err
				}
				checked[root] = ps
			}
			for _, pr := range ps {
				// A problem in the override's own file is its own; a block
				// nothing defines is down to every override of the set.
				if slices.Contains(r.Culprits(root, pr), name) {
					o.Problems = append(o.Problems, pr.String())
				}
			}
		}
		o.Problems = uniq(o.Problems)
		list = append(list, o)
	}
	err = filepath.WalkDir(r.overrideDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == r.overrideDir && errors.Is(err, fs.ErrNotExist) {
				return filepath.SkipDir
			}
			return nil // an unreadable subdirectory: its files are not read either
		}
		if d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(r.overrideDir, p)
		if rerr == nil && !known[filepath.ToSlash(rel)] {
			unused = append(unused, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(unused)
	return list, unused, err
}

// OverridesSum is a fingerprint of the override files in place — which
// templates they replace and what they hold — "" when there are none. A
// verdict on the overrides (the update's check) stands while it is the same.
func (r *Renderer) OverridesSum() string {
	if r.overrideDir == "" {
		return ""
	}
	names, err := r.List()
	if err != nil {
		return ""
	}
	h := sha256.New()
	n := 0
	for _, name := range names {
		p := r.overridePath(name)
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		n++
		src, err := os.ReadFile(p)
		if err != nil {
			fmt.Fprintf(h, "%s unreadable\n", name)
			continue
		}
		sum := sha256.Sum256(src)
		fmt.Fprintf(h, "%s %x\n", name, sum)
	}
	if n == 0 {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// overridden tells whether name is read from the override directory.
func (r *Renderer) overridden(name string) bool {
	_, ok, _ := r.Source(name)
	return ok
}

// Culprits are the overrides a problem Check found for the template root
// is down to: the override of the file it is in; for a block called that
// nothing defines, or one in a built-in file of root's set, every override
// of the set — any of them may be the one that no longer defines the block.
func (r *Renderer) Culprits(root string, p Problem) []string {
	if !p.Undefined && r.overridden(p.File) {
		return []string{p.File}
	}
	set, _ := r.Set(root)
	var out []string
	for _, f := range append([]string{root}, set...) {
		if r.overridden(f) {
			out = append(out, f)
		}
	}
	return out
}

func uniq(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// VerifyReport is what `monopanel config templates verify --json` prints:
// the overrides of a directory and how they fit the version of the binary
// that ran. The update runs the binary of the version it is about to
// install with it, so its JSON is read by older versions: fields are only
// ever added.
type VerifyReport struct {
	Version   string     `json:"version"`
	Dir       string     `json:"dir"`
	Overrides []Override `json:"overrides"`
	Unused    []string   `json:"unused,omitempty"`
}

// Misfits are the overrides that do not render with this version.
func (v VerifyReport) Misfits() []Override {
	var out []Override
	for _, o := range v.Overrides {
		if len(o.Problems) > 0 {
			out = append(out, o)
		}
	}
	return out
}
