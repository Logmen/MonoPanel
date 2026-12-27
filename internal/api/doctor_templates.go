package api

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"monopanel/internal/agent/confcheck"
	"monopanel/internal/apitypes"
	"monopanel/internal/render"
)

// overrideFit is how an override fits this version, as /system/templates
// and mp config templates say it.
func overrideFit(o render.Override) string {
	switch {
	case len(o.Problems) > 0:
		return "misfit"
	case o.Base == nil:
		return "base_unknown"
	case o.BaseChanged:
		return "base_changed"
	}
	return "ok"
}

// templateChecks are the doctor's lines on the overrides in templates_dir.
// An override replaces a built-in template whole: one that asks for a field
// this version's model does not have fails every render of it — mail.apply
// failed for ever after an upgrade on an override of main.cf copied from
// 0.8.12 — and is a failure, named with the field and the type. One copied
// (mp config templates copy) from a built-in that has changed since keeps
// what changed from the host: a warning. One that renders what the agent does
// not write (overrideRefused) is a failure too. One without a base line may
// be anything an administrator wrote; it says so in the summary, and is no
// warning of its own: it would be one on every run, for ever.
func (s *Server) templateChecks() []apitypes.Check {
	list, unused, err := s.render.Overrides()
	if err != nil {
		return []apitypes.Check{check("templates", "warn", "the overrides in "+s.cfg.TemplatesDir+" cannot be read: "+err.Error())}
	}
	var out []apitypes.Check
	fit := 0
	var unknown []string
	for _, o := range list {
		switch {
		case o.Unreadable != "":
			out = append(out, check("template "+o.Name, "warn", fmt.Sprintf("the override %s cannot be read by the panel (%s), so the built-in template is used: make it readable to the panel as mp config templates copy writes it (chown root:%s, chmod 0640) or remove it", o.Path, o.Unreadable, s.cfg.ServiceGroup)))
		case len(o.Problems) > 0:
			out = append(out, check("template "+o.Name, "fail", fmt.Sprintf("the override %s does not fit this version: %s — every render of it fails, and what it configures keeps the configuration it had; port it to this version's built-in (mp config templates diff %s) or remove it (mp config templates rm %s)",
				o.Path, strings.Join(o.Problems, "; "), o.Name, o.Name)))
		case overrideCatches(o):
			out = append(out, check("template "+o.Name, "warn", fmt.Sprintf("the override %s %s", o.Path, catchingOverride)))
		case overrideRefused(o) != "":
			out = append(out, check("template "+o.Name, "fail", fmt.Sprintf("the override %s %s — what it configures keeps the file it has, and the next change of it fails; remove the line from the override",
				o.Path, overrideRefused(o))))
		case o.BaseChanged:
			out = append(out, check("template "+o.Name, "warn", fmt.Sprintf("the override %s was copied from the built-in of %s, which has changed since: the change does not reach this host; mp config templates diff %s",
				o.Path, o.Base.Version, o.Name)))
		default:
			fit++
			if o.Base == nil {
				unknown = append(unknown, o.Name)
			}
		}
	}
	if len(out) > 0 {
		return out
	}
	var detail string
	switch fit {
	case 0:
		detail = "no overrides in " + s.cfg.TemplatesDir
	case 1:
		detail = "1 override fits this version"
	default:
		detail = fmt.Sprintf("%d overrides fit this version", fit)
	}
	if len(unknown) > 0 {
		detail += "; base unknown (no monopanel-base line says what it was copied from): " + strings.Join(shortList(unknown, 10), ", ") + " — mp config templates diff <name> shows how it differs from this version's built-in"
	}
	if len(unused) > 0 {
		detail += "; not used, no template has its name: " + strings.Join(shortList(unused, 10), ", ")
	}
	return []apitypes.Check{check("templates", "ok", detail)}
}

// catchingOverride is what an override of a pool's template, a site's or
// phpMyAdmin's, does that has the line the panel leaves out
// (render.PoolOutputOff).
const catchingOverride = "switches catch_workers_output on; the panel writes the pool with it off, because a worker of such a pool can get root through the php-fpm master (CVE-2026-129291); remove the line from the override"

// overrideCatches reports whether an override of a pool's template switches
// catch_workers_output on.
func overrideCatches(o render.Override) bool {
	if path.Base(o.Name) != "pool.conf.tmpl" {
		return false
	}
	src, err := os.ReadFile(o.Path)
	return err == nil && len(catchingPools(string(src))) > 0
}

// overrideRefused is what the agent would not write of an override that
// fits, "" when nothing is known to be. It looks at the template people add a
// line of their own to and whose lines stand by themselves, PHP's shared ini.
func overrideRefused(o render.Override) string {
	if o.Name != "php/monopanel.ini.tmpl" {
		return ""
	}
	src, err := os.ReadFile(o.Path)
	if err != nil {
		return ""
	}
	if err := confcheck.Check(overrideIni, []byte(plainLines(string(src)))); err != nil {
		return "has a line the agent does not write: " + err.Error()
	}
	return ""
}

// overrideIni stands for the ini files PHP's shared template is rendered to.
// It is none of them: what a file in place says already is not held against
// it when it is written again.
const overrideIni = "/etc/php/monopanel.ini"

var templateActionRe = regexp.MustCompile(`(?s)[^\n]*\{\{.*?\}\}[^\n]*`)

// plainLines is a template's text with the lines that have an action or a
// comment of the template language in them left empty: the others are
// rendered as they stand, and keep their numbers.
func plainLines(src string) string {
	return templateActionRe.ReplaceAllStringFunc(src, func(m string) string { return strings.Repeat("\n", strings.Count(m, "\n")) })
}

// overrideMisfit is the first of these templates (each one the panel
// renders) that an override keeps from rendering: the override's name, and
// "the override <path> does not fit this version (<problem>)"; "" when
// each fits or is the built-in. A problem in a built-in file of the
// template's set (a block a preset's override no longer defines, called
// from the built-in server block) is down to the overrides of the set,
// which it names — not the built-in file it was found in.
func (s *Server) overrideMisfit(names ...string) (name, why string) {
	for _, n := range names {
		ps, err := s.render.Check(n)
		if err != nil {
			continue
		}
		for _, pr := range ps {
			culprits := s.render.Culprits(n, pr)
			if len(culprits) == 0 {
				continue
			}
			paths := make([]string, len(culprits))
			for i, c := range culprits {
				paths[i] = filepath.Join(s.cfg.TemplatesDir, filepath.FromSlash(c))
			}
			if len(paths) == 1 {
				return culprits[0], fmt.Sprintf("the override %s does not fit this version (%s)", paths[0], pr)
			}
			return culprits[0], fmt.Sprintf("one of the overrides %s does not fit this version (%s)", strings.Join(paths, ", "), pr)
		}
	}
	return "", ""
}

// renderOverrideFailure is the override a job's render error names, as
// overrideMisfit says it: a failure the static check cannot see (one at
// execution only) is permanent all the same — while the file is there as it
// was; one removed or changed since the failed job is no reason any more
// (the next try tells).
func (s *Server) renderOverrideFailure(ctx context.Context, jobErr string) (name, why string) {
	p := render.OverrideIn(jobErr)
	if p == "" {
		return "", ""
	}
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return "", ""
	}
	if at := s.jobFinished(ctx, jobErr); !at.IsZero() && st.ModTime().After(at) {
		return "", ""
	}
	name = p
	if rel, err := filepath.Rel(s.cfg.TemplatesDir, p); err == nil && !strings.HasPrefix(rel, "..") {
		name = filepath.ToSlash(rel)
	}
	// What failed: the error after the override's mention.
	why = jobErr
	if i := strings.Index(jobErr, p); i >= 0 {
		if j := strings.Index(jobErr[i:], "): "); j >= 0 {
			why = jobErr[i+j+3:]
		}
	}
	return name, "the override " + p + " fails to render (" + oneLine(why, 240) + ")"
}

var jobOfError = regexp.MustCompile(`^job (\d+): `)

// jobFinished is when the job a retry's error names ("job <id>: …")
// finished; zero when it is not known.
func (s *Server) jobFinished(ctx context.Context, msg string) time.Time {
	m := jobOfError.FindStringSubmatch(msg)
	if m == nil {
		return time.Time{}
	}
	id, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return time.Time{}
	}
	j, err := s.db.GetJob(ctx, id)
	if err != nil || j.FinishedAt == nil {
		return time.Time{}
	}
	return *j.FinishedAt
}
