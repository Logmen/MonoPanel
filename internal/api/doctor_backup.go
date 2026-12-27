package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/osprofile"
	"monopanel/internal/resticrepo"
	"monopanel/internal/store"
)

// backupTargetChecks names the backup targets restic does not run for, and
// what to type. The agent holds a target's variables to rules of its own, for
// root reads the files they name, and a target registered while the rules were
// wider — its CA certificate lies where others can put files — says so at its
// next backup alone, which may be a night away or a year. The agent is asked:
// the panel cannot look at those files.
func (s *Server) backupTargetChecks(ctx context.Context) []apitypes.Check {
	targets, err := s.db.ListBackupTargets(ctx)
	if err != nil {
		return nil
	}
	var out []apitypes.Check
	for _, t := range targets {
		why := s.backupTargetRefusal(ctx, t)
		if why == "" {
			continue
		}
		status, what := "fail", "no backup of it is made, the scheduled ones neither"
		if t.Schedule == "" {
			status, what = "warn", "no backup of it can be made"
		}
		out = append(out, check("backup target "+t.Name, status, what+": "+why))
	}
	return out
}

// backupTargetRefusal is why restic would not run for the target and how to
// mend it, "" when it would.
func (s *Server) backupTargetRefusal(ctx context.Context, t *store.BackupTarget) string {
	env, err := s.resticEnv(t)
	if err != nil {
		return err.Error()
	}
	// The same rule as the agent's, whose refusal quotes the repository: a
	// password may be in it.
	if err := resticrepo.Check(t.Repository, s.cfg.WWWRoot, s.cfg.ConfigDir); err != nil {
		return fmt.Sprintf("its repository is not allowed: %v. A target keeps its repository: register the right one (mp backup target add), then forget this one (mp backup target rm %s)", err, t.Name)
	}
	why := s.resticRefusal(ctx, env...)
	if why == "" {
		return ""
	}
	vars, err := s.targetEnv(t)
	if err != nil {
		return err.Error()
	}
	var whys, copies, set []string
	first, note := "", ""
	for _, k := range slices.Sorted(maps.Keys(vars)) {
		why := s.resticRefusal(ctx, resticVar(k, vars[k])...)
		if why == "" {
			continue
		}
		v := ""
		if what := resticCertificates[k]; what != "" {
			m := s.moveCertificates(ctx, t, k, vars[k])
			why = fmt.Sprintf("%s names %s, and root's restic takes %s only from a PEM file nobody but root can have put there", k, strings.Join(m.refused, " and "), what)
			v, copies = m.value, append(copies, m.commands...)
			first = " make sure that each file is still the one you put there, for others could have replaced it; then,"
		} else {
			note = " (a variable with nothing after the = is removed)"
		}
		whys = append(whys, why)
		set = append(set, "--env "+shellWord(k+"="+v))
	}
	if len(set) == 0 {
		return why
	}
	commands := append(copies, "mp backup target set "+t.Name+" "+strings.Join(set, " "))
	return fmt.Sprintf("%s. To mend it,%s as root: %s%s", strings.Join(whys, "; "), first, strings.Join(commands, " && "), note)
}

// resticVar is the environment that asks the agent about one variable alone:
// the repository in it is one the rules take on any host. The target's own
// may hold a password, and a refusal would quote it.
func resticVar(k, v string) []string {
	return []string{"RESTIC_REPOSITORY=rest:https://backup.example.com/", k + "=" + v}
}

// resticCertificates are the variables that name files with certificates, and
// what is in them.
var resticCertificates = map[string]string{
	"RESTIC_CACERT":          "CA certificates",
	"RESTIC_TLS_CLIENT_CERT": "a client certificate with its key",
}

// movedCertificates is a variable that names certificates once the files the
// agent refuses lie where it takes them from.
type movedCertificates struct {
	refused  []string // as the variable names them now
	commands []string // copy them
	value    string   // the variable afterwards
}

// moveCertificates finds the refused files of the variable k a place: a
// directory of the target's own, where only root writes and which restic's
// sandbox reads. It lies below the system's own certificates but is none the
// system takes any from, so the authority of a backup server becomes nobody
// else's. The copies are root's to read alone: a key may be in one, and where
// others write, the name may lead to a file they could not read themselves.
func (s *Server) moveCertificates(ctx context.Context, t *store.BackupTarget, k, v string) movedCertificates {
	dir := "/etc/pki/tls/certs"
	if s.profile.Family() == osprofile.FamilyDebian {
		dir = "/etc/ssl/certs"
	}
	files := []string{v}
	if k == "RESTIC_CACERT" {
		files = strings.Split(v, ",") // as restic reads it
	}
	var m movedCertificates
	taken := map[string]bool{}
	for i, p := range files {
		if s.resticRefusal(ctx, resticVar(k, p)...) == "" {
			continue
		}
		name := path.Base(p)
		for n := 2; taken[name]; n++ {
			name = fmt.Sprintf("%d-%s", n, path.Base(p))
		}
		taken[name] = true
		files[i] = path.Join(dir, "backup-"+t.Name, name)
		m.refused = append(m.refused, shellWord(p))
		// The agent runs in /, where a relative path begins.
		m.commands = append(m.commands, fmt.Sprintf("install -D -m 600 %s %s", shellWord(path.Join("/", p)), shellWord(files[i])))
	}
	m.value = strings.Join(files, ",")
	return m
}

// resticRefusal is why the agent would not run restic with the environment,
// "" when it would or cannot be asked.
func (s *Server) resticRefusal(ctx context.Context, env ...string) string {
	_, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "restic", Args: []string{"snapshots", "--json", "--tag", "monopanel"}, Env: env, Check: true})
	var ae *agent.Error
	if errors.As(err, &ae) && ae.Status == http.StatusForbidden {
		return ae.Message
	}
	return ""
}
