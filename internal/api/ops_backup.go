package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/jobs"
	"monopanel/internal/resticrepo"
	"monopanel/internal/secrets"
	"monopanel/internal/store"
)

var envKeyRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

// keepNothing refuses a retention of 0/0/0, on a target's creation and on
// its change alike.
const keepNothing = "keep at least one snapshot: a retention of 0/0/0 would forget them all"

// forgetArgs is the retention of a target's repository after each run:
// restic forgets what the target does not keep, scope by scope on each host
// — grouped by the snapshots' tags (monopanel, scope=<scope>) and host. By
// restic's own grouping, host and paths, each snapshot with a dump was a group
// of its own — the dumps' directory is the run's — and was kept for good.
// It is about this server's own, host's: another one that shares the repository
// has a retention of its own, and knows what its snapshots lack. Those made
// since then, when it is given, stay besides (heldSnapshots).
func forgetArgs(t *store.BackupTarget, host string, since time.Time) []string {
	args := []string{"forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags",
		"--keep-daily", strconv.Itoa(t.KeepDaily), "--keep-weekly", strconv.Itoa(t.KeepWeekly), "--keep-monthly", strconv.Itoa(t.KeepMonthly)}
	if agent.ResticHost(host) {
		args = append(args, "--host", host)
	}
	if !since.IsZero() {
		// restic counts back from the newest: whole days, and one for an
		// hour the clocks were changed by.
		args = append(args, "--keep-within", strconv.Itoa(int(time.Since(since)/(24*time.Hour))+2)+"d")
	}
	return args
}

type targetsOutput struct {
	Body []*store.BackupTarget
}

type targetInput struct {
	Body apitypes.BackupTargetRequest
}

type targetOutput struct {
	Status int
	Body   apitypes.BackupTargetResponse
}

type targetRefInput struct {
	Ref string `path:"ref"`
}

type targetUpdateInput struct {
	Ref  string `path:"ref"`
	Body apitypes.BackupTargetUpdate
}

type backupsListInput struct {
	Target string `query:"target"`
	Limit  int    `query:"limit" default:"50" minimum:"1" maximum:"500"`
}

type backupsOutput struct {
	Body []*store.Backup
}

type snapshotsOutput struct {
	Body []apitypes.Snapshot
}

type backupRunInput struct {
	Body apitypes.BackupRunRequest
}

type restoreInput struct {
	Body apitypes.RestoreRequest
}

type backupPayload struct {
	TargetID int64    `json:"target_id"`
	Scope    string   `json:"scope,omitempty"`
	Snapshot string   `json:"snapshot,omitempty"`
	Include  []string `json:"include,omitempty"`
	InPlace  bool     `json:"in_place,omitempty"`
	// Databases are the dumps an in-place restore loads back, by database
	// (restorePlan): the paths they are restored to.
	Databases map[string]string `json:"databases,omitempty"`
	// What names the part restored (RestoreRequest.Scope), for the log.
	What string `json:"what,omitempty"`
	// Lacks is what the snapshot has not of what is restored, for the log.
	Lacks []string `json:"lacks,omitempty"`
}

func (s *Server) resticEnv(t *store.BackupTarget) ([]string, error) {
	if s.secrets == nil {
		return nil, errors.New("secret key unavailable; backups need /etc/monopanel/secret.key readable by the panel")
	}
	if err := t.RepositoryErr(); err != nil {
		return nil, fmt.Errorf("the repository of %s cannot be read: %w", t.Name, err)
	}
	pw, err := s.secrets.Decrypt(t.PasswordEnc)
	if err != nil {
		return nil, err
	}
	env := []string{"RESTIC_REPOSITORY=" + t.Repository, "RESTIC_PASSWORD=" + pw, "RESTIC_CACHE_DIR=" + filepath.Join(s.cfg.DataDir, "backups", "cache")}
	m, err := s.targetEnv(t)
	if err != nil {
		return nil, err
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		env = append(env, k+"="+m[k])
	}
	return env, nil
}

// targetEnv is the extra environment a target was given.
func (s *Server) targetEnv(t *store.BackupTarget) (map[string]string, error) {
	m := map[string]string{}
	if t.EnvEnc == "" {
		return m, nil
	}
	raw, err := s.secrets.Decrypt(t.EnvEnc)
	if err == nil {
		err = json.Unmarshal([]byte(raw), &m)
	}
	return m, err
}

// changeTargetEnv sets the variables of change in a target's extra
// environment, or removes one that is empty there. The rest stays. One the
// agent would not run restic with is refused here: nobody would hear of it
// before the next backup. A registration takes it, as it always did: a script
// may put the certificate there afterwards.
func (s *Server) changeTargetEnv(ctx context.Context, t *store.BackupTarget, change map[string]string) error {
	if err := checkTargetEnv(change); err != nil {
		return err
	}
	if s.secrets == nil {
		return huma.Error422UnprocessableEntity("secret key unavailable; run mp setup")
	}
	env, err := s.targetEnv(t)
	if err != nil {
		return err
	}
	for _, k := range slices.Sorted(maps.Keys(change)) {
		if change[k] == "" {
			delete(env, k)
			continue
		}
		if why := s.resticRefusal(ctx, resticVar(k, change[k])...); why != "" {
			return huma.Error422UnprocessableEntity(why)
		}
		env[k] = change[k]
	}
	t.EnvEnc, err = s.sealTargetEnv(env)
	return err
}

// sealTargetEnv is a target's extra environment as the database keeps it, ""
// for none.
func (s *Server) sealTargetEnv(env map[string]string) (string, error) {
	if len(env) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return s.secrets.Encrypt(string(raw))
}

// checkTargetEnv refuses what a target's extra environment may not hold.
func checkTargetEnv(env map[string]string) error {
	for k, v := range env {
		if !envKeyRe.MatchString(k) {
			return huma.Error422UnprocessableEntity("invalid env key " + k)
		}
		if strings.ContainsAny(v, "\n\x00") {
			return huma.Error422UnprocessableEntity("env " + k + ": its value is not one line, and restic would never run with it")
		}
		// The panel sets these itself (resticEnv), and one in the extra
		// environment would win: RESTIC_REPOSITORY would send the runs
		// to a repository the checks of a target never saw (the panel's
		// data directory), with the target listing another, and
		// RESTIC_PASSWORD would make the password the panel keeps — and
		// says it generated — not the one that opens it.
		switch k {
		case "RESTIC_REPOSITORY":
			return huma.Error422UnprocessableEntity("env RESTIC_REPOSITORY: the panel sets it from the target's repository; give the repository with --repo")
		case "RESTIC_PASSWORD":
			return huma.Error422UnprocessableEntity("env RESTIC_PASSWORD: the panel sets it from the target's password; give it with --password-stdin")
		case "RESTIC_CACHE_DIR":
			return huma.Error422UnprocessableEntity("env RESTIC_CACHE_DIR: the panel keeps restic's cache in a directory of its own")
		}
	}
	return nil
}

// restic runs restic through the agent. Where a lock in the repository keeps
// it out, the dead ones are taken off and it is run once more: a prune that
// was killed leaves one no backup goes past, and a killed backup one that no
// prune does. restic unlock leaves the lock of a process that is there on this
// host, and one that was renewed within the last half hour.
func (s *Server) restic(ctx context.Context, env []string, timeout int, args ...string) (*agent.ToolResponse, error) {
	run := func(timeout int, args ...string) (*agent.ToolResponse, error) {
		return s.agent.Tool(ctx, &agent.ToolRequest{Name: "restic", Args: args, Env: env, TimeoutSeconds: timeout})
	}
	res, err := run(timeout, args...)
	if err != nil || !resticLocked(res) {
		return res, err
	}
	if off, err := run(300, "unlock"); err != nil || off.ExitCode != 0 {
		s.log.Warn("restic: the repository is locked, and its dead locks cannot be taken off", "command", args[0], "err", err)
		return res, nil
	}
	return run(timeout, args...)
}

// resticLocked tells restic's answer where a lock kept it out of the
// repository: the exit code 11 from restic 0.17 on. What a backup prints that
// was made (0 and 3) holds names an account chose.
func resticLocked(res *agent.ToolResponse) bool {
	return res.ExitCode == 11 || res.ExitCode == 1 && strings.Contains(res.Output, "repository is already locked ")
}

func (s *Server) loadTarget(ctx context.Context, ref string) (*store.BackupTarget, error) {
	t, err := s.db.GetBackupTarget(ctx, ref)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("backup target not found")
	}
	return t, err
}

func (s *Server) registerBackups() {
	huma.Register(s.api, huma.Operation{
		OperationID: "backup-targets-list", Method: http.MethodGet, Path: "/backups/targets", Summary: "Backup targets (restic repositories)", Tags: []string{"backups"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, _ *struct{}) (*targetsOutput, error) {
		list, err := s.db.ListBackupTargets(ctx)
		if err != nil {
			return nil, err
		}
		forClients(list...)
		return &targetsOutput{Body: list}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "backup-targets-create", Method: http.MethodPost, Path: "/backups/targets", Summary: "Register a repository (initialised on first run)", Tags: []string{"backups"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *targetInput) (*targetOutput, error) {
		p := principalFrom(ctx)
		if s.secrets == nil {
			return nil, huma.Error422UnprocessableEntity("secret key unavailable; run mp setup")
		}
		b := in.Body
		// A reference of digits alone names a target by its id
		// (GetBackupTarget): a target named so would be out of reach by its
		// id, or another target out of reach by its own.
		if strings.Trim(b.Name, "0123456789") == "" {
			return nil, huma.Error422UnprocessableEntity("a target's name is not a number alone: a number names a target by its id; add a letter, - or _")
		}
		schedule, err := normalizeBackupSchedule(b.Schedule)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		scope, err := s.scheduleScope(ctx, b.ScheduleScope)
		if err != nil {
			return nil, err
		}
		switch b.Type {
		case "local":
			if !filepath.IsAbs(b.Repository) {
				return nil, huma.Error422UnprocessableEntity("a local repository is an absolute path outside " + s.cfg.WWWRoot)
			}
		case "sftp", "s3", "b2", "rest":
			if !strings.HasPrefix(b.Repository, b.Type+":") {
				return nil, huma.Error422UnprocessableEntity("repository must start with " + b.Type + ":")
			}
		}
		// The rules the agent checks on every restic run: a target saved
		// against them would fail every run at its first step.
		if err := resticrepo.Check(b.Repository, s.cfg.WWWRoot, s.cfg.ConfigDir); err != nil {
			return nil, huma.Error422UnprocessableEntity("the repository " + strconv.Quote(secrets.ShowURL(b.Repository)) + " is not allowed: " + err.Error())
		}
		if err := resticrepo.CheckNew(b.Repository, s.cfg.DataDir); err != nil {
			return nil, huma.Error422UnprocessableEntity("the repository " + strconv.Quote(secrets.ShowURL(b.Repository)) + " is not allowed: " + err.Error())
		}
		keep := func(v *int, def int) int {
			if v == nil {
				return def
			}
			return *v
		}
		keepDaily, keepWeekly, keepMonthly := keep(b.KeepDaily, 7), keep(b.KeepWeekly, 4), keep(b.KeepMonthly, 3)
		if keepDaily == 0 && keepWeekly == 0 && keepMonthly == 0 {
			return nil, huma.Error422UnprocessableEntity(keepNothing)
		}
		if err := checkTargetEnv(b.Env); err != nil {
			return nil, err
		}
		password := b.Password
		generated := false
		if password == "" {
			password, _ = auth.NewToken(24)
			generated = true
		}
		pwEnc, err := s.secrets.Encrypt(password)
		if err != nil {
			return nil, err
		}
		envEnc, err := s.sealTargetEnv(b.Env)
		if err != nil {
			return nil, err
		}
		t := &store.BackupTarget{Name: b.Name, Type: b.Type, Repository: b.Repository, PasswordEnc: pwEnc, EnvEnc: envEnc, KeepDaily: keepDaily, KeepWeekly: keepWeekly, KeepMonthly: keepMonthly, Schedule: schedule, ScheduleScope: scope, Enabled: true}
		if err := s.db.CreateBackupTarget(ctx, t); err != nil {
			if errors.Is(err, store.ErrExists) {
				return nil, huma.Error409Conflict("target name already used")
			}
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "backup.target.create", Target: t.Name, IP: requestInfo(ctx).IP})
		forClients(t)
		out := &targetOutput{Status: http.StatusCreated, Body: apitypes.BackupTargetResponse{Target: t}}
		if generated {
			out.Body.Password = password
		}
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "backup-targets-update", Method: http.MethodPatch, Path: "/backups/targets/{ref}", Summary: "Change a target's schedule, retention and variables", Tags: []string{"backups"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *targetUpdateInput) (*targetOutput, error) {
		p := principalFrom(ctx)
		t, err := s.loadTarget(ctx, in.Ref)
		if err != nil {
			return nil, err
		}
		b := in.Body
		changed := false
		if b.Schedule != nil {
			schedule, err := normalizeBackupSchedule(*b.Schedule)
			if err != nil {
				return nil, huma.Error422UnprocessableEntity(err.Error())
			}
			changed = schedule != t.Schedule
			t.Schedule = schedule
		}
		// The scope a target has is taken back as it is, gone or not: a
		// schedule turned off for a scope that went keeps it (it says what
		// the target backed up), and the web UI's edit form sends it back.
		if b.ScheduleScope != nil && *b.ScheduleScope != t.ScheduleScope {
			scope, err := s.scheduleScope(ctx, *b.ScheduleScope)
			if err != nil {
				return nil, err
			}
			t.ScheduleScope = scope
		}
		// A schedule backs up only what the panel has: one turned on again
		// for a scope that went — turned off as it went, the scope kept
		// (retireBackupScopes) — is refused until the scope is changed, as
		// each of its runs would fail on it.
		if t.Schedule != "" && t.ScheduleScope != "" && t.ScheduleScope != "server" {
			if err := s.validateScope(ctx, t.ScheduleScope); errors.Is(err, store.ErrNotFound) {
				return nil, huma.Error422UnprocessableEntity("schedule scope " + t.ScheduleScope + ": " + err.Error() + "; give the schedule a scope the panel has")
			} else if err != nil {
				return nil, err
			}
		}
		for _, k := range []struct {
			v   *int
			dst *int
		}{{b.KeepDaily, &t.KeepDaily}, {b.KeepWeekly, &t.KeepWeekly}, {b.KeepMonthly, &t.KeepMonthly}} {
			if k.v != nil {
				*k.dst = *k.v
			}
		}
		if t.KeepDaily == 0 && t.KeepWeekly == 0 && t.KeepMonthly == 0 {
			return nil, huma.Error422UnprocessableEntity(keepNothing)
		}
		if len(b.Env) > 0 {
			if err := s.changeTargetEnv(ctx, t, b.Env); err != nil {
				return nil, err
			}
		}
		if err := s.db.UpdateBackupTargetSettings(ctx, t, changed); err != nil {
			return nil, err
		}
		if len(b.Env) > 0 {
			// The names alone: the values are credentials.
			s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "backup.target.env", Target: t.Name, IP: requestInfo(ctx).IP, Details: map[string]any{"variables": slices.Sorted(maps.Keys(b.Env))}})
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "backup.target.update", Target: t.Name, IP: requestInfo(ctx).IP, Details: map[string]any{"schedule": t.Schedule, "scope": t.ScheduleScope, "keep": fmt.Sprintf("%d/%d/%d", t.KeepDaily, t.KeepWeekly, t.KeepMonthly)}})
		forClients(t)
		return &targetOutput{Status: http.StatusOK, Body: apitypes.BackupTargetResponse{Target: t}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "backup-targets-delete", Method: http.MethodDelete, Path: "/backups/targets/{ref}", Summary: "Forget a target (repository data is left untouched; the local restic cache of the repository goes)", Tags: []string{"backups"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, in *targetRefInput) (*struct{}, error) {
		p := principalFrom(ctx)
		t, err := s.loadTarget(ctx, in.Ref)
		if err != nil {
			return nil, err
		}
		// The repository's id names its cache in the agent's: read while
		// the target, which holds the password, is still there.
		repoID := s.resticRepoID(ctx, t)
		if err := s.db.DeleteBackupTarget(ctx, t.ID); err != nil {
			return nil, err
		}
		details := map[string]any{}
		if cache := s.dropResticCache(ctx, t, repoID); cache != "" {
			details["cache"] = cache
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "backup.target.delete", Target: t.Name, IP: requestInfo(ctx).IP, Details: details})
		return nil, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "backup-snapshots", Method: http.MethodGet, Path: "/backups/targets/{ref}/snapshots", Summary: "Snapshots in the repository", Tags: []string{"backups"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *targetRefInput) (*snapshotsOutput, error) {
		t, err := s.loadTarget(ctx, in.Ref)
		if err != nil {
			return nil, err
		}
		list, err := s.listSnapshots(ctx, t)
		if err != nil {
			return nil, err
		}
		return &snapshotsOutput{Body: list}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "backups-list", Method: http.MethodGet, Path: "/backups", Summary: "Backup runs", Tags: []string{"backups"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *backupsListInput) (*backupsOutput, error) {
		var tid int64
		if in.Target != "" {
			t, err := s.loadTarget(ctx, in.Target)
			if err != nil {
				return nil, err
			}
			tid = t.ID
		}
		list, err := s.db.ListBackups(ctx, tid, in.Limit)
		if err != nil {
			return nil, err
		}
		return &backupsOutput{Body: list}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "backups-run", Method: http.MethodPost, Path: "/backups/run", Summary: "Run a backup now (async)", Tags: []string{"backups"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *backupRunInput) (*jobRefOutput, error) {
		p := principalFrom(ctx)
		t, err := s.loadTarget(ctx, in.Body.Target)
		if err != nil {
			return nil, err
		}
		scope := in.Body.Scope
		if scope == "" {
			scope = "server"
		}
		if err := s.validateScope(ctx, scope); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, huma.Error422UnprocessableEntity("backup " + scope + ": " + err.Error())
			}
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		job, err := s.jobs.Enqueue(ctx, "backup.run", backupPayload{TargetID: t.ID, Scope: scope}, jobs.WithLockKey("backup:"+t.Name), jobs.WithRequestedBy(p.Login))
		if err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "backup.run", Target: t.Name + " " + scope, IP: requestInfo(ctx).IP})
		return &jobRefOutput{Status: http.StatusAccepted, Body: apitypes.JobRef{JobID: job.ID}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "backups-restore", Method: http.MethodPost, Path: "/backups/restore", Summary: "Restore a snapshot (async)", Tags: []string{"backups"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *restoreInput) (*jobRefOutput, error) {
		p := principalFrom(ctx)
		t, err := s.loadTarget(ctx, in.Body.Target)
		if err != nil {
			return nil, err
		}
		b := in.Body
		payload := backupPayload{TargetID: t.ID, Snapshot: b.Snapshot, Include: b.Include, InPlace: b.InPlace}
		for _, inc := range b.Include {
			if !filepath.IsAbs(inc) {
				return nil, huma.Error422UnprocessableEntity("include paths must be absolute")
			}
		}
		// Refused before the repository is asked anything, as it is again
		// when the restore is queued (enqueueRestore).
		if b.InPlace {
			s.restoreMu.Lock()
			err := s.restoreRefused(ctx, b.Include)
			s.restoreMu.Unlock()
			if err != nil {
				return nil, huma.Error409Conflict(err.Error())
			}
		}
		// The snapshot is looked up first, whatever is restored: an unknown
		// one is a 404 now rather than a failed job, and latest is the
		// snapshot it is now — the job restores that one, aside into its
		// own directory, whatever a run makes meanwhile.
		var snap *apitypes.Snapshot
		switch {
		case b.Scope != "" && len(b.Include) > 0:
			return nil, huma.Error422UnprocessableEntity("a scope or include paths, not both")
		case b.Scope == "server" || b.Scope == "":
			if b.InPlace && len(b.Include) == 0 {
				return nil, huma.Error422UnprocessableEntity("the whole snapshot is restored aside; in place: an account, a site, a database (scope) or paths (include)")
			}
			if snap, err = s.snapshotOf(ctx, t, b.Snapshot); err != nil {
				return nil, err
			}
			lacks := snap.LeftOut
			if len(b.Include) > 0 {
				lacks = nil
			}
			for _, inc := range b.Include {
				all, some := snapshotWithout(snap, inc)
				if all {
					return nil, huma.Error422UnprocessableEntity(leftOutErr(snap, inc))
				}
				lacks = append(lacks, some...)
			}
			payload.Lacks = namedLacks(lacks)
			if b.InPlace {
				if payload.Databases, err = s.includedDumps(ctx, snap, b.Include); err != nil {
					return nil, err
				}
			}
		default:
			var part *restorePart
			if snap, part, err = s.restoreSnapshot(ctx, t, b.Snapshot, b.Scope); err != nil {
				return nil, err
			}
			payload.Include, payload.What, payload.Lacks = part.include, b.Scope, namedLacks(part.lacks)
			if b.InPlace {
				payload.Databases = part.dumps
			}
		}
		details := map[string]any{"in_place": b.InPlace, "include": payload.Include, "scope": b.Scope}
		if b.Snapshot == "latest" {
			payload.Snapshot = shortID(snap)
			details["asked"] = "latest"
		}
		job, err := s.enqueueRestore(ctx, t, payload, p.Login)
		if err != nil {
			return nil, err
		}
		// The snapshot the job restores, latest as it was resolved.
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "backup.restore", Target: t.Name + " " + payload.Snapshot, IP: requestInfo(ctx).IP, Details: details})
		return &jobRefOutput{Status: http.StatusAccepted, Body: apitypes.JobRef{JobID: job.ID}}, nil
	})
}

// parseSnapshots reads restic snapshots --json: the list on a line of its own,
// null (or []) when there are none. What restic says besides stands around it.
func parseSnapshots(out string) ([]apitypes.Snapshot, error) {
	var raw []struct {
		ID       string   `json:"id"`
		ShortID  string   `json:"short_id"`
		Time     string   `json:"time"`
		Hostname string   `json:"hostname"`
		Paths    []string `json:"paths"`
		Tags     []string `json:"tags"`
		Excludes []string `json:"excludes"`
	}
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "null" && (!strings.HasPrefix(line, "[") || json.Unmarshal([]byte(line), &raw) != nil) {
			continue
		}
		list := make([]apitypes.Snapshot, 0, len(raw))
		for _, r := range raw {
			list = append(list, apitypes.Snapshot{ID: r.ID, ShortID: r.ShortID, Time: r.Time, Hostname: r.Hostname, Paths: r.Paths, Tags: r.Tags, LeftOut: leftOutOf(r.Excludes)})
		}
		return list, nil
	}
	return nil, errors.New("restic printed no list of the snapshots: " + clip(cleanText(lastLinesJoin(out, 3), false), 500))
}

// validateScope checks that what a scope names is there: an account, a
// site or a database the panel has. One it has not is a scopeGone, which
// names it and is store.ErrNotFound for errors.Is.
func (s *Server) validateScope(ctx context.Context, scope string) error {
	kind, arg, _ := strings.Cut(scope, ":")
	var err error
	switch kind {
	case "server":
		return nil
	case "user":
		_, err = s.db.GetUserByLogin(ctx, arg)
		kind = "account"
	case "site":
		_, err = s.db.GetSiteByDomain(ctx, arg)
	case "db":
		_, err = s.db.GetDatabaseByName(ctx, arg)
		kind = "database"
	default:
		return errors.New("scope must be server, user:<login>, site:<domain> or db:<name>")
	}
	if errors.Is(err, store.ErrNotFound) {
		return &scopeGone{kind: kind, name: arg}
	}
	return err
}

// scopeGone is an account, a site or a database a scope names and the
// panel has not (validateScope).
type scopeGone struct{ kind, name string }

func (e *scopeGone) Error() string { return "no " + e.kind + " " + e.name + " in the panel" }

func (e *scopeGone) Unwrap() error { return store.ErrNotFound }

// backupPaths resolves the file paths and databases of a scope.
func (s *Server) backupPaths(ctx context.Context, scope string) (paths []string, dbs []*store.Database, err error) {
	kind, arg, _ := strings.Cut(scope, ":")
	switch kind {
	case "server":
		paths = []string{s.cfg.WWWRoot, s.cfg.ConfigDir, filepath.Join(s.cfg.DataDir, "certs"), filepath.Join(s.cfg.DataDir, "acme")}
		// The mailboxes, once the panel's mail is installed: they were in no
		// backup at all. The DKIM keys stay out — whoever reads the
		// repository would sign as the domains; mail install makes new ones.
		if s.loadMailConfig(ctx).Installed {
			paths = append(paths, mailBase)
		}
		if dbs, err = s.db.ListDatabases(ctx, 0); err != nil {
			return nil, nil, err
		}
	case "user":
		u, err := s.db.GetUserByLogin(ctx, arg)
		if err != nil {
			return nil, nil, err
		}
		home := u.Home
		if home == "" {
			home = path.Join(s.cfg.WWWRoot, u.Login)
		}
		paths = []string{home}
		if dbs, err = s.db.ListDatabases(ctx, u.ID); err != nil {
			return nil, nil, err
		}
	case "site":
		site, err := s.db.GetSiteByDomain(ctx, arg)
		if err != nil {
			return nil, nil, err
		}
		u, err := s.db.GetUserByID(ctx, site.UserID)
		if err != nil {
			return nil, nil, err
		}
		l := s.layoutFor(site, u)
		paths = []string{l.siteRoot}
		if dbs, err = s.db.ListDatabases(ctx, u.ID); err != nil {
			return nil, nil, err
		}
	case "db":
		d, err := s.db.GetDatabaseByName(ctx, arg)
		if err != nil {
			return nil, nil, err
		}
		dbs = []*store.Database{d}
	}
	return paths, dbs, nil
}

func (s *Server) jobBackupRun(ctx context.Context, jc *jobs.Context) error {
	var p backupPayload
	if err := jc.Unmarshal(&p); err != nil {
		return err
	}
	t, err := s.db.GetBackupTargetByID(ctx, p.TargetID)
	if err != nil {
		return err
	}
	scope := p.Scope
	if scope == "" {
		scope = "server"
	}
	run := &store.Backup{TargetID: t.ID, Scope: scope}
	if err := s.db.CreateBackup(ctx, run); err != nil {
		return err
	}
	fail := func(err error) error {
		_ = s.db.FinishBackup(context.WithoutCancel(ctx), run.ID, "failed", "", 0, 0, err.Error())
		_ = s.db.SetBackupTargetRun(context.WithoutCancel(ctx), t.ID, "failed", err.Error())
		return err
	}
	// What the scope names may have gone since the run was queued, or
	// since its target's schedule was set: said as such, before restic
	// initialises a repository for it.
	if err := s.validateScope(ctx, scope); err != nil {
		return fail(fmt.Errorf("backup %s: %w", scope, err))
	}
	env, err := s.resticEnv(t)
	if err != nil {
		return fail(err)
	}
	if err := s.ensurePackages(ctx, jc, "restic"); err != nil {
		return fail(err)
	}
	jc.Progress(5, "repository")
	if res, err := s.restic(ctx, env, 300, "cat", "config"); err != nil {
		return fail(err)
	} else if res.ExitCode != 0 {
		// Only a target no run made a snapshot of yet gets its repository
		// made here. One that runs did make snapshots in and that restic
		// finds nothing at now is not made anew: a backup disk not mounted
		// after a reboot would get a new repository on the root file system
		// in its place, and the runs would go on into it, the old snapshots
		// out of sight.
		made, err := s.db.BackupTargetMadeSnapshots(ctx, t.ID)
		if err != nil {
			return fail(err)
		}
		if made {
			if noRepository(res) {
				return fail(errors.New(repositoryGone(t, res) + "; bring it back (mount it), or remove the target and add it again to start a new repository there"))
			}
			return fail(fmt.Errorf("restic cat config (exit %d): %s", res.ExitCode, lastLinesJoin(res.Output, 4)))
		}
		jc.Logf("initialising repository %s", secrets.ShowURL(t.Repository))
		init, err := s.restic(ctx, env, 300, "init")
		if err != nil {
			return fail(err)
		}
		if init.ExitCode != 0 {
			return fail(fmt.Errorf("restic init: %s", strings.TrimSpace(init.Output)))
		}
	}
	paths, dbs, err := s.backupPaths(ctx, scope)
	if err != nil {
		return fail(err)
	}
	tmp := filepath.Join(s.cfg.DataDir, "backups", "tmp", fmt.Sprintf("run-%d", run.ID))
	// A directory of this name is a leftover of an earlier run that had this
	// id — SQLite gives a run the id of the newest one removed with its
	// target — and its dumps would stop this run's (O_EXCL).
	clear := func() error {
		return errors.Join(os.RemoveAll(tmp), os.RemoveAll(tmp+agent.IncompleteDumps))
	}
	if err := clear(); err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(tmp, 0o750); err != nil {
		return fail(err)
	}
	// The staging directory is the API's own and so is everything in it —
	// the dumps come through the agent's stream into files the API makes —
	// so it goes the same way: the agent writes and removes nothing below
	// the API's data directory.
	defer clear() //nolint:errcheck // cleanup: the caller already reports the real error
	jc.Progress(15, "database dumps")
	// Whether the server is there each dump finds out for itself: the state
	// the panel has on record stays "error" after a failed install on a
	// server that was started again since, and the runs went on without a
	// single database, as done.
	dumps, err := s.dumpDatabases(ctx, jc, dbs, tmp)
	if err != nil {
		return fail(err)
	}
	paths, missing := append(paths, dumps.files...), dumps.missing
	if scope == "server" {
		dbCopy := filepath.Join(tmp, "panel.db")
		if _, err := s.db.SQL().ExecContext(ctx, "VACUUM INTO ?", dbCopy); err != nil {
			missing = append(missing, missingDump{why: "the panel's own (panel.db): " + clip(err.Error(), 200)})
			jc.Logf("warning: panel database copy failed: %v", err)
		} else {
			paths = append(paths, dbCopy)
		}
	}
	if len(paths) == 0 {
		if len(missing) > 0 {
			return fail(errors.New("nothing to back up: " + missing[0].String()))
		}
		return fail(errors.New("nothing to back up"))
	}
	jc.Progress(30, "restic backup")
	args := append([]string{"backup", "--json", "--tag", "monopanel", "--tag", "scope=" + scope}, paths...)
	res, err := s.restic(ctx, env, seconds(backupRuns*resticLimit), args...)
	if err != nil {
		return fail(err)
	}
	var summary struct {
		SnapshotID string `json:"snapshot_id"`
		Files      int64  `json:"total_files_processed"`
		Bytes      int64  `json:"total_bytes_processed"`
		Added      int64  `json:"data_added"`
	}
	over, ran := readLeftOut(jc, res.Output)
	for _, line := range strings.Split(ran, "\n") {
		if strings.Contains(line, `"message_type":"summary"`) {
			_ = json.Unmarshal([]byte(line), &summary)
		}
	}
	if summary.SnapshotID == "" {
		return fail(fmt.Errorf("restic backup (exit %d): %s", res.ExitCode, lastLinesJoin(res.Output, 5)))
	}
	// A snapshot restic made without some files (exit 3: they vanished, or
	// it could not read them — the agent's sandbox refuses what a symlink in
	// a home leads to outside it) holds everything else and restores: the
	// run is not failed for it, and it is not "done" either. It is
	// "partial", with what was left out, on the run and on the target. So is
	// one without a database that could not be dumped.
	var gaps []string
	lost := slices.Clone(dumps.damaged)
	if n := len(missing); n > 0 {
		what := make([]string, n)
		for i, m := range missing {
			if what[i] = m.String(); m.name != "" {
				lost = append(lost, m)
			}
		}
		gaps = append(gaps, lacks("the snapshot is without "+counted(n, "database"), what, n))
	}
	whole, some := over.gaps()
	if whole != "" {
		gaps = append(gaps, whole)
	}
	if n := len(dumps.damaged); n > 0 {
		what := make([]string, n)
		for i, d := range dumps.damaged {
			what[i] = d.String()
		}
		gaps = append(gaps, lacks(counted(n, "database")+" dumped without a table that is damaged", what, n))
	}
	// The snapshot is there with everybody's else. But what is in no backup has
	// to be heard of, and a list of runs is not where anybody looks at night:
	// the job fails for it, as it did when the whole run did, and its webhook
	// goes out.
	var failed error
	if len(gaps) > 0 {
		failed = fmt.Errorf("backup %s is made, but %s", summary.SnapshotID[:8], strings.Join(gaps, "; "))
	}
	if n := len(dumps.lacking); n > 0 {
		gaps = append(gaps, lacks(counted(n, "database")+" dumped without what is broken in it", dumps.lacking, n))
	}
	if some != "" {
		gaps = append(gaps, some)
	}
	if res.ExitCode != 0 {
		gaps = append(gaps, incompleteBackup(res.ExitCode, ran))
	}
	// The last snapshot that has what this one lacks stays for a while.
	host, since, gap := s.keepHeld(ctx, jc, t, summary.SnapshotID, namesOf(lost))
	if gap != "" {
		gaps = append(gaps, gap)
	}
	status, note := "done", strings.Join(gaps, "; ")
	if note != "" {
		status = "partial"
		jc.Logf("warning: %s", note)
	}
	jc.Logf("snapshot %s: %d files, %s processed, %s added", summary.SnapshotID[:8], summary.Files, humanBytes(summary.Bytes), humanBytes(summary.Added))
	jc.Progress(80, "retention")
	forget, err := s.restic(ctx, env, seconds(pruneLimit), forgetArgs(t, host, since)...)
	if err != nil {
		jc.Logf("warning: forget: %v", err)
	} else if forget.ExitCode != 0 {
		jc.Logf("warning: forget exit %d: %s", forget.ExitCode, lastLinesJoin(forget.Output, 4))
	}
	if err := s.db.FinishBackup(context.WithoutCancel(ctx), run.ID, status, summary.SnapshotID, summary.Bytes, summary.Files, note); err != nil {
		return err
	}
	_ = s.db.SetBackupTargetRun(context.WithoutCancel(ctx), t.ID, status, note)
	if failed != nil {
		return failed
	}
	if status == "partial" {
		what := "files"
		if res.ExitCode == 0 && some == "" {
			what = "broken views"
		}
		jc.Progress(100, "backup "+summary.SnapshotID[:8]+" done without some "+what)
		return nil
	}
	jc.Progress(100, "backup "+summary.SnapshotID[:8]+" done")
	return nil
}

// incompleteBackup says what a restic backup that exited with code (3: the
// snapshot is there, some of its sources are not) left out, from its --json
// error lines — {"message_type":"error","error":{"message":…},"item":…},
// one for the scan and one for the archival of the same item — or the plain
// "error: …" lines of older versions.
func incompleteBackup(code int, out string) string {
	var shown []string
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		var e struct {
			MessageType string `json:"message_type"`
			Error       struct {
				Message string `json:"message"`
			} `json:"error"`
			Item string `json:"item"`
		}
		what, item := "", ""
		switch {
		case strings.HasPrefix(line, "{") && strings.Contains(line, `"message_type":"error"`) && json.Unmarshal([]byte(line), &e) == nil:
			what, item = e.Error.Message, e.Item
			switch {
			case what == "":
				what = item
			case item != "" && !strings.Contains(what, item):
				what = item + ": " + what
			}
		case strings.HasPrefix(line, "error: "):
			what = strings.TrimPrefix(line, "error: ")
		default:
			continue
		}
		if item == "" {
			item = what
		}
		if what == "" || seen[item] {
			continue
		}
		seen[item] = true
		if len(shown) < 3 {
			if len(what) > 200 {
				what = what[:200] + "…"
			}
			shown = append(shown, what)
		}
	}
	if len(seen) == 0 {
		return fmt.Sprintf("restic exit %d: the snapshot lacks what restic could not read", code)
	}
	paths := "1 path"
	if len(seen) > 1 {
		paths = fmt.Sprintf("%d paths", len(seen))
	}
	more := ""
	if len(seen) > len(shown) {
		more = fmt.Sprintf(" and %d more", len(seen)-len(shown))
	}
	return fmt.Sprintf("restic exit %d: the snapshot lacks %s restic could not read: %s%s", code, paths, strings.Join(shown, "; "), more)
}

// restoreLogLines bounds what a restore's job log takes over of the agent's
// lines: a restore of the web root has some for every home.
const restoreLogLines = 200

// logRestore logs what the agent says about a restore — whose the files are
// now, which homes have no account here, what stayed out — wherever it stands
// in the output, and the last lines, restic's among them.
func logRestore(jc *jobs.Context, out string) {
	all := strings.Split(strings.TrimSpace(out), "\n")
	var lines []string
	for i, l := range all {
		if i >= len(all)-3 || strings.HasPrefix(l, "in place: ") || strings.HasPrefix(l, "aside: ") || strings.HasPrefix(l, "the names of the snapshot's owners ") {
			lines = append(lines, l)
		}
	}
	if more := len(lines) - restoreLogLines; more > 0 {
		jc.Logf("  (%d more lines of the restore before these)", more)
		lines = lines[more:]
	}
	logTail(jc, strings.Join(lines, "\n"), restoreLogLines)
}

func (s *Server) jobBackupRestore(ctx context.Context, jc *jobs.Context) error {
	var p backupPayload
	if err := jc.Unmarshal(&p); err != nil {
		return err
	}
	t, err := s.db.GetBackupTargetByID(ctx, p.TargetID)
	if err != nil {
		return err
	}
	env, err := s.resticEnv(t)
	if err != nil {
		return err
	}
	// Aside, a snapshot lands in a directory of the agent's, root's alone:
	// restic writes as root, and in this process's data directory a symlink
	// would carry the write anywhere. In place, the agent stages the restore
	// and moves the result into place itself.
	target := filepath.Join(agent.RestoreDir, p.Snapshot)
	if p.InPlace {
		target = "/"
		// Asked again as the job starts: it may have waited for the
		// target's other jobs since the request. Under restoreMu, so that
		// it does not fall between a removal's look for restores and its
		// mark — for the check alone: held across restic, it would keep
		// every removal waiting for hours.
		s.restoreMu.Lock()
		err = s.restoreRefused(ctx, p.Include)
		s.restoreMu.Unlock()
		if err != nil {
			return err
		}
	}
	args := []string{"restore", p.Snapshot, "--target", target}
	for _, inc := range p.Include {
		args = append(args, "--include", inc)
	}
	after := ""
	if len(p.Lacks) > 0 {
		after = ", but for what the snapshot lacks"
		jc.Logf("warning: the snapshot is without a part of this, which stays as it is now; an earlier one may have it: %s", clip(cleanText(strings.Join(p.Lacks, ", "), false), 4000))
	}
	jc.Progress(10, "restic restore")
	res, err := s.restic(ctx, env, seconds(resticLimit), args...)
	if err != nil {
		return err
	}
	logRestore(jc, res.Output)
	if p.InPlace {
		// Also after a restore that could not bring everything back: what it
		// did move into place has the rights of the snapshot.
		s.reapplyRestoredShares(ctx, jc, p.Include)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("restic restore (exit %d): %s", res.ExitCode, lastLinesJoin(res.Output, 5))
	}
	if p.What != "" {
		jc.Logf("%s: %s", p.What, strings.Join(p.Include, ", "))
	}
	if p.InPlace && len(p.Databases) > 0 {
		jc.Progress(80, "databases")
		if err := s.restoreDatabases(ctx, jc, p.Databases); err != nil {
			return err
		}
	}
	jc.Progress(100, "restored to "+target+after)
	return nil
}

// An in-place restore writes into the accounts' homes, under the lock key of
// its backup target, beside the jobs of the accounts and sites whose files it
// brings back. The removal of an account or a site and such a restore keep
// apart, in whichever order they are asked for: a restore whose includes lie
// in the home of an account being removed or the tree of a site being removed
// is refused, when asked for and again when it starts (restoreRefused) — the
// removal takes those files away (a purge takes the home along) or leaves
// them behind, and what the restore wrote meanwhile would land in a home on
// its way out or outlive its account. The
// removal of an account or a site is refused while such a restore is queued
// or runs (inPlaceRestoreInto). Those checks, and what each side leaves for
// the other to find, go under restoreMu: the removal holds it from its look
// for restores to its status mark (markRemoval), the request across its
// check and its queueing (enqueueRestore), the job across its check as it
// starts, claimed — running — by then. A restore asked for or started while
// a removal is between its look and its mark waits for the mark and is
// refused; a removal that starts once a restore is queued finds it. Never
// both — for the mark stays until the removal is over or failed: nothing
// else puts a status over it (store.ActivateUser, UpdateUserChanges and
// UpdateSiteChanges leave a row being removed as it is), a removal broken
// off by a shutdown keeps it for its run after the start (jobUserDelete,
// siteFail), and an account without a unix user yet is looked at by its
// home all the same. The
// restore never waits on a site's lock, and restoreMu is never held across
// restic: restic runs for hours, and a lock waited on holds a worker or a
// request.

// enqueueRestore queues a restore under its target's lock key. An in-place
// one is checked against the removals under way first (restoreRefused, a
// 409) and queued under restoreMu, the check included: a removal that has
// started is seen by the check, one that starts meanwhile waits and finds
// the restore queued.
func (s *Server) enqueueRestore(ctx context.Context, t *store.BackupTarget, p backupPayload, by string) (*store.Job, error) {
	if p.InPlace {
		s.restoreMu.Lock()
		defer s.restoreMu.Unlock()
		if err := s.restoreRefused(ctx, p.Include); err != nil {
			return nil, huma.Error409Conflict(err.Error())
		}
	}
	return s.jobs.Enqueue(ctx, "backup.restore", p, jobs.WithLockKey("backup:"+t.Name), jobs.WithRequestedBy(by))
}

// markRemoval starts the removal of an account or a site: refused (a 409)
// while an in-place restore into dir — the home or the tree it removes — is
// queued or runs (restoreWaitedFor), marked being removed by mark otherwise.
// Both under restoreMu: a restore asked for or starting meanwhile would
// have been checked against a removal not marked yet, and is checked once
// the mark is in.
func (s *Server) markRemoval(ctx context.Context, what, dir string, mark func() error) error {
	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()
	if err := s.restoreWaitedFor(ctx, what, dir); err != nil {
		return err
	}
	return mark()
}

// restoreRefused tells why an in-place restore must not write where its
// includes lie: in the home of an account being removed, or the tree of a
// site being removed. A path at or above such a home or tree (the web root
// itself) counts as well. So does the home of an account without a unix
// user yet: a provision under way when its removal was asked for may still
// make it.
func (s *Server) restoreRefused(ctx context.Context, includes []string) error {
	if len(includes) == 0 {
		return nil
	}
	users, err := s.db.ListUsers(ctx)
	if err != nil {
		return err
	}
	owners := map[int64]*store.User{}
	for _, u := range users {
		owners[u.ID] = u
		if u.Status != store.UserDeleting {
			continue
		}
		if inc := overlapping(includes, s.homeOf(u)); inc != "" {
			return fmt.Errorf("the account %s is being removed: an in-place restore of %s does not write into its home %s meanwhile; restore it once the removal is done, or aside", u.Login, inc, s.homeOf(u))
		}
	}
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return err
	}
	for _, site := range sites {
		if u := owners[site.UserID]; u != nil && site.Status == store.SiteDeleting {
			root := s.layoutFor(site, u).siteRoot
			if inc := overlapping(includes, root); inc != "" {
				return fmt.Errorf("site %s is being removed: an in-place restore of %s does not write into its tree %s meanwhile; restore it once the removal is done, or aside", site.Domain, inc, root)
			}
		}
	}
	return nil
}

// inPlaceRestoreInto finds an in-place restore, queued or running, that
// writes into dir — an include at, below or above it — for the removal of
// an account (its home) or a site (its tree), which is refused until it is
// over. The queued restores are read first: a restore the runner claims
// between the two reads is running by the second and found there, and the
// removal gives way to it. Read the other way round it would be in neither
// list: the removal would be marked, and the restore, whose start check
// waits for restoreMu meanwhile, refused as it starts.
func (s *Server) inPlaceRestoreInto(ctx context.Context, dir string) (*store.Job, error) {
	for _, status := range []string{store.JobQueued, store.JobRunning} {
		list, err := s.db.ListJobsFiltered(ctx, store.JobFilter{Type: "backup.restore", Status: status, Limit: 1000})
		if err != nil {
			return nil, err
		}
		if s.restoresRead != nil {
			s.restoresRead()
		}
		for _, j := range list {
			var p backupPayload
			if json.Unmarshal(j.Payload, &p) == nil && p.InPlace && overlapping(p.Include, dir) != "" {
				return j, nil
			}
		}
	}
	return nil, nil
}

// restoreWaitedFor is the refusal of a removal that waits for an in-place
// restore into what it removes, or nil when there is none.
func (s *Server) restoreWaitedFor(ctx context.Context, what, dir string) error {
	j, err := s.inPlaceRestoreInto(ctx, dir)
	if err != nil || j == nil {
		return err
	}
	return huma.Error409Conflict(fmt.Sprintf("an in-place restore into %s is %s (job %d): remove %s once it is over", dir, j.Status, j.ID, what))
}

// overlapping is the first of the absolute paths at, below or above dir
// ("" for none).
func overlapping(paths []string, dir string) string {
	dir = path.Clean(dir)
	below := func(p, d string) bool { return p == d || d == "/" || strings.HasPrefix(p, d+"/") }
	for _, p := range paths {
		if c := path.Clean(p); below(c, dir) || below(dir, c) {
			return p
		}
	}
	return ""
}

func lastLinesJoin(s string, n int) string {
	return strings.Join(lastLines(s, n), " | ")
}

func humanBytes(b int64) string {
	const unit = 1024.0
	f := float64(b)
	for _, s := range []string{"B", "KB", "MB", "GB", "TB"} {
		if f < unit {
			return fmt.Sprintf("%.1f %s", f, s)
		}
		f /= unit
	}
	return fmt.Sprintf("%.1f PB", f)
}

// scheduleScope checks what a target's schedule is to back up: what a run
// takes (validateScope), the whole server when empty.
func (s *Server) scheduleScope(ctx context.Context, scope string) (string, error) {
	if scope == "" {
		return "server", nil
	}
	if err := s.validateScope(ctx, scope); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", huma.Error422UnprocessableEntity("schedule scope " + scope + ": " + err.Error())
		}
		return "", huma.Error422UnprocessableEntity(err.Error())
	}
	return scope, nil
}

// ClearBackupStaging removes what the runs' directory of dumps
// (<data>/backups/tmp) holds as the API starts, before its job workers do:
// a run stopped midway, or a dump an in-place restore by path brought back
// before 0.9.14, which loaded nothing and left it there for good — where a
// later run that got the same id failed on it. No job uses the directory at
// that point, and one the stop broke off starts over and writes what it
// needs again.
func (s *Server) ClearBackupStaging() {
	tmp := filepath.Join(s.cfg.DataDir, "backups", "tmp")
	entries, err := os.ReadDir(tmp)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "run-") {
			continue
		}
		if err := os.RemoveAll(filepath.Join(tmp, e.Name())); err != nil {
			s.log.Warn("a leftover directory of backup dumps stays", "dir", filepath.Join(tmp, e.Name()), "err", err)
			continue
		}
		s.log.Info("a leftover directory of backup dumps removed", "dir", filepath.Join(tmp, e.Name()))
	}
}

// resticRepoIDRe finds a repository's id in restic cat config.
var resticRepoIDRe = regexp.MustCompile(`"id":\s*"([0-9a-f]{64})"`)

// resticRepoID is the id of a target's repository (restic cat config), ""
// when restic cannot tell it: no repository yet, or out of reach. Asked
// with a short time limit — a target is removed at once, even one whose
// repository is gone.
func (s *Server) resticRepoID(ctx context.Context, t *store.BackupTarget) string {
	env, err := s.resticEnv(t)
	if err != nil {
		return ""
	}
	res, err := s.restic(ctx, env, 30, "cat", "config")
	if err != nil || res.ExitCode != 0 {
		return ""
	}
	if m := resticRepoIDRe.FindStringSubmatch(res.Output); m != nil {
		return m[1]
	}
	return ""
}

// dropResticCache removes the cache restic keeps of a forgotten target's
// repository in the agent's cache directory — the panel's, not the
// repository's data —, unless another target names the same repository,
// and says what happened for the audit log ("" when there was nothing to
// remove). A cache whose repository restic could not reach stays, and
// restic drops it itself once it was not used for 30 days (the retention's
// --cleanup-cache).
func (s *Server) dropResticCache(ctx context.Context, t *store.BackupTarget, repoID string) string {
	if repoID == "" {
		return ""
	}
	others, err := s.db.ListBackupTargets(ctx)
	if err != nil {
		return "kept: " + err.Error()
	}
	for _, o := range others {
		if o.Repository == t.Repository {
			return "kept: target " + o.Name + " uses the repository too"
		}
	}
	dir := agent.ResticCacheDir + "/" + repoID
	res, err := s.agent.RemovePaths(ctx, &agent.RemovePathsRequest{Paths: []string{dir}, Recursive: true})
	if err != nil {
		s.log.Warn("restic cache of a forgotten target not removed", "target", t.Name, "dir", dir, "err", err)
		return "not removed: " + err.Error()
	}
	if len(res.Removed) == 0 {
		return ""
	}
	return "removed " + dir
}
