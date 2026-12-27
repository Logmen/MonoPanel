package api

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"monopanel/internal/jobs"
	"monopanel/internal/secrets"
	"monopanel/internal/store"
)

// A backup target's schedule is a time of the day, every day or on one day of
// the week, in the server's time: "daily 03:00", "weekly sun 03:00"; "" is by
// hand only. Up to 0.9.9 "daily" meant 23 hours after the last run, whenever
// it had been — the hour drifted with each start of the API, and a backup run
// by hand moved the next one by a day.

// backupDefaultTime is the time "daily" alone stands for.
const backupDefaultTime = "03:00"

var (
	backupScheduleRe = regexp.MustCompile(`^(daily|weekly (mon|tue|wed|thu|fri|sat|sun))(?: ([01]?[0-9]|2[0-3]):([0-5][0-9]))?$`)
	backupWeekdays   = map[string]time.Weekday{"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday, "thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday}
)

// backupSchedule is a parsed schedule.
type backupSchedule struct {
	weekly       bool
	day          time.Weekday
	hour, minute int
}

// normalizeBackupSchedule checks a schedule as given and writes it one way:
// "" and "manual"/"none" are by hand, "daily" alone is "daily 03:00", hours
// get two digits.
func normalizeBackupSchedule(in string) (string, error) {
	switch in {
	case "", "manual", "none":
		return "", nil
	}
	m := backupScheduleRe.FindStringSubmatch(in)
	if m == nil {
		return "", fmt.Errorf("schedule %q: daily HH:MM, weekly <mon…sun> HH:MM or none", in)
	}
	at := backupDefaultTime
	if m[3] != "" {
		h, _ := strconv.Atoi(m[3])
		at = fmt.Sprintf("%02d:%s", h, m[4])
	}
	return m[1] + " " + at, nil
}

// parseBackupSchedule reads a normalized schedule; false for "" (by hand) or
// one it does not know.
func parseBackupSchedule(s string) (backupSchedule, bool) {
	m := backupScheduleRe.FindStringSubmatch(s)
	if m == nil || m[3] == "" {
		return backupSchedule{}, false
	}
	b := backupSchedule{weekly: m[2] != ""}
	b.day = backupWeekdays[m[2]]
	b.hour, _ = strconv.Atoi(m[3])
	b.minute, _ = strconv.Atoi(m[4])
	return b, true
}

// last is the latest time the schedule came at or before now, in now's zone.
func (b backupSchedule) last(now time.Time) time.Time {
	t := time.Date(now.Year(), now.Month(), now.Day(), b.hour, b.minute, 0, 0, now.Location())
	if b.weekly {
		t = t.AddDate(0, 0, -((int(now.Weekday()) - int(b.day) + 7) % 7))
		if t.After(now) {
			t = t.AddDate(0, 0, -7)
		}
		return t
	}
	if t.After(now) {
		t = t.AddDate(0, 0, -1)
	}
	return t
}

// next is the first time the schedule comes after now.
func (b backupSchedule) next(now time.Time) time.Time {
	if b.weekly {
		return b.last(now).AddDate(0, 0, 7)
	}
	return b.last(now).AddDate(0, 0, 1)
}

// forClients makes targets ready to be shown. It fills in when each one's
// schedule comes next, and the time zone its times are in: 03:00 on a server
// that runs in UTC is 08:00 in Almaty, and the page shows the next run in the
// browser's own zone. The password in a repository's address is hidden: a
// target shown is no longer one to run restic with.
func forClients(targets ...*store.BackupTarget) {
	now := time.Now()
	zone := serverZone()
	for _, t := range targets {
		if err := t.RepositoryErr(); err != nil {
			t.Repository = "(" + err.Error() + ")"
		} else {
			t.Repository = secrets.ShowURL(t.Repository)
		}
		t.ScheduleZone = zone
		if b, ok := parseBackupSchedule(t.Schedule); ok && t.Enabled {
			n := b.next(now)
			t.NextRunAt = &n
		}
	}
}

// backupsQueued remembers, by target, the time of the schedule the last
// backup was queued for: a check a minute asks the database only when one
// came. The job's idempotency key, made of the same time, holds across a
// restart.
type backupsQueued struct {
	mu  sync.Mutex
	due map[int64]time.Time
}

// scheduledBackups queues the backup of each target whose time came: the
// latest time of its schedule, once, whenever the API runs then — a server
// that was down at 03:00 backs up when it is up again. A time that came
// before the schedule was set does not count: a target added, or moved to
// 03:00, at noon waits for the next night. A backup run by hand moves
// nothing.
func (s *Server) scheduledBackups(ctx context.Context) {
	targets, err := s.db.ListBackupTargets(ctx)
	if err != nil {
		return
	}
	now := time.Now()
	s.backupsQueued.mu.Lock()
	defer s.backupsQueued.mu.Unlock()
	if s.backupsQueued.due == nil {
		s.backupsQueued.due = map[int64]time.Time{}
	}
	for _, t := range targets {
		// A target whose schedule backs up what the panel no longer has —
		// removed by a way that did not retire it, or before 0.9.14, which
		// left such targets as they were — has its schedule turned off
		// rather than queued: each run would fail on it, and an account
		// made under the login later would be backed up unasked.
		if t.Schedule != "" && t.ScheduleScope != "" && t.ScheduleScope != "server" {
			if err := s.validateScope(ctx, t.ScheduleScope); errors.Is(err, store.ErrNotFound) {
				s.retireBackupScopes(ctx, err.Error(), func(format string, args ...any) { s.log.Info(fmt.Sprintf(format, args...)) }, t.ScheduleScope)
				continue
			}
		}
		b, ok := parseBackupSchedule(t.Schedule)
		if !t.Enabled || !ok {
			continue
		}
		due := b.last(now)
		if t.ScheduleAt != nil && !due.After(*t.ScheduleAt) {
			continue
		}
		if s.backupsQueued.due[t.ID].Equal(due) {
			continue
		}
		key := fmt.Sprintf("backup:%d:%s", t.ID, due.UTC().Format(time.RFC3339))
		scope := t.ScheduleScope
		if scope == "" {
			scope = "server"
		}
		job, err := s.jobs.Enqueue(ctx, "backup.run", backupPayload{TargetID: t.ID, Scope: scope}, jobs.WithLockKey("backup:"+t.Name), jobs.WithRequestedBy("scheduler"), jobs.WithIdempotencyKey(key))
		if err != nil {
			continue
		}
		s.backupsQueued.due[t.ID] = due
		if job.CreatedAt.Std().After(now.Add(-time.Minute)) {
			s.log.Info("scheduled backup", "target", t.Name, "schedule", t.Schedule, "scope", scope, "job", job.ID)
		}
	}
}

// retireBackupScopes turns off the schedule of each target that backs up one
// of scopes — an account, a site or a database that is gone (why says how):
// its scheduled runs would fail on it from then on, and an account, a site or
// a database made later under the same name would be backed up into the
// target without anybody asking for it. The target stays, by hand, and keeps
// the scope: it says what the target backed up, and a schedule is not turned
// on again for it until the scope is changed (backup-targets-update) — reset
// to the server, a schedule set again without a scope would back up the
// whole server into a repository meant for one account. The change goes into
// the audit log and, through logf, into the log of the job that removed what
// it named.
func (s *Server) retireBackupScopes(ctx context.Context, why string, logf func(format string, args ...any), scopes ...string) {
	targets, err := s.db.ListBackupTargets(ctx)
	if err != nil {
		logf("warning: the backup targets were not checked for %s: %v", strings.Join(scopes, ", "), err)
		return
	}
	for _, t := range targets {
		if t.Schedule == "" || !slices.Contains(scopes, t.ScheduleScope) {
			continue
		}
		was := t.Schedule
		t.Schedule = ""
		if err := s.db.UpdateBackupTargetSettings(ctx, t, true); err != nil {
			logf("warning: backup target %s still backs up %s on its schedule: %v", t.Name, t.ScheduleScope, err)
			continue
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: "system", Action: "backup.target.update", Target: t.Name, Details: map[string]any{"schedule": "", "scope": t.ScheduleScope, "was": was, "reason": why}})
		logf("backup target %s: its schedule (%s) backed up %s, which is gone: by hand now (mp backup target set %s --schedule … --scope …)", t.Name, was, t.ScheduleScope, t.Name)
	}
}

// serverZone names the time zone the scheduler's clock runs in: TZ when set,
// else the IANA name /etc/localtime leads to (Etc/UTC as UTC), else the
// zone's abbreviation.
func serverZone() string {
	name := ""
	if tz, ok := os.LookupEnv("TZ"); ok && tz != "" {
		name = strings.TrimPrefix(tz, ":")
	} else if l, err := os.Readlink("/etc/localtime"); err == nil {
		if i := strings.Index(l, "zoneinfo/"); i >= 0 {
			name = l[i+len("zoneinfo/"):]
		}
	}
	if name == "" {
		name, _ = time.Now().Zone()
	}
	return strings.TrimPrefix(name, "Etc/")
}
