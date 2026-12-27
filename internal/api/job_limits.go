package api

import (
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/jobs"
)

// What a backup gives restic: the agent lets restic back up or restore for
// resticLimit (ToolRequest.TimeoutSeconds), and the retention's forget
// --prune for pruneLimit. A backup that begins again without somebody who had
// it read without end has its time anew (internal/agent/restic_excess.go), up
// to backupRuns of them in all.
const (
	resticLimit = 6 * time.Hour
	pruneLimit  = time.Hour
	backupRuns  = 3
)

// jobLimits are the job types whose work may outlast the runner's default
// hour (jobs.DefaultLimit), with their own limits (jobs.Runner.SetLimit, at
// New):
//   - backup.run: the database dumps (dumpTotal), restic's backup and the
//     retention's prune, each with its own limit, and an hour before them for
//     the package install and the repository's check: a day, which nobody
//     who wants to can use up for the others;
//   - backup.restore: restic's restore, the move into place included, and an
//     hour more;
//   - migrate.run: a whole account (user:<login>) — its home with the files
//     of every site, then each of its databases, then the Maildirs of each
//     mail domain, every one of them a stream the agent ends at
//     agent.StreamLimit, one after another. A day is four of them: the
//     home's whole limit and three times as much for the databases and the
//     mail, and still an end for a migration whose source stopped answering;
//   - sites.move-ip: it waits for the applies of the sites it moved, each
//     with its own hour (jobSitesMoveIP). A long job so that they run on the
//     spare worker while a backup holds the other one — not hours later,
//     with the sites out of nginx meanwhile.
//
// Every other type keeps the default hour: what it waits for takes minutes,
// and a package run of the stack's, PHP's or the mail's jobs, which the
// agent bounds itself (two hours), goes on to its end in its own unit
// should the job's hour end first. While these long jobs hold every worker
// the runner's spare one takes the other jobs (jobs.Runner.Start), and the
// automatic update, which restarts the API, waits for them (updateTick).
var jobLimits = map[string]time.Duration{
	"backup.run":     time.Hour + dumpTotal + backupRuns*resticLimit + pruneLimit,
	"backup.restore": resticLimit + time.Hour,
	"migrate.run":    4 * agent.StreamLimit,
	"sites.move-ip":  jobs.DefaultLimit + time.Hour,
}

// seconds is d as the whole seconds an agent call's TimeoutSeconds takes.
func seconds(d time.Duration) int { return int(d / time.Second) }
