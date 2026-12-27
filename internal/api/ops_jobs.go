package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/sse"

	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

type jobsListInput struct {
	Limit  int    `query:"limit" default:"50" minimum:"1" maximum:"500"`
	Status string `query:"status" enum:",queued,running,done,failed,cancelled"`
}

type jobsOutput struct {
	Body []*store.Job
}

type jobIDInput struct {
	ID int64 `path:"id" minimum:"1"`
}

type jobOutput struct {
	Body *store.Job
}

// SSE event payloads: one Go type per event name.
type (
	JobSnapshot struct {
		Job *store.Job `json:"job"`
	}
	QueuedEvent    jobs.Event
	StartedEvent   jobs.Event
	ProgressEvent  jobs.Event
	LogEvent       jobs.Event
	DoneEvent      jobs.Event
	FailedEvent    jobs.Event
	CancelledEvent jobs.Event
	PingEvent      struct {
		Time time.Time `json:"time"`
	}
)

// redactJob hides the secrets some jobs carry in their payload (a new
// account's password, a CMS admin password, the ssh password and the token of
// a migration source): the job runner needs them until the job is over, when
// they leave the payload for good (store.FinishJob), a reader of the job list
// does not.
func redactJob(j *store.Job) *store.Job {
	if j == nil || len(j.Payload) == 0 {
		return j
	}
	c := *j
	c.Payload = store.RedactPayload(j.Payload)
	return &c
}

func (s *Server) canSeeJob(ctx context.Context, j *store.Job) bool {
	p := principalFrom(ctx)
	return p.Role == store.RoleAdmin || j.RequestedBy == p.Login
}

func (s *Server) registerJobs() {
	huma.Register(s.api, huma.Operation{
		OperationID: "jobs-list", Method: http.MethodGet, Path: "/jobs", Summary: "List recent jobs", Tags: []string{"jobs"}, Security: secured,
		Description: "Newest first. Administrators see every job, other accounts the jobs they asked for; limit counts the jobs the caller sees.",
	}, func(ctx context.Context, in *jobsListInput) (*jobsOutput, error) {
		// An ordinary account sees the jobs it asked for (canSeeJob): that
		// filter belongs in the query, or limit would count everybody's jobs
		// and leave the account with fewer of its own than there are.
		filter := store.JobFilter{Limit: in.Limit, Status: in.Status}
		if p := principalFrom(ctx); p.Role != store.RoleAdmin {
			filter.RequestedBy = p.Login
		}
		list, err := s.db.ListJobsFiltered(ctx, filter)
		if err != nil {
			return nil, err
		}
		out := make([]*store.Job, 0, len(list))
		for _, j := range list {
			if s.canSeeJob(ctx, j) {
				out = append(out, redactJob(j))
			}
		}
		return &jobsOutput{Body: out}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "jobs-get", Method: http.MethodGet, Path: "/jobs/{id}", Summary: "Get a job with its log", Tags: []string{"jobs"}, Security: secured,
	}, func(ctx context.Context, in *jobIDInput) (*jobOutput, error) {
		j, err := s.db.GetJob(ctx, in.ID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !s.canSeeJob(ctx, j)) {
			return nil, huma.Error404NotFound("job not found")
		}
		if err != nil {
			return nil, err
		}
		return &jobOutput{Body: redactJob(j)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "jobs-cancel", Method: http.MethodPost, Path: "/jobs/{id}/cancel", Summary: "Cancel a job that waits in the queue", Tags: []string{"jobs"}, Security: secured,
		Description: "Takes a job out of the queue before it starts: for whoever asked for it, and for administrators. A job that runs or is over answers 409, and so does one that a restart of the panel cut off: it runs again. A site or an account whose removal is cancelled gets its status back; what a request saved otherwise stays saved, and a site whose apply is cancelled shows that its settings are not applied.",
	}, func(ctx context.Context, in *jobIDInput) (*jobOutput, error) {
		j, err := s.cancelJob(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		return &jobOutput{Body: redactJob(j)}, nil
	})

	sse.Register(s.api, huma.Operation{
		OperationID: "jobs-events", Method: http.MethodGet, Path: "/jobs/{id}/events", Summary: "Stream job progress and log lines (SSE)", Tags: []string{"jobs"}, Security: secured,
	}, map[string]any{
		"snapshot": JobSnapshot{}, "queued": QueuedEvent{}, "started": StartedEvent{}, "progress": ProgressEvent{},
		"log": LogEvent{}, "done": DoneEvent{}, "failed": FailedEvent{}, "cancelled": CancelledEvent{}, "ping": PingEvent{},
	}, func(ctx context.Context, in *jobIDInput, send sse.Sender) {
		j, ch, stop, err := s.jobs.Follow(ctx, in.ID, 512)
		if err == nil {
			defer stop()
		}
		if err != nil || !s.canSeeJob(ctx, j) {
			send.Data(FailedEvent{JobID: in.ID, Type: "failed", Error: "job not found", Time: time.Now()}) //nolint:errcheck // best effort; the caller reports the real failure
			return
		}
		if err := send.Data(JobSnapshot{Job: redactJob(j)}); err != nil {
			return
		}
		if j.Status == store.JobDone || j.Status == store.JobFailed || j.Status == store.JobCancelled {
			return
		}
		ping := time.NewTicker(s.jobsPing)
		defer ping.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ping.C:
				// A sign-out, a revoked token or a suspension ends the
				// stream too: a job may run for hours.
				if !s.stillSignedIn(ctx, principalFrom(ctx)) {
					return
				}
				if err := send.Data(PingEvent{Time: time.Now()}); err != nil {
					return
				}
			case e := <-ch:
				var v any
				switch e.Type {
				case "queued":
					v = QueuedEvent(e)
				case "started":
					v = StartedEvent(e)
				case "progress":
					v = ProgressEvent(e)
				case "log":
					v = LogEvent(e)
				case "done":
					v = DoneEvent(e)
				case "failed":
					v = FailedEvent(e)
				case "cancelled":
					v = CancelledEvent(e)
				default:
					continue
				}
				if err := send.Data(v); err != nil {
					return
				}
				if e.Type == "done" || e.Type == "failed" || e.Type == "cancelled" {
					return
				}
			}
		}
	})
}
