package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

const settingWebhooks = "webhooks"

type webhooksOutput struct {
	Body []apitypes.Webhook
}

type webhookInput struct {
	Body apitypes.WebhookRequest
}

type webhookOutput struct {
	Status int
	Body   apitypes.Webhook
}

type webhookIDInput struct {
	ID string `path:"id"`
}

func (s *Server) loadWebhooks(ctx context.Context) []apitypes.Webhook {
	raw, err := s.db.GetSetting(ctx, settingWebhooks)
	var list []apitypes.Webhook
	if err == nil {
		_ = json.Unmarshal([]byte(raw), &list)
	}
	if list == nil {
		list = []apitypes.Webhook{}
	}
	return list
}

func (s *Server) saveWebhooks(ctx context.Context, list []apitypes.Webhook) error {
	b, _ := json.Marshal(list)
	return s.db.SetSetting(ctx, settingWebhooks, string(b))
}

func (s *Server) registerWebhooks() {
	huma.Register(s.api, huma.Operation{
		OperationID: "webhooks-list", Method: http.MethodGet, Path: "/webhooks", Summary: "Webhooks for job and certificate events", Tags: []string{"webhooks"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, _ *struct{}) (*webhooksOutput, error) {
		list := s.loadWebhooks(ctx)
		for i := range list {
			list[i].Secret = ""
		}
		return &webhooksOutput{Body: list}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "webhooks-create", Method: http.MethodPost, Path: "/webhooks", Summary: "Add a webhook (HMAC-SHA256 signed POST)", Tags: []string{"webhooks"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *webhookInput) (*webhookOutput, error) {
		p := principalFrom(ctx)
		u, err := url.Parse(in.Body.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, huma.Error422UnprocessableEntity("url must be http(s)://host/path")
		}
		events, err := s.webhookEvents(in.Body.Events)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		list := s.loadWebhooks(ctx)
		id, err := newWebhookID(list)
		if err != nil {
			return nil, err
		}
		secret, generated := in.Body.Secret, false
		if secret == "" {
			if secret, err = auth.NewToken(24); err != nil {
				return nil, err
			}
			generated = true
		}
		hook := apitypes.Webhook{ID: id, URL: in.Body.URL, Secret: secret, Events: events, CreatedAt: time.Now().UTC().Format(time.RFC3339)}
		if err := s.saveWebhooks(ctx, append(list, hook)); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "webhook.create", Target: in.Body.URL, IP: requestInfo(ctx).IP, Details: map[string]any{"id": id, "events": events}})
		// The secret goes back only when the panel made it, as a database's or
		// a mailbox's password does: one the caller gave (kept out of ps and
		// the shell history with --secret-stdin) is not echoed to a terminal
		// or a log.
		if !generated {
			hook.Secret = ""
		}
		return &webhookOutput{Status: http.StatusCreated, Body: hook}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "webhooks-delete", Method: http.MethodDelete, Path: "/webhooks/{id}", Summary: "Remove a webhook", Tags: []string{"webhooks"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, in *webhookIDInput) (*struct{}, error) {
		p := principalFrom(ctx)
		list := s.loadWebhooks(ctx)
		kept := list[:0]
		found := false
		for _, h := range list {
			if h.ID == in.ID {
				found = true
				continue
			}
			kept = append(kept, h)
		}
		if !found {
			return nil, huma.Error404NotFound("webhook not found")
		}
		if err := s.saveWebhooks(ctx, kept); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "webhook.delete", Target: in.ID, IP: requestInfo(ctx).IP})
		return nil, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "webhooks-test", Method: http.MethodPost, Path: "/webhooks/{id}/test", Summary: "Send a test event", Tags: []string{"webhooks"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *webhookIDInput) (*struct{}, error) {
		for _, h := range s.loadWebhooks(ctx) {
			if h.ID == in.ID {
				if err := deliverWebhook(ctx, h, "test", map[string]any{"message": "MonoPanel webhook test"}); err != nil {
					return nil, huma.Error502BadGateway(err.Error())
				}
				return nil, nil
			}
		}
		return nil, huma.Error404NotFound("webhook not found")
	})
}

// newWebhookID makes the id of a new webhook: 8 hex digits, which the CLI
// takes as an argument whatever they are — the base64url ids before 0.9.14
// began with "-" once in 64, and mp webhook rm|test read such an id as a
// flag. Not one of the existing ones.
func newWebhookID(existing []apitypes.Webhook) (string, error) {
	for {
		b := make([]byte, 4)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		id := hex.EncodeToString(b)
		if !slices.ContainsFunc(existing, func(h apitypes.Webhook) bool { return h.ID == id }) {
			return id, nil
		}
	}
}

// webhookEvents checks the events of a new webhook: each, trimmed, must be
// one a finished job can raise (webhookLoop: job.done, job.failed,
// <type>.done, <type>.failed) or a pattern that matches one (prefix.*, *).
// A misspelled event ("backup.failed" for backup.run.failed) was a
// subscription that never delivered and never said so. None is "*".
func (s *Server) webhookEvents(in []string) ([]string, error) {
	types := s.jobs.Types()
	known := []string{"job.done", "job.failed"}
	for _, t := range types {
		known = append(known, t+".done", t+".failed")
	}
	events := []string{}
	for _, e := range in {
		e = strings.TrimSpace(e)
		if e == "" || slices.Contains(events, e) {
			continue
		}
		if !slices.ContainsFunc(known, func(k string) bool { return eventMatches([]string{e}, k) }) {
			return nil, fmt.Errorf("event %q matches nothing a job raises: use job.done, job.failed, <job type>.done or .failed, a prefix with .* (backup.run.*, site.*) or *; job types: %s", e, strings.Join(types, ", "))
		}
		events = append(events, e)
	}
	if len(events) == 0 {
		events = []string{"*"}
	}
	return events, nil
}

func eventMatches(patterns []string, event string) bool {
	for _, p := range patterns {
		if p == "*" || p == event {
			return true
		}
		if strings.HasSuffix(p, ".*") && strings.HasPrefix(event, strings.TrimSuffix(p, "*")) {
			return true
		}
	}
	return false
}

func deliverWebhook(ctx context.Context, h apitypes.Webhook, event string, payload map[string]any) error {
	payload["event"] = event
	payload["time"] = time.Now().UTC().Format(time.RFC3339)
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, []byte(h.Secret))
	mac.Write(body)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*attempt) * 5 * time.Second)
		}
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		req, err := http.NewRequestWithContext(rctx, http.MethodPost, h.URL, bytes.NewReader(body))
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "MonoPanel-Webhook/1")
		req.Header.Set("X-MonoPanel-Event", event)
		req.Header.Set("X-MonoPanel-Signature", sig)
		res, err := http.DefaultClient.Do(req)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		res.Body.Close()
		if res.StatusCode < 300 {
			return nil
		}
		lastErr = errors.New("webhook returned " + res.Status)
		if res.StatusCode < 500 {
			return lastErr
		}
	}
	return lastErr
}

// webhookLoop forwards finished jobs to subscribed webhooks.
func (s *Server) webhookLoop(ctx context.Context) {
	ch, stop := s.jobs.Broker().Subscribe(0, 256)
	defer stop()
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-ch:
			if e.Type != "done" && e.Type != "failed" {
				continue
			}
			hooks := s.loadWebhooks(ctx)
			if len(hooks) == 0 {
				continue
			}
			job, err := s.db.GetJob(ctx, e.JobID)
			if err != nil {
				continue
			}
			job.Log = ""
			// What leaves the server carries no secrets: the payload keeps
			// encrypted passwords and a migration's source token, as GET
			// /jobs/{id} hides them.
			job = redactJob(job)
			events := []string{"job." + e.Type, job.Type + "." + e.Type}
			for _, h := range hooks {
				for _, ev := range events {
					if eventMatches(h.Events, ev) {
						go func(h apitypes.Webhook, ev string, job *store.Job) {
							if err := deliverWebhook(context.Background(), h, ev, map[string]any{"job": job}); err != nil {
								s.log.Warn("webhook delivery failed", "url", h.URL, "event", ev, "err", err)
							}
						}(h, ev, job)
						break
					}
				}
			}
		}
	}
}

var _ = jobs.Event{}
