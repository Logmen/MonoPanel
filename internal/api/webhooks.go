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
	"monopanel/internal/secrets"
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

// webhook is a subscriber as the setting keeps it. The address is a secret
// like the one its deliveries are signed with — chat services put the token
// into it —, so both are encrypted (store.DB.Seal); in the clear they are
// from before that began.
type webhook struct {
	ID        string   `json:"id"`
	URL       string   `json:"url,omitempty"`
	Secret    string   `json:"secret,omitempty"`
	URLEnc    string   `json:"url_enc,omitempty"`
	SecretEnc string   `json:"secret_enc,omitempty"`
	Events    []string `json:"events"`
	CreatedAt string   `json:"created_at"`
}

// open is the webhook with its address and its secret in the clear.
func (h webhook) open(db *store.DB) (webhook, error) {
	for _, f := range []struct{ enc, plain *string }{{&h.URLEnc, &h.URL}, {&h.SecretEnc, &h.Secret}} {
		if *f.enc == "" {
			continue
		}
		v, err := db.Unseal(*f.enc)
		if err != nil {
			return h, fmt.Errorf("the webhook %s cannot be read: %w; remove it and add it again", h.ID, err)
		}
		*f.plain, *f.enc = v, ""
	}
	return h, nil
}

// shown is the webhook for the clients: without its secret, and without what
// is one in its address.
func (h webhook) shown(db *store.DB) apitypes.Webhook {
	out := apitypes.Webhook{ID: h.ID, Events: h.Events, CreatedAt: h.CreatedAt}
	if o, err := h.open(db); err != nil {
		out.URL = "(" + err.Error() + ")"
	} else {
		out.URL = secrets.ShowURL(o.URL)
	}
	return out
}

func parseWebhooks(raw string) []webhook {
	list := []webhook{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &list)
	}
	return list
}

func (s *Server) loadWebhooks(ctx context.Context) []webhook {
	raw, _ := s.db.GetSetting(ctx, settingWebhooks)
	return parseWebhooks(raw)
}

// saveWebhooks stores the list with every secret in it as secrets are stored
// now, those of the webhooks that were there before included.
func (s *Server) saveWebhooks(ctx context.Context, list []webhook) error {
	raw, err := sealedWebhooks(ctx, s.db, list)
	if err != nil {
		return err
	}
	return s.db.SetSetting(ctx, settingWebhooks, raw)
}

func sealedWebhooks(ctx context.Context, db *store.DB, list []webhook) (string, error) {
	list = slices.Clone(list)
	for i := range list {
		h := &list[i]
		for _, f := range []struct{ enc, plain *string }{{&h.URLEnc, &h.URL}, {&h.SecretEnc, &h.Secret}} {
			v, err := db.Seal(ctx, *f.plain)
			if err != nil {
				return "", err
			}
			if v != *f.plain {
				*f.enc, *f.plain = v, ""
			}
		}
	}
	b, err := json.Marshal(list)
	return string(b), err
}

// convertWebhooks rewrites the stored webhooks with f and returns whether
// that changed them. A list somebody else saved meanwhile is read again.
func convertWebhooks(ctx context.Context, db *store.DB, f func([]webhook) (string, error)) (int, error) {
	for {
		raw, err := db.GetSetting(ctx, settingWebhooks)
		if errors.Is(err, store.ErrNotFound) {
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
		list := parseWebhooks(raw)
		if len(list) == 0 {
			return 0, nil
		}
		now, err := f(list)
		if now == "" || now == raw {
			return 0, err
		}
		done, rerr := db.ReplaceSetting(ctx, settingWebhooks, raw, now)
		if rerr != nil {
			return 0, rerr
		}
		if done {
			return 1, err
		}
	}
}

// sealWebhooks encrypts the webhooks that are in the clear.
func sealWebhooks(ctx context.Context, db *store.DB) (int, error) {
	return convertWebhooks(ctx, db, func(list []webhook) (string, error) {
		if !slices.ContainsFunc(list, func(h webhook) bool { return h.URL != "" || h.Secret != "" }) {
			return "", nil
		}
		return sealedWebhooks(ctx, db, list)
	})
}

// UnsealDB writes every secret of the panel's database back the way versions
// before 0.9.18 read it, before one of them is installed over this one
// (monopanel db-unseal). It returns how many places it changed; what the
// panel's key does not open stays as it is and is named in the error.
func UnsealDB(ctx context.Context, db *store.DB) (int, error) {
	n, err := db.UnsealSecrets(ctx)
	hooks, herr := convertWebhooks(ctx, db, func(list []webhook) (string, error) {
		var failed []error
		for i, h := range list {
			o, err := h.open(db)
			if err != nil {
				failed = append(failed, err)
				continue
			}
			list[i] = o
		}
		b, err := json.Marshal(list)
		return string(b), errors.Join(append(failed, err)...)
	})
	return n + hooks, errors.Join(err, herr)
}

func (s *Server) registerWebhooks() {
	huma.Register(s.api, huma.Operation{
		OperationID: "webhooks-list", Method: http.MethodGet, Path: "/webhooks", Summary: "Webhooks for job and certificate events", Tags: []string{"webhooks"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, _ *struct{}) (*webhooksOutput, error) {
		out := []apitypes.Webhook{}
		for _, h := range s.loadWebhooks(ctx) {
			out = append(out, h.shown(s.db))
		}
		return &webhooksOutput{Body: out}, nil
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
		hook := webhook{ID: id, URL: in.Body.URL, Secret: secret, Events: events, CreatedAt: time.Now().UTC().Format(time.RFC3339)}
		if err := s.saveWebhooks(ctx, append(list, hook)); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "webhook.create", Target: secrets.LogURL(in.Body.URL), IP: requestInfo(ctx).IP, Details: map[string]any{"id": id, "events": events}})
		// The secret goes back only when the panel made it, as a database's or
		// a mailbox's password does: one the caller gave (kept out of ps and
		// the shell history with --secret-stdin) is not echoed to a terminal
		// or a log.
		out := hook.shown(s.db)
		if generated {
			out.Secret = secret
		}
		return &webhookOutput{Status: http.StatusCreated, Body: out}, nil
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
				// Once: whoever tries it waits for the answer.
				if err := s.deliverWebhook(ctx, h, "test", map[string]any{"message": "MonoPanel webhook test"}, 1); err != nil {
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
func newWebhookID(existing []webhook) (string, error) {
	for {
		b := make([]byte, 4)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		id := hex.EncodeToString(b)
		if !slices.ContainsFunc(existing, func(h webhook) bool { return h.ID == id }) {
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

// webhookClient delivers to the address it was given and to no other. A
// redirect would take the signed event to one nobody chose (307, 308), or
// repeat the request as a GET without it, which a receiver may well answer
// with 200 (301, 302, 303).
var webhookClient = &http.Client{CheckRedirect: refuseRedirect}

// webhookTries is how often an event is sent to a receiver that does not
// answer or answers with an error of its own.
const webhookTries = 3

// deliverWebhook sends an event, up to tries times. Its errors name the
// address without what is secret in it: they go to the log and to clients.
//
// Any host is taken, this one and those of the local network too: only an
// administrator adds a webhook, receivers of one's own live there, and of the
// answer nothing but the status is told.
func (s *Server) deliverWebhook(ctx context.Context, sealed webhook, event string, payload map[string]any, tries int) error {
	h, err := sealed.open(s.db)
	if err != nil {
		return err
	}
	failed := func(err error) error {
		// The error of a request quotes the address, all of it.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("POST %s: %w", secrets.LogURL(h.URL), err)
	}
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
	for attempt := range tries {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*attempt) * 5 * time.Second)
		}
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		req, err := http.NewRequestWithContext(rctx, http.MethodPost, h.URL, bytes.NewReader(body))
		if err != nil {
			cancel()
			return failed(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "MonoPanel-Webhook/1")
		req.Header.Set("X-MonoPanel-Event", event)
		req.Header.Set("X-MonoPanel-Signature", sig)
		res, err := webhookClient.Do(req)
		cancel()
		if err != nil {
			lastErr = failed(err)
			continue
		}
		res.Body.Close()
		if res.StatusCode < 300 {
			return nil
		}
		if res.StatusCode < 400 {
			return failed(redirected(res))
		}
		lastErr = failed(errors.New("webhook returned " + res.Status))
		if res.StatusCode < 500 {
			return lastErr
		}
	}
	return lastErr
}

// redirected says where a receiver sent the delivery on to.
func redirected(res *http.Response) error {
	to := "an address it does not name"
	if u, err := res.Location(); err == nil {
		if to = secrets.LogURL(u.String()); len(to) > 200 {
			to = strings.ToValidUTF8(to[:200], "") + "…"
		}
	}
	return fmt.Errorf("webhook returned %s to %s: events go to the webhook's own address only; if that is the receiver, add the webhook with its address", res.Status, to)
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
						go func(h webhook, ev string, job *store.Job) {
							if err := s.deliverWebhook(context.Background(), h, ev, map[string]any{"job": job}, webhookTries); err != nil {
								s.log.Warn("webhook delivery failed", "webhook", h.ID, "event", ev, "err", err)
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
