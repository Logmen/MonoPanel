package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/buildinfo"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
	"monopanel/internal/updater"
)

const settingUpdate = "update"

// defaultCheckHours is how often the panel asks the repository for a new
// release when nothing else is configured.
const defaultCheckHours = 24

// updateConfig is the stored half of the update settings: where to look, how
// often, and the access token (encrypted, like every other secret).
type updateConfig struct {
	Repo string `json:"repo,omitempty"`
	// Disabled records an explicit "-": without it an empty Repo falls back
	// to the repository the build came from.
	Disabled   bool       `json:"disabled,omitempty"`
	API        string     `json:"api,omitempty"`
	Channel    string     `json:"channel,omitempty"`
	TokenEnc   string     `json:"token_enc,omitempty"`
	CheckHours *int       `json:"check_hours,omitempty"`
	AutoApply  bool       `json:"auto_apply,omitempty"`
	CheckedAt  *time.Time `json:"checked_at,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
	// Latest caches the release found by the last check so the status page
	// does not depend on the repository being reachable.
	Latest *updater.Release `json:"latest,omitempty"`
	// Refused is the release the check before the install refused last:
	// template overrides do not fit it (update_templates.go). An install
	// that passes the check, or is forced past it, clears it.
	Refused *updateRefusal `json:"refused,omitempty"`
}

// repo is where releases are looked for: the configured repository, else
// the one baked into the build, unless updates were switched off.
func (c updateConfig) repo() string {
	if c.Repo != "" {
		return c.Repo
	}
	if c.Disabled {
		return ""
	}
	return buildinfo.Repo
}

// repoBuiltIn reports that the repository comes from the build, not the settings.
func (c updateConfig) repoBuiltIn() bool { return c.Repo == "" && c.repo() != "" }

// server is the API the repository is asked at: the repository of a name
// there has nothing to do with one of the same name at another.
func (c updateConfig) server() string {
	if c.API == "" {
		return updater.DefaultAPI
	}
	return strings.TrimSuffix(c.API, "/")
}

func (c updateConfig) channel() string {
	if c.Channel == updater.ChannelBeta {
		return updater.ChannelBeta
	}
	return updater.ChannelStable
}

func (c updateConfig) hours() int {
	if c.CheckHours == nil {
		return defaultCheckHours
	}
	return *c.CheckHours
}

func (s *Server) loadUpdateConfig(ctx context.Context) updateConfig {
	var c updateConfig
	if raw, err := s.db.GetSetting(ctx, settingUpdate); err == nil {
		_ = json.Unmarshal([]byte(raw), &c)
	}
	return c
}

func (s *Server) saveUpdateConfig(ctx context.Context, c updateConfig) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return s.db.SetSetting(ctx, settingUpdate, string(b))
}

// updateClient builds a release client from the stored settings.
func (s *Server) updateClient(c updateConfig) (*updater.Client, error) {
	if c.repo() == "" {
		return nil, huma.Error422UnprocessableEntity("set a release repository: mp update settings --repo owner/name")
	}
	cl := &updater.Client{Repo: c.repo(), API: c.API, HTTP: outboundClient()}
	if c.TokenEnc != "" {
		if s.secrets == nil {
			return nil, huma.Error500InternalServerError("secret key unavailable; the repository token cannot be read")
		}
		tok, err := s.secrets.Decrypt(c.TokenEnc)
		if err != nil {
			return nil, huma.Error500InternalServerError("cannot decrypt the repository token")
		}
		cl.Token = tok
	}
	return cl, nil
}

func (s *Server) updateStatus(ctx context.Context, c updateConfig) apitypes.UpdateStatus {
	key, source := updater.ReleaseKey(s.cfg.Update.PublicKey)
	out := apitypes.UpdateStatus{
		Current:   buildinfo.Version,
		KeyPinned: key != "",
		KeySource: source,
		CheckedAt: c.CheckedAt,
		LastError: c.LastError,
		Settings: apitypes.UpdateSettings{
			Repo: c.repo(), RepoBuiltIn: c.repoBuiltIn(), API: c.API, Channel: c.channel(), HasToken: c.TokenEnc != "",
			CheckHours: c.hours(), AutoApply: c.AutoApply,
		},
	}
	if c.Latest != nil {
		out.Latest, out.Tag, out.Notes = c.Latest.Version, c.Latest.Tag, c.Latest.Notes
		if !c.Latest.PublishedAt.IsZero() {
			t := c.Latest.PublishedAt
			out.PublishedAt = &t
		}
		out.Available = updater.Newer(buildinfo.Version, c.Latest.Version)
	}
	if st, err := updater.ReadState(s.cfg.UpdatesDir()); err == nil && st != nil {
		a := &apitypes.UpdateAttempt{Status: st.Status, From: st.From, To: st.To, Error: st.Error, Log: st.Log, Reinstall: retryReinstalls(st)}
		if !st.Started.IsZero() {
			t := st.Started
			a.Started = &t
		}
		if !st.Finished.IsZero() {
			t := st.Finished
			a.Finished = &t
		}
		out.LastAttempt = a
	}
	if r := s.standingRefusal(c); r != nil {
		out.TemplatesRefused = &apitypes.UpdateRefusal{Version: r.Version, At: r.At, Problems: r.Problems}
	}
	_ = ctx
	return out
}

// retryReinstalls tells an update attempt that rolled back after the
// package manager had installed st.To, a version that does not run now: the
// rollback put the previous binary back, while the package database keeps
// st.To, whose package scripts ran. Installing st.To again installs it once
// more (update-run reinstalls a version the package database holds), and
// the automatic update leaves that to an administrator (updateTick): the
// new version did not come up, and every round would restart the panel
// twice to roll back again.
func retryReinstalls(st *updater.State) bool {
	return st != nil && st.Status == updater.StatusRolledBack && updater.Newer(buildinfo.Version, st.To)
}

// check asks the repository for the newest release and caches the answer.
func (s *Server) checkForUpdate(ctx context.Context, c updateConfig) (updateConfig, *updater.Release, error) {
	cl, err := s.updateClient(c)
	if err != nil {
		return c, nil, err
	}
	now := time.Now()
	rel, err := cl.Latest(ctx, c.channel())
	c.CheckedAt = &now
	if err != nil {
		c.LastError = err.Error()
		if serr := s.saveUpdateConfig(ctx, c); serr != nil {
			s.log.Error("save update settings", "err", serr)
		}
		return c, nil, err
	}
	c.LastError, c.Latest = "", rel
	if serr := s.saveUpdateConfig(ctx, c); serr != nil {
		s.log.Error("save update settings", "err", serr)
	}
	return c, rel, nil
}

type updateStatusOutput struct {
	Body apitypes.UpdateStatus
}

type updateSettingsInput struct {
	Body apitypes.UpdateSettingsRequest
}

type updateApplyInput struct {
	Body apitypes.UpdateApplyRequest
}

func (s *Server) registerUpdate() {
	huma.Register(s.api, huma.Operation{
		OperationID: "update-status", Method: http.MethodGet, Path: "/system/update", Summary: "Panel version and the update found by the last check", Tags: []string{"system"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, _ *struct{}) (*updateStatusOutput, error) {
		return &updateStatusOutput{Body: s.updateStatus(ctx, s.loadUpdateConfig(ctx))}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "update-settings", Method: http.MethodPut, Path: "/system/update", Summary: "Where the panel looks for new versions", Tags: []string{"system"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *updateSettingsInput) (*updateStatusOutput, error) {
		p := principalFrom(ctx)
		c := s.loadUpdateConfig(ctx)
		repo, server := c.repo(), c.server()
		if r := strings.TrimSpace(in.Body.Repo); r == "-" {
			// Turning updates off resets the whole source, endpoint and token
			// included: leaving them behind makes the next repository inherit
			// settings nobody meant for it.
			c = updateConfig{CheckHours: c.CheckHours, AutoApply: c.AutoApply, Disabled: true}
		} else if r != "" {
			r = strings.TrimSuffix(strings.TrimPrefix(r, "https://github.com/"), ".git")
			if !updater.ValidRepo(r) {
				return nil, huma.Error422UnprocessableEntity("repository must be given as owner/name")
			}
			c.Repo, c.Disabled = r, false
		}
		switch a := strings.TrimSpace(in.Body.API); {
		case a == "-":
			c.API = ""
		case a != "":
			u, err := url.Parse(a)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return nil, huma.Error422UnprocessableEntity("API URL must be given as https://host/api/v3")
			}
			c.API = strings.TrimSuffix(a, "/")
		}
		if c.repo() != repo || !strings.EqualFold(c.server(), server) {
			// A token belongs to the repository it was issued for, which is
			// a name at a server, and must not be sent to a different one;
			// what the last check found is that one's too.
			c.Latest, c.CheckedAt, c.LastError, c.TokenEnc = nil, nil, "", ""
		}
		if in.Body.Channel != "" {
			c.Channel = in.Body.Channel
		}
		switch {
		case in.Body.ClearToken:
			c.TokenEnc = ""
		case in.Body.Token != "":
			if s.secrets == nil {
				return nil, huma.Error500InternalServerError("secret key unavailable; the token cannot be saved")
			}
			enc, err := s.secrets.Encrypt(strings.TrimSpace(in.Body.Token))
			if err != nil {
				return nil, huma.Error500InternalServerError("cannot encrypt the token")
			}
			c.TokenEnc = enc
		}
		// One stored before with such an address stays, and is not sent
		// (updater.TokenMayGo): the next check says so.
		if in.Body.Token != "" || in.Body.API != "" {
			if u, err := url.Parse(c.server()); c.TokenEnc != "" && (err != nil || !updater.TokenMayGo(u)) {
				return nil, huma.Error422UnprocessableEntity("the token would travel to " + c.server() + " in the clear: give the API address with https://, or no token")
			}
		}
		if in.Body.CheckHours != nil {
			h := *in.Body.CheckHours
			c.CheckHours = &h
		}
		if in.Body.AutoApply != nil {
			c.AutoApply = *in.Body.AutoApply
		}
		if err := s.saveUpdateConfig(ctx, c); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "update.settings", Target: c.Repo, IP: requestInfo(ctx).IP,
			Details: map[string]any{"channel": c.channel(), "auto_apply": c.AutoApply, "check_hours": c.hours()}})
		return &updateStatusOutput{Body: s.updateStatus(ctx, c)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "update-check", Method: http.MethodPost, Path: "/system/update/check", Summary: "Ask the repository for a new release now", Tags: []string{"system"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, _ *struct{}) (*updateStatusOutput, error) {
		c, _, err := s.checkForUpdate(ctx, s.loadUpdateConfig(ctx))
		if err != nil {
			var he huma.StatusError
			if errors.As(err, &he) {
				return nil, err
			}
			return nil, huma.Error502BadGateway(err.Error())
		}
		return &updateStatusOutput{Body: s.updateStatus(ctx, c)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "update-apply", Method: http.MethodPost, Path: "/system/update/apply", Summary: "Install a new version (async; the panel restarts itself)", Tags: []string{"system"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *updateApplyInput) (*jobRefOutput, error) {
		p := principalFrom(ctx)
		c := s.loadUpdateConfig(ctx)
		if c.repo() == "" {
			return nil, huma.Error422UnprocessableEntity("set a release repository")
		}
		job, err := s.jobs.Enqueue(ctx, "panel.update", panelUpdatePayload{Version: in.Body.Version, ForceTemplates: in.Body.ForceTemplates},
			jobs.WithLockKey("panel:update"), jobs.WithRequestedBy(p.Login))
		if err != nil {
			return nil, err
		}
		var details map[string]any
		if in.Body.ForceTemplates {
			details = map[string]any{"force_templates": true}
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "update.apply", Target: in.Body.Version, IP: requestInfo(ctx).IP, Details: details})
		return &jobRefOutput{Status: http.StatusAccepted, Body: apitypes.JobRef{JobID: job.ID}}, nil
	})
}

type panelUpdatePayload struct {
	Version string `json:"version,omitempty"`
	// ForceTemplates skips the check of the template overrides against the
	// release: only an administrator's mp update apply --force-templates
	// sets it, the automatic update never does.
	ForceTemplates bool `json:"force_templates,omitempty"`
}

// jobPanelUpdate downloads a release, verifies it and hands it to the agent.
// The install itself happens outside this process: it restarts the panel, so
// the job is finished the moment systemd takes the work.
func (s *Server) jobPanelUpdate(ctx context.Context, jc *jobs.Context) error {
	var p panelUpdatePayload
	if err := jc.Unmarshal(&p); err != nil {
		return err
	}
	c := s.loadUpdateConfig(ctx)
	cl, err := s.updateClient(c)
	if err != nil {
		return err
	}

	jc.Progress(5, "looking for the release")
	var rel *updater.Release
	if p.Version != "" {
		rel, err = cl.ByTag(ctx, p.Version)
	} else {
		// Asking for the newest release is a check like any other: the status
		// must show what it found, not what an earlier check saw.
		_, rel, err = s.checkForUpdate(ctx, c)
	}
	if err != nil {
		return err
	}
	// A restart that already happened means the job is a duplicate: the panel
	// came back on the new version and the queue replayed the request.
	if !updater.Newer(buildinfo.Version, rel.Version) && p.Version == "" {
		jc.Logf("version %s is installed; no update needed", buildinfo.Version)
		return nil
	}
	jc.Logf("release %s, published %s", rel.Tag, rel.PublishedAt.Local().Format("2006-01-02"))

	asset, err := updater.Select(rel, string(s.profile.Family()), runtime.GOARCH)
	if err != nil {
		return err
	}

	jc.Progress(20, "verifying the signature")
	sums, sig, err := s.releaseSums(ctx, cl, rel)
	if err != nil {
		return err
	}
	want := updater.ParseSums(sums)[asset.Name]
	if want == "" {
		return fmt.Errorf("%s is not listed in the release's %s", asset.Name, updater.SumsFile)
	}

	jc.Progress(35, "downloading "+asset.Name)
	local := filepath.Join(s.cfg.DownloadsDir(), asset.Name)
	prunePackages(s.cfg.DownloadsDir(), asset.Name)
	sum, err := cl.SaveTo(ctx, asset, local)
	if err != nil {
		return fmt.Errorf("download %s: %w", asset.Name, err)
	}
	if !strings.EqualFold(sum, want) {
		os.Remove(local)
		return fmt.Errorf("checksum of %s does not match the release", asset.Name)
	}
	if asset.Size > 0 {
		jc.Logf("%s: %d KB, sha256 %s…", asset.Name, asset.Size/1024, sum[:16])
	} else {
		jc.Logf("%s: sha256 %s…", asset.Name, sum[:16])
	}
	// The package is the release's (checksum, and signature where the host
	// checks them): its binary may run, to read the overrides.
	if err := s.checkTemplatesFor(ctx, jc, c, rel, local, p); err != nil {
		return err
	}

	jc.Progress(70, "installing")
	res, err := s.agent.InstallPanel(ctx, &agent.InstallPanelRequest{
		Package: local, SHA256: sum, Version: rel.Version, Sums: string(sums), Sig: string(sig),
	})
	if err != nil {
		return err
	}
	if !res.Signed {
		jc.Logf("release accepted without a signature: update.public_key is not set in config.yaml")
	}
	jc.Progress(100, "the panel is restarting")
	jc.Logf("install of %s started in %s; the panel will restart in a few seconds", rel.Version, res.Unit)
	return nil
}

// prunePackages drops panel packages left by earlier updates; each is around
// ten megabytes and only the one being installed is of any use.
func prunePackages(dir, keep string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || name == keep || !strings.HasPrefix(name, "monopanel") {
			continue
		}
		if strings.HasSuffix(name, ".deb") || strings.HasSuffix(name, ".rpm") {
			os.Remove(filepath.Join(dir, name))
		}
	}
}

// releaseSums fetches the checksum list and verifies its signature when the
// host has a release key. Without a key the list is still used, but then it
// only proves the download was not corrupted.
func (s *Server) releaseSums(ctx context.Context, cl *updater.Client, rel *updater.Release) (sums, sig []byte, err error) {
	sa, ok := rel.Asset(updater.SumsFile)
	if !ok {
		return nil, nil, fmt.Errorf("release %s has no %s", rel.Tag, updater.SumsFile)
	}
	if sums, err = cl.Bytes(ctx, sa); err != nil {
		return nil, nil, err
	}
	ga, ok := rel.Asset(updater.SigFile)
	if ok {
		if sig, err = cl.Bytes(ctx, ga); err != nil {
			return nil, nil, err
		}
	}
	key, _ := updater.ReleaseKey(s.cfg.Update.PublicKey)
	if key == "" {
		return sums, sig, nil
	}
	if len(sig) == 0 {
		return nil, nil, fmt.Errorf("release %s is not signed, but this server checks release signatures", rel.Tag)
	}
	if err := updater.VerifySums(key, sums, sig); err != nil {
		return nil, nil, fmt.Errorf("release signature: %w", err)
	}
	return sums, sig, nil
}

// updateLoop checks for a new release on a schedule and, when the panel is
// allowed to, installs it.
func (s *Server) updateLoop(ctx context.Context) {
	go s.awaitUpdateOutcome(ctx)
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// An outcome the wait at start-up did not see — an install that
		// took longer than updateOutcomeWait — is recorded here.
		s.reportUpdateOutcome(ctx)
		s.updateTick(ctx)
	}
}

// updateOutcomeWait bounds how long a freshly started API waits for the
// installer to write the outcome of the update that restarted it, and
// updateOutcomePoll how often it looks. The installer writes it only after
// this very process has answered its readiness probe (updater.Installer:
// restart, wait for To, finish), and a rollback only after its restart: the
// one look at start-up always read "installing". The package manager's own
// limit (10 minutes) and the readiness wait (90 s) are inside the bound,
// for an API the package's scripts restarted early in the install.
var updateOutcomeWait, updateOutcomePoll = 15 * time.Minute, 2 * time.Second

// awaitUpdateOutcome records the outcome of the update that restarted the
// API as soon as the installer has written it, looking again while the
// state says installing, for up to updateOutcomeWait.
func (s *Server) awaitUpdateOutcome(ctx context.Context) {
	deadline := time.Now().Add(updateOutcomeWait)
	for s.reportUpdateOutcome(ctx) && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(updateOutcomePoll):
		}
	}
}

// updateTick is one round of updateLoop: a check when one is due, and the
// install of a newer release found when updates install automatically —
// but for the release whose install rolled back last time
// (retryReinstalls), which waits for an administrator (mp update apply) or
// a later release. The install restarts the API, and a long job it meets —
// a backup, a restore, a migration (jobLimits) — runs again from its start
// after the restart, a migration not at all: it stops on the account its
// first run made. With the installs automatic, a check that is due waits
// while such a job is queued or running, and a later round makes it.
func (s *Server) updateTick(ctx context.Context) {
	c := s.loadUpdateConfig(ctx)
	if c.repo() == "" || c.hours() <= 0 {
		return
	}
	if c.CheckedAt != nil && time.Since(*c.CheckedAt) < time.Duration(c.hours())*time.Hour {
		return
	}
	if c.AutoApply {
		if j := s.longJobUnderway(ctx); j != nil {
			s.log.Info("the automatic update waits for a long job", "job", j.ID, "type", j.Type, "status", j.Status)
			return
		}
	}
	c, rel, err := s.checkForUpdate(ctx, c)
	if err != nil {
		s.log.Warn("update check", "err", err)
		return
	}
	if !updater.Newer(buildinfo.Version, rel.Version) {
		return
	}
	s.log.Info("new panel version available", "current", buildinfo.Version, "latest", rel.Version, "auto", c.AutoApply)
	if !c.AutoApply {
		return
	}
	if st, err := updater.ReadState(s.cfg.UpdatesDir()); err == nil && retryReinstalls(st) && updater.Version(st.To) == updater.Version(rel.Version) {
		s.log.Warn("the automatic update leaves this version alone: its last install rolled back (mp update apply installs it again)", "version", rel.Version, "err", st.Error)
		return
	}
	// Refused for overrides that do not fit it, the release stays refused
	// until they change: another try would download it, run the same check
	// and fail the same way, every day. An administrator's mp update apply
	// checks again, or installs anyway with --force-templates.
	if r := s.standingRefusal(c); r != nil && updater.Version(r.Version) == updater.Version(rel.Version) {
		s.log.Warn("the automatic update leaves this version alone: template overrides do not fit it (mp update apply --force-templates installs it anyway); it tries again once they change", "version", rel.Version, "problems", strings.Join(r.Problems, "; "))
		return
	}
	if _, err := s.jobs.Enqueue(ctx, "panel.update", panelUpdatePayload{},
		jobs.WithLockKey("panel:update"), jobs.WithRequestedBy("scheduler")); err != nil {
		s.log.Error("enqueue update", "err", err)
	}
}

// longJobUnderway is a queued or running job of a type that may run for
// hours (jobLimits), if there is one.
func (s *Server) longJobUnderway(ctx context.Context) *store.Job {
	for _, status := range []string{store.JobRunning, store.JobQueued} {
		for _, typ := range slices.Sorted(maps.Keys(jobLimits)) {
			if list, err := s.db.ListJobsFiltered(ctx, store.JobFilter{Status: status, Type: typ, Limit: 1}); err == nil && len(list) > 0 {
				return list[0]
			}
		}
	}
	return nil
}

// reportUpdateOutcome records how the update that restarted us went, once.
// The job that started it died with the old process, so this is the only
// place the result is ever written to the audit log. It tells whether the
// state still says installing: the installer has not written the outcome
// yet, and a later look may find it. So does a state that cannot be read
// now — one caught halfway through a write that was not a rename of a whole
// file: the outcome may be the next look's.
func (s *Server) reportUpdateOutcome(ctx context.Context) (pending bool) {
	st, err := updater.ReadState(s.cfg.UpdatesDir())
	if err != nil {
		return true
	}
	if st == nil {
		return false
	}
	if st.Status == updater.StatusInstalling {
		return true
	}
	seen, _ := s.db.GetSetting(ctx, "update.reported")
	stamp := st.Status + "@" + st.Finished.Format(time.RFC3339)
	if seen == stamp {
		return false
	}
	result := "ok"
	if st.Status != updater.StatusDone {
		result = "error"
		s.log.Error("previous panel update failed", "status", st.Status, "err", st.Error)
	} else {
		s.log.Info("panel updated", "from", st.From, "to", st.To)
	}
	// When the install began and ended: the entry itself bears the time it
	// was recorded, a moment after.
	details := map[string]any{"from": st.From}
	if !st.Started.IsZero() {
		details["started"] = st.Started.UTC().Format(time.RFC3339)
	}
	if !st.Finished.IsZero() {
		details["finished"] = st.Finished.UTC().Format(time.RFC3339)
	}
	if st.Error != "" {
		details["error"] = st.Error
	}
	s.db.Audit(ctx, store.AuditEntry{Actor: "system", Action: "update." + st.Status, Target: st.To, Result: result, Details: details})
	s.db.SetSetting(ctx, "update.reported", stamp)
	return false
}
