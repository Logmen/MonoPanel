package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/store"
	"monopanel/internal/systemd"
)

// settingFPMKept records the PHP branches whose php-fpm a run of the
// package manager keeps running (keepFPM) and that the panel has not
// brought onto the run's end yet, each with the run that kept it last
// (agent.NewPkgRun): {"8.3":"<run>"}. It is written before the run: when
// the panel does not get the run's answer — the agent or the API restarted
// in the middle, the job's time over —, the run goes on to its end
// detached, the panel's policy-rc.d holding the branch's php-fpm, and puts
// new modules on disk that nothing loads: the next upgrade finds nothing
// to do, and a binary that did not change shows nothing to the doctor.
// The branch is reloaded then once the run is over (settleKeptFPM). Each
// is cleared once the panel brought it onto the run's end — the upgrade's
// settle, the extension's reload —, or found nothing to bring it onto.
// Debian and Ubuntu alone: on EL no run keeps php-fpm running.
const settingFPMKept = "php.kept_unsettled"

// fpmKept reads settingFPMKept; none is an empty record.
func (s *Server) fpmKept(ctx context.Context) (map[string]string, error) {
	kept := map[string]string{}
	v, err := s.db.GetSetting(ctx, settingFPMKept)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return kept, nil
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal([]byte(v), &kept); err != nil {
		return nil, fmt.Errorf("%s: %w", settingFPMKept, err)
	}
	return kept, nil
}

// saveFPMKept writes settingFPMKept, or removes it once it is empty.
func (s *Server) saveFPMKept(ctx context.Context, kept map[string]string) error {
	if len(kept) == 0 {
		if err := s.db.DeleteSetting(ctx, settingFPMKept); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		return nil
	}
	b, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	return s.db.SetSetting(ctx, settingFPMKept, string(b))
}

// fpmKeptBegin records, before run starts, the branches whose php-fpm it
// keeps running. A record that cannot be read is written anew; one that
// cannot be written is logged, and the run goes on: a lost answer then
// leaves the branch to its next reload, as before the record.
func (s *Server) fpmKeptBegin(ctx context.Context, run string, versions []string) {
	if len(versions) == 0 {
		return
	}
	s.fpmKeptMu.Lock()
	defer s.fpmKeptMu.Unlock()
	kept, err := s.fpmKept(ctx)
	if err != nil {
		s.log.Warn("php: the record of the branches to reload after a run of the package manager is unreadable; written anew", "err", err)
		kept = map[string]string{}
	}
	for _, v := range versions {
		kept[v] = run
	}
	if err := s.saveFPMKept(ctx, kept); err != nil {
		s.log.Warn("php: the branches a run of the package manager keeps running are not recorded; should its answer be lost, nothing reloads them after it", "php", strings.Join(versions, " "), "err", err)
	}
}

// fpmKeptDone clears the branches run kept running once the panel brought
// them onto its end. A branch a later run keeps now stays: that run's end
// is still to come.
func (s *Server) fpmKeptDone(ctx context.Context, run string, versions ...string) {
	if run == "" || len(versions) == 0 {
		return
	}
	s.fpmKeptMu.Lock()
	defer s.fpmKeptMu.Unlock()
	kept, err := s.fpmKept(ctx)
	if err != nil {
		return
	}
	n := len(kept)
	for _, v := range versions {
		if kept[v] == run {
			delete(kept, v)
		}
	}
	if len(kept) == n {
		return
	}
	if err := s.saveFPMKept(ctx, kept); err != nil {
		s.log.Warn("php: the branches reloaded after a run of the package manager are not cleared from the record; they are reloaded once more later", "php", strings.Join(versions, " "), "err", err)
	}
}

// pkgRunGoing tells, of the status of a run's unit, that the run still goes
// on: its unit is not gone (inactive, not-found) or failed.
func pkgRunGoing(st systemd.Status) bool {
	switch st.ActiveState {
	case "active", "activating", "deactivating", "reloading", "refreshing":
		return true
	}
	return false
}

// settleKeptFPM brings the branches settingFPMKept names onto the end of
// the run that kept their php-fpm running, each once that run is over —
// its unit gone or failed: a reload under it could load a half-replaced
// set of modules. A branch is checked and reloaded as after a run that
// answered (settleFPM: php-fpm -t, then the reload, which lets the
// requests that run finish); one whose php-fpm does not run starts on
// what is on disk, and is only cleared. A run still going, a status that
// does not answer, a check or a reload that fails leave the branch for the
// next try: the start-up refresh, the hourly retry (retryMoves), the next
// upgrade of PHP. The record is held meanwhile (fpmKeptMu), so no run that
// keeps one of the branches starts in the middle of its reload.
func (s *Server) settleKeptFPM(ctx context.Context) {
	s.settleKeptFPMWith(ctx, s.infof)
}

func (s *Server) settleKeptFPMWith(ctx context.Context, logf func(string, ...any)) {
	s.fpmKeptMu.Lock()
	defer s.fpmKeptMu.Unlock()
	kept, err := s.fpmKept(ctx)
	if err != nil {
		s.log.Warn("php: the record of the branches to reload after a run of the package manager is unreadable", "err", err)
		return
	}
	if len(kept) == 0 {
		return
	}
	versions := make([]string, 0, len(kept))
	for v := range kept {
		versions = append(versions, v)
	}
	slices.Sort(versions)
	settled := false
	for _, v := range versions {
		unit := agent.PkgRunUnit(kept[v])
		st, err := s.agent.Service(ctx, unit, "status")
		switch {
		case err != nil:
			s.log.Warn("php: cannot tell whether the run of the package manager that kept php-fpm running is over; the branch is reloaded at the next try", "php", v, "unit", unit, "err", err)
			continue
		case pkgRunGoing(st.Status):
			logf("PHP %s: the run of the package manager that keeps its php-fpm running goes on (%s); php-fpm is reloaded once it is over", v, unit)
			continue
		}
		if err := s.settleKeptBranch(ctx, logf, v, unit); err != nil {
			s.log.Warn("php: the branch a run of the package manager kept running is not brought onto what the run put in place; the next try does it", "php", v, "err", err)
			continue
		}
		delete(kept, v)
		settled = true
	}
	if !settled {
		return
	}
	if err := s.saveFPMKept(ctx, kept); err != nil {
		s.log.Warn("php: the branches reloaded after a run of the package manager are not cleared from the record; they are reloaded once more later", "err", err)
	}
}

// settleKeptBranch brings the php-fpm of a branch onto what the run of unit
// put in place, where it runs.
func (s *Server) settleKeptBranch(ctx context.Context, logf func(string, ...any), version, unit string) error {
	l := phpLayout(s, version)
	if l == nil {
		return nil
	}
	cur, err := s.agent.Service(ctx, l.FPMService, "status")
	if err != nil {
		return err
	}
	if cur.Status.ActiveState != "active" {
		logf("%s does not run: it starts on what the run of the package manager (%s) put in place", l.FPMService, unit)
		return nil
	}
	logf("PHP %s: the run of the package manager that kept its php-fpm running is over (%s), and the panel did not see its end: bringing php-fpm onto it", version, unit)
	return s.settleFPM(ctx, logf, version, l, cur.Status)
}
