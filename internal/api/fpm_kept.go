package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/store"
	"monopanel/internal/systemd"
)

// settingFPMKept records the runs of the package manager that keep the
// php-fpm of PHP branches running (keepFPM), each with the branches it
// keeps that the panel has not brought onto its end yet (agent.NewPkgRun
// names the run): {"<run>":["8.3","8.4"]}. It is written before the run:
// when the panel does not get the run's answer — the agent or the API
// restarted in the middle, the job's time over —, the run goes on to its
// end detached, the panel's policy-rc.d holding the branches' php-fpm, and
// puts new modules on disk that nothing loads: the next upgrade finds
// nothing to do, and a binary that did not change shows nothing to the
// doctor. The branches are reloaded then once the run is over
// (settleKeptFPM). Each run keeps its own entry — a later run that keeps
// the same branch does not take the earlier one's place, whose end may
// still be to come —, and a branch is cleared from a run's entry once the
// panel brought it onto that run's end — the upgrade's settle, the
// extension's reload —, or found nothing to bring it onto; settleKeptFPM
// clears it from every entry. Debian and Ubuntu alone: on EL no run keeps
// php-fpm running.
const settingFPMKept = "php.kept_unsettled"

// fpmKept reads settingFPMKept; none is an empty record.
func (s *Server) fpmKept(ctx context.Context) (map[string][]string, error) {
	kept := map[string][]string{}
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
func (s *Server) saveFPMKept(ctx context.Context, kept map[string][]string) error {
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

// keptVersions are the branches the record names, each once, sorted.
func keptVersions(kept map[string][]string) []string {
	var out []string
	for _, vs := range kept {
		for _, v := range vs {
			if !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	slices.Sort(out)
	return out
}

// fpmKeptBegin records, before run starts, the branches whose php-fpm it
// keeps running, and holds run in this process until the caller calls the
// release it answers — once it is done with the run's end: brought the
// branches onto it, or left them to settleKeptFPM. Meanwhile the run's unit
// tells nothing settleKeptFPM could go by: the request waits in the agent
// for its turn behind another run (pkgMu, a run an earlier agent left
// going), or between the tries of a repository caught in the middle of a
// sync, with no unit yet; or the run answered, and its caller is settling
// the branches itself. A record that cannot be read is written anew; one
// that cannot be written is logged, and the run goes on: a lost answer then
// leaves the branches to their next reload, as before the record. A run
// that keeps nothing running is neither recorded nor held.
func (s *Server) fpmKeptBegin(ctx context.Context, run string, versions []string) (release func()) {
	if len(versions) == 0 {
		return func() {}
	}
	s.fpmKeptMu.Lock()
	defer s.fpmKeptMu.Unlock()
	s.fpmKeptHeldMu.Lock()
	if s.fpmKeptHeld == nil {
		s.fpmKeptHeld = map[string]bool{}
	}
	s.fpmKeptHeld[run] = true
	s.fpmKeptHeldMu.Unlock()
	kept, err := s.fpmKept(ctx)
	if err != nil {
		s.log.Warn("php: the record of the branches to reload after a run of the package manager is unreadable; written anew", "err", err)
		kept = map[string][]string{}
	}
	kept[run] = slices.Sorted(slices.Values(versions))
	if err := s.saveFPMKept(ctx, kept); err != nil {
		s.log.Warn("php: the branches a run of the package manager keeps running are not recorded; should its answer be lost, nothing reloads them after it", "php", strings.Join(versions, " "), "err", err)
	}
	return func() {
		s.fpmKeptHeldMu.Lock()
		defer s.fpmKeptHeldMu.Unlock()
		delete(s.fpmKeptHeld, run)
	}
}

// fpmKeptDone clears the branches run kept running from its entry once the
// panel brought them onto its end. The entries of other runs stay: a later
// run's end is still to come, and an earlier one's is settleKeptFPM's.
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
	vs, ok := kept[run]
	if !ok {
		return
	}
	left := slices.DeleteFunc(slices.Clone(vs), func(v string) bool { return slices.Contains(versions, v) })
	if len(left) == len(vs) {
		return
	}
	if len(left) == 0 {
		delete(kept, run)
	} else {
		kept[run] = left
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
// the runs that kept their php-fpm running, once none of those runs goes
// on any more (fpmKeptGoing): a reload under one could load a half-replaced
// set of modules, and the agent runs them one after another, so a run that
// waits for its turn — a later upgrade's, say, which keeps the same branch
// — comes after the one that goes on. A branch is checked and reloaded as
// after a run that answered (settleFPM: php-fpm -t, then the reload, which
// lets the requests that run finish); one whose php-fpm does not run starts
// on what is on disk, and is only cleared. A run still going, a status that
// does not answer, a check or a reload that fails leave the branches for
// the next try: the start-up refresh, the hourly retry (retryMoves), the
// next upgrade of PHP. The record is held meanwhile (fpmKeptMu), so no run
// that keeps one of the branches starts in the middle of its reload.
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
	runs := slices.Sorted(maps.Keys(kept))
	versions := keptVersions(kept)
	going, ok := s.fpmKeptGoing(ctx, runs)
	if !ok {
		return
	}
	if going != "" {
		logf("PHP %s: %s; php-fpm is reloaded once every run of the package manager that keeps it running is over", strings.Join(versions, ", "), going)
		return
	}
	var settled []string
	for _, v := range versions {
		var units []string
		for _, run := range runs {
			if slices.Contains(kept[run], v) {
				units = append(units, agent.PkgRunUnit(run))
			}
		}
		if err := s.settleKeptBranch(ctx, logf, v, strings.Join(units, ", ")); err != nil {
			s.log.Warn("php: the branch a run of the package manager kept running is not brought onto what the run put in place; the next try does it", "php", v, "err", err)
			continue
		}
		settled = append(settled, v)
	}
	if len(settled) == 0 {
		return
	}
	for _, run := range runs {
		left := slices.DeleteFunc(kept[run], func(v string) bool { return slices.Contains(settled, v) })
		if len(left) == 0 {
			delete(kept, run)
		} else {
			kept[run] = left
		}
	}
	if err := s.saveFPMKept(ctx, kept); err != nil {
		s.log.Warn("php: the branches reloaded after a run of the package manager are not cleared from the record; they are reloaded once more later", "err", err)
	}
}

// fpmKeptGoing names one of runs that still goes on ("" when none does):
// one this process holds (fpmKeptBegin), whose unit tells nothing yet, or
// one whose unit is not over. ok is false when a unit's status does not
// answer (logged): nothing is decided then.
func (s *Server) fpmKeptGoing(ctx context.Context, runs []string) (going string, ok bool) {
	s.fpmKeptHeldMu.Lock()
	for _, run := range runs {
		if s.fpmKeptHeld[run] {
			s.fpmKeptHeldMu.Unlock()
			return fmt.Sprintf("the run of the package manager %s has not answered the panel yet, or is being settled", agent.PkgRunUnit(run)), true
		}
	}
	s.fpmKeptHeldMu.Unlock()
	for _, run := range runs {
		unit := agent.PkgRunUnit(run)
		st, err := s.agent.Service(ctx, unit, "status")
		switch {
		case err != nil:
			s.log.Warn("php: cannot tell whether a run of the package manager that kept php-fpm running is over; the branches are reloaded at the next try", "unit", unit, "err", err)
			return "", false
		case pkgRunGoing(st.Status):
			return fmt.Sprintf("the run of the package manager %s goes on", unit), true
		}
	}
	return "", true
}

// settleKeptBranch brings the php-fpm of a branch onto what the runs of
// units put in place, where it runs.
func (s *Server) settleKeptBranch(ctx context.Context, logf func(string, ...any), version, units string) error {
	l := phpLayout(s, version)
	if l == nil {
		return nil
	}
	cur, err := s.agent.Service(ctx, l.FPMService, "status")
	if err != nil {
		return err
	}
	if cur.Status.ActiveState != "active" {
		logf("%s does not run: it starts on what the run of the package manager (%s) put in place", l.FPMService, units)
		return nil
	}
	logf("PHP %s: the run of the package manager that kept its php-fpm running is over (%s), and the panel did not see its end: bringing php-fpm onto it", version, units)
	if err := s.settleFPM(ctx, logf, version, l, cur.Status); err != nil {
		return err
	}
	return s.settleAccountFPMs(ctx, logf, l)
}
