package agent

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"monopanel/internal/osprofile"
)

// keepFPMUnits vets a request's KeepFPM and names the branches' php-fpm
// units. Only an install or an upgrade keeps php-fpm running: a removal of
// the branch's php-fpm package with its master kept would leave that master
// on a binary that is gone, and the panel reloads nothing after one. Only on
// Debian and Ubuntu, whose scripts ask a policy-rc.d: on EL, Remi's packages
// restart php-fpm by an rpm file trigger that no switch of a single run
// turns off. Only branches the panel knows: their units, by the init
// script's name invoke-rc.d gives them (php8.4-fpm), are the agent's own
// making, nothing of the request's.
func (s *Server) keepFPMUnits(req *PkgRequest) ([]string, error) {
	if len(req.KeepFPM) == 0 {
		return nil, nil
	}
	switch {
	case req.Action != "install" && req.Action != "upgrade":
		return nil, notAllowed("keeping php-fpm running through a package "+req.Action, "only an install or an upgrade of a branch's packages keeps it, which the panel reloads after the run")
	case s.profile.Family() != osprofile.FamilyDebian:
		return nil, notAllowed("keeping php-fpm running through the package manager", "only the scripts of Debian's and Ubuntu's packages ask a policy-rc.d")
	}
	var units []string
	for _, v := range req.KeepFPM {
		l := osprofile.PHP(s.profile, v)
		if l == nil || !osprofile.ValidPHPVersion(v) {
			return nil, &Error{Status: http.StatusBadRequest, Message: "invalid PHP branch to keep running: " + strconv.Quote(v)}
		}
		if unit := strings.TrimSuffix(l.FPMService, ".service"); !slices.Contains(units, unit) {
			units = append(units, unit)
		}
	}
	return units, nil
}

// keepFPMRun readies a run of the package manager that keeps the units
// running (keepFPMUnits): it puts the panel's policy-rc.d in place
// (policyrcd.go) and returns the run's environment for it and what puts
// things back once the run is over, whether it succeeded or not. Should the
// policy not go in place, the run goes on without it, as before 0.9.16 —
// the packages restart php-fpm themselves, and the panel's settle after the
// run sees that —, and the agent's log says why. A run that keeps nothing
// on Debian and Ubuntu puts back what an agent stopped in the middle of an
// earlier run left.
func (s *Server) keepFPMRun(units []string) (env []string, done func()) {
	done = func() {}
	if s.profile.Family() != osprofile.FamilyDebian {
		return nil, done
	}
	if len(units) == 0 {
		if err := s.restorePolicyRCD(); err != nil {
			s.log.Warn("the panel's policy-rc.d an earlier run left", "err", err)
		}
		return nil, done
	}
	if err := s.putPolicyRCD(); err != nil {
		s.log.Warn("the package manager's scripts may restart php-fpm during this run: the panel's policy-rc.d is not in place", "units", units, "err", err)
		return nil, done
	}
	return []string{KeepFPMEnv + "=" + strings.Join(units, " ")}, func() {
		if err := s.restorePolicyRCD(); err != nil {
			s.log.Error("the panel's policy-rc.d after the run of the package manager", "err", err)
		}
	}
}
