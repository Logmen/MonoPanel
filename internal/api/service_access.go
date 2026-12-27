package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/localguard"
	"monopanel/internal/osprofile"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

// Who connects to the services the accounts share.
//
// memcached and Sphinx are one instance for the whole server, on a loopback
// port, and ask nobody who they are. Each has a list of the accounts that
// may connect (store.ListServiceAccess), which the guard of the agent holds
// every process of the others to, by its uid (internal/localguard), on every
// OS and whether or not the panel's firewall is on. The accounts on a list
// share everything in the service; an account that must not share gets a
// Valkey of its own.
//
// How a list begins:
//   - a service the panel finds installed without one — an upgrade from a
//     version that had no lists, a package installed by hand — gets every
//     account there is, so that no site loses what it uses
//     (adoptSharedServices);
//   - one the panel installs gets the server's only hosting account, or the
//     first one made after it; with several there is nobody on it until an
//     administrator says who (mp stack memcached --allow <login>).
//
// An account made later is on no list. The setting <service>.access says
// that the list is in force.

// accessOn is the setting's value while a service's list is in force.
const accessOn = "on"

func accessSetting(service string) string { return service + ".access" }

// sharedServiceTitle is what the jobs and the doctor call a service.
var sharedServiceTitle = map[string]string{localguard.Memcached: "memcached", localguard.Sphinx: "Sphinx"}

// sharedServiceAddress is where a service listens, as sites are told.
func sharedServiceAddress(service string) string {
	return fmt.Sprintf("127.0.0.1:%d", localguard.Ports(service)[0])
}

// sharedInstalled tells whether the server has a shared service, as the
// Stack page tells it.
func (s *Server) sharedInstalled(ctx context.Context, service string) (bool, error) {
	pkg := osprofile.Memcached(s.profile).Package
	if service == localguard.Sphinx {
		sx := osprofile.Sphinx(s.profile)
		if sx.Engine == "sphinx3" {
			st, err := s.agent.Stat(ctx, sx.InstallDir+"/bin/"+sphinxDaemon)
			return err == nil && len(st.Entries) == 1 && st.Entries[0].Exists, err
		}
		pkg = sx.Packages[0]
	}
	q, err := s.agent.Pkg(ctx, "query", pkg)
	if err != nil {
		return false, err
	}
	_, ok := q.Installed[pkg]
	return ok, nil
}

// accessInForce tells whether a service's list is in force. An error is not
// a no: the guard would be taken away for it.
func (s *Server) accessInForce(ctx context.Context, service string) (bool, error) {
	v, err := s.db.GetSetting(ctx, accessSetting(service))
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return v == accessOn, err
}

// hostingAccounts are the panel's users that have a unix user of their own,
// or are about to get one: those whose programs run on this server. The
// account the webmail has to itself is none of them: Roundcube uses neither
// service, and a server with one hosting account has one with a webmail too.
func (s *Server) hostingAccounts(ctx context.Context) ([]*store.User, error) {
	users, err := s.db.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	own, err := s.webmailOwnAccount(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(users, func(u *store.User) bool {
		return u.Status == store.UserDeleting || (u.UnixUID == nil && u.Status != store.UserPending) || own != nil && u.ID == own.ID
	}), nil
}

// applyLocalGuard has the agent hold the server to the lists as they are,
// and to the mail settings' word on port 25. One at a time, each from the
// database as it is then: the last one applied is the newest. asked says
// that somebody asked for it: the panel's own look after the guard does not
// bring back a unit an administrator disabled.
func (s *Server) applyLocalGuard(ctx context.Context, asked bool) (*agent.LocalGuardStatus, error) {
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	req := &agent.LocalGuardRequest{Services: map[string][]string{}, Enable: asked}
	for _, name := range localguard.Services() {
		on, err := s.accessInForce(ctx, name)
		if err != nil {
			return nil, err
		}
		if !on {
			continue
		}
		if req.Services[name], err = s.db.ListServiceAccess(ctx, name); err != nil {
			return nil, err
		}
	}
	if len(req.Services) > 0 {
		users, err := s.db.ListUsers(ctx)
		if err != nil {
			return nil, err
		}
		for _, u := range users {
			req.Accounts = append(req.Accounts, u.Login)
		}
	}
	c, err := s.readMailConfig(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	req.SMTP = c.Installed && c.BlockDirectSMTP
	if len(req.Services) > 0 || req.SMTP {
		if err := s.ensurePackages(ctx, nil, "nftables"); err != nil {
			return nil, fmt.Errorf("nftables: %w", err)
		}
	}
	return s.agent.LocalGuardApply(ctx, req)
}

// adoptSharedServices puts the list of a service the panel finds installed
// without one in force, with every account there is on it: their sites may
// use it already.
func (s *Server) adoptSharedServices(ctx context.Context) {
	for _, name := range localguard.Services() {
		if on, err := s.accessInForce(ctx, name); on || err != nil {
			continue
		}
		if installed, err := s.sharedInstalled(ctx, name); !installed || err != nil {
			continue
		}
		logins, err := s.beginAccess(ctx, name, true)
		if err != nil {
			s.log.Warn("shared services: the list of who connects is not made", "service", name, "err", err)
			continue
		}
		s.log.Info("shared services: the accounts there are now connect as before; one made from now on needs mp stack "+name+" --allow <login>", "service", name, "accounts", strings.Join(logins, " "))
	}
}

// beginAccess puts the list of a service in force. A list that has somebody
// on it is kept: a service that was removed comes back for the accounts it
// had. An empty one gets every hosting account when the service is in use
// already, or the only one the server has.
func (s *Server) beginAccess(ctx context.Context, service string, inUse bool) ([]string, error) {
	logins, err := s.db.ListServiceAccess(ctx, service)
	if err != nil {
		return nil, err
	}
	if len(logins) == 0 {
		accounts, err := s.hostingAccounts(ctx)
		if err != nil {
			return nil, err
		}
		if inUse || len(accounts) == 1 {
			var ids []int64
			for _, u := range accounts {
				ids, logins = append(ids, u.ID), append(logins, u.Login)
			}
			if err := s.db.ChangeServiceAccess(ctx, service, ids, nil); err != nil {
				return nil, err
			}
		}
	}
	return logins, s.db.SetSetting(ctx, accessSetting(service), accessOn)
}

// keepLocalGuard makes the lists of services found without one and loads the
// guard again where its table is gone or was made for other users of the
// server: at the start of the API and once an hour.
func (s *Server) keepLocalGuard(ctx context.Context) {
	s.adoptSharedServices(ctx)
	if _, err := s.applyLocalGuard(ctx, false); err != nil {
		s.log.Warn("shared services: the table that decides which accounts connect to them is not loaded; mp doctor says what is open", "err", err)
	}
}

// guardFollowsAccount brings the lists and the guard up to date after an
// account was made: the only one of the server goes on the list of a service
// nobody is on. created says that the account is new to the server.
func (s *Server) guardFollowsAccount(ctx context.Context, login string, created bool, logf func(string, ...any)) {
	accounts, err := s.hostingAccounts(ctx)
	if err != nil {
		logf("warning: shared services: %v", err)
		return
	}
	for _, name := range localguard.Services() {
		if on, err := s.accessInForce(ctx, name); !on || err != nil {
			continue
		}
		logins, err := s.db.ListServiceAccess(ctx, name)
		if err != nil || slices.Contains(logins, login) {
			continue
		}
		title, address := sharedServiceTitle[name], sharedServiceAddress(name)
		if created && len(logins) == 0 && len(accounts) == 1 && accounts[0].Login == login {
			if err := s.db.ChangeServiceAccess(ctx, name, []int64{accounts[0].ID}, nil); err != nil {
				logf("warning: %s: %v", title, err)
				continue
			}
			logf("%s (%s): %s is the server's only account and connects to it; accounts made later do not until mp stack %s --allow <login>", title, address, login, name)
			continue
		}
		if created && slices.ContainsFunc(accounts, func(u *store.User) bool { return u.Login == login }) {
			own := ""
			if name == localguard.Memcached {
				own = "; mp valkey add cache --user " + login + " makes a cache of its own"
			}
			logf("%s (%s) is shared and %s is not on its list: its sites do not connect to it. mp stack %s --allow %s lets them, and with that %s reads and changes everything the accounts on the list keep there%s", title, address, login, name, login, login, own)
		}
	}
	if _, err := s.applyLocalGuard(ctx, false); err != nil {
		logf("warning: the table that decides which accounts connect to the shared services is not loaded: %v", err)
	}
}

// guardSharedService puts a service's list in force before the panel
// installs it: Debian's packages start their daemon at once. undo takes that
// back when nothing was installed. A server with one hosting account has
// nobody to keep out, and gets the service even where nft does not work.
func (s *Server) guardSharedService(ctx context.Context, jc *jobs.Context, service string) (undo func(), err error) {
	undo = func() {}
	on, err := s.accessInForce(ctx, service)
	if err != nil {
		return undo, err
	}
	if !on {
		inUse, err := s.sharedInstalled(ctx, service)
		if err != nil {
			return undo, err
		}
		if _, err := s.beginAccess(ctx, service, inUse); err != nil {
			return undo, err
		}
		if !inUse {
			undo = func() { s.endAccess(context.WithoutCancel(ctx), service, jc.Logf) }
		}
	}
	if _, err := s.applyLocalGuard(ctx, true); err != nil {
		accounts, aerr := s.hostingAccounts(ctx)
		if aerr != nil || len(accounts) > 1 {
			undo()
			return func() {}, fmt.Errorf("%s is shared by every account of the server, and the table that decides which of them connect to it is not loaded: %w", sharedServiceTitle[service], err)
		}
		jc.Logf("warning: the table that decides which accounts connect to %s is not loaded, and accounts made later would connect too: %v", sharedServiceTitle[service], err)
	}
	return undo, nil
}

// endAccess lifts the list of a service that is gone; who was on it stays
// known, for the service's return.
func (s *Server) endAccess(ctx context.Context, service string, logf func(string, ...any)) {
	if err := s.db.DeleteSetting(ctx, accessSetting(service)); err != nil {
		logf("warning: %s: the list of who connects stays in force: %v", service, err)
		return
	}
	if _, err := s.applyLocalGuard(ctx, true); err != nil {
		logf("warning: %s: the table that decides who connects stays loaded: %v", service, err)
	}
}

// logSharedAccess ends the install of a shared service with who uses it.
func (s *Server) logSharedAccess(ctx context.Context, jc *jobs.Context, service string) {
	logins, err := s.db.ListServiceAccess(ctx, service)
	if err != nil {
		return
	}
	title := sharedServiceTitle[service]
	switch len(logins) {
	case 0:
		jc.Logf("%s is shared by all of the server's sites and has no passwords: no account connects to it until mp stack %s --allow <login>", title, service)
	case 1:
		jc.Logf("%s is shared by all of the server's sites and has no passwords: of the accounts, %s alone connects to it; mp stack %s --allow <login> adds one", title, logins[0], service)
	default:
		jc.Logf("%s has no passwords: %s connect to it, and each of them reads and changes everything in it; mp stack %s --deny <login> takes one off the list", title, strings.Join(logins, ", "), service)
	}
	if len(logins) != 1 && service == localguard.Memcached {
		jc.Logf("a cache of an account's own: mp valkey add cache --user <login>")
	}
}

// serviceAccess is the list of a service and whether the server is held to
// it.
func (s *Server) serviceAccess(ctx context.Context, service string) (*apitypes.ServiceAccess, error) {
	out := &apitypes.ServiceAccess{Service: service, Address: sharedServiceAddress(service), Accounts: []string{}, Others: []string{}}
	on, err := s.accessInForce(ctx, service)
	if err != nil {
		return nil, err
	}
	out.Installed = on
	if !on {
		return out, nil
	}
	if out.Accounts, err = s.db.ListServiceAccess(ctx, service); err != nil {
		return nil, err
	}
	accounts, err := s.hostingAccounts(ctx)
	if err != nil {
		return nil, err
	}
	for _, u := range accounts {
		if !slices.Contains(out.Accounts, u.Login) {
			out.Others = append(out.Others, u.Login)
		}
	}
	st, err := s.agent.LocalGuardStatus(ctx)
	switch {
	case err != nil:
		out.Table, out.TableError = apitypes.AccessTableUnknown, err.Error()
	case st.Error != "":
		out.Table, out.TableError = apitypes.AccessTableUnknown, st.Error
	case st.Services[service] == nil:
		// The agent guards something else, or nothing.
		out.Table = apitypes.AccessTableMissing
	default:
		out.Table, out.Refused = st.Table, st.Refused[service]
	}
	return out, nil
}

type serviceAccessInput struct {
	Component string `path:"component" enum:"memcached,sphinx"`
}

type serviceAccessChangeInput struct {
	Component string `path:"component" enum:"memcached,sphinx"`
	Body      apitypes.ServiceAccessChange
}

type serviceAccessOutput struct {
	Body apitypes.ServiceAccess
}

func (s *Server) registerServiceAccess() {
	huma.Register(s.api, huma.Operation{
		OperationID: "stack-access", Method: http.MethodGet, Path: "/stack/{component}/access", Summary: "Which accounts connect to a service all of them share (memcached, sphinx)", Tags: []string{"stack"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *serviceAccessInput) (*serviceAccessOutput, error) {
		a, err := s.serviceAccess(ctx, in.Component)
		if err != nil {
			return nil, err
		}
		return &serviceAccessOutput{Body: *a}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "stack-access-update", Method: http.MethodPut, Path: "/stack/{component}/access", Summary: "Let accounts connect to a shared service, or stop letting them; those that may read and change everything in it", Tags: []string{"stack"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *serviceAccessChangeInput) (*serviceAccessOutput, error) {
		p := principalFrom(ctx)
		on, err := s.accessInForce(ctx, in.Component)
		if err != nil {
			return nil, err
		}
		if !on {
			return nil, huma.Error409Conflict(fmt.Sprintf("%s is not installed: mp stack install %s", sharedServiceTitle[in.Component], in.Component))
		}
		accounts, err := s.hostingAccounts(ctx)
		if err != nil {
			return nil, err
		}
		ids := func(logins []string) (out []int64, err error) {
			for _, l := range logins {
				i := slices.IndexFunc(accounts, func(u *store.User) bool { return u.Login == strings.TrimSpace(l) })
				if i < 0 {
					return nil, huma.Error422UnprocessableEntity(fmt.Sprintf("%q is not a hosting account of this server", shown(l)))
				}
				out = append(out, accounts[i].ID)
			}
			return out, nil
		}
		allow, err := ids(in.Body.Allow)
		if err != nil {
			return nil, err
		}
		deny, err := ids(in.Body.Deny)
		if err != nil {
			return nil, err
		}
		for _, id := range allow {
			if slices.Contains(deny, id) {
				return nil, huma.Error422UnprocessableEntity("an account is either allowed or denied, not both")
			}
		}
		if len(allow)+len(deny) == 0 {
			return nil, huma.Error422UnprocessableEntity("name an account to allow or to deny")
		}
		if err := s.db.ChangeServiceAccess(ctx, in.Component, allow, deny); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "stack.access", Target: in.Component, IP: requestInfo(ctx).IP, Details: map[string]any{"allow": in.Body.Allow, "deny": in.Body.Deny}})
		// Kept: the table follows whatever becomes of the request.
		if _, err := s.applyLocalGuard(context.WithoutCancel(ctx), true); err != nil {
			return nil, huma.Error502BadGateway("the list is kept, but the table that holds the accounts to it is not loaded (the panel tries again within the hour): " + err.Error())
		}
		a, err := s.serviceAccess(ctx, in.Component)
		if err != nil {
			return nil, err
		}
		return &serviceAccessOutput{Body: *a}, nil
	})
}

// sharedBackend is the shared service a TCP backend of a proxy site points
// at, "" for none. nginx, which every account's sites go through, may
// connect to all of them, so an account does not choose one for its site.
func sharedBackend(backend string) string {
	hostport, ok := strings.CutPrefix(backend, "http://")
	if !ok || render.CheckBackend(backend) != nil {
		return ""
	}
	host, port, _ := strings.Cut(hostport, ":")
	if host != "127.0.0.1" && host != "localhost" {
		return ""
	}
	// As a number, the way nginx reads it: 09306 is the same port.
	n, err := strconv.Atoi(port)
	if err != nil {
		return ""
	}
	for _, name := range localguard.Services() {
		if slices.Contains(localguard.Ports(name), n) {
			return sharedServiceTitle[name]
		}
	}
	return ""
}

// worse is the graver of two states of a doctor's line.
func worse(a, b string) string {
	for _, s := range []string{"fail", "warn"} {
		if a == s || b == s {
			return s
		}
	}
	return "ok"
}

// guardUnitHint is the command that loads the guard's table again.
const guardUnitHint = "systemctl reload-or-restart monopanel-guard"

// localGuardChecks are the doctor's lines on what the guard holds: "shared
// services" where memcached or Sphinx is installed, "direct smtp" where the
// panel's mail is: whether port 25 of other hosts is left to it alone.
func (s *Server) localGuardChecks(ctx context.Context) []apitypes.Check {
	var out []apitypes.Check
	st, err := s.agent.LocalGuardStatus(ctx)
	if err != nil {
		st = &agent.LocalGuardStatus{Error: err.Error()}
	}
	// amiss is what is wrong with the table itself, for every line alike.
	amiss := func(open string) (status, detail string) {
		switch {
		case st.Error != "":
			return "warn", "cannot tell whether " + open + ": " + st.Error
		case st.Table == localguard.TableMissing || st.Table == "":
			return "fail", open + ": the table (inet " + localguard.Table + ") that keeps them out is not loaded; " + guardUnitHint + " loads it, journalctl -u monopanel-guard says why it does not"
		case st.Table == localguard.TableOutdated:
			return "warn", "the loaded table (inet " + localguard.Table + ") was made for other accounts than there are now; " + guardUnitHint + " loads the current one"
		case !st.Enabled:
			return "warn", "the table (inet " + localguard.Table + ") is loaded, but not after the next boot: systemctl enable monopanel-guard"
		}
		return "", ""
	}
	var parts []string
	status := "ok"
	for _, name := range localguard.Services() {
		if on, err := s.accessInForce(ctx, name); !on || err != nil {
			continue
		}
		title := sharedServiceTitle[name]
		if bad, detail := amiss("every account connects to " + title + " (" + sharedServiceAddress(name) + ")"); bad != "" {
			status = worse(status, bad)
			parts = append(parts, detail)
			continue
		}
		logins, err := s.db.ListServiceAccess(ctx, name)
		if err != nil {
			continue
		}
		refused := ""
		if n := st.Refused[name]; n > 0 {
			refused = fmt.Sprintf(", and an account that is not on the list tried to (%d refused since the table was loaded): mp stack %s --allow <login> if its site needs it", n, name)
		}
		switch len(logins) {
		case 0:
			parts = append(parts, fmt.Sprintf("no account connects to %s (mp stack %s --allow <login>)%s", title, name, refused))
		case 1:
			parts = append(parts, fmt.Sprintf("of the accounts, %s alone connects to %s%s", logins[0], title, refused))
		default:
			status = worse(status, "warn")
			parts = append(parts, fmt.Sprintf("%d accounts share %s, and each of them reads and changes everything in it: %s. Take off the list those that do not use it (mp stack %s --deny <login>)%s%s", len(logins), title, strings.Join(shortList(logins, 10), ", "), name,
				map[string]string{localguard.Memcached: "; an account that must not share gets a cache of its own: mp valkey add cache --user <login>"}[name], refused))
		}
	}
	if len(parts) > 0 {
		out = append(out, check("shared services", status, strings.Join(slices.Compact(parts), "; ")))
	}
	switch c := s.loadMailConfig(ctx); {
	case !c.Installed:
	case !c.BlockDirectSMTP:
		// Off until an administrator turns it on, so it is no fault: the line
		// says what that leaves open, and what closes it.
		out = append(out, check("direct smtp", "ok", "accounts connect to port 25 of other hosts by themselves, past the mail policy and the sending limit; mp mail settings --block-direct-smtp true leaves it to root and postfix (a site that hands its mail to an outside relay on port 25 then needs 587 or 465)"))
	default:
		bad, detail := amiss("every account connects to port 25 of other hosts by itself")
		if bad == "" {
			bad, detail = "ok", "only root and postfix connect to port 25 of other hosts"
			if n := st.Refused[localguard.SMTP]; n > 0 {
				detail += fmt.Sprintf("; %d attempts refused since the table was loaded: a site that speaks to an outside relay uses port 587 or 465 (mp mail settings --block-direct-smtp=false opens 25 again)", n)
			}
		}
		out = append(out, check("direct smtp", bad, detail))
	}
	return out
}
