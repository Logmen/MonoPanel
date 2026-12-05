package api

import (
	"context"
	"errors"
	"fmt"
	"github.com/danielgtaylor/huma/v2"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/jobs"
)

const settingSELinux = "selinux.hosting"

// The panel's own policy module: what the targeted policy lacks for a hosting
// server. php-fpm writes the PHP backtrace of a slow request into the pool's
// slow log by attaching to the worker with ptrace, and its master runs as
// root in httpd_t while the worker runs as the site's account, which takes
// CAP_SYS_PTRACE; without these rules EL slow logs never get a backtrace.
// A worker gains nothing: without the capability it may only trace processes
// of its own account, and only in httpd_t.
const (
	selinuxModulePath    = "/etc/monopanel/selinux/monopanel.cil"
	selinuxModuleVersion = "1"
	settingSELinuxModule = "selinux.module"
	selinuxModule        = `; MonoPanel policy module (semodule -i): php-fpm traces slow requests.
(allow httpd_t self (capability (sys_ptrace)))
(allow httpd_t self (process (ptrace)))
`
)

// selinuxFileContexts are the labels the hosting layout needs beyond what
// the targeted policy already knows (/var/www is httpd_sys_content_t by
// default): php-fpm sockets that nginx connects to, and the per-site logs of
// panels up to 0.8.19 in data/logs (harmless now, an old directory keeps its
// label). The tree the site logs live in now follows log_dir and has a rule of
// its own: selinuxSiteLogsContext.
var selinuxFileContexts = [][2]string{
	// Everything under a site's docroot is web content, whatever the base
	// policy thinks of directories named logs or cgi-bin inside it: OpenCart
	// writes system/storage/logs/error.log, which the base rule
	// /var/www(/.*)?/logs(/.*)? turns into httpd_log_t that php-fpm may not
	// write, and restorecon would only put that label back.
	{"/var/www/[^/]+/data/www(/.*)?", "httpd_sys_content_t"},
	{"/run/monopanel(/.*)?", "httpd_var_run_t"},
	{"/var/www/[^/]+/data/logs(/.*)?", "httpd_log_t"},
	// An account's home is /var/www/<login>, web content to the policy, and a
	// ~/.ssh made there inherits httpd_sys_content_t: sshd cannot read
	// authorized_keys and key logins fail while passwords work (ozarign.kz,
	// 13.10.2026). The home itself may stay as it is; sshd passes through it.
	selinuxSSHContext,
}

// selinuxSSHContext labels the accounts' ~/.ssh the way the policy labels it
// under /home. A file made inside an existing ~/.ssh inherits the label, which
// is why the panel creates the directory with the account (sshDirSpec).
var selinuxSSHContext = [2]string{`/var/www/[^/]+/\.ssh(/.*)?`, "ssh_home_t"}

// settingSELinuxSiteLogs is the rule of the site log tree in place, so that
// it is added once per log_dir (refreshSELinuxSiteLogs).
const settingSELinuxSiteLogs = "selinux.site_logs"

// selinuxSiteLogsContext labels the site log tree the way the policy labels
// the web servers' own logs: nginx and php-fpm run in httpd_t and may append
// to httpd_log_t, not to the var_log_t a directory made under /var/log
// inherits.
func (s *Server) selinuxSiteLogsContext() [2]string {
	return [2]string{s.siteLogsRoot() + "(/.*)?", "httpd_log_t"}
}

// selinuxBooleans is the usual shared-hosting set: PHP writes into the
// document root, connects to MySQL and to the network, sends mail.
var selinuxBooleans = []string{
	"httpd_unified=1", "httpd_can_network_connect=1", "httpd_can_network_connect_db=1",
	"httpd_can_sendmail=1", "httpd_execmem=1", "httpd_setrlimit=1",
}

// selinuxHostingPolicy prepares an EL host once: the semanage tools, the
// file contexts above, the booleans, and a relabel of what exists already.
// Without SELinux it returns at once. Later directories get their label
// from the agent (restorecon after ensureDirs) and from these rules.
func (s *Server) selinuxHostingPolicy(ctx context.Context, jc *jobs.Context) error {
	if s.profile.MAC() != "selinux" {
		return nil
	}
	if v, _ := s.db.GetSetting(ctx, settingSELinux); v == selinuxPolicyVersion {
		return nil
	}
	jc.Progress(3, "SELinux policy for hosting")
	if _, err := s.agent.Pkg(ctx, "install", "policycoreutils-python-utils"); err != nil {
		return fmt.Errorf("install semanage: %w", err)
	}
	for _, fc := range append(slices.Clone(selinuxFileContexts), s.selinuxSiteLogsContext()) {
		if err := s.selinuxFileContext(ctx, fc[0], fc[1]); err != nil {
			return err
		}
	}
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "setsebool", Args: append([]string{"-P"}, selinuxBooleans...)})
	if err != nil {
		return fmt.Errorf("setsebool: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("setsebool: %s", strings.TrimSpace(res.Output))
	}
	// Relabel what is there already; a missing path is not an error.
	if _, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "restorecon", Args: []string{"-RF", s.cfg.WWWRoot, s.cfg.RunDir, "/etc/nginx", "/var/log/nginx", s.siteLogsRoot()}}); err != nil {
		return fmt.Errorf("restorecon: %w", err)
	}
	jc.Logf("selinux: file contexts for %s and the site logs in %s, booleans %s", s.cfg.RunDir, s.siteLogsRoot(), strings.Join(selinuxBooleans, " "))
	if err := s.ensureSELinuxModule(ctx); err != nil {
		return err
	}
	s.db.SetSetting(ctx, settingSELinuxSiteLogs, s.selinuxSiteLogsContext()[0]) //nolint:errcheck // only spares refreshSELinuxSiteLogs a repeat
	return s.db.SetSetting(ctx, settingSELinux, selinuxPolicyVersion)
}

// refreshSELinuxSiteLogs gives the host the rule of the site log tree, once
// (and again should log_dir change), and relabels the tree: a panel up to
// 0.8.19 kept the site logs in data/logs, and moveSiteLogs right after
// switches the sites to the tree, which nginx and php-fpm could not write
// with the var_log_t it inherits. It runs at start, every hour while the
// rule is not in place (retryMoves) — a semanage that failed, then fixed,
// lets the sites move within the hour, not at the next start of the panel —
// and before a site is applied (siteLogsRuleReady). A host never prepared
// for hosting and without sites gets the rule with the whole policy, when
// nginx or PHP is installed.
func (s *Server) refreshSELinuxSiteLogs(ctx context.Context) {
	if err := s.selinuxSiteLogsRule(ctx); err != nil {
		s.log.Warn("selinux: site logs context", "err", err)
	}
}

// selinuxSiteLogsRule is refreshSELinuxSiteLogs with the reason it failed.
// One runs at a time (siteLogsRuleMu): the jobs of an import apply their
// sites side by side, and each would run semanage and the relabel again.
func (s *Server) selinuxSiteLogsRule(ctx context.Context) error {
	if s.profile.MAC() != "selinux" {
		return nil
	}
	s.siteLogsRuleMu.Lock()
	defer s.siteLogsRuleMu.Unlock()
	fc := s.selinuxSiteLogsContext()
	if v, _ := s.db.GetSetting(ctx, settingSELinuxSiteLogs); v == fc[0] {
		return nil
	}
	if v, _ := s.db.GetSetting(ctx, settingSELinux); v == "" {
		// SELinux came on after the sites: the base policy labels a
		// data/logs under /var/www itself, nothing labels the tree. The
		// rule cannot wait for a site fix, and semanage may be missing.
		if sites, err := s.db.ListSites(ctx, 0); err != nil || len(sites) == 0 {
			return nil
		}
		if _, err := s.agent.Pkg(ctx, "install", "policycoreutils-python-utils"); err != nil {
			return fmt.Errorf("install semanage: %w", err)
		}
	}
	if err := s.selinuxFileContext(ctx, fc[0], fc[1]); err != nil {
		return err
	}
	// -i: the tree may not be there yet; the agent labels what it makes.
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "restorecon", Args: []string{"-R", "-i", s.siteLogsRoot()}, TimeoutSeconds: 120})
	if err != nil {
		return fmt.Errorf("relabel %s: %w", s.siteLogsRoot(), err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("relabel %s: %s", s.siteLogsRoot(), strings.TrimSpace(res.Output))
	}
	s.db.SetSetting(ctx, settingSELinuxSiteLogs, fc[0]) //nolint:errcheck // retried within the hour
	s.log.Info("selinux: the site logs are httpd_log_t", "dir", s.siteLogsRoot())
	return nil
}

// siteLogsRuleReady is the SELinux side of applying a site, before anything
// is written: nginx, Apache and php-fpm (httpd_t) open the site's logs in
// the tree, and without the tree's label rule those are var_log_t, which
// they may not append to — nginx serves on with its old configuration, and
// a php-fpm reload that cannot open a pool's logs stops every site of the
// branch. The rule is added first when it is not in place yet (the same
// selinuxSiteLogsRule as at start and every hour). Where it still is not,
// an enforcing host gets the reason back and nothing is applied: what runs
// now stays — for a site an older panel set up, its logs in data/logs, as
// the move of the sites' logs leaves it until the rule is there; the agent
// lets no new configuration name those, so that root opens no log in a
// directory the site's account owns. A permissive host denies nothing, and
// the relabel that comes with the rule sets its labels right.
func (s *Server) siteLogsRuleReady(ctx context.Context, logf func(string, ...any)) error {
	if err := s.siteLogsRuleMissing(ctx, logf); err != nil {
		return fmt.Errorf("%w: nginx and php-fpm could not open the site's logs there, and a php-fpm reload that cannot would stop every site of the branch, so nothing was applied, and what of the site runs stays as it was; the panel tries the rule again every hour — apply the site once it is in place", err)
	}
	return nil
}

// siteLogsRuleMissing adds the SELinux label rule of the site log tree when
// it is not in place yet and says, on an enforcing host where it still is
// not, why: what renders logs into the tree for nginx, Apache or php-fpm
// waits for it (siteLogsRuleReady, the webmail on its port). Without SELinux
// or with the rule there it is nil, and on a permissive host too, after a
// warning through logf.
func (s *Server) siteLogsRuleMissing(ctx context.Context, logf func(string, ...any)) error {
	if s.siteLogsLabelled(ctx) {
		return nil
	}
	err := s.selinuxSiteLogsRule(ctx)
	switch {
	case s.siteLogsLabelled(ctx):
		logf("selinux: %s labelled httpd_log_t (the label rule of the site log tree)", s.siteLogsRoot())
		return nil
	case err == nil:
		err = errors.New("not added")
	}
	if s.selinuxStatus().Mode != "enforcing" {
		logf("warning: the SELinux label rule of %s is not in place (%v); SELinux is permissive and denies nothing now, the panel adds the rule within the hour", s.siteLogsRoot(), err)
		return nil
	}
	return fmt.Errorf("the SELinux label rule of %s is not in place (%v)", s.siteLogsRoot(), err)
}

// ensureSELinuxModule installs the panel's policy module once per version.
func (s *Server) ensureSELinuxModule(ctx context.Context) error {
	if s.profile.MAC() != "selinux" {
		return nil
	}
	if v, _ := s.db.GetSetting(ctx, settingSELinuxModule); v == selinuxModuleVersion {
		return nil
	}
	if _, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{
		Files:  []agent.FileSpec{{Path: selinuxModulePath, Content: selinuxModule, Mode: 0o644}},
		Origin: "selinux",
	}); err != nil {
		return err
	}
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "semodule", Args: []string{"-i", selinuxModulePath}, TimeoutSeconds: 300})
	if err != nil {
		return fmt.Errorf("semodule: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("semodule: %s", strings.TrimSpace(res.Output))
	}
	return s.db.SetSetting(ctx, settingSELinuxModule, selinuxModuleVersion)
}

// refreshSELinuxModule brings the module to a host that got its hosting
// policy from an older panel, without redoing the policy and its relabel.
func (s *Server) refreshSELinuxModule(ctx context.Context) {
	if v, _ := s.db.GetSetting(ctx, settingSELinux); v == "" {
		return
	}
	if err := s.ensureSELinuxModule(ctx); err != nil {
		s.log.Warn("selinux module", "err", err)
	}
}

// selinuxPolicyVersion changes when the rules above do: a host that applied
// an older set applies the current one at the next site fix. v3: ~/.ssh.
const selinuxPolicyVersion = "v3"

// refreshSELinuxSSH brings the ~/.ssh rule of v3 to a host that applied v2,
// at start and without the full relabel of every site: the rule, a ~/.ssh
// for every account (so ssh-copy-id writes into a labelled directory) and a
// relabel of those directories only. Older or unprepared hosts wait for the
// full policy at the next site fix.
func (s *Server) refreshSELinuxSSH(ctx context.Context) {
	if s.profile.MAC() != "selinux" {
		return
	}
	if v, _ := s.db.GetSetting(ctx, settingSELinux); v != "v2" {
		return
	}
	if err := s.selinuxFileContext(ctx, selinuxSSHContext[0], selinuxSSHContext[1]); err != nil {
		s.log.Warn("selinux ~/.ssh context", "err", err)
		return
	}
	users, err := s.db.ListUsers(ctx)
	if err != nil {
		s.log.Warn("selinux ~/.ssh context", "err", err)
		return
	}
	paths := []string{}
	for _, u := range users {
		if u.Home == "" || u.Status != store.UserActive {
			continue
		}
		if _, err := s.agent.EnsureDirs(ctx, &agent.EnsureDirsRequest{Dirs: []agent.DirSpec{sshDirSpec(u.Home, u.Login)}}); err != nil {
			s.log.Warn("selinux ~/.ssh", "login", u.Login, "err", err)
			continue
		}
		paths = append(paths, path.Join(u.Home, ".ssh"))
	}
	if len(paths) > 0 {
		// -i: a directory that vanished meanwhile is not an error
		res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "restorecon", Args: append([]string{"-R", "-i"}, paths...), TimeoutSeconds: 120})
		if err != nil || res.ExitCode != 0 {
			s.log.Warn("selinux ~/.ssh relabel", "err", err)
			return
		}
	}
	s.db.SetSetting(ctx, settingSELinux, selinuxPolicyVersion) //nolint:errcheck // retried at the next start
	s.log.Info("selinux: ~/.ssh of the accounts labelled ssh_home_t", "accounts", len(paths))
}

// settingSELinuxRelabeledAt remembers the last relabel — a restorecon, or
// udp/443 labelled for HTTP/3 (ensureQUICPort): the doctor counts denials
// from then on, so a fixed label is not reported all day.
const settingSELinuxRelabeledAt = "selinux.relabeled_at"

// selinuxFileContext adds one fcontext rule, or updates it when it exists.
// Paths under an equivalence (EL9 maps /run to /var/run, EL10 the other way
// round) are refused with a hint naming the spelling semanage wants; the
// hint is followed once.
func (s *Server) selinuxFileContext(ctx context.Context, spec, label string) error {
	for attempt := 0; attempt < 2; attempt++ {
		res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "semanage", Args: []string{"fcontext", "-a", "-t", label, spec}})
		if err != nil {
			return fmt.Errorf("semanage fcontext %s: %w", spec, err)
		}
		if res.ExitCode != 0 && strings.Contains(res.Output, "already defined") {
			if res, err = s.agent.Tool(ctx, &agent.ToolRequest{Name: "semanage", Args: []string{"fcontext", "-m", "-t", label, spec}}); err != nil {
				return fmt.Errorf("semanage fcontext %s: %w", spec, err)
			}
		}
		if res.ExitCode == 0 {
			return nil
		}
		_, hint, ok := strings.Cut(res.Output, "Try adding '")
		if alt, _, found := strings.Cut(hint, "'"); ok && found && attempt == 0 && alt != spec {
			spec = alt
			continue
		}
		return fmt.Errorf("semanage fcontext %s: %s", spec, strings.TrimSpace(res.Output))
	}
	return nil
}

// selinuxHTTPPort lets nginx listen on a port outside the policy's http
// list: without the label the bind is refused and the reload fails.
func (s *Server) selinuxHTTPPort(ctx context.Context, port int) error {
	if s.profile.MAC() != "selinux" {
		return nil
	}
	return s.selinuxPortLabel(ctx, "tcp", port)
}

// selinuxPortLabel makes a port http_port_t: added, or modified where the
// policy defines the port already ("already defined") — its own type in
// the base policy, or a label an administrator gave it.
func (s *Server) selinuxPortLabel(ctx context.Context, proto string, port int) error {
	name := fmt.Sprint(port)
	if proto != "tcp" {
		name = fmt.Sprintf("%s/%d", proto, port)
	}
	args := []string{"port", "-a", "-t", "http_port_t", "-p", proto, fmt.Sprint(port)}
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "semanage", Args: args})
	if err != nil {
		return fmt.Errorf("semanage port %s: %w", name, err)
	}
	if res.ExitCode != 0 && strings.Contains(res.Output, "already defined") {
		args[1] = "-m"
		if res, err = s.agent.Tool(ctx, &agent.ToolRequest{Name: "semanage", Args: args}); err != nil {
			return fmt.Errorf("semanage port %s: %w", name, err)
		}
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("semanage port %s: %s", name, strings.TrimSpace(res.Output))
	}
	return nil
}

// selinuxEnforcePath tells the SELinux mode: "1" enforcing, "0" permissive;
// absent when SELinux is off or the kernel has none. Tests point it elsewhere.
var selinuxEnforcePath = "/sys/fs/selinux/enforce"

// selinuxConfigPath sets the mode for the next boot; tests point it elsewhere.
var selinuxConfigPath = "/etc/selinux/config"

// selinuxWarning is what the administrator reads before switching to
// permissive, and sees while it is on.
const selinuxWarning = "SELinux in permissive mode blocks nothing and only logs denials. " +
	"A compromised site can read /etc/shadow, /root, other users' home directories, mail data and databases; " +
	"postfix, dovecot, mysqld and fail2ban are no longer confined to their domains. The panel keeps working; to switch back: mp selinux enforcing."

// selinuxStatus reads the live mode and the configured one.
func (s *Server) selinuxStatus() apitypes.SELinuxStatus {
	st := apitypes.SELinuxStatus{Mode: "disabled"}
	raw, err := os.ReadFile(selinuxEnforcePath)
	if err != nil {
		return st
	}
	st.Supported = true
	st.Mode = "permissive"
	if strings.TrimSpace(string(raw)) == "1" {
		st.Mode = "enforcing"
	}
	if cfg, err := os.ReadFile(selinuxConfigPath); err == nil {
		for _, line := range strings.Split(string(cfg), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "SELINUX="); ok {
				st.Configured = strings.TrimSpace(v)
			}
		}
	}
	// the price of permissive travels with the status: shown before switching and while it is on
	st.Warning = selinuxWarning
	return st
}

type selinuxOutput struct {
	Body apitypes.SELinuxStatus
}

type selinuxInput struct {
	Body apitypes.SELinuxRequest
}

func (s *Server) registerSELinux() {
	huma.Register(s.api, huma.Operation{
		OperationID: "selinux-status", Method: http.MethodGet, Path: "/system/selinux", Summary: "SELinux mode, live and configured", Tags: []string{"system"}, Security: secured, Metadata: adminOnly,
	}, func(_ context.Context, _ *struct{}) (*selinuxOutput, error) {
		return &selinuxOutput{Body: s.selinuxStatus()}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "selinux-set", Method: http.MethodPut, Path: "/system/selinux", Summary: "Switch SELinux between enforcing and permissive, now and for the next boot", Tags: []string{"system"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *selinuxInput) (*selinuxOutput, error) {
		p := principalFrom(ctx)
		st := s.selinuxStatus()
		if !st.Supported {
			return nil, huma.Error422UnprocessableEntity("SELinux is not present on this server")
		}
		flag := map[string]string{"enforcing": "1", "permissive": "0"}[in.Body.Mode]
		if flag == "" {
			return nil, huma.Error422UnprocessableEntity("mode: enforcing or permissive")
		}
		if st.Mode != in.Body.Mode {
			res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "setenforce", Args: []string{flag}, TimeoutSeconds: 30})
			if err != nil {
				return nil, huma.Error502BadGateway(err.Error())
			}
			if res.ExitCode != 0 {
				return nil, huma.Error502BadGateway("setenforce: " + strings.TrimSpace(res.Output))
			}
		}
		if st.Configured != in.Body.Mode {
			// Keep the file's comments; only the SELINUX= line changes.
			cfg, err := os.ReadFile(selinuxConfigPath)
			if err != nil {
				cfg = []byte("# Generated by MonoPanel\nSELINUX=enforcing\nSELINUXTYPE=targeted\n")
			}
			lines := strings.Split(strings.TrimRight(string(cfg), "\n"), "\n")
			found := false
			for i, line := range lines {
				if strings.HasPrefix(strings.TrimSpace(line), "SELINUX=") {
					lines[i] = "SELINUX=" + in.Body.Mode
					found = true
				}
			}
			if !found {
				lines = append(lines, "SELINUX="+in.Body.Mode)
			}
			if _, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: selinuxConfigPath, Content: strings.Join(lines, "\n") + "\n", Mode: 0o644}}, Origin: "selinux"}); err != nil {
				return nil, huma.Error502BadGateway(err.Error())
			}
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "selinux." + in.Body.Mode, Target: "system", IP: requestInfo(ctx).IP})
		s.log.Warn("SELinux mode switched", "mode", in.Body.Mode, "by", p.Login)
		return &selinuxOutput{Body: s.selinuxStatus()}, nil
	})
}

// relabel gives a client's tree the labels the policy expects. Files copied
// with cp -a or rsync -X from /root keep admin_home_t, and a confined nginx
// answers 403 for them — the classic EL support ticket. Nothing happens
// without SELinux; a failure is logged, the operation itself succeeded.
func (s *Server) relabel(ctx context.Context, jc *jobs.Context, dir string, recursive bool) {
	if s.profile.MAC() != "selinux" {
		return
	}
	args := []string{"-F"}
	if recursive {
		args = append(args, "-R")
	}
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "restorecon", Args: append(args, dir), TimeoutSeconds: 600})
	switch {
	case err != nil:
		s.log.Warn("restorecon failed", "path", dir, "err", err)
	case res.ExitCode != 0:
		s.log.Warn("restorecon failed", "path", dir, "output", strings.TrimSpace(res.Output))
	default:
		s.db.SetSetting(ctx, settingSELinuxRelabeledAt, time.Now().UTC().Format(time.RFC3339))
		if jc != nil {
			jc.Logf("SELinux labels restored under %s", dir)
		}
	}
}

// avcRe picks the pieces of a raw audit record the panel reports: the
// process, the target (nginx records often carry only name=, not path=),
// the object class and the label the target had.
var avcRe = regexp.MustCompile(`comm="([^"]*)"|(?:path|name)="([^"]*)"|tclass=(\S+)|tcontext=\w+:\w+:(\w+):`)

// selinuxCheck is the doctor's SELinux line: the mode, and today's denials
// for the web domain (nginx and php-fpm both run as httpd_t) with the site
// the last one points at, so a 403 caused by a label is told apart from one
// caused by permissions. Nil where SELinux is not in the picture.
func (s *Server) selinuxCheck(ctx context.Context) *apitypes.Check {
	raw, err := os.ReadFile(selinuxEnforcePath)
	if err != nil {
		return nil
	}
	mode := "permissive"
	if strings.TrimSpace(string(raw)) == "1" {
		mode = "enforcing"
	}
	if mode != "enforcing" {
		// switched off on purpose (mp selinux permissive) or by hand: say so every time
		c := check("selinux", "warn", "permissive: denials are only logged, the web domain is not confined (mp selinux enforcing)")
		c.Action = "selinux.enforcing"
		return &c
	}
	// denials since the last relabel when that was today, else since midnight
	since, sinceText := []string{"today"}, "today"
	if v, _ := s.db.GetSetting(ctx, settingSELinuxRelabeledAt); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			if l := t.Local(); l.YearDay() == time.Now().YearDay() && l.Year() == time.Now().Year() {
				// ausearch reads dates in the C locale's %x form: month/day/two-digit year
				since, sinceText = []string{l.Format("01/02/06"), l.Format("15:04:05")}, "since the fix at "+l.Format("15:04")
			}
		}
	}
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "ausearch", Args: append(append([]string{"-m", "AVC", "-ts"}, since...), "--raw"), TimeoutSeconds: 30})
	if err == nil && res.ExitCode != 0 && strings.Contains(res.Output, "date") && len(since) > 1 {
		// a locale that spells dates differently: count from midnight instead
		sinceText = "today"
		res, err = s.agent.Tool(ctx, &agent.ToolRequest{Name: "ausearch", Args: []string{"-m", "AVC", "-ts", "today", "--raw"}, TimeoutSeconds: 30})
	}
	// ausearch exits 1 when nothing matched — silently in --raw mode
	nothing := res != nil && res.ExitCode == 1 && (strings.TrimSpace(res.Output) == "" || strings.Contains(res.Output, "no matches"))
	if err != nil || (res.ExitCode != 0 && !nothing) {
		c := check("selinux", "ok", mode+"; audit log not readable, denials unknown")
		return &c
	}
	denials, last, action, target := 0, "", "", ""
	for _, line := range strings.Split(res.Output, "\n") {
		if !strings.Contains(line, "avc:  denied") || !strings.Contains(line, ":httpd_t:") {
			continue
		}
		denials++
		comm, obj, class, label := "", "", "", ""
		for _, m := range avcRe.FindAllStringSubmatch(line, -1) {
			switch {
			case m[1] != "":
				comm = m[1]
			case m[2] != "":
				obj = m[2]
			case m[3] != "":
				class = m[3]
			case m[4] != "":
				label = m[4]
			}
		}
		last = fmt.Sprintf("%s → %s (%s, %s)", comm, obj, class, label)
		switch rel, ok := strings.CutPrefix(obj, strings.TrimSuffix(s.cfg.WWWRoot, "/")+"/"); {
		case ok:
			// /var/www/<login>/data/www/<domain>/...: the site to fix
			if parts := strings.SplitN(rel, "/", 5); len(parts) >= 4 && parts[1] == "data" && parts[2] == "www" {
				last += "; mp site fix " + parts[3]
				action, target = "site.fix", parts[3]
			}
		case strings.HasSuffix(label, "_home_t"):
			// copied from /root or a home directory with cp -a / rsync -X
			last += "; a file copied from a home directory — mp site fix <domain>"
			action, target = "site.fix", "*"
		}
	}
	if denials == 0 {
		c := check("selinux", "ok", mode+", no denials for the web server "+sinceText)
		return &c
	}
	c := check("selinux", "warn", fmt.Sprintf("%s; %d denial(s) for the web server %s, last: %s", mode, denials, sinceText, last))
	c.Action, c.Target = action, target
	return &c
}
