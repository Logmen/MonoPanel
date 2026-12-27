package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/buildinfo"
	"monopanel/internal/store"
)

// The source side of a migration. The panel that gives an account away only
// ever reads: it renders its own state as a bundle and streams files and
// dumps. Everything that changes anything happens on the receiving side.

const migrateScopePrefix = "migrate:"

// migrateExcludes are paths inside a home that make no sense to carry over:
// logs belong to the old server, caches rebuild themselves.
var migrateExcludes = []string{"./data/logs", "./data/tmp", "./data/.cache"}

type migrateScopeInput struct {
	Scope string `query:"scope" required:"true" doc:"user:<login>"`
}

type migrateFilesInput struct {
	Scope  string `query:"scope" required:"true"`
	Part   string `query:"part" enum:"home,mail" default:"home"`
	Domain string `query:"domain,omitempty" doc:"Mail domain for part=mail"`
	Since  string `query:"since,omitempty" doc:"RFC3339: only files newer than this (resync)"`
}

type migrateDumpInput struct {
	Scope string `query:"scope" required:"true"`
	DB    string `query:"db" required:"true" pattern:"^[a-z0-9_][a-z0-9_-]{0,63}$"`
}

type migrateBundleOutput struct {
	Body *apitypes.MigrationBundle
}

type migrateGrantInput struct {
	Body apitypes.MigrationGrantRequest
}

type migrateGrantOutput struct {
	Body apitypes.MigrationGrantResponse
}

// migrateLogin resolves the scope and checks that the caller may have it: a
// grant token carries exactly one scope and is good for nothing else.
func (s *Server) migrateLogin(ctx context.Context, scope string) (*store.User, error) {
	kind, login, ok := strings.Cut(strings.TrimSpace(scope), ":")
	if !ok || kind != "user" || login == "" {
		return nil, huma.Error422UnprocessableEntity("only a user:<login> scope can be migrated so far")
	}
	// The administrator role is required in every case: a grant token belongs
	// to the administrator who issued it, and the scope only narrows it to one
	// account. A scope alone proves nothing — it is a string in a token row.
	p := principalFrom(ctx)
	if p.Role != store.RoleAdmin {
		return nil, huma.Error403Forbidden("administrator role required")
	}
	if len(p.Scopes) > 0 {
		allowed := false
		for _, sc := range p.Scopes {
			if sc == store.MigrationScope(login) {
				allowed = true
			}
		}
		if !allowed {
			return nil, huma.Error403Forbidden("the token was issued for another scope")
		}
	}
	u, err := s.db.GetUserByLogin(ctx, login)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("account " + login + " not found")
	}
	return u, err
}

// duBytes asks the host how much a directory weighs; a failure is not fatal,
// the number is only shown to a human before the copy starts.
func (s *Server) duBytes(ctx context.Context, dir string) int64 {
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "du", Args: []string{"-sb", dir}, TimeoutSeconds: 120})
	if err != nil || res.ExitCode != 0 {
		return 0
	}
	fields := strings.Fields(res.Output)
	if len(fields) == 0 {
		return 0
	}
	n, _ := strconv.ParseInt(fields[0], 10, 64)
	return n
}

// buildMigrationBundle renders everything the panel knows about an account.
func (s *Server) buildMigrationBundle(ctx context.Context, u *store.User, withSecrets bool) (*apitypes.MigrationBundle, error) {
	b := &apitypes.MigrationBundle{
		Panel: buildinfo.Version, Family: string(s.profile.Family()), Scope: "user:" + u.Login,
		Generated: time.Now().UTC(), User: u, SiteNginx: map[string]string{},
		Sizes: apitypes.MigrationSizes{Databases: map[string]int64{}},
	}
	if info, err := s.agent.SystemInfo(ctx); err == nil {
		b.Hostname = info.Hostname
	}
	var err error
	if b.Sites, err = s.db.ListSites(ctx, u.ID); err != nil {
		return nil, err
	}
	for _, site := range b.Sites {
		if n, err := s.siteNginx(ctx, site); err == nil && strings.TrimSpace(n.Custom) != "" {
			b.SiteNginx[site.Domain] = n.Custom
		}
	}
	if b.Databases, err = s.db.ListDatabases(ctx, u.ID); err != nil {
		return nil, err
	}
	// A database names its site by the domain (Site), never by this
	// server's id, which means nothing to the receiving one; a database
	// without a site names none, and arrives without one.
	for _, d := range b.Databases {
		d.SiteID = nil
	}
	b.DatabaseSites = true
	b.DatabaseGrants = databaseGrants(b.Databases, func(name, host string) ([]string, error) { return s.showGrants(ctx, name, host) })
	_, totp, err := s.db.TOTP(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	b.TOTPEnabled = &totp
	if b.Cron, err = s.db.ListCronJobs(ctx, u.ID); err != nil {
		return nil, err
	}
	if b.Apps, err = s.db.ListApps(ctx, u.ID); err != nil {
		return nil, err
	}
	for _, a := range b.Apps {
		if a.EnvErr() != nil {
			// It must not arrive as an app without variables.
			return nil, huma.Error409Conflict(appEnvUnreadable(a).Error())
		}
		if !withSecrets {
			a.Env = envNames(a.Env)
		}
	}
	if b.Valkey, err = s.db.ListValkey(ctx, u.ID); err != nil {
		return nil, err
	}
	if b.MailDomains, err = s.db.ListMailDomains(ctx, u.ID); err != nil {
		return nil, err
	}
	if b.Mailboxes, err = s.db.ListMailboxes(ctx, 0, u.ID); err != nil {
		return nil, err
	}
	// The plan shows each mailbox's size: measured now, as the list does.
	s.refreshMailboxSizes(ctx, b.Mailboxes)
	if b.MailAliases, err = s.db.ListMailAliases(ctx, 0, u.ID); err != nil {
		return nil, err
	}

	// Сертификаты едут файлами: пока DNS смотрит на старый сервер, ACME на
	// новом выпустить ничего не сможет, а HTTPS рваться не должен.
	b.Certificates = []apitypes.MigrationCert{}
	seen := map[string]bool{}
	for _, site := range b.Sites {
		for _, name := range append([]string{site.Domain}, site.Aliases...) {
			c, err := s.db.GetCertificateByName(ctx, name)
			if err != nil || seen[c.Name] || c.Status != store.CertValid || c.CertPath == "" {
				continue
			}
			// Left from another account's site of this name: neither it nor
			// its key goes along, unless the site is served by it.
			if (site.CertificateID == nil || *site.CertificateID != c.ID) && !s.certOwnerFits(ctx, c, site) {
				continue
			}
			seen[c.Name] = true
			mc := apitypes.MigrationCert{Name: c.Name, Names: c.Names, Kind: c.Kind, AutoRenew: c.AutoRenew, NotAfter: c.NotAfter}
			if c.CA != "" {
				mc.CA, mc.DirectoryURL = c.CA, c.DirectoryURL
			}
			if _, cerr := os.Stat(c.CertPath); cerr == nil {
				if _, kerr := os.Stat(c.KeyPath); kerr == nil {
					mc.Files = true
				}
			}
			if withSecrets {
				cert, cerr := os.ReadFile(c.CertPath)
				key, kerr := os.ReadFile(c.KeyPath)
				if cerr != nil || kerr != nil {
					b.Notes = append(b.Notes, "certificate "+c.Name+" cannot be read and will arrive without its files")
				} else {
					mc.Cert, mc.Key = string(cert), string(key)
				}
			}
			b.Certificates = append(b.Certificates, mc)
		}
	}

	home := s.homeOf(u)
	b.Sizes.FilesBytes = s.duBytes(ctx, home)
	shares, err := s.db.ListShares(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	for _, name := range s.sharesInHome(u, shares) {
		// du walked into the mounted folder; its files stay behind.
		b.Sizes.FilesBytes = max(b.Sizes.FilesBytes-s.duBytes(ctx, home+"/"+name), 0)
	}
	for _, d := range b.Databases {
		b.Sizes.Databases[d.Name] = d.SizeBytes
	}
	for _, d := range b.MailDomains {
		b.Sizes.MailBytes += s.duBytes(ctx, mailBase+"/"+d.Name)
	}
	if len(b.Apps) > 0 {
		b.Notes = append(b.Notes, "app services will arrive switched off: check their environment and ports by hand")
	}
	if len(b.Valkey) > 0 {
		b.Notes = append(b.Notes, "Valkey instances will arrive without data: the cache and sessions start from scratch")
	}
	b.Notes = append(b.Notes, "site logs and the data/tmp directory are not moved")
	if len(shares) > 0 {
		list := make([]string, len(shares))
		for i, sh := range shares {
			list[i] = sh.Name + " (" + sh.Path + " of " + sh.Domain + ")"
		}
		b.Notes = append(b.Notes, "folders that sites of other accounts share with this one are not moved, their files go with those sites: "+strings.Join(list, ", ")+"; give the account its access on the new server again with mp user share add")
	}

	if withSecrets {
		sec := &apitypes.MigrationSecrets{
			PanelPassword: u.PasswordHash,
			Mailboxes:     map[string]string{},
			DKIM:          map[string]string{},
			DBUsers:       map[string]string{},
		}
		if sh, err := s.agent.UnixShadow(ctx, u.Login); err == nil && sh.Hash != "" {
			sec.UnixShadow = sh.Hash
		} else if u.UnixUID != nil {
			b.Notes = append(b.Notes, "could not read the unix account's password: the SFTP password will have to be set again")
		}
		for _, box := range b.Mailboxes {
			full, err := s.db.GetMailbox(ctx, box.Address)
			if err == nil {
				sec.Mailboxes[box.Address] = full.PasswordHash
			}
		}
		for _, d := range b.MailDomains {
			if d.DKIMKeyEnc == "" || s.secrets == nil {
				continue
			}
			if pem, err := s.secrets.Decrypt(d.DKIMKeyEnc); err == nil {
				sec.DKIM[d.Name] = pem
			}
		}
		for _, d := range b.Databases {
			for _, acc := range d.Users {
				if create, err := s.showCreateUser(ctx, acc.Name, acc.Host); err == nil {
					sec.DBUsers[acc.Name+"@"+acc.Host] = create
				}
			}
		}
		b.Secrets = sec
	}
	return b, nil
}

// sharesInHome are the names, in the home of u, of the shared folders mounted
// there: those of an account without a shell. One with a shell has a symlink
// in its place, which leads out of the home and is not followed.
func (s *Server) sharesInHome(u *store.User, shares []*store.Share) []string {
	var names []string
	for _, sh := range shares {
		if name, ok := strings.CutPrefix(s.shareBindFor(u, sh.Name, u.Shell).mount, s.homeOf(u)+"/"); ok {
			names = append(names, name)
		}
	}
	return names
}

// envNames keeps the names of an app service's variables: their values are
// passwords and keys as often as not, and only /migrate/state carries those.
// Each stays a KEY=value pair with no value — a receiving panel, an older one
// too, refuses an app whose environment is anything else.
func envNames(env []string) []string {
	out := make([]string, 0, len(env))
	for _, e := range env {
		name, _, _ := strings.Cut(e, "=")
		out = append(out, name+"=")
	}
	return out
}

// migrateFinishID is the one operation besides reading that a grant token
// opens: it ends itself.
const migrateFinishID = "migrate-finish"

func (s *Server) registerMigrateSource() {
	huma.Register(s.api, huma.Operation{
		OperationID: "migrate-grant", Method: http.MethodPost, Path: "/migrate/grant", Summary: "Allow another panel to take an account", Tags: []string{"migrate"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *migrateGrantInput) (*migrateGrantOutput, error) {
		p := principalFrom(ctx)
		u, err := s.migrateLogin(ctx, in.Body.Scope)
		if err != nil {
			return nil, err
		}
		hours := in.Body.Hours
		if hours == 0 {
			hours = 24
		}
		// root по локальному сокету аккаунта не имеет: токен принадлежит
		// единственному администратору, как и в mp token create.
		owner := p.UserID
		if owner == 0 {
			all, err := s.db.ListUsers(ctx)
			if err != nil {
				return nil, err
			}
			admins := []*store.User{}
			for _, a := range all {
				if a.Role == store.RoleAdmin {
					admins = append(admins, a)
				}
			}
			if len(admins) != 1 {
				return nil, huma.Error422UnprocessableEntity("there is more than one administrator: issue the token from the panel, not as root")
			}
			owner = admins[0].ID
		}
		term, err := s.callerTerm(ctx, p)
		if err != nil {
			return nil, err
		}
		if err := s.confirmForToken(ctx, p, in.Body.CurrentPassword, "migrate.grant", u.Login); err != nil {
			return nil, err
		}
		plain, err := auth.NewToken(24)
		if err != nil {
			return nil, err
		}
		exp := time.Now().Add(time.Duration(hours) * time.Hour)
		exp = *notAfter(&exp, term)
		rec := &store.APIToken{
			UserID: owner, Name: "migration " + u.Login, Hash: auth.HashToken(plain),
			Scopes: []string{store.MigrationScope(u.Login)}, ExpiresAt: &exp,
		}
		if err := s.db.CreateAPIToken(ctx, rec); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "migrate.grant", Target: u.Login, IP: requestInfo(ctx).IP, Details: map[string]any{"hours": hours}})
		return &migrateGrantOutput{Body: apitypes.MigrationGrantResponse{
			Token: plain, Scope: "user:" + u.Login, ExpiresAt: exp,
			// Without the token: a command line is there for every account
			// of the machine to read, and stays in the shell's history.
			Command: fmt.Sprintf("mp migrate plan --source https://%s --scope user:%s --token-stdin", s.panelAddress(ctx), u.Login),
		}}, nil
	})

	// The token opens the account's password hashes, keys, files and
	// databases: once they are on the other panel, nobody needs it any more.
	huma.Register(s.api, huma.Operation{
		OperationID: migrateFinishID, Method: http.MethodDelete, Path: "/migrate/grant", Summary: "The account has moved: revoke the grant token the request came with", Tags: []string{"migrate"}, Security: secured, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, _ *struct{}) (*struct{}, error) {
		p := principalFrom(ctx)
		if p.TokenID == 0 || len(p.Scopes) != 1 || !isMigrationScope(p.Scopes[0]) {
			return nil, huma.Error422UnprocessableEntity("only a token that hands over one account (mp migrate grant) ends this way; mp token revoke <id> ends any other")
		}
		if _, err := s.db.DeleteAPIToken(ctx, p.TokenID, p.UserID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "token.revoke", Target: p.TokenName, IP: requestInfo(ctx).IP, Details: map[string]any{"id": p.TokenID, "reason": "the account has moved"}})
		return nil, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrate-plan-source", Method: http.MethodGet, Path: "/migrate/plan", Summary: "What this panel is ready to hand over (no secrets)", Tags: []string{"migrate"}, Security: secured,
	}, func(ctx context.Context, in *migrateScopeInput) (*migrateBundleOutput, error) {
		u, err := s.migrateLogin(ctx, in.Scope)
		if err != nil {
			return nil, err
		}
		b, err := s.buildMigrationBundle(ctx, u, false)
		if err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: principalFrom(ctx).Login, Action: "migrate.plan", Target: u.Login, IP: requestInfo(ctx).IP})
		return &migrateBundleOutput{Body: b}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrate-state", Method: http.MethodGet, Path: "/migrate/state", Summary: "Full state including password hashes and keys", Tags: []string{"migrate"}, Security: secured,
	}, func(ctx context.Context, in *migrateScopeInput) (*migrateBundleOutput, error) {
		u, err := s.migrateLogin(ctx, in.Scope)
		if err != nil {
			return nil, err
		}
		b, err := s.buildMigrationBundle(ctx, u, true)
		if err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: principalFrom(ctx).Login, Action: "migrate.state", Target: u.Login, IP: requestInfo(ctx).IP})
		return &migrateBundleOutput{Body: b}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrate-files", Method: http.MethodGet, Path: "/migrate/files", Summary: "Stream the account files as a tar", Tags: []string{"migrate"}, Security: secured,
	}, func(ctx context.Context, in *migrateFilesInput) (*huma.StreamResponse, error) {
		u, err := s.migrateLogin(ctx, in.Scope)
		if err != nil {
			return nil, err
		}
		dir := s.homeOf(u)
		excludes := slices.Clone(migrateExcludes)
		if in.Part != "mail" {
			// A folder a site of another account shares with this one is
			// mounted in its home; the grant is for this account's files.
			shares, err := s.db.ListShares(ctx, u.ID)
			if err != nil {
				return nil, err
			}
			for _, name := range s.sharesInHome(u, shares) {
				excludes = append(excludes, "./"+name)
			}
		} else {
			domain, derr := s.db.GetMailDomain(ctx, in.Domain)
			if derr != nil || domain.UserID != u.ID {
				return nil, huma.Error404NotFound("the mail domain does not belong to this account")
			}
			dir, excludes = mailBase+"/"+domain.Name, nil
		}
		args := []string{"--create", "--file", "-", "--directory", dir, "--sparse", "--warning=no-file-changed", "--warning=no-file-removed"}
		for _, e := range excludes {
			args = append(args, "--exclude="+e)
		}
		if in.Since != "" {
			t, perr := time.Parse(time.RFC3339, in.Since)
			if perr != nil {
				return nil, huma.Error422UnprocessableEntity("since: expected a time in RFC3339 format")
			}
			args = append(args, "--newer-mtime="+t.UTC().Format("2006-01-02 15:04:05"))
		}
		args = append(args, ".")
		details := map[string]any{"part": in.Part}
		if in.Part == "mail" {
			details["domain"] = in.Domain
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: principalFrom(ctx).Login, Action: "migrate.files", Target: u.Login, IP: requestInfo(ctx).IP, Details: details})
		if in.Part == "mail" {
			// Only a directory known not to be there: of one the agent could
			// not get to (Blocked) tar says why, and no mail is left behind
			// unnoticed.
			if st, err := s.agent.Stat(ctx, dir); err == nil && len(st.Entries) == 1 && !st.Entries[0].Exists && st.Entries[0].Blocked == "" {
				return &huma.StreamResponse{Body: emptyArchive}, nil
			}
		}
		return &huma.StreamResponse{Body: func(hctx huma.Context) {
			s.streamToReceiver(ctx, hctx, "application/x-tar", &agent.StreamRequest{Name: "tar", Args: args}, "migrate: files stream", "scope", in.Scope, "part", in.Part)
		}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrate-dump", Method: http.MethodGet, Path: "/migrate/dump", Summary: "Stream a database dump", Tags: []string{"migrate"}, Security: secured,
	}, func(ctx context.Context, in *migrateDumpInput) (*huma.StreamResponse, error) {
		u, err := s.migrateLogin(ctx, in.Scope)
		if err != nil {
			return nil, err
		}
		db, err := s.db.GetDatabaseByName(ctx, in.DB)
		if err != nil || db.UserID != u.ID {
			return nil, huma.Error404NotFound("the database does not belong to this account")
		}
		// The receiving side loads the dump as the database's own account:
		// GTID lines (a server with gtid_mode=ON) would need SUPER there and
		// mean nothing to a fresh database.
		// --comments and --skip-compact: the last line of a whole dump is a
		// comment, and an option file of this server may switch those off.
		args := []string{"--protocol=socket", "--single-transaction", "--routines", "--triggers", "--events", "--set-gtid-purged=OFF", "--comments", "--skip-compact", "--databases", db.Name}
		s.db.Audit(ctx, store.AuditEntry{Actor: principalFrom(ctx).Login, Action: "migrate.dump", Target: u.Login, IP: requestInfo(ctx).IP, Details: map[string]any{"db": db.Name}})
		return &huma.StreamResponse{Body: func(hctx huma.Context) {
			s.streamToReceiver(ctx, hctx, "application/sql", &agent.StreamRequest{Name: "mysqldump", Args: args}, "migrate: dump stream", "db", db.Name)
		}}, nil
	})
}

// showCreateUser returns a CREATE USER statement the target can replay. The
// hash of caching_sha2_password holds a binary salt, which the text output
// of the mysql client mangles; since 8.0.17 the server prints such hashes
// as a hex literal when asked, and that survives any transport.
func (s *Server) showCreateUser(ctx context.Context, name, host string) (string, error) {
	show := "SHOW CREATE USER " + sqlAccount(name, host) + ";"
	out, err := s.mysqlExec(ctx, "SET SESSION print_identified_with_as_hex = ON;\n"+show)
	if err != nil {
		// A server without the variable: plain text, fine for the
		// printable hashes of mysql_native_password.
		out, err = s.mysqlExec(ctx, show)
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}
