package api

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha512"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"text/template"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/jobs"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

// A CMS is installed the way its vendor documents it, only without the
// clicking: the distribution comes from the vendor, lands in the docroot as
// the client, and the CMS's own installer (wp-cli for WordPress, the CLI
// installers of Joomla and OpenCart, the web wizard of Bitrix) sets it up
// against a database made for it. The site gets the matching preset first.

const (
	// wpPermalinks is the structure WordPress's install picks when its
	// check of pretty permalinks passes (wp_install_maybe_enable_pretty_permalinks).
	wpPermalinks = "/%year%/%monthnum%/%day%/%postname%/"
	wpCLIPhar    = "/usr/local/lib/monopanel/wp-cli.phar"
	wpCLIURL     = "https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar"
)

type cmsDef struct {
	ID, Name, Preset, Source, Notes, AdminPath string
	// Installer is a file of the CMS's own installer, from the docroot.
	Installer string
	Editions  []string
}

var cmsCatalog = []cmsDef{
	{ID: "wordpress", Name: "WordPress", Preset: presetWordPress, Source: "wordpress.org (latest), wp-cli from wp-cli.org", AdminPath: "wp-admin/", Installer: "wp-admin/install.php", Notes: "Pretty permalinks (/%year%/%monthnum%/%day%/%postname%/) are switched on, the preset serves them; no e-mail is sent to the administrator."},
	{ID: "joomla", Name: "Joomla", Preset: presetJoomla, Source: "github.com/joomla/joomla-cms, latest release", AdminPath: "administrator/", Installer: "installation/index.php", Notes: "The installation/ directory is removed after the install."},
	{ID: "opencart", Name: "OpenCart", Preset: presetOpenCart, Source: "github.com/opencart/opencart, latest release", AdminPath: "admin/", Installer: "install/index.php", Notes: "The install/ directory is removed after the install; the preset closes storage/."},
	{ID: "bitrix", Name: "1C-Bitrix", Preset: presetBitrix, Source: "1c-bitrix.ru, trial edition: start, standard, small_business or business", AdminPath: "bitrix/admin/", Installer: "bitrix/modules/main/install/wizard/wizard.php", Editions: []string{"start", "standard", "small_business", "business"},
		Notes: "A trial version, registered on 1c-bitrix.ru in the site administrator's name. By default the Marketplace clean install goes in (no demo site); demo is the demo site from the distribution; a Marketplace solution id can be given instead. The licence key is entered later in the Bitrix settings, and the edition must match the key."},
}

func cmsByID(id string) *cmsDef {
	for i := range cmsCatalog {
		if cmsCatalog[i].ID == id {
			return &cmsCatalog[i]
		}
	}
	return nil
}

// cmsPayload is the job's brief; the passwords travel encrypted, the job
// table is not the place for them in the clear.
type cmsPayload struct {
	SiteID int64 `json:"site_id"`
	// Domain is the site's name when the install was queued: a row by
	// another name under SiteID is not the site asked for (siteGone).
	Domain           string `json:"domain,omitempty"`
	CMS              string `json:"cms"`
	Title            string `json:"title"`
	AdminLogin       string `json:"admin_login"`
	AdminEmail       string `json:"admin_email"`
	AdminPasswordEnc string `json:"admin_password_enc"`
	Edition          string `json:"edition,omitempty"`
	Solution         string `json:"solution,omitempty"`
	Database         string `json:"database"`
	DBPasswordEnc    string `json:"db_password_enc"`
	Force            bool   `json:"force,omitempty"`
	// ReuseDatabase: Database is the one this site's CMS already had, and the
	// forced reinstall empties it; any other database is never dropped.
	ReuseDatabase bool `json:"reuse_database,omitempty"`
	ApplyPreset   bool `json:"apply_preset,omitempty"`
	// PresetWas is the site's preset before the install gave it the CMS's
	// (ApplyPreset): a refused install puts it back.
	PresetWas string `json:"preset_was,omitempty"`
	// Noted: the install is noted on the site while it is unfinished, and
	// takes back what it made when it fails (cms_unfinished.go). Those asked
	// for before 0.9.18 did neither: the doctor looks for what they left.
	Noted bool `json:"noted,omitempty"`
}

// Test hooks: the downloads and the release lookup.
var (
	cmsFetch      = fetchStream
	cmsFetchBytes = fetchBytesN
	cmsLatestTag  = githubLatestTag
)

type cmsListOutput struct {
	Body []apitypes.CMSInfo
}

type cmsInstallInput struct {
	Domain string `path:"domain"`
	Body   apitypes.CMSInstallRequest
}

type cmsInstallOutput struct {
	Status int
	Body   apitypes.CMSInstallResult
}

func (s *Server) registerCMS() {
	huma.Register(s.api, huma.Operation{
		OperationID: "cms-list", Method: http.MethodGet, Path: "/cms", Summary: "CMS the panel can install into a site", Tags: []string{"sites"}, Security: secured,
	}, func(_ context.Context, _ *struct{}) (*cmsListOutput, error) {
		out := make([]apitypes.CMSInfo, 0, len(cmsCatalog))
		for _, d := range cmsCatalog {
			out = append(out, apitypes.CMSInfo{ID: d.ID, Name: d.Name, Preset: d.Preset, Source: d.Source, Editions: d.Editions, Notes: d.Notes})
		}
		return &cmsListOutput{Body: out}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "sites-cms-install", Method: http.MethodPost, Path: "/sites/{domain}/cms", Summary: "Install a CMS into the site (async): preset, database, files, the CMS's own installer", Tags: []string{"sites"}, Security: secured, DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *cmsInstallInput) (*cmsInstallOutput, error) {
		p := principalFrom(ctx)
		site, err := s.loadSiteFor(ctx, in.Domain)
		if err != nil {
			return nil, err
		}
		def := cmsByID(in.Body.CMS)
		if def == nil {
			return nil, huma.Error422UnprocessableEntity("unknown CMS: " + in.Body.CMS)
		}
		if site.Mode == store.ModeProxy {
			return nil, huma.Error422UnprocessableEntity("a proxy site has no PHP to run a CMS")
		}
		if site.Status == store.SiteSuspended {
			return nil, huma.Error422UnprocessableEntity("the site is suspended")
		}
		if err := s.checkPHPInstalled(ctx, site.PHPVersion); err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		owner, err := s.db.GetUserByID(ctx, site.UserID)
		if err != nil {
			return nil, err
		}
		// Asked before anything is made; the job asks again under the
		// site's lock (cmsSiteStays).
		if err := siteOwnerStays(site, owner); err != nil {
			return nil, err
		}
		if owner.UnixUID == nil {
			return nil, huma.Error422UnprocessableEntity("the owner has no unix account yet")
		}
		inst, err := s.dbInstance(ctx)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity("a database server is required: " + err.Error())
		}
		// The installer's database follows the owner's sites: one on PHP
		// below 7.4 needs mysql_native_password, and switching that on
		// restarts MySQL for every site — the administrators' call, as in
		// POST /databases.
		if err := s.legacyAuthAllowed(ctx, p, inst, owner, nil); err != nil {
			return nil, err
		}
		if s.secrets == nil {
			return nil, huma.Error500InternalServerError("the encryption key is unavailable")
		}
		if def.Editions == nil && (in.Body.Edition != "" || in.Body.Solution != "") {
			return nil, huma.Error422UnprocessableEntity(def.Name + " has no editions or solutions to choose")
		}
		if in.Body.Solution != "" && !cmsSolutionRe.MatchString(in.Body.Solution) {
			return nil, huma.Error422UnprocessableEntity("solution: clean, demo or a marketplace id like vendor.solution")
		}
		// the installers take these as arguments, and no argument holds a NUL
		for _, v := range []string{in.Body.Title, in.Body.AdminPassword, in.Body.AdminEmail} {
			if strings.ContainsRune(v, 0) {
				return nil, huma.Error422UnprocessableEntity("title, admin_password and admin_email cannot contain a NUL character")
			}
		}
		login := in.Body.AdminLogin
		if login == "" {
			login = "admin"
		}
		password, generated := in.Body.AdminPassword, false
		if password == "" {
			// 16 characters satisfy every CMS at once (Joomla wants 12+, OpenCart at most 20)
			password, _ = auth.NewPassword(16)
			generated = true
		}
		email := in.Body.AdminEmail
		if email == "" {
			email = owner.Email
		}
		if email == "" {
			email = "admin@" + site.Domain
		}
		if err := cmsEmailError(email); err != nil {
			if in.Body.AdminEmail == "" {
				err = fmt.Errorf("%w; give the administrator another one (admin_email)", err)
			}
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		title := in.Body.Title
		if title == "" {
			title = site.Domain
		}
		// A forced reinstall starts over with an empty database only when it is
		// the one the panel made for this site's CMS. A database that merely has
		// the name — another site's, one made by hand — is never dropped: the
		// CMS then gets a new one.
		reuse := in.Body.Force && site.CMS == def.ID && site.CMSDatabase != "" && s.ownsDatabase(ctx, owner, site.CMSDatabase)
		dbName := site.CMSDatabase
		if !reuse {
			name, err := s.freeDatabaseName(ctx, owner, def.ID)
			if err != nil {
				return nil, err
			}
			dbName = name
		}
		// One install at a time: a second one would be refused by the files of
		// the first, or with force take them away under it. The gate keeps
		// two requests from both finding none.
		s.cmsGate.Lock()
		defer s.cmsGate.Unlock()
		if id, err := s.cmsJobOf(ctx, site.ID); err != nil {
			return nil, err
		} else if id != 0 {
			return nil, huma.Error409Conflict(fmt.Sprintf("a CMS is being installed into the site already (job #%d): wait for its end; nothing was changed", id))
		}
		dbPassword, _ := auth.NewPassword(20)
		pwEnc, err := s.secrets.Encrypt(password)
		if err != nil {
			return nil, err
		}
		dbEnc, err := s.secrets.Encrypt(dbPassword)
		if err != nil {
			return nil, err
		}
		payload := cmsPayload{SiteID: site.ID, Domain: site.Domain, CMS: def.ID, Title: title, AdminLogin: login, AdminEmail: email, AdminPasswordEnc: pwEnc, Edition: in.Body.Edition, Solution: in.Body.Solution, Database: dbName, DBPasswordEnc: dbEnc, Force: in.Body.Force, ReuseDatabase: reuse, Noted: true}
		// Without force a docroot with files of the site's own refuses the
		// install, and nothing changes: not the preset either, whose rules a
		// live site keeps (the WordPress preset's closed xmlrpc.php and its
		// uploads without PHP). The job looks again under the site's lock
		// and puts the preset back should files have come since; an answer
		// the agent cannot give here is left to it.
		if !in.Body.Force {
			if _, entries, placeholder, err := s.cmsDocroot(ctx, owner, s.layoutFor(site, owner), site.Domain); err == nil && len(entries) > 0 && !placeholder {
				return nil, huma.Error409Conflict(cmsDocrootFull(s.layoutFor(site, owner), len(entries)).Error() + "; nothing was changed")
			}
		}
		if site.Preset != def.Preset {
			// The preset alone: a change made to the site since it was read
			// above stays (UpdateSiteChanges).
			was := site.Clone()
			site.Preset = def.Preset
			if err := s.poolChange(ctx, p, owner, was, site); err != nil {
				return nil, err
			}
			if err := s.writeSiteChange(ctx, was, site); err != nil {
				return nil, err
			}
			payload.ApplyPreset, payload.PresetWas = true, was.Preset
		}
		job, err := s.jobs.Enqueue(ctx, "site.cms", payload, jobs.WithLockKey("site:"+site.Domain), jobs.WithRequestedBy(p.Login))
		if err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "site.cms", Target: site.Domain, IP: requestInfo(ctx).IP, Details: map[string]any{"cms": def.ID, "database": dbName}})
		out := apitypes.CMSInstallResult{JobID: job.ID, CMS: def.ID, AdminURL: s.siteURL(ctx, site) + "/" + def.AdminPath, AdminLogin: login, AdminEmail: email, Database: dbName}
		if generated {
			out.AdminPassword = password
		}
		return &cmsInstallOutput{Status: http.StatusAccepted, Body: out}, nil
	})
}

// siteURL is how the site is reached: https once it has a certificate.
func (s *Server) siteURL(ctx context.Context, site *store.Site) string {
	if s.certForSite(ctx, site) != nil {
		return "https://" + site.Domain
	}
	return "http://" + site.Domain
}

// freeDatabaseName is <login>_<cms>, with a number when that is taken: by a
// record of the panel, or in MySQL without one — a schema or a localhost
// account made by hand or left over, which createDatabase refuses to take
// over. The installer picks the name itself, so it goes on to the next one:
// the job would fail at its database step otherwise, after the preset and
// the emptied docroot, and every retry would pick the same name again.
func (s *Server) freeDatabaseName(ctx context.Context, owner *store.User, cms string) (string, error) {
	base := owner.Login + "_" + cms
	if len(base) > 32 {
		return "", huma.Error422UnprocessableEntity("login_cms exceeds MySQL's 32-character account limit")
	}
	for i := 0; i < 20; i++ {
		name := base
		if i > 0 {
			name = fmt.Sprintf("%s%d", base, i+1)
		}
		if _, err := s.db.GetDatabaseByName(ctx, name); errors.Is(err, store.ErrNotFound) {
			// Nor a database account of another account by that name
			// (migrations keep the source's account names).
			taken, err := s.dbNameTaken(ctx, owner, name)
			if err != nil {
				return "", err
			}
			if taken {
				continue
			}
			have, err := s.mysqlHas(ctx, name)
			if err != nil {
				return "", huma.Error502BadGateway("database server: " + err.Error())
			}
			if !have.schema && !have.account {
				return name, nil
			}
		} else if err != nil {
			return "", err
		}
	}
	return "", huma.Error422UnprocessableEntity("too many " + cms + " databases already; remove the ones no site uses")
}

// ownsDatabase tells whether name is one of the account's databases in the panel.
func (s *Server) ownsDatabase(ctx context.Context, owner *store.User, name string) bool {
	db, err := s.db.GetDatabaseByName(ctx, name)
	return err == nil && db.UserID == owner.ID
}

// jobSiteCMS does the install: an empty docroot, the site closed to visitors
// with the CMS's preset, the database, the files, the installer, the record,
// and the site open again.
func (s *Server) jobSiteCMS(ctx context.Context, jc *jobs.Context) (err error) {
	var p cmsPayload
	if err := json.Unmarshal(jc.Payload, &p); err != nil {
		return err
	}
	// An install that ends before the CMS is there leaves nothing of itself,
	// the preset the request gave the site included (cmsUndo). This runs
	// after the site's lock below is let go (deferred before it), and not
	// for an install a shutdown broke off (as siteFail): the runner queues
	// the job again after the restart, and its run starts over — with the
	// CMS's preset the site still has, since the old one put back here would
	// be what the CMS is installed and recorded with. The site stays closed
	// until then.
	installed := false
	defer func() {
		if err != nil && !installed && !errors.Is(ctx.Err(), context.Canceled) {
			s.cmsUndo(ctx, jc, p)
		}
	}()
	def := cmsByID(p.CMS)
	if def == nil {
		return errors.New("unknown CMS " + p.CMS)
	}
	adminPassword, err := s.secrets.Decrypt(p.AdminPasswordEnc)
	if err != nil {
		return fmt.Errorf("decrypt the administrator password: %w", err)
	}
	dbPassword, err := s.secrets.Decrypt(p.DBPasswordEnc)
	if err != nil {
		return fmt.Errorf("decrypt the database password: %w", err)
	}

	// The install changes the site's configuration and docroot, the owner's
	// databases and the files in the home, under the site's lock — the one
	// the removal of a site's configuration takes, site.delete's and
	// user.delete's for each of the account's sites (removeSiteConfig) —
	// with the site and its owner read under it. A removal that came first
	// left them being removed, or gone: the install stops before it empties
	// the docroot, makes a database after the account's were dropped, or
	// unpacks root's files into a home on its way out. One that comes later
	// waits for the install and then takes away what it made: the files with
	// the site or the home, the database recorded as the owner's with the
	// account's (user.delete lists the databases once it is past the sites).
	// Unlike the webmail's, the download is inside: it streams straight into
	// the unpack. The lock holds back only the jobs of other keys that touch
	// the site — its account's removal, which has to wait, the webmail's
	// work in its tree (the webmail looks again under the lock whether the
	// site holds files of its own, so it is not unpacked over the CMS), and
	// the rare move of its address or its Apache; the site's own jobs wait
	// for the install anyway, under its job lock.
	defer s.lockSite(p.SiteID)()
	site, owner, err := s.cmsSiteStays(ctx, p.SiteID, p.Domain)
	if err != nil {
		return err
	}
	l := s.layoutFor(site, owner)
	if l.php == nil {
		return errors.New("no PHP layout for this OS")
	}
	// What an earlier run of this job left, which the panel's stop broke off.
	if site.CMSInstall == nil {
		if err := s.cmsNoteRunBefore(ctx, jc.ID, p, site, strings.TrimPrefix(l.docroot, l.home+"/")); err != nil {
			return err
		}
	}
	if in := site.CMSInstall; in != nil && in.JobID == jc.ID {
		if in.Installed {
			installed = true
			return s.cmsOpen(ctx, jc, site, def)
		}
		jc.Logf("the panel stopped in the middle of this install: it starts over")
		if err := s.cmsTakeBack(ctx, jc, site, owner, l.home); err != nil {
			return err
		}
	}

	jc.Progress(2, "checking the docroot")
	rel, entries, placeholder, err := s.cmsDocroot(ctx, owner, l, site.Domain)
	if err != nil {
		return fmt.Errorf("list the docroot: %w", err)
	}
	if len(entries) > 0 {
		// A fresh site holds only the panel's placeholder page: that is an empty
		// docroot for a CMS, no force (which would also drop the database) needed.
		placeholder = !p.Force && placeholder
		if !p.Force && !placeholder {
			// Files came in since the request looked: the preset goes back.
			return cmsDocrootFull(l, len(entries))
		}
		if err := s.cmsEmpty(ctx, jc, owner, l.home, rel, entries, cmsForceTries); err != nil {
			return fmt.Errorf("empty the docroot: %w", err)
		}
		if placeholder {
			jc.Logf("placeholder page removed")
		} else {
			jc.Logf("docroot emptied: %d entries removed", len(entries))
		}
	}

	// From here on what is in the docroot is this install's, and nobody but
	// the panel gets to it: the mark first, so that whatever applies the site
	// meanwhile keeps it closed, then the site's apply with it — a step of
	// the install: its progress within 5-15 %, and no "is live" before the
	// CMS is there.
	was := site.Clone()
	site.CMSInstall = &store.CMSInstall{JobID: jc.ID, CMS: def.ID, Docroot: rel}
	if err := s.db.UpdateSiteChanges(ctx, was, site); err != nil {
		return err
	}
	jc.Progress(5, "closing the site to visitors, with the "+def.Name+" preset")
	if err := s.applySiteLocked(ctx, jc.Step(5, 15), sitePayload{SiteID: site.ID}); err != nil {
		return fmt.Errorf("close the site to visitors: %w", err)
	}
	if site, owner, err = s.cmsSiteStays(ctx, p.SiteID, p.Domain); err != nil {
		return err
	}
	jc.Logf("%s answers its visitors with 403 until %s is installed", site.Domain, def.Name)

	dbUser, err := s.cmsDatabase(ctx, jc, &p, site, owner, dbPassword)
	if err != nil {
		return err
	}

	jc.Progress(cmsDownloads, "downloading "+def.Name)
	version, err := s.cmsDeliver(ctx, jc, def, p.Edition, l, owner.Login)
	if err != nil {
		return err
	}

	jc.Progress(60, "running the "+def.Name+" installer")
	siteURL := s.siteURL(ctx, site)
	ins := cmsInstall{def: def, site: site, owner: owner, layout: l, rel: rel, url: siteURL, title: p.Title, login: p.AdminLogin, password: adminPassword, email: p.AdminEmail, db: p.Database, dbUser: dbUser, dbPassword: dbPassword, edition: p.Edition, solution: p.Solution}
	switch def.ID {
	case "wordpress":
		version, err = s.cmsInstallWordPress(ctx, jc, ins)
	case "joomla":
		err = s.cmsInstallJoomla(ctx, jc, ins)
	case "opencart":
		err = s.cmsInstallOpenCart(ctx, jc, ins)
	case "bitrix":
		err = s.cmsInstallBitrix(ctx, jc, ins)
	}
	if err != nil {
		return err
	}
	s.relabel(ctx, nil, l.docroot, true)

	// The record of the install alone: the site was read minutes ago, and
	// what changed since — mp site set, the address sites.move-ip gave it —
	// stays (UpdateSiteChanges); the whole row read then would put it back.
	was = site.Clone()
	site.CMS, site.CMSVersion, site.CMSAt, site.CMSDatabase = def.ID, version, time.Now().UTC().Format(time.RFC3339), p.Database
	site.CMSInstall.Installed = true
	if err := s.db.UpdateSiteChanges(ctx, was, site); errors.Is(err, store.ErrBeingRemoved) {
		// The site's removal, asked for during the install, waits for it
		// under the site's job lock and takes its files with the site (with
		// purge). The CMS is there, and so nothing is taken back: the
		// database stays the owner's, as for any site removal.
		installed = true
		return fmt.Errorf("site %s is being removed: %s is not recorded on it", site.Domain, def.Name)
	} else if err != nil {
		return err
	}
	installed = true
	jc.Logf("administrator %s signs in at %s", p.AdminLogin, siteURL+"/"+def.AdminPath)
	return s.cmsOpen(ctx, jc, site, def)
}

// cmsOpen opens a site to visitors once its CMS is installed and recorded:
// the last step of the install. The caller holds the site's lock.
func (s *Server) cmsOpen(ctx context.Context, jc *jobs.Context, site *store.Site, def *cmsDef) error {
	jc.Progress(95, "opening the site")
	if err := s.applySiteLocked(ctx, jc.Step(95, 99), sitePayload{SiteID: site.ID}); err != nil {
		return fmt.Errorf("%s %s is installed, but the site is still closed to visitors (mp site apply %s opens it once the cause is gone): %w", def.Name, site.CMSVersion, site.Domain, err)
	}
	was := site.Clone()
	site.CMSInstall = nil
	if err := s.db.UpdateSiteChanges(ctx, was, site); err != nil {
		// The site is open all the same, and its next apply looks again
		// (cmsSettle).
		jc.Logf("warning: the install stays noted on the site: %v", err)
	}
	jc.Progress(100, fmt.Sprintf("%s %s installed: %s", def.Name, site.CMSVersion, s.siteURL(ctx, site)+"/"+def.AdminPath))
	return nil
}

// cmsDatabase makes the install's database, or empties the one the site's
// CMS had (ReuseDatabase). The name the request picked may be taken by now —
// by the install of another site of the account, which would share its
// database with this one, under this one's password —: the next free one is
// it then, and p has it. The database is named in the site's unfinished
// install once it is made: what an install that fails takes back.
func (s *Server) cmsDatabase(ctx context.Context, jc *jobs.Context, p *cmsPayload, site *store.Site, owner *store.User, password string) (string, error) {
	inst, err := s.dbInstance(ctx)
	if err != nil {
		return "", err
	}
	// Two installs of an account's sites run side by side: each picks its
	// name and makes the database before the other looks.
	s.cmsDBGate.Lock()
	defer s.cmsDBGate.Unlock()
	if !p.ReuseDatabase {
		name, err := s.freeDatabaseName(ctx, owner, p.CMS)
		if err != nil {
			return "", err
		}
		if name != p.Database {
			jc.Logf("the database is %s: %s is not free any more", name, p.Database)
			p.Database = name
		}
	}
	jc.Progress(16, "database "+p.Database)
	// A forced reinstall over this site's own CMS starts from its database
	// emptied, as it starts from an empty docroot.
	db, err := s.createDatabase(ctx, inst, owner, p.Database, password, nil, p.ReuseDatabase)
	if err != nil {
		return "", fmt.Errorf("database %s: %w", p.Database, err)
	}
	if p.ReuseDatabase {
		jc.Logf("database %s: emptied for the reinstall", p.Database)
		if len(db.kept) > 0 {
			jc.Logf("accounts that open other databases too keep their password, and their way into this one: %s", strings.Join(db.kept, "; "))
		}
	} else {
		was := site.Clone()
		site.CMSInstall.Database = p.Database
		if err := s.db.UpdateSiteChanges(ctx, was, site); err != nil {
			// Nothing would take it back later.
			if derr := s.dropDatabase(context.WithoutCancel(ctx), db.Database, jc.Logf); derr != nil {
				jc.Logf("warning: the database %s stays: %v (mp db rm %s)", db.Name, derr, db.Name)
			}
			return "", err
		}
	}
	jc.Logf("database %s and its account are ready", p.Database)
	// The database is the site's: the site's size counts it. Nothing of
	// the install depends on the link, so a failure to make it is noted
	// and the install goes on (mp db set --site makes it later).
	if err := s.db.SetDatabaseSite(ctx, db.ID, &site.ID); err != nil {
		jc.Logf("database %s: not linked with site %s: %v", p.Database, site.Domain, err)
	}
	return db.account, nil
}

// cmsDocroot lists a site's docroot for an install: its path below the
// home, what it holds, and whether that is the panel's placeholder page
// alone — an empty docroot for a CMS.
func (s *Server) cmsDocroot(ctx context.Context, owner *store.User, l *siteLayout, domain string) (string, []apitypes.FileEntry, bool, error) {
	rel := strings.TrimPrefix(l.docroot, l.home+"/")
	entries, err := s.cmsFiles(ctx, owner, rel)
	if err != nil {
		return rel, nil, false, err
	}
	return rel, entries, len(entries) > 0 && s.onlyPlaceholder(ctx, owner, rel, domain, entries), nil
}

// cmsDocrootFull is the refusal of an install without force into a docroot
// that holds files.
func cmsDocrootFull(l *siteLayout, n int) error {
	return fmt.Errorf("the docroot %s is not empty (%d entries); install with force to replace its files", l.docroot, n)
}

// cmsPresetBack gives a site whose install failed the preset it had before
// the request gave it the CMS's, while it still has that one: a preset
// changed meanwhile stays (UpdateSiteChanges). It tells whether the site has
// to be applied for it.
func (s *Server) cmsPresetBack(ctx context.Context, jc *jobs.Context, p cmsPayload, site *store.Site) bool {
	def := cmsByID(p.CMS)
	if !p.ApplyPreset || def == nil || site.Preset != def.Preset {
		return false
	}
	was := site.Clone()
	site.Preset = p.PresetWas
	if err := s.db.UpdateSiteChanges(ctx, was, site); err != nil {
		jc.Logf("warning: the preset %s stays: %v", presetTitle(def.Preset), err)
		return false
	}
	jc.Logf("the site keeps its preset: %s", presetTitle(p.PresetWas))
	return true
}

// cmsSiteStays reads the site of an install and its owner again, under the
// site's lock (the caller holds it): a site or an account being removed, or
// gone — a site by another name under its id included (siteGone) — stops
// the install before it changes anything of theirs, and so does a site an
// administrator suspended meanwhile: its page would hide a CMS nobody can
// look at.
func (s *Server) cmsSiteStays(ctx context.Context, id int64, domain string) (*store.Site, *store.User, error) {
	site, err := s.db.GetSite(ctx, id)
	if siteGone(site, err, domain) {
		return nil, nil, errors.New("the site was removed meanwhile: nothing was installed")
	}
	if err != nil {
		return nil, nil, err
	}
	owner, err := s.db.GetUserByID(ctx, site.UserID)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case site.Status == store.SiteDeleting:
		return nil, nil, fmt.Errorf("site %s is being removed: nothing was installed", site.Domain)
	case owner.Status == store.UserDeleting:
		return nil, nil, fmt.Errorf("the account %s is being removed: nothing was installed into its site %s", owner.Login, site.Domain)
	case site.Status == store.SiteSuspended:
		return nil, nil, fmt.Errorf("site %s was suspended meanwhile: nothing was installed", site.Domain)
	}
	return site, owner, nil
}

// cmsDeliver streams the distribution from its vendor into the docroot:
// tar on the agent unpacks it as root (no memory for a 300 MB Bitrix), the
// client then owns every file and SELinux labels are put right.
func (s *Server) cmsDeliver(ctx context.Context, jc *jobs.Context, def *cmsDef, edition string, l *siteLayout, login string) (string, error) {
	var (
		src, version string
		strip        int
		isZip        bool
	)
	switch def.ID {
	case "wordpress":
		src, strip = "https://wordpress.org/latest.tar.gz", 1
	case "joomla":
		tag, err := cmsLatestTag(ctx, "joomla/joomla-cms")
		if err != nil {
			return "", err
		}
		src, version = fmt.Sprintf("https://github.com/joomla/joomla-cms/releases/download/%s/Joomla_%s-Stable-Full_Package.tar.gz", tag, tag), tag
	case "opencart":
		tag, err := cmsLatestTag(ctx, "opencart/opencart")
		if err != nil {
			return "", err
		}
		// the release zip has no top folder: the shop is its upload/ directory
		src, version, strip, isZip = fmt.Sprintf("https://github.com/opencart/opencart/releases/download/%s/opencart-%s.zip", tag, tag), tag, 1, true
	case "bitrix":
		if edition == "" {
			edition = "start"
		}
		src, version = "https://www.1c-bitrix.ru/download/files/"+edition+"_encode.tar.gz", edition
	}
	jc.Logf("source: %s", src)
	body, err := cmsFetch(ctx, src)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", def.Name, err)
	}
	defer body.Close()
	// The agent sees only the stream break off when the download does: what
	// went wrong is told by the download, not by the agent's answer.
	dl := &readTrack{r: body}
	var rd io.Reader = dl
	args := []string{"-xzf", "-", "-C", l.docroot, "--no-same-owner", "--warning=no-timestamp"}
	members := []string{}
	if def.ID == "opencart" {
		members = []string{"upload"}
	}
	if isZip {
		// tar cannot read a zip from a pipe: the zip is transcoded to a tar stream on the fly
		data, err := io.ReadAll(io.LimitReader(dl, 256<<20))
		if err != nil {
			return "", fmt.Errorf("download %s: %w", def.Name, err)
		}
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return "", fmt.Errorf("%s: not a zip archive: %w", def.Name, err)
		}
		pr, pw := io.Pipe()
		go func() { pw.CloseWithError(zipToTar(zr, pw)) }()
		rd = pr
		args = []string{"-xf", "-", "-C", l.docroot, "--no-same-owner", "--warning=no-timestamp"}
	}
	if strip > 0 {
		args = append(args, fmt.Sprintf("--strip-components=%d", strip))
	}
	args = append(args, members...) // only these members, when named
	res, err := s.agent.StreamIn(ctx, &agent.StreamRequest{Name: "tar", Args: args, TimeoutSeconds: 3600}, rd)
	if err == nil && res.ExitCode != 0 {
		err = fmt.Errorf("tar exit %d: %s", res.ExitCode, strings.TrimSpace(res.Output))
	}
	if err != nil || dl.err != nil {
		// A download that broke off is an incomplete distribution, whatever
		// tar made of the part it got. tar made what it unpacked root's
		// (--no-same-owner), and only a finished unpack is handed over below:
		// without this the account could not remove those files, and neither
		// could the next install with force, which empties the docroot as the
		// account.
		s.handOverTree(ctx, jc, l.docroot, login, login)
		if dl.err != nil {
			return "", fmt.Errorf("download %s broke off: %w", def.Name, dl.err)
		}
		return "", fmt.Errorf("unpack %s: %w", def.Name, err)
	}
	if rb, ok := body.(*resumingBody); ok && rb.resumes > 0 {
		jc.Logf("the download broke off %d times and went on from where it stopped", rb.resumes)
	}
	ch, err := s.agent.Chown(ctx, &agent.ChownRequest{Path: l.docroot, Owner: login, Group: login, Recursive: true})
	if err != nil {
		return "", err
	}
	jc.Logf("%s unpacked into %s, %d objects handed to %s", def.Name, l.docroot, ch.Changed, login)
	s.relabel(ctx, jc, l.docroot, true)
	return version, nil
}

// zipToTar rewrites a zip's entries as a tar stream.
func zipToTar(zr *zip.Reader, w io.Writer) error {
	tw := tar.NewWriter(w)
	for _, f := range zr.File {
		hdr := &tar.Header{Name: f.Name, ModTime: f.Modified, Mode: int64(f.Mode().Perm())}
		if f.FileInfo().IsDir() {
			hdr.Typeflag = tar.TypeDir
			if hdr.Mode == 0 {
				hdr.Mode = 0o755
			}
		} else {
			hdr.Typeflag = tar.TypeReg
			hdr.Size = int64(f.UncompressedSize64)
			if hdr.Mode == 0 {
				hdr.Mode = 0o644
			}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			_, err = io.Copy(tw, rc)
			rc.Close()
			if err != nil {
				return err
			}
		}
	}
	return tw.Close()
}

// cmsInstall carries what the installers need.
type cmsInstall struct {
	def                                                                                *cmsDef
	site                                                                               *store.Site
	owner                                                                              *store.User
	layout                                                                             *siteLayout
	rel, url, title, login, password, email, db, dbUser, dbPassword, edition, solution string
}

// cmsRun executes the CMS's own installer script as the client, in the
// docroot, with args on its command line and the secret arguments (the
// passwords) appended after them on stdin.
//
// A command line is no place for a password: every local user — every hosting
// customer — can read any process's /proc/<pid>/cmdline, and these arguments
// would sit in three of them (the helper, fsop, PHP) for as long as the
// installer runs. Stdin reaches only the installer, a pipe that nobody but
// root and the client's own processes can open; the environment cannot carry
// them, the helper replaces it on the way. php -r runs cmsArgvBootstrap, which
// appends them to $argv and then runs the script.
func (s *Server) cmsRun(ctx context.Context, in cmsInstall, script string, args []string, secret ...string) (string, error) {
	argv := []string{"run", "--cwd", in.rel, "--", in.layout.php.CLIBinary}
	var stdin []byte
	if len(secret) > 0 {
		argv = append(argv, "-r", cmsArgvBootstrap, "--")
		for _, a := range secret {
			// NUL ends an argument there, as on a command line, where such a
			// value could not have gone either
			if strings.ContainsRune(a, 0) {
				return "", errors.New("an installer argument contains a NUL byte")
			}
			stdin = append(append(stdin, a...), 0)
		}
	}
	argv = append(append(argv, script), args...)
	out, err := s.fsop(ctx, in.owner, stdin, argv...)
	return string(out), err
}

// cmsArgvBootstrap is what php -r runs instead of an installer: it reads the
// secret arguments from stdin — each one ended by a NUL byte, the way the
// kernel keeps a command line — appends them to $argv and runs the script.
// The script gets the $argv, $argc and $_SERVER that "php <script> <args>
// <secrets>" would give it, and the stdin that this leaves it at EOF, as
// /dev/null was before. What php -r does not give it: auto_prepend_file and
// auto_append_file (the panel sets neither), and a script file behind
// get_current_user(), getmyinode() and getlastmod(). Missing arguments stop
// it before the installer runs: WordPress would otherwise make up an
// administrator password nobody knows. PHP 5.6 syntax, since it runs under
// whatever CLI the site has.
const cmsArgvBootstrap = `$in = stream_get_contents(STDIN);` +
	` if (!is_string($in) || substr($in, -1) !== "\0") { fwrite(STDERR, "Error: the installer's secret arguments did not arrive on stdin\n"); exit(1); }` +
	` $argv = array_merge(array_slice($argv, 1), explode("\0", substr($in, 0, -1))); $argc = count($argv); unset($in);` +
	` $_SERVER['argv'] = $argv; $_SERVER['argc'] = $argc;` +
	` $_SERVER['PHP_SELF'] = $_SERVER['SCRIPT_NAME'] = $_SERVER['SCRIPT_FILENAME'] = $_SERVER['PATH_TRANSLATED'] = $argv[0];` +
	` require ($argv[0][0] === '/' ? $argv[0] : getcwd() . '/' . $argv[0]);`

// ensureWPCLI keeps wp-cli where every site can run it, checked against the
// checksum wp-cli publishes next to it.
func (s *Server) ensureWPCLI(ctx context.Context, jc *jobs.Context) error {
	if st, err := s.agent.Stat(ctx, wpCLIPhar); err == nil && len(st.Entries) == 1 && st.Entries[0].Exists && st.Entries[0].Size > 1<<20 {
		return nil
	}
	jc.Logf("downloading wp-cli")
	phar, err := cmsFetchBytes(ctx, wpCLIURL, 32<<20)
	if err != nil {
		return fmt.Errorf("download wp-cli: %w", err)
	}
	sums, err := cmsFetchBytes(ctx, wpCLIURL+".sha512", 4096)
	if err != nil {
		return fmt.Errorf("download the wp-cli checksum: %w", err)
	}
	want := strings.Fields(string(sums))
	sum := sha512.Sum512(phar)
	if len(want) == 0 || !strings.EqualFold(want[0], hex.EncodeToString(sum[:])) {
		return errors.New("wp-cli checksum mismatch: refusing to install it")
	}
	if _, err := s.agent.EnsureDirs(ctx, &agent.EnsureDirsRequest{Dirs: []agent.DirSpec{{Path: path.Dir(wpCLIPhar), Mode: 0o755, Owner: "root", Group: "root"}}}); err != nil {
		return err
	}
	// a system file, not a client's: it goes the way composer's phar does
	if _, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: wpCLIPhar, ContentBase64: base64.StdEncoding.EncodeToString(phar), Mode: 0o644}}, Origin: "wp-cli"}); err != nil {
		return fmt.Errorf("install wp-cli: %w", err)
	}
	return nil
}

func (s *Server) cmsInstallWordPress(ctx context.Context, jc *jobs.Context, in cmsInstall) (string, error) {
	if err := s.ensureWPCLI(ctx, jc); err != nil {
		return "", err
	}
	wp := func(args []string, secret ...string) (string, error) {
		return s.cmsRun(ctx, in, wpCLIPhar, append([]string{"--path=" + in.layout.docroot}, args...), secret...)
	}
	if _, err := wp([]string{"config", "create", "--dbname=" + in.db, "--dbuser=" + in.dbUser, "--dbhost=localhost", "--skip-check"}, "--dbpass="+in.dbPassword); err != nil {
		return "", fmt.Errorf("wp config create: %w", err)
	}
	if _, err := wp([]string{"core", "install", "--url=" + in.url, "--title=" + in.title, "--admin_user=" + in.login, "--admin_email=" + in.email, "--skip-email"}, "--admin_password="+in.password); err != nil {
		return "", fmt.Errorf("wp core install: %w", err)
	}
	// WordPress switches pretty permalinks on during its install only when a
	// request to its own URL comes back from this server — not for a name
	// whose DNS does not point here yet: a new site, a move before the
	// cutover. The preset serves them either way, so they are set here, the
	// structure WordPress itself picks.
	if _, err := wp([]string{"rewrite", "structure", wpPermalinks}); err != nil {
		jc.Logf("warning: pretty permalinks are not switched on (Settings → Permalinks does it): %v", err)
	} else {
		jc.Logf("pretty permalinks: %s", wpPermalinks)
	}
	version, _ := wp([]string{"core", "version"})
	jc.Logf("WordPress %s installed with wp-cli", strings.TrimSpace(version))
	return strings.TrimSpace(version), nil
}

func (s *Server) cmsInstallJoomla(ctx context.Context, jc *jobs.Context, in cmsInstall) error {
	if _, err := s.cmsRun(ctx, in, "installation/joomla.php", []string{"install", "--site-name=" + in.title, "--admin-user=Administrator", "--admin-username=" + in.login, "--admin-email=" + in.email,
		"--db-type=mysqli", "--db-host=localhost", "--db-user=" + in.dbUser, "--db-name=" + in.db, "--db-prefix=j_", "--db-encryption=0", "--no-interaction"},
		"--admin-password="+in.password, "--db-pass="+in.dbPassword); err != nil {
		return fmt.Errorf("joomla installer: %w", err)
	}
	if err := s.cmsInstallerGone(ctx, jc, in, "installation"); err != nil {
		return err
	}
	jc.Logf("Joomla installed with its CLI installer, installation/ removed")
	return nil
}

func (s *Server) cmsInstallOpenCart(ctx context.Context, jc *jobs.Context, in cmsInstall) error {
	for _, f := range []string{"config", "admin/config"} {
		dist, err := s.fsop(ctx, in.owner, nil, "read", path.Join(in.rel, f+"-dist.php"))
		if err != nil {
			return fmt.Errorf("opencart %s-dist.php: %w", f, err)
		}
		if _, err := s.fsop(ctx, in.owner, dist, "write", path.Join(in.rel, f+".php")); err != nil {
			return fmt.Errorf("opencart %s.php: %w", f, err)
		}
	}
	// the installer takes "--option value" pairs in any order: the two
	// password pairs come last, from stdin
	out, err := s.cmsRun(ctx, in, "install/cli_install.php", []string{"install", "--username", in.login, "--email", in.email, "--http_server", in.url + "/",
		"--db_driver", "mysqli", "--db_hostname", "localhost", "--db_username", in.dbUser, "--db_database", in.db, "--db_port", "3306", "--db_prefix", "oc_"},
		"--password", in.password, "--db_password", in.dbPassword)
	if err != nil {
		return fmt.Errorf("opencart installer: %w", err)
	}
	if !strings.Contains(strings.ToLower(out), "success") {
		return fmt.Errorf("opencart installer: %s", snippet(strings.TrimSpace(out), 300))
	}
	if err := s.cmsInstallerGone(ctx, jc, in, "install"); err != nil {
		return err
	}
	jc.Logf("OpenCart installed with its CLI installer, install/ removed")
	return nil
}

// cmsInstallerGone removes the directory of a CMS's installer once it has
// done its work. The CMS is not installed while it is there: whoever opens
// it on the live site sets the CMS up anew.
func (s *Server) cmsInstallerGone(ctx context.Context, jc *jobs.Context, in cmsInstall, dir string) error {
	if err := s.cmsEmpty(ctx, jc, in.owner, in.layout.home, in.rel, []apitypes.FileEntry{{Name: dir}}, cmsForceTries); err != nil {
		return fmt.Errorf("remove %s/ after the install: %w", dir, err)
	}
	return nil
}

// cmsEmailRe is the strictest of what the installers take for the
// administrator's address: each refuses another set of the unusual ones, and
// only once the CMS's files are in the docroot. WordPress and Joomla want a
// domain with a dot in it and a plain local part, OpenCart no more than 96
// characters and a top-level domain that begins with a letter, 1C-Bitrix one
// of 2 to 20 characters.
var cmsEmailRe = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+(?:\\.[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+)*@" +
	"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z](?:[A-Za-z0-9-]{0,18}[A-Za-z0-9])$")

// cmsEmailError says why an address is not one for the administrator of a
// CMS, nil for one every CMS takes.
func cmsEmailError(addr string) error {
	if len(addr) > 96 || strings.IndexByte(addr, '@') > 64 || !cmsEmailRe.MatchString(addr) {
		return fmt.Errorf("admin_email: %q is not an address the CMS's installer takes: name@example.com, up to 96 characters, with a full domain", shown(addr))
	}
	return nil
}

// cmsSolutionRe accepts the two words and a marketplace id (vendor.solution).
var cmsSolutionRe = regexp.MustCompile(`^(clean|demo|[a-z0-9_]+\.[a-z0-9_.]+)$`)

// bitrixCleanSolution is the marketplace's «Чистая установка «1С-Битрикс»»:
// the edition without a demo site, the way most sites start.
const bitrixCleanSolution = "nsandrey.emptyinstall"

func (s *Server) cmsInstallBitrix(ctx context.Context, jc *jobs.Context, in cmsInstall) error {
	overrides := map[string]string{
		"__wiz_agree_license": "Y", "__wiz_lic_key_variant": "Y",
		"__wiz_user_name": "Site", "__wiz_user_surname": "Administrator", "__wiz_email": in.email,
		"__wiz_host": "localhost", "__wiz_create_user": "N", "__wiz_user": in.dbUser, "__wiz_password": in.dbPassword,
		"__wiz_create_database": "N", "__wiz_database": in.db,
		"__wiz_login": in.login, "__wiz_admin_password": in.password, "__wiz_admin_password_confirm": in.password, "__wiz_admin_email": in.email,
		// the solution wizards ask for the site's name and title: the site's own
		"__wiz_siteName": in.title, "__wiz_siteMetaTitle": in.title,
	}
	// The solution: the marketplace's clean install unless the demo site or
	// another marketplace solution was asked for. "@" is the wizard's own
	// name for "load from the marketplace"; the solution id is chosen on the
	// next step.
	solution, what := in.solution, ""
	switch solution {
	case "", "clean":
		solution, what = bitrixCleanSolution, "the marketplace's clean install"
	case "demo":
		solution, what = "", "the demo site bundled with the edition"
	default:
		what = "marketplace solution " + solution
	}
	if solution != "" {
		overrides["__wiz_selected_wizard"] = "@"
		overrides["__wiz_selected_module"] = solution
	}
	w := newBitrixWizard(in.url, in.site.Domain, in.site.IP, overrides, jc)
	if err := w.run(ctx); err != nil {
		return err
	}
	jc.Logf("Bitrix installed through its web wizard: trial licence, %s", what)
	return nil
}

// placeholderName is the page site apply puts into an empty docroot.
const placeholderName = "index.html"

// placeholderPage renders that page for a domain: only the domain, no server
// details. The CMS install recognises the page by this exact content.
func (s *Server) placeholderPage(domain string) (string, error) {
	return s.render.Render("site/index.html.tmpl", render.Welcome{Domain: domain})
}

// placeholderRU is the Russian-only page earlier versions put into every new
// docroot. The sites made then still hold it, so it counts as the placeholder
// too.
//
//go:embed placeholder/ru.html.tmpl
var placeholderRU string

var placeholderRUTemplate = template.Must(template.New("ru").Option("missingkey=error").Parse(placeholderRU))

// placeholderPages are the pages the panel may have put into the domain's
// docroot: the current one and the one of earlier versions.
func (s *Server) placeholderPages(domain string) []string {
	var pages []string
	if page, err := s.placeholderPage(domain); err == nil {
		pages = append(pages, page)
	}
	var old bytes.Buffer
	if err := placeholderRUTemplate.Execute(&old, render.Welcome{Domain: domain}); err == nil {
		pages = append(pages, old.String())
	}
	return pages
}

// onlyPlaceholder tells whether the docroot holds nothing but the placeholder
// page, untouched. It is compared byte for byte with what the panel renders for
// the domain, so an edited or foreign index.html is still the owner's file and
// needs force.
func (s *Server) onlyPlaceholder(ctx context.Context, owner *store.User, rel, domain string, entries []apitypes.FileEntry) bool {
	if len(entries) != 1 || entries[0].Name != placeholderName || entries[0].Type != "file" {
		return false
	}
	pages := slices.DeleteFunc(s.placeholderPages(domain), func(page string) bool { return int64(len(page)) != entries[0].Size })
	if len(pages) == 0 {
		return false
	}
	got, err := s.fsop(ctx, owner, nil, "read", path.Join(rel, placeholderName))
	return err == nil && slices.Contains(pages, string(got))
}
