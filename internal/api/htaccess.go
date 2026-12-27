package api

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

// nginx serves the static files of a site in Apache mode itself unless the
// site says otherwise (static_by_nginx), and it does not read .htaccess: a
// folder one closes is closed for its pages and scripts alone. The panel does
// not change that for a site that is there — a CMS closes many a folder whose
// images its pages show — but it says so where somebody may count on it.

// staticFiles names what nginx serves so (nginx/site.conf.tmpl).
const staticFiles = "images, styles, scripts, fonts, video, archives, PDF, TXT and XML"

// htaccessDoctorTime bounds the doctor's look at every site's folders.
const htaccessDoctorTime = 10 * time.Second

// homeLookTime bounds what an apply of a site asks its account about files of
// the account's own. An account can mount a file system in its home, and one
// that never answers would hold the site, and at the first start of a version
// every site that is applied after it.
const homeLookTime = 10 * time.Second

// htaccessClosed are the folders the .htaccess files of a site close, as
// paths from its docroot ("/"): with a password, and for everyone or every
// address but some (the answer of fsop htaccess).
type htaccessClosed struct {
	Password []string `json:"password"`
	Denied   []string `json:"denied"`
}

// htaccessOpen are the folders of the site that .htaccess closes and nginx
// does not: none where Apache serves everything. The account looks for
// itself.
func (s *Server) htaccessOpen(ctx context.Context, site *store.Site) (htaccessClosed, error) {
	var out htaccessClosed
	if site.Mode != "apache" || !site.StaticByNginx || site.Suspended {
		return out, nil
	}
	user, err := s.db.GetUserByID(ctx, site.UserID)
	if err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.homeLook)
	defer cancel()
	b, err := s.fsop(ctx, user, nil, "htaccess", s.layoutFor(site, user).docroot)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(b, &out)
}

// A shared folder given without PHP nginx serves by itself, all of it, so a
// .htaccess counts there no more than for the static files. What the site's
// Apache kept closed does not open for that: where a .htaccess above the
// folder asks for a password or lets nobody in, nginx, which can ask for no
// password it does not know, answers 403 (render.SharedFolders).

// closedShares are those among the folders of a site (siteSharedFolders)
// that a .htaccess above them closes, as paths from the docroot: none where
// no Apache reads one. The account looks for itself; a look that fails is an
// error, as nothing says then whether a folder is open.
func (s *Server) closedShares(ctx context.Context, user *store.User, l *siteLayout, folders []string) (htaccessClosed, error) {
	var out htaccessClosed
	rels := foldersBelow(l.docroot, folders)
	if l.site.Mode != store.ModeApache || l.site.Status == store.SiteSuspended || user.UnixUID == nil || len(rels) == 0 {
		return out, nil
	}
	ctx, cancel := context.WithTimeout(ctx, s.homeLook)
	defer cancel()
	b, err := s.fsop(ctx, user, nil, append([]string{"htaccess", "--", l.docroot}, rels...)...)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		return out, fmt.Errorf("whether a .htaccess closes the site's shared folders (%s): %w", folderNames(rels), err)
	}
	return out, nil
}

// below are the folders as paths below the docroot.
func (c htaccessClosed) below(docroot string) []string {
	var out []string
	for _, f := range append(slices.Clone(c.Password), c.Denied...) {
		out = append(out, path.Join(docroot, f))
	}
	return out
}

// logShares says in the log of a site's apply which of its shared folders
// nginx keeps closed (closedShares).
func (c htaccessClosed) logShares(jc *jobs.Context, site *store.Site) {
	but := ""
	if site.StaticByNginx {
		but = " to all but the files nginx serves of every folder (" + staticFiles + ")"
	}
	for _, f := range c.Password {
		jc.Logf("shared folder %s: closed%s: a .htaccess above it asks for a password, and nginx, which serves the folder by itself, cannot; a location of the site's own with auth_basic opens it to those who have the password (mp site nginx %s --set)", folderNames([]string{f}), but, site.Domain)
	}
	for _, f := range c.Denied {
		jc.Logf("shared folder %s: closed%s, as a .htaccess above it closes it", folderNames([]string{f}), but)
	}
}

// folderNames lists folders for a message. Their names are the account's: one
// that is not plain text is quoted.
func folderNames(list []string) string {
	out := make([]string, len(list))
	for i, f := range list {
		if out[i] = f; strings.ContainsFunc(f, func(r rune) bool { return !strconv.IsPrint(r) }) {
			out[i] = strconv.Quote(f)
		}
	}
	return strings.Join(shortList(out, 5), ", ")
}

// logHtaccessOpen says in the log of a site's apply which of its folders are
// open for what nginx serves.
func (s *Server) logHtaccessOpen(ctx context.Context, jc *jobs.Context, siteID int64) {
	site, err := s.db.GetSite(ctx, siteID)
	if err != nil {
		return
	}
	open, err := s.htaccessOpen(ctx, site)
	if err != nil {
		return // a hint: the site is applied
	}
	var where []string
	if len(open.Password) > 0 {
		where = append(where, folderNames(open.Password)+" (a password)")
	}
	if len(open.Denied) > 0 {
		where = append(where, folderNames(open.Denied)+" (no access)")
	}
	if len(where) == 0 {
		return
	}
	jc.Logf("note: nginx serves %s itself and does not read .htaccess, so what it says about these folders does not cover such files: %s; mp site set %s --static-by-nginx=false leaves them to Apache", staticFiles, strings.Join(where, ", "), site.Domain)
}

// htaccessCheck is the doctor's line for the sites whose .htaccess asks for a
// password that nginx does not: for the static files it serves, and for the
// shared folders without PHP, which it keeps closed instead. Folders closed
// for everyone are not named: every CMS has some, for its own files.
func (s *Server) htaccessCheck(ctx context.Context) []apitypes.Check {
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, htaccessDoctorTime)
	defer cancel()
	var open, shut []string
	for _, site := range sites {
		if ctx.Err() != nil {
			break
		}
		if got, err := s.htaccessOpen(ctx, site); err == nil && len(got.Password) > 0 {
			open = append(open, fmt.Sprintf("%s (%s)", site.Domain, folderNames(got.Password)))
		}
		if got := s.sharesBehindPassword(ctx, site); len(got) > 0 {
			shut = append(shut, fmt.Sprintf("%s (%s)", site.Domain, folderNames(got)))
		}
	}
	var parts []string
	if len(open) > 0 {
		parts = append(parts, fmt.Sprintf("a password in .htaccess does not cover what nginx serves itself (%s): %s; mp site set <site> --static-by-nginx=false leaves these files to Apache, which asks for it", staticFiles, strings.Join(shortList(open, 10), ", ")))
	}
	if len(shut) > 0 {
		parts = append(parts, fmt.Sprintf("a .htaccess asks for a password for shared folders given without PHP, which nginx serves by itself and so keeps closed (403): %s; a location of the site's own with auth_basic opens one to those who have the password (mp site nginx <site> --set)", strings.Join(shortList(shut, 10), ", ")))
	}
	if len(parts) == 0 {
		return nil
	}
	return []apitypes.Check{check("htaccess", "warn", strings.Join(parts, "; "))}
}

// sharesBehindPassword are the shared folders of a site nginx keeps closed as
// a .htaccess above them asks for a password.
func (s *Server) sharesBehindPassword(ctx context.Context, site *store.Site) []string {
	if site.Mode != store.ModeApache || site.Status == store.SiteSuspended {
		return nil
	}
	user, err := s.db.GetUserByID(ctx, site.UserID)
	if err != nil {
		return nil
	}
	l := s.layoutFor(site, user)
	folders, err := s.siteSharedFolders(ctx, l)
	if err != nil {
		return nil
	}
	got, err := s.closedShares(ctx, user, l, folders)
	if err != nil {
		return nil
	}
	return got.Password
}
