package api

import (
	"context"
	"encoding/json"
	"fmt"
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
	b, err := s.fsop(ctx, user, nil, "htaccess", s.layoutFor(site, user).docroot)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(b, &out)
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
// password that nginx does not. Folders closed for everyone are not named:
// every CMS has some, for its own files.
func (s *Server) htaccessCheck(ctx context.Context) []apitypes.Check {
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, htaccessDoctorTime)
	defer cancel()
	var open []string
	for _, site := range sites {
		if ctx.Err() != nil {
			break
		}
		if got, err := s.htaccessOpen(ctx, site); err == nil && len(got.Password) > 0 {
			open = append(open, fmt.Sprintf("%s (%s)", site.Domain, folderNames(got.Password)))
		}
	}
	if len(open) == 0 {
		return nil
	}
	return []apitypes.Check{check("htaccess", "warn", fmt.Sprintf("a password in .htaccess does not cover what nginx serves itself (%s): %s; mp site set <site> --static-by-nginx=false leaves these files to Apache, which asks for it", staticFiles, strings.Join(shortList(open, 10), ", ")))}
}
