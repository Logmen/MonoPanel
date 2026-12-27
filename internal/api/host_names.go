package api

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// The names the panel answers to itself — web.hostname and the mail server's —
// and those of the accounts' sites must not meet. A browser keeps the cookies
// of a name for all of its ports: the session of an administrator who opens
// the panel by a name an account's site has goes to that site too, and so
// does what the webmail on the mail server's name leaves in it. An account
// cannot take a name of the panel (validateNames, and the mail domains' own
// check); here is the other direction, the panel taking a name an account
// has.

// panelNameFree refuses a new web.hostname that an ordinary account has,
// unless the request says that it is meant (shared). The name the panel runs
// with stays as it is: the doctor names it (hostNamesCheck).
func (s *Server) panelNameFree(ctx context.Context, name string, shared bool) error {
	return s.hostNameFree(ctx, name, s.cfg.Web.Hostname, shared, "")
}

// mailNameFree is panelNameFree for the mail server's name.
func (s *Server) mailNameFree(ctx context.Context, name string, shared bool) error {
	c := s.loadMailConfig(ctx)
	return s.hostNameFree(ctx, name, c.Hostname, shared, c.Webmail)
}

func (s *Server) hostNameFree(ctx context.Context, name, inUse string, shared bool, webmail string) error {
	name = acme.NormalizeName(name)
	if name == "" || shared || name == acme.NormalizeName(inUse) {
		return nil
	}
	held, err := s.nameHolders(ctx, name, webmail)
	if err != nil || len(held) == 0 {
		return err
	}
	return huma.Error422UnprocessableEntity(
		fmt.Sprintf("%s is %s: browsers send the cookies of a name to all of its ports, those of the panel and the webmail too, so the account's site would receive them. Choose another name, or say that this one is meant (shared_name; mp: --shared-name)", name, holdersText(held)),
		&huma.ErrorDetail{Location: apitypes.SharedName, Message: "accounts that have the name", Value: holderLogins(held)})
}

// nameHolders are the ordinary accounts that have the name (store.NameHolders).
// For the mail server's name the site the webmail lives in is not among them:
// whoever has that site has what the webmail's visitors send anyway.
func (s *Server) nameHolders(ctx context.Context, name, webmail string) ([]store.NameHolder, error) {
	held, err := s.db.NameHolders(ctx, name)
	return slices.DeleteFunc(held, func(h store.NameHolder) bool { return webmail != "" && h.Site == webmail }), err
}

// holdersText names what the accounts have, for a sentence that begins with
// the name.
func holdersText(held []store.NameHolder) string {
	out := make([]string, len(held))
	for i, h := range held {
		out[i] = h.String()
	}
	return strings.Join(out, " and ")
}

func holderLogins(held []store.NameHolder) string {
	var out []string
	for _, h := range held {
		if !slices.Contains(out, h.Login) {
			out = append(out, h.Login)
		}
	}
	return strings.Join(out, ", ")
}

// hostNamesCheck is the doctor's "host names" line, nil when no ordinary
// account has a name of the panel: an administrator may have given it one
// (validateNames asks the accounts only), or the panel a name an account had
// before 0.9.18.
func (s *Server) hostNamesCheck(ctx context.Context) *apitypes.Check {
	type own struct{ name, what, fix, webmail string }
	names := []own{{acme.NormalizeName(s.cfg.Web.Hostname), "the panel's name", "mp config set web.hostname <name> --restart", ""}}
	if file, err := s.panelConfigFile(); err == nil {
		names = append(names, own{acme.NormalizeName(file.Web.Hostname), "the panel's name after its restart", "mp config set web.hostname <name>", ""})
	}
	if c := s.loadMailConfig(ctx); c.Installed {
		names = append(names, own{acme.NormalizeName(c.Hostname), "the mail server's name", "mp mail settings --hostname <name>", c.Webmail})
	}
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		if n.name == "" || seen[n.name] {
			continue
		}
		seen[n.name] = true
		if held, err := s.nameHolders(ctx, n.name, n.webmail); err == nil && len(held) > 0 {
			out = append(out, fmt.Sprintf("%s, %s, is also %s (%s gives another one)", n.name, n.what, holdersText(held), n.fix))
		}
	}
	if len(out) == 0 {
		return nil
	}
	c := check("host names", "warn", "browsers send the cookies of a name to all of its ports, so a site on a name of the panel receives those of the people who open the panel or the webmail by it: "+strings.Join(out, "; "))
	return &c
}
