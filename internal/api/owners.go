package api

import (
	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/store"
)

// errForOtherAccount answers an ordinary account that names another one:
// user (mp's --user) is how an administrator acts for an account. Every
// operation that takes an account refuses so — sites, databases, mail
// domains and the webmail, files, cron, Valkey, app services, shared folders,
// tokens and the account itself — whether the account named exists or not.
// Up to 0.9.13 some of them made the object for the caller instead, without
// a word, and others answered 404.
func errForOtherAccount() error {
	return huma.Error403Forbidden("only administrators can act for another account")
}

// namesOtherAccount tells whether a caller that is not an administrator
// names an account besides its own: its own login is as good as none.
func namesOtherAccount(p *principal, login string) bool {
	return p != nil && p.Role != store.RoleAdmin && login != "" && login != p.Login
}
