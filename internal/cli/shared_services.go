package cli

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"monopanel/internal/apitypes"
	"monopanel/internal/client"
)

// The services the accounts share, memcached and Sphinx: who connects to
// them (mp stack memcached, mp stack sphinx).

// sharedServiceHelp is the long help of both commands.
func sharedServiceHelp(name string) string {
	return fmt.Sprintf(T(
		"%s — один на весь сервер, и пароля у него нет: каждый аккаунт из списка читает и меняет всё, что держат в нём остальные. "+
			"Аккаунтам не из списка сервер отвечает отказом. Кто был на сервере, когда панель нашла службу, остался в списке; "+
			"созданные позже добавляет администратор. Свой кеш у аккаунта: mp valkey add cache --user <логин>.",
		"%s is one for the whole server and has no password: every account on the list reads and changes everything the others keep in it. "+
			"The server refuses the accounts that are not on it. Those the server had when the panel found the service stay on the list; "+
			"an administrator adds the ones made later. A cache of an account's own: mp valkey add cache --user <login>."), name)
}

func accessFlags(c *cobra.Command, change *apitypes.ServiceAccessChange) {
	c.Flags().StringSliceVar(&change.Allow, "allow", nil, T("логин аккаунта, который будет подключаться (можно несколько)", "login of an account that may connect (repeatable)"))
	c.Flags().StringSliceVar(&change.Deny, "deny", nil, T("логин аккаунта, который больше не подключается: открытые им соединения оборвутся (можно несколько)", "login of an account that may no longer: its open connections are reset (repeatable)"))
}

// sharedServiceAccess is who connects to a service, after the change the
// flags ask for. A panel of an older version, which mp may be pointed at
// (MP_SERVER), has no such list: nil then.
func sharedServiceAccess(cmd *cobra.Command, cl *client.Client, service string, change apitypes.ServiceAccessChange) (*apitypes.ServiceAccess, error) {
	if cmd.Flags().Changed("allow") || cmd.Flags().Changed("deny") {
		return cl.ChangeServiceAccess(cmd.Context(), service, change)
	}
	a, err := cl.ServiceAccess(cmd.Context(), service)
	var ae *client.APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return nil, nil
	}
	return a, err
}

// printServiceAccess prints who connects to a shared service, and what is
// wrong with the table that refuses the others.
func printServiceAccess(a *apitypes.ServiceAccess) {
	if a == nil || !a.Installed {
		return
	}
	who := strings.Join(a.Accounts, ", ")
	if who == "" {
		who = T("никто", "nobody")
	}
	fmt.Printf(T("подключаются: %s\n", "accounts:    %s\n"), who)
	if len(a.Others) > 0 {
		fmt.Printf(T("не подключаются: %s\n", "refused:     %s\n"), strings.Join(a.Others, ", "))
	}
	if len(a.Accounts) > 1 {
		fmt.Println(T("Аккаунты из списка читают и меняют всё, что держат здесь остальные.", "The accounts on the list read and change everything the others keep here."))
	}
	if note := accessTableNote(a); note != "" {
		fmt.Println(note)
	}
	if a.Refused > 0 {
		fmt.Printf(T("Отказов с тех пор, как таблица загружена: %d. Если это сайт аккаунта: --allow <логин>.\n", "Refused since the table was loaded: %d. If it is an account's site: --allow <login>.\n"), a.Refused)
	}
}

// accessTableNote says that the server does not hold the accounts to the
// list, "" when it does.
func accessTableNote(a *apitypes.ServiceAccess) string {
	switch a.Table {
	case apitypes.AccessTableMissing:
		return T("ВНИМАНИЕ: таблица nftables, которая отказывает остальным, не загружена — подключаются все. Загрузить: systemctl reload-or-restart monopanel-guard", "WARNING: the nftables table that refuses the others is not loaded: everybody connects. To load it: systemctl reload-or-restart monopanel-guard")
	case apitypes.AccessTableOutdated:
		return T("Загруженная таблица собрана для других аккаунтов, чем есть сейчас. Обновить: systemctl reload-or-restart monopanel-guard", "The loaded table was made for other accounts than there are now. To load the current one: systemctl reload-or-restart monopanel-guard")
	case apitypes.AccessTableUnknown:
		return fmt.Sprintf(T("Не удалось узнать, загружена ли таблица, которая отказывает остальным: %s", "Cannot tell whether the table that refuses the others is loaded: %s"), a.TableError)
	}
	return ""
}
