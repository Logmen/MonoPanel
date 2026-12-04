package cli

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"monopanel/internal/client"
	"monopanel/internal/store"
)

// siteSizeCell is the SIZE of mp site list: the site's directory and its
// linked databases together, once the directory is measured.
func siteSizeCell(s *store.Site) string {
	switch {
	case s.TotalBytes != nil:
		return humanBytes(uint64(*s.TotalBytes))
	case s.FilesMeasuring:
		return T("считается…", "measuring…")
	}
	return "-"
}

// siteSizePoll is how often mp site size asks whether the measuring is done.
var siteSizePoll = 2 * time.Second

// siteSizeCmd measures a site now and says what it takes.
func siteSizeCmd() *cobra.Command {
	c := &cobra.Command{Use: "size <domain>", Short: T("сколько занимает сайт: измерить каталог сайта сейчас и показать его, связанные базы и журналы", "what a site takes: measure the site's directory now and show it, its linked databases and its logs"),
		Long: T("Каталог сайта панель измеряет сама, в фоне и с низшим приоритетом: когда показывает список сайтов или сайт, а прошлому замеру больше часа (mp site list показывает последний замер). Эта команда просит замер сейчас и ждёт его — у большого сайта это минуты; --no-wait — не ждать. Базы — те, что связаны с сайтом (mp db set <база> --site <домен>).",
			"The panel measures a site's directory by itself, in the background and at the lowest priority: when it shows the sites or the site and the last measuring is over an hour old (mp site list shows the last one). This command asks for a measuring now and waits for it — minutes for a big site; --no-wait does not wait. The databases are the ones linked with the site (mp db set <database> --site <domain>)."),
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			cl, err := newClient()
			if err != nil {
				return err
			}
			site, err := cl.MeasureSite(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			// --no-wait, as for jobs: what there is now, the measuring goes on.
			if site.FilesMeasuring && !g.noWait {
				if !g.json {
					fmt.Fprintln(os.Stderr, T("каталог сайта измеряется (у большого сайта — минуты)…", "the site's directory is being measured (minutes for a big site)…"))
				}
				if site, err = waitSiteSize(cmd.Context(), cl, args[0], site); err != nil {
					return err
				}
			}
			if g.json {
				if err := printJSON(site); err != nil {
					return err
				}
			} else {
				printSiteSize(site)
			}
			// The same exit status with --json: a script sees the failure
			// without reading files_error.
			if site.FilesError != "" && !site.FilesMeasuring {
				return fmt.Errorf(T("каталог сайта не измерен: %s", "the site's directory was not measured: %s"), site.FilesError)
			}
			return nil
		}}
	return c
}

// waitSiteSize asks for the site until its measuring is over.
func waitSiteSize(ctx context.Context, cl *client.Client, domain string, site *store.Site) (*store.Site, error) {
	for site.FilesMeasuring {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(siteSizePoll):
		}
		var err error
		if site, err = cl.GetSite(ctx, domain); err != nil {
			return nil, err
		}
	}
	return site, nil
}

func printSiteSize(s *store.Site) {
	home := s.Home
	if home == "" {
		home = "/var/www/" + s.Login
	}
	files, when := "-", ""
	if s.FilesBytes != nil {
		files = humanBytes(uint64(*s.FilesBytes))
	}
	if s.FilesMeasuredAt != nil {
		when = fmt.Sprintf(T(" · замер %s", " · measured %s"), s.FilesMeasuredAt.Local().Format("2006-01-02 15:04:05"))
	}
	if s.FilesMeasuring {
		when += T(" · идёт новый замер", " · a new measuring is under way")
	}
	rows := [][]string{{T("файлы", "files"), files, home + "/data/www/" + s.Domain + when}}
	for _, db := range s.Databases {
		size := humanBytes(uint64(db.SizeBytes))
		if db.Missing {
			size = T("нет в MySQL", "not in MySQL")
		}
		rows = append(rows, []string{T("база", "database"), size, db.Name})
	}
	if len(s.Databases) == 0 {
		rows = append(rows, []string{T("базы", "databases"), "-", T("с сайтом не связаны (mp db set <база> --site ", "none linked with the site (mp db set <database> --site ") + s.Domain + ")"})
	}
	if s.LogsBytes != nil {
		rows = append(rows, []string{T("журналы", "logs"), humanBytes(uint64(*s.LogsBytes)), T("с ротированными", "rotated ones included")})
	}
	total := "-"
	if s.TotalBytes != nil {
		total = humanBytes(uint64(*s.TotalBytes))
	}
	rows = append(rows, []string{T("всего", "total"), total, T("файлы и базы", "files and databases")})
	table([]string{"", "SIZE", ""}, rows)
	if s.FilesError != "" {
		fmt.Println(T("последний замер не удался: ", "the last measuring failed: ") + s.FilesError)
	}
}
