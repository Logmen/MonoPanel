package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"strings"

	"monopanel/internal/apitypes"
)

// dovecotRunDir is where dovecot makes the sockets it has by itself
// (base_dir, which the agent lets no configuration move). Every account of
// the server can pass it.
const dovecotRunDir = "/run/dovecot"

// dovecotSockets are the ones in it that dovecot's defaults leave open to
// every local user (doveconf -a, the same from 2.3.16 to 2.4.2) and that
// both templates close: lmtp to all but root, the rest to all but the mail
// user, as whom the processes run that connect to them. Postfix has a
// listener of its own for LMTP.
var dovecotSockets = []string{"auth-userdb", "dns-client", "imap-urlauth", "indexer", "lmtp"}

// settingMailSockets is the template the last render that postfix and
// dovecot took made dovecot.conf from (dovecotTemplateSum).
const settingMailSockets = "mail.sockets"

// openMailSockets are those of dovecotSockets that every account can
// connect to now; none while dovecot does not run.
func (s *Server) openMailSockets() []string {
	var open []string
	for _, name := range dovecotSockets {
		// Asked without the agent: who may connect is there for all to see.
		st, err := os.Lstat(s.hostPath(path.Join(dovecotRunDir, name)))
		if err == nil && st.Mode()&os.ModeSocket != 0 && st.Mode().Perm()&0o002 != 0 {
			open = append(open, name)
		}
	}
	return open
}

// dovecotTemplateSum tells one content of the template dovecot.conf is
// rendered from on this host from another, and own whether it is the
// administrator's (an override).
func (s *Server) dovecotTemplateSum(c mailConfig) (sum string, own bool) {
	src, own, err := s.render.Source(dovecotTemplate(c))
	if err != nil {
		return "", own
	}
	h := sha256.Sum256(src)
	return hex.EncodeToString(h[:]), own
}

// closeMailSockets renders the mail configuration once more on a host where
// dovecot runs with those sockets open, as every version before 0.9.18 had
// it: at the first start of this one, and within the hour after a render
// that failed (retryMoves). Dovecot makes its unix sockets anew at a reload,
// so the one that follows the render is enough: no restart, and mail clients
// connect again by themselves.
//
// It goes by the sockets and not by its bookkeeping alone, as
// closeMailTables does: after a rollback the earlier version's next mail
// change opens them again. An override of the template that leaves them open
// is the administrator's to change: it is rendered once, and the doctor
// names the sockets from then on (mailSocketsCheck).
func (s *Server) closeMailSockets(ctx context.Context) {
	c := s.loadMailConfig(ctx)
	if !c.Installed {
		return
	}
	open := s.openMailSockets()
	if len(open) == 0 {
		return
	}
	sum, own := s.dovecotTemplateSum(c)
	if last, _ := s.db.GetSetting(ctx, settingMailSockets); own && last == sum {
		return
	}
	logf := func(format string, args ...any) { s.log.Info(fmt.Sprintf(format, args...)) }
	logf("mail: every account of the server can connect to dovecot's own sockets %s in %s; the mail configuration is applied again, which closes them", strings.Join(open, ", "), dovecotRunDir)
	if err := s.applyMailConfig(ctx, logf, false); err != nil && !mailConfigApplied(err) {
		s.log.Warn("mail: the mail configuration was not applied again; the next start or the hourly retry tries again", "err", err)
	}
}

// dovecotOwesReload tells a render whether dovecot is to be reloaded even
// where its configuration does not change: the first render from this
// content of its template, with sockets open that the template may close. A
// render before it may have written the file and failed at the reload.
func (s *Server) dovecotOwesReload(ctx context.Context, sum string) bool {
	last, _ := s.db.GetSetting(ctx, settingMailSockets)
	return last != sum && len(s.openMailSockets()) > 0
}

// mailSocketsCheck is the doctor's "mail sockets" line, nil when dovecot's
// sockets are closed or dovecot does not run.
func (s *Server) mailSocketsCheck(c mailConfig) *apitypes.Check {
	open := s.openMailSockets()
	if len(open) == 0 {
		return nil
	}
	hint := "mp mail apply closes them"
	if _, own := s.dovecotTemplateSum(c); own {
		t := dovecotTemplate(c)
		hint = fmt.Sprintf("the override %s leaves them as dovecot has them: mp config templates diff %s shows the service blocks that close them, then mp mail apply", path.Join(s.cfg.TemplatesDir, t), t)
	}
	out := check("mail sockets", "warn", fmt.Sprintf("every account of the server can connect to dovecot's own sockets %s in %s; %s", strings.Join(open, ", "), dovecotRunDir, hint))
	return &out
}
