package confcheck

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// sshd decides who logs in as whom: AuthorizedKeysFile, TrustedUserCAKeys,
// AuthorizedKeysCommand or PermitRootLogin in a drop-in would let the API
// log in as root, Banner shows any file to anyone who connects, Include
// pulls in files the check has not seen. The panel's drop-in chroots the
// SFTP-only accounts: Match blocks with ChrootDirectory %h, ForceCommand
// internal-sftp and the forwarding switched off. That is the allow-list, and
// it is for those accounts: sshd takes the first value of a keyword, so one
// outside a Match, or in a Match of root or an administrator, would undo what
// the host's own configuration says further down (PasswordAuthentication no).

func isSSH(p string) bool { return under(p, "/etc/ssh") }

var sshYesNo = regexp.MustCompile(`^(?i:yes|no)$`)

var sshKeywords = map[string]*regexp.Regexp{
	"passwordauthentication":       sshYesNo,
	"x11forwarding":                sshYesNo,
	"allowagentforwarding":         sshYesNo,
	"permittty":                    sshYesNo,
	"pubkeyauthentication":         sshYesNo,
	"kbdinteractiveauthentication": sshYesNo,
	"allowtcpforwarding":           regexp.MustCompile(`^(?i:yes|no|local|remote|all)$`),
	"allowstreamlocalforwarding":   regexp.MustCompile(`^(?i:yes|no|local|remote|all)$`),
	"permittunnel":                 regexp.MustCompile(`^(?i:yes|no|point-to-point|ethernet)$`),
	"chrootdirectory":              regexp.MustCompile(`^%h$`),
	"forcecommand":                 regexp.MustCompile(`^internal-sftp(?: -(?:u [0-7]{3,4}|d /[A-Za-z0-9._@/-]*|l [A-Z0-9]+|f [A-Z0-9]+|R|e))*$`),
}

var sshMatchName = regexp.MustCompile(`^[a-z_][a-z0-9_.-]*(,[a-z_][a-z0-9_.-]*)*$`)

// SSHKexDropIn is the one file the panel lists key exchanges in (hybrid
// post-quantum ones first, internal/api/tls_policy.go): named to sort
// before EL's 40-redhat-crypto-policies.conf and 50-redhat.conf, since
// sshd takes the first value of a keyword.
const SSHKexDropIn = "/etc/ssh/sshd_config.d/30-monopanel-kex.conf"

// sshKex are the key exchanges that file may list: the hybrids, the
// elliptic curves and the finite-field groups of 2048 bits and more with
// SHA-2. Never SHA-1 (diffie-hellman-group1-sha1, group14-sha1,
// group-exchange-sha1) or the 1024-bit group: the API could otherwise weaken
// every SSH login of the host.
var sshKex = map[string]bool{
	"mlkem768x25519-sha256": true, "mlkem768nistp256-sha256": true, "mlkem1024nistp384-sha384": true,
	"sntrup761x25519-sha512": true, "sntrup761x25519-sha512@openssh.com": true,
	"curve25519-sha256": true, "curve25519-sha256@libssh.org": true,
	"ecdh-sha2-nistp256": true, "ecdh-sha2-nistp384": true, "ecdh-sha2-nistp521": true,
	"diffie-hellman-group-exchange-sha256": true, "diffie-hellman-group14-sha256": true,
	"diffie-hellman-group16-sha512": true, "diffie-hellman-group18-sha512": true,
}

// SSHKexAllowed says whether the panel's drop-in may list a key exchange:
// the API leaves a server whose own list has another one alone.
func SSHKexAllowed(name string) bool { return sshKex[name] }

// sshKexList allows KexAlgorithms in the panel's key exchange drop-in, for
// every connection (outside a Match): a plain list of allowed names, each
// once, with a hybrid first — the file exists to put one there — and
// curve25519-sha256 or ecdh-sha2-nistp256 in it, which every SSH client of
// the last decade has, so no client is locked out. The prefixes +, - and ^
// are refused: they act on OpenSSH's compiled-in list, not on the host's
// crypto policy, and would bring back what the policy took away.
func sshKexList(what, value string) error {
	names := strings.Split(value, ",")
	seen := map[string]bool{}
	for _, n := range names {
		if !sshKex[n] {
			return notAllowed(what, "%q is not a key exchange the panel lists (no SHA-1, no prefixes)", n)
		}
		if seen[n] {
			return notAllowed(what, "%s is listed twice", n)
		}
		seen[n] = true
	}
	if !strings.HasPrefix(names[0], "mlkem") && !strings.HasPrefix(names[0], "sntrup") {
		return notAllowed(what, "the panel's list starts with a hybrid post-quantum key exchange")
	}
	if !seen["curve25519-sha256"] && !seen["ecdh-sha2-nistp256"] {
		return notAllowed(what, "the list keeps curve25519-sha256 or ecdh-sha2-nistp256, which every client has")
	}
	return nil
}

func checkSSH(c *checker, p string, content []byte) error {
	if !(under(p, "/etc/ssh/sshd_config.d") && strings.HasSuffix(p, ".conf")) {
		return notAllowed("writing "+p, "the panel writes its drop-in in /etc/ssh/sshd_config.d; host keys and the client's configuration are root's")
	}
	lines, err := textLines(content)
	if err != nil {
		return err
	}
	// Every keyword after a Match line belongs to that Match (sshd has no
	// end of a block but the next Match).
	inMatch := false
	for i, raw := range lines {
		s := trimBlanks(raw)
		if s == "" || s[0] == '#' {
			continue
		}
		kw, rest := s, ""
		if j := strings.IndexAny(s, " \t="); j >= 0 {
			kw, rest = s[:j], strings.TrimLeft(s[j:], " \t")
			rest = trimBlanks(strings.TrimPrefix(rest, "="))
		}
		key := strings.ToLower(kw)
		what := fmt.Sprintf("sshd %s %s", kw, rest)
		var err error
		if key == "match" {
			inMatch = true
			err = c.sshMatch(what, rest)
		} else if key == "kexalgorithms" && p == SSHKexDropIn && !inMatch {
			err = sshKexList(what, rest)
		} else if key == "kexalgorithms" {
			err = notAllowed(what, "the panel lists key exchanges only in %s, for every connection (outside Match)", SSHKexDropIn)
		} else if re, ok := sshKeywords[key]; !ok {
			err = notAllowed(fmt.Sprintf("sshd keyword %q", kw), "the panel's drop-in chroots SFTP accounts; keywords such as AuthorizedKeysFile, TrustedUserCAKeys, PermitRootLogin, Include or Banner decide who logs in as root or what root reads")
		} else if strings.ContainsAny(rest, "\"'") || !re.MatchString(rest) {
			err = notAllowed(what, "not one of the values the panel writes")
		} else if !inMatch {
			err = notAllowed(what, "outside a Match it is for every login of the host; the panel's settings are for its SFTP accounts")
		}
		if err := atLine(i+1, err); err != nil {
			return err
		}
	}
	return nil
}

// sshMatch allows the group of the SFTP-only accounts and accounts of the
// panel as criteria.
func (c *checker) sshMatch(what, rest string) error {
	f := blankFields(rest)
	if len(f) == 0 || len(f)%2 != 0 {
		return notAllowed(what, "a Match names User and Group criteria")
	}
	ours := false
	for i := 0; i < len(f); i += 2 {
		key := strings.ToLower(f[i])
		if key != "user" && key != "group" {
			return notAllowed(what, "the panel matches by User and Group")
		}
		if !sshMatchName.MatchString(f[i+1]) {
			return notAllowed(what, "criteria are plain names")
		}
		if key == "group" {
			ours = ours || f[i+1] == sftpGroup
			continue
		}
		foreign := slices.ContainsFunc(strings.Split(f[i+1], ","), func(u string) bool { return c.panelAccount(u) != nil })
		ours = ours || !foreign
	}
	if !ours {
		return notAllowed(what, "the panel sets how its own accounts sign in: a Match names the group %s or accounts of the panel", sftpGroup)
	}
	return nil
}
