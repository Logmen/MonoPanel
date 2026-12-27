package auth

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MinPassword is how many characters the password of an account has at least
// (the API's minLength says the same).
const MinPassword = 8

// CheckPassword is the rule for a new password of an account, wherever it is
// set: the API, whoever asks, and the setup. It keeps out what is tried
// first against a login; a password that is set already stays good, whatever
// it is.
func CheckPassword(login, password string) error {
	p := strings.ToLower(password)
	first, size := utf8.DecodeRuneInString(p)
	switch {
	case utf8.RuneCountInString(password) < MinPassword:
		return fmt.Errorf("the password has fewer than %d characters", MinPassword)
	case !strings.ContainsFunc(p, func(r rune) bool { return !unicode.IsSpace(r) && !unicode.Is(unicode.Cf, r) }):
		return errors.New("the password is made of blanks")
	case strings.Repeat(string(first), utf8.RuneCountInString(p)) == p && size > 0:
		return errors.New("the password is one character repeated")
	case login != "" && strings.ReplaceAll(p, strings.ToLower(login), "") == "":
		return errors.New("the password is the login")
	case commonPasswords[p]:
		return errors.New("the password is one of the commonest there are, which are tried first")
	}
	return nil
}

// commonPasswords are the leaders of the published lists of leaked passwords
// that are long enough for an account, in lower case, with the ones people
// give a server's administrator and those of a Russian keyboard.
var commonPasswords = func() map[string]bool {
	out := map[string]bool{}
	for _, p := range strings.Fields(`
12345678 123456789 1234567890 12345678910 0123456789 87654321 987654321 9876543210 0987654321
123123123 12341234 1234512345 11223344 1122334455 112233445566 12344321 123454321 123321123
147258369 741852963 789456123 159357159
1234qwer 12345qwert 123qweasd 123qwe123 qwe123qwe qwer1234 qwerty12 qwerty123 qwerty1234
qwerty12345 qwerty123456 qwertyui qwertyuiop qwertyuiop[] qwertyqwerty asdfghjkl asdfasdf asdf1234
zxcvbnm1 zxcvbnm123 qweasdzxc qazwsxedc qazwsx123 1qaz2wsx 1qaz2wsx3edc 1qazxsw2 zaq12wsx zaq1zaq1
1q2w3e4r 1q2w3e4r5t 1q2w3e4r5t6y q1w2e3r4 q1w2e3r4t5 q1w2e3r4t5y6
a1234567 a12345678 a123456789 123456789a 123456789q aa123456 aa12345678 abc12345 abc123456 abcd1234
abcdefgh a1b2c3d4
password password1 password12 password123 password1234 password! password1! passw0rd p@ssword
p@ssw0rd p@ssw0rd1 p@ssw0rd123 pa$$word pa$$w0rd pass1234 pass12345 passpass password2025 password2026
administrator admin123 admin1234 admin12345 admin123456 admin@123 adminadmin root1234 root12345
rootroot user1234 test1234 test12345 testtest temp1234 login123 server123 hosting123
changeme changeme1 changeme123 letmein1 letmein123 welcome1 welcome123 secret123
iloveyou iloveyou1 sunshine princess football baseball basketball superman starwars trustno1
whatever computer internet jennifer michelle samantha butterfly liverpool chocolate dragon123
monkey123 master123
пароль12 пароль123 йцукенгш йцукен123 йцукенгшщз привет123 gfhjkm12 gfhjkm123 ghbdtn123
`) {
		out[p] = true
	}
	return out
}()
