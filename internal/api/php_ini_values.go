package api

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"monopanel/internal/store"
)

// A php_value PHP cannot read is not refused by php-fpm: the pool starts,
// and PHP falls back to php.ini's value (memory_limit=abc gave a site
// php.ini's 128M where the panel's layers said 256M), or reads it its own
// way (max_execution_time=abc is 0, no limit at all). The panel stored such
// a value and showed it as the site's. So each key takes the kind of value
// PHP reads for it, and a value stored before this check that is not one
// is left out of the pool (the layer below it applies), with a warning in
// the apply's log (invalidIniValues).

type iniKind int

const (
	iniText iniKind = iota
	iniSize
	iniInt
	iniBool
	iniBoolOrInt
)

// iniKinds are the kinds of the keys a site may set (allowedIniKeys) that
// are not free text.
var iniKinds = map[string]iniKind{
	"memory_limit": iniSize, "upload_max_filesize": iniSize, "post_max_size": iniSize, "realpath_cache_size": iniSize, "opcache.jit_buffer_size": iniSize,
	"max_execution_time": iniInt, "max_input_time": iniInt, "max_input_vars": iniInt, "session.gc_maxlifetime": iniInt, "opcache.revalidate_freq": iniInt,
	"precision": iniInt, "serialize_precision": iniInt, "max_file_uploads": iniInt, "default_socket_timeout": iniInt, "max_input_nesting_level": iniInt,
	"opcache.memory_consumption": iniInt, "opcache.interned_strings_buffer": iniInt, "opcache.max_accelerated_files": iniInt,
	"pcre.backtrack_limit": iniInt, "pcre.recursion_limit": iniInt, "redis.session.lock_expire": iniInt, "redis.session.lock_wait_time": iniInt,
	"redis.session.lock_retries": iniInt, "redis.session.compression_level": iniInt,
	"short_open_tag": iniBool, "opcache.enable": iniBool, "opcache.validate_timestamps": iniBool, "allow_url_fopen": iniBool, "log_errors": iniBool,
	"expose_php": iniBool, "html_errors": iniBool, "session.cookie_secure": iniBool, "session.cookie_httponly": iniBool, "session.use_strict_mode": iniBool,
	"redis.session.locking_enabled": iniBool, "redis.session.lock_failure_readonly": iniBool, "redis.session.early_refresh": iniBool,
	// A buffer size where On means PHP's default one.
	"output_buffering": iniBoolOrInt, "zlib.output_compression": iniBoolOrInt,
}

var (
	// A quantity: bytes, with K, M or G; -1 is no limit.
	iniSizeRe = regexp.MustCompile(`^(-1|[0-9]{1,15}[KMGkmg]?)$`)
	iniIntRe  = regexp.MustCompile(`^-?[0-9]{1,15}$`)
	iniBoolRe = regexp.MustCompile(`(?i)^(on|off|yes|no|true|false|none|1|0)$`)
	// The free-text keys that still have a form of their own.
	iniTextRes = map[string]*regexp.Regexp{
		// E_ALL or a number: the characters of an expression (& ~ |) are
		// not values a pool line takes here.
		"error_reporting": regexp.MustCompile(`^(-?[0-9]{1,15}|E_[A-Z_]+)$`),
		// On, Off, stderr or stdout.
		"display_errors":             regexp.MustCompile(`(?i)^(on|off|yes|no|true|false|1|0|stderr|stdout)$`),
		"date.timezone":              regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}$`),
		"default_charset":            regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,39}$`),
		"mbstring.internal_encoding": regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,39}$`),
		"mbstring.language":          regexp.MustCompile(`^[A-Za-z][A-Za-z-]{0,31}$`),
		"intl.default_locale":        regexp.MustCompile(`^[A-Za-z]{2,3}([_-][A-Za-z0-9]{2,8})*(\.[A-Za-z0-9-]+)?(@[A-Za-z0-9]+)?$`),
		"session.cookie_samesite":    regexp.MustCompile(`(?i)^(strict|lax|none)$`),
		"opcache.jit":                regexp.MustCompile(`(?i)^(disable|off|on|tracing|function|[0-9]{1,4})$`),
		"redis.session.compression":  regexp.MustCompile(`(?i)^(none|lzf|zstd|lz4)$`),
	}
)

// iniRanges bound the whole numbers of the keys the panel derives more
// from than PHP does: max_execution_time gives the pool's
// request_terminate_timeout and nginx's timeouts (requestTimeout), which
// php-fpm -t and nginx -t refuse beyond some 24 days — every site's apply
// failed after mp php ini set max_execution_time=999999999999999 —, and a
// negative one is no limit to PHP, where the panel counted its default. A
// day at most; 0 stays no limit. max_input_time takes PHP's default -1 (the
// input counts against max_execution_time).
var iniRanges = map[string][2]int64{"max_execution_time": {0, 86400}, "max_input_time": {-1, 86400}}

// iniValueError says why PHP cannot read v for k, nil when it can. An empty
// value is no value: it removes the key (mp site set --ini key=).
func iniValueError(k, v string) error {
	if err := iniCharsError(k, v); err != nil {
		return err
	}
	return iniKindError(k, v)
}

// iniCharsError refuses what no php_value line takes: a character outside
// the set every key's values keep to, a line break among them. Older
// versions held every value to it, so a stored value that fails it was
// never the panel's.
func iniCharsError(k, v string) error {
	if !iniValueRe.MatchString(v) {
		return fmt.Errorf("php_ini: invalid value for %q", k)
	}
	return nil
}

// iniKindError says why v is not the kind of value PHP reads for k (a size,
// a whole number in its range, a flag, a zone…), nil when it is one.
func iniKindError(k, v string) error {
	if v == "" {
		return nil
	}
	var ok bool
	want := ""
	switch iniKinds[k] {
	case iniSize:
		ok, want = iniSizeRe.MatchString(v), "a size like 256M, 64K or 1G (-1: no limit)"
	case iniInt:
		ok, want = iniIntRe.MatchString(v), "a whole number"
		if r, bounded := iniRanges[k]; ok && bounded {
			if n, err := strconv.ParseInt(v, 10, 64); err != nil || n < r[0] || n > r[1] {
				return fmt.Errorf("php_ini: %s=%s is out of the range the panel takes for %s: a whole number from %d to %d expected", k, v, k, r[0], r[1])
			}
		}
	case iniBool:
		ok, want = iniBoolRe.MatchString(v), "On or Off (1/0, yes/no, true/false)"
	case iniBoolOrInt:
		ok, want = iniBoolRe.MatchString(v) || iniIntRe.MatchString(v), "On, Off or a size in bytes"
	default:
		re := iniTextRes[k]
		if re == nil {
			return nil
		}
		ok, want = re.MatchString(v), map[string]string{
			"error_reporting":            "a number or a constant like E_ALL",
			"display_errors":             "On, Off, stderr or stdout",
			"date.timezone":              "a time zone like Europe/Moscow or UTC",
			"default_charset":            "a character set like UTF-8",
			"mbstring.internal_encoding": "a character set like UTF-8",
			"mbstring.language":          "a language like neutral, uni or Russian",
			"intl.default_locale":        "a locale like ru_RU or en_US.UTF-8",
			"session.cookie_samesite":    "Strict, Lax or None",
			"opcache.jit":                "disable, off, on, tracing, function or a number like 1255",
			"redis.session.compression":  "none, lzf, zstd or lz4",
		}[k]
	}
	if !ok {
		return fmt.Errorf("php_ini: %s=%s is not a value PHP takes for %s: %s expected", k, v, k, want)
	}
	return nil
}

// iniClamped is v brought into the range of k (iniRanges), ok false unless
// v is a whole number outside it. 0.9.13 took any number: a site's own
// max_execution_time=99999, the common way to say "no limit", gave its pool
// some 28 hours, and leaving it out at the first apply of a later version
// would cut the site's long imports at the layer below's 150 s. So a stored
// one keeps the nearest value the range has, a day; -1 is 0, no limit, as
// PHP reads it.
func iniClamped(k, v string) (string, bool) {
	r, bounded := iniRanges[k]
	if !bounded || !iniIntRe.MatchString(v) {
		return "", false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	switch {
	case err != nil:
		return "", false
	case n < r[0]:
		n = r[0]
	case n > r[1]:
		n = r[1]
	default:
		return "", false
	}
	return strconv.FormatInt(n, 10), true
}

// validIniLayer is a layer of php.ini values without those PHP cannot read
// (iniValueError): a value stored before the check is left out, and the
// layer below it applies — but a whole number outside its key's range,
// which keeps the nearest one inside (iniClamped).
func validIniLayer(values map[string]string) map[string]string {
	out := make(map[string]string, len(values))
	for k, v := range values {
		if iniValueError(k, v) == nil {
			out[k] = v
		} else if c, ok := iniClamped(k, v); ok {
			out[k] = c
		}
	}
	return out
}

// invalidIniValues names the stored values of a site's layers — its own and
// the server-wide one — that PHP cannot read and its pool therefore leaves
// out, with how to clear them, and those out of their key's range, which it
// takes at the range's end (iniClamped).
func (s *Server) invalidIniValues(ctx context.Context, site *store.Site) []string {
	var out []string
	for _, l := range []struct {
		values map[string]string
		fix    string
	}{{s.globalIni(ctx), "mp php ini set "}, {site.PHPIni, "mp site set " + site.Domain + " --ini "}} {
		keys := make([]string, 0, len(l.values))
		for k := range l.values {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			err := iniValueError(k, l.values[k])
			if err == nil {
				continue
			}
			why := strings.TrimPrefix(err.Error(), "php_ini: ")
			if c, ok := iniClamped(k, l.values[k]); ok {
				out = append(out, fmt.Sprintf("%s; the pool takes %s=%s (%s%s=%s stores that)", why, k, c, l.fix, k, c))
				continue
			}
			out = append(out, why+"; left out of the pool ("+l.fix+k+"= clears it)")
		}
	}
	return out
}
