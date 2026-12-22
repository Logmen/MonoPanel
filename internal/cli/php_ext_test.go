package cli

import (
	"strings"
	"testing"

	"monopanel/internal/apitypes"
	"monopanel/internal/i18n"
)

// mp php ext list names an extension switched on whose module is gone (its
// package removed without its ini): enabling it installs the package, and
// with no package it can only be switched off. A switched-off one without
// its module is not installed, as one nobody installed.
func TestPHPExtState(t *testing.T) {
	was := i18n.RU()
	t.Cleanup(func() { i18n.Set(map[bool]string{true: "ru", false: "en"}[was]) })
	i18n.Set("en")
	gone := "/usr/lib/php/20230831/memcache.so"
	for _, c := range []struct {
		e           apitypes.PHPExtension
		state, note string
	}{
		{apitypes.PHPExtension{Name: "imagick", Enabled: true, Installed: true}, "enabled", ""},
		{apitypes.PHPExtension{Name: "redis", Package: "php8.3-redis"}, "not installed", "enabling installs php8.3-redis"},
		{apitypes.PHPExtension{Name: "memcache", Enabled: true, Package: "php8.3-memcache", Missing: gone}, "enabled, module missing", gone + " is not there; enabling installs php8.3-memcache"},
		{apitypes.PHPExtension{Name: "memcache", Package: "php8.3-memcache", Missing: gone}, "not installed", "enabling installs php8.3-memcache"},
		{apitypes.PHPExtension{Name: "memcache", Enabled: true, Missing: gone}, "enabled, module missing", gone + " is not there, and no package of the repositories brings it: mp php ext disable switches it off"},
		{apitypes.PHPExtension{Name: "memcache", Missing: gone}, "module missing", gone + " is not there, and no package of the repositories brings it"},
		{apitypes.PHPExtension{Name: "mysqli", Critical: true, Package: "php8.3-mysql", Missing: "/x/mysqli.so"}, "not installed", "enabling installs php8.3-mysql"},
		{apitypes.PHPExtension{Name: "opcache", Enabled: true, Installed: true, BuiltIn: true}, "enabled", "built into PHP, cannot be switched"},
		{apitypes.PHPExtension{Name: "apcu", Package: "php8.3-apcu", SharedCache: true}, "not installed", "enabling installs php8.3-apcu; its cache is common to all accounts of the branch"},
		{apitypes.PHPExtension{Name: "apcu", Enabled: true, Installed: true, SharedCache: true}, "enabled", "its cache is common to all accounts of the branch"},
	} {
		state, note := phpExtState(c.e)
		if state != c.state || note != c.note {
			t.Errorf("%+v: %q / %q, want %q / %q", c.e, state, note, c.state, c.note)
		}
	}
	i18n.Set("ru")
	if state, _ := phpExtState(apitypes.PHPExtension{Name: "memcache", Enabled: true, Package: "php8.3-memcache", Missing: gone}); !strings.Contains(state, "нет модуля") {
		t.Errorf("ru: %q", state)
	}
}

// mp php ext enable says of apcu that every account of the branch shares its
// cache, in both languages, and of no other extension.
func TestPHPExtSharedNote(t *testing.T) {
	was := i18n.RU()
	t.Cleanup(func() { i18n.Set(map[bool]string{true: "ru", false: "en"}[was]) })
	st := &apitypes.PHPExtensions{Version: "8.4", Extensions: []apitypes.PHPExtension{{Name: "apcu", Enabled: true, SharedCache: true}, {Name: "redis", Enabled: true}}}
	for lang, want := range map[string]string{"en": "common to all accounts on PHP 8.4", "ru": "общий у всех аккаунтов на PHP 8.4"} {
		i18n.Set(lang)
		if got := phpExtSharedNote(st, "apcu"); !strings.Contains(got, want) || !strings.Contains(got, "mp php ext disable 8.4 apcu") {
			t.Errorf("%s: %q", lang, got)
		}
	}
	if got := phpExtSharedNote(st, "redis"); got != "" {
		t.Errorf("redis: %q", got)
	}
}
