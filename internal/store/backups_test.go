package store

import (
	"context"
	"errors"
	"testing"
)

// A target is found by its name first and by its id only when no target has
// that name: a target named "2" — an older panel took names of digits alone
// — is the one "2" names, never the target whose id is 2, and the other way
// round. A job names its target by id alone.
func TestGetBackupTargetPrefersTheName(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	add := func(name string) *BackupTarget {
		t.Helper()
		tg := &BackupTarget{Name: name, Type: "local", Repository: "/var/backups/" + name, KeepDaily: 7, Enabled: true}
		if err := db.CreateBackupTarget(ctx, tg); err != nil {
			t.Fatal(err)
		}
		return tg
	}
	first := add("local1") // id 1
	second := add("tbk-a") // id 2
	numeric := add("2")    // id 3, named like the id of tbk-a
	fourth := add("tbk-b") // id 4
	byFour := add("4")     // id 5, named like the id of tbk-b
	for ref, want := range map[string]*BackupTarget{
		"local1": first, "1": first,
		"tbk-a": second, "2": numeric, "3": numeric,
		"tbk-b": fourth, "4": byFour, "5": byFour,
	} {
		got, err := db.GetBackupTarget(ctx, ref)
		if err != nil || got.ID != want.ID {
			t.Errorf("%q: %+v %v, want id %d (%s)", ref, got, err, want.ID, want.Name)
		}
	}
	for _, ref := range []string{"6", "02", "+1", " 1", "nothing", ""} {
		if got, err := db.GetBackupTarget(ctx, ref); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %+v %v, want not found", ref, got, err)
		}
	}
	if got, err := db.GetBackupTargetByID(ctx, 2); err != nil || got.Name != "tbk-a" {
		t.Errorf("by id 2: %+v %v", got, err)
	}
	if _, err := db.GetBackupTargetByID(ctx, 9); !errors.Is(err, ErrNotFound) {
		t.Errorf("by id 9: %v", err)
	}
}
