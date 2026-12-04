package demo

import (
	"io"
	"net/http"
	"testing"
	"time"

	"monopanel/internal/pgpkey"
)

// The demo's repo.mysql.com serves Oracle's key itself: the panel's MySQL
// install checks the download against the key's fingerprint
// (internal/api/repokeys.go mysqlKeyFingerprint) and fails with anything
// else. The day is fixed: the key runs out on 2027-10-23, and the panel then
// needs the key Oracle extends it with, in the demo as on a server.
func TestOfflineServesTheMySQLKey(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://repo.mysql.com/RPM-GPG-KEY-mysql-2025", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := offline{}.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	if _, err := pgpkey.Check(body, "BCA43417C3B485DD128EC6D4B7B3B788A8D3785C", day); err != nil {
		t.Fatalf("the demo's MySQL key: %v", err)
	}
}
