package api

import (
	"crypto/elliptic"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/store"
)

// An imported certificate names itself, in words of whoever made it. A name
// that leads into another certificate's directory does not become a record,
// nor does it keep the certificate from serving the names that are names;
// one without any is refused. A record an older version made of such a name
// can be removed and takes nothing of the other certificate along.
func TestImportedNamesStayInTheirDirectory(t *testing.T) {
	f := newSiteFixture(t)
	year := time.Now().AddDate(1, 0, 0)
	pair := func(names ...string) map[string]any {
		cert, key := keyCert(t, ecKey(t, elliptic.P384()), "Some CA", year, names...)
		return map[string]any{"certificate": cert, "private_key": key}
	}
	var victim, c store.Certificate
	f.call(http.MethodPost, "/certificates/import", pair("victim.example.org"), http.StatusCreated, &victim)
	files := func() string {
		t.Helper()
		var all strings.Builder
		for _, p := range []string{victim.CertPath, victim.KeyPath} {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			all.Write(b)
		}
		return all.String()
	}
	before := files()

	const into = "x/../victim.example.org"
	f.call(http.MethodPost, "/certificates/import", pair(into, "shop.example.org", "a b", "www.shop.example.org"), http.StatusCreated, &c)
	if c.Name != "shop.example.org" || !slices.Equal(c.Names, []string{"shop.example.org", "www.shop.example.org"}) {
		t.Fatalf("the record: %+v", c)
	}
	audit, err := f.db.ListAudit(f.ctx, store.AuditFilter{Limit: 1})
	if err != nil || len(audit) != 1 {
		t.Fatalf("the audit log: %+v %v", audit, err)
	}
	if out, _ := json.Marshal(audit[0].Details); !strings.Contains(string(out), `"names_left_out":["x/../victim.example.org","a b"]`) {
		t.Fatalf("the audit log: %s", out)
	}
	named := pair("*.example.org")
	named["name"] = "x/y.example.org"
	for what, body := range map[string]map[string]any{"a path alone": pair(into), "a path given as the name": named} {
		if code, detail := fwCall(f, http.MethodPost, "/certificates/import", body); code != http.StatusUnprocessableEntity || !strings.Contains(detail, "hostname") {
			t.Errorf("%s: %d %s", what, code, detail)
		}
	}
	if list, err := f.db.ListCertificates(f.ctx); err != nil || len(list) != 2 {
		t.Fatalf("records: %d %v", len(list), err)
	}
	if files() != before {
		t.Fatal("the files of another certificate changed")
	}
	// What an internal CA signs is taken as before.
	f.call(http.MethodPost, "/certificates/import", pair("intra_net"), http.StatusCreated, &c)
	if c.Name != "intra_net" {
		t.Fatalf("the record: %+v", c)
	}

	old := &store.Certificate{Name: into, Names: []string{into}, Kind: store.CertKindCustom, Status: store.CertValid, CertPath: victim.CertPath, KeyPath: victim.KeyPath}
	if err := f.db.UpsertCertificate(f.ctx, old); err != nil {
		t.Fatal(err)
	}
	stored, err := f.db.GetCertificateByName(f.ctx, into)
	if err != nil {
		t.Fatal(err)
	}
	f.call(http.MethodDelete, "/certificates/"+itoa(stored.ID), nil, http.StatusNoContent, nil)
	if files() != before {
		t.Fatal("the removal of the record took another certificate's files")
	}
}
