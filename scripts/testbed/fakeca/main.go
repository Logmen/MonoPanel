// Command fakeca serves the test certificate authority (internal/acme/acmetest)
// on a machine of the testbed: one that takes orders with the keys of a
// subscription and for its names only, as Sectigo does. checks.sh adds it to
// the panel (mp ssl ca add) and orders certificates from it; nothing leaves
// the machine, and nobody but the checks trusts its root.
package main

import (
	"crypto/tls"
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"monopanel/internal/acme/acmetest"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:14443", "address to serve on")
	name := flag.String("name", "", "host name of the server; its ACME directory is https://<name>:<port><path>")
	path := flag.String("path", "/directory", "path of the ACME directory (Sectigo's is /v2/DV)")
	org := flag.String("org", "Testbed CA", "organization the certificates name as their issuer")
	root := flag.String("root", "", "file to write the root certificate to (PEM)")
	kid := flag.String("kid", "", "EAB MAC ID of the subscription")
	key := flag.String("key", "", "EAB MAC key of the subscription (base64url)")
	names := flag.String("names", "", "file with the names of the subscription, read before every request")
	flag.Parse()
	if *name == "" || *root == "" || *kid == "" || *key == "" || *names == "" {
		flag.Usage()
		os.Exit(2)
	}
	ca := acmetest.New(*org)
	ca.Keys = map[string]string{*kid: *key}
	ca.Processing = 2 * time.Second
	if err := os.WriteFile(*root, ca.RootPEM(), 0o644); err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:              *listen,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{ca.ServerCertificate(*name)}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := os.ReadFile(*names)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			ca.Lock()
			ca.Subscriptions = map[string][]string{*kid: strings.Fields(string(b))}
			ca.Unlock()
			log.Print(r.Method, " ", r.URL.Path)
			if r.URL.Path == *path {
				r.URL.Path = "/directory"
			}
			ca.ServeHTTP(w, r)
		}),
	}
	log.Printf("https://%s%s%s", *name, (*listen)[strings.LastIndex(*listen, ":"):], *path)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
