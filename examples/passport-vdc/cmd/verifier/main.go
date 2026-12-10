// Command verifier runs the passport-vdc demo Verifier over HTTPS on
// loopback.
//
//	go run ./cmd/verifier      # https://127.0.0.1:9443, writes verifier-tls.pem, verifier-ca.pem
//
// It trusts the demo issuer's CA (issuer-ca.pem, written by cmd/issuer)
// for credential signatures, and gmrtd's built-in ICAO CSCA master list
// for the "trust only the issuing country" check. It writes its own
// request-signing CA to verifier-ca.pem, for the demo wallets to trust.
package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"log"
	"os"
	"time"

	"github.com/gmrtd/gmrtd/cms"

	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/internal/demoaccess"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/internal/demotls"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/verifierapp"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9443", "listen address")
	verifierURL := flag.String("verifier", "https://127.0.0.1:9443", "verifier URL")
	issuerURL := flag.String("issuer", "https://127.0.0.1:8543", "the demo issuer's URL (for its credentials' vct)")
	issuerCA := flag.String("issuer-ca", "issuer-ca.pem", "the demo issuer's CA certificate (from cmd/issuer)")
	certFile := flag.String("tls-cert", "", "TLS certificate PEM (default: generate a self-signed one)")
	keyFile := flag.String("tls-key", "", "TLS private key PEM (with -tls-cert)")
	certOut := flag.String("tls-cert-out", "verifier-tls.pem", "where to write a generated TLS certificate for the wallet to trust")
	caOut := flag.String("verifier-ca-out", "verifier-ca.pem", "where to write the demo verifier CA certificate for wallets to trust")
	registrarOut := flag.String("registrar-ca-out", "registrar-ca.pem", "where to write the demo registrar's CA certificate, for wallets checking the relying parties' registrations")
	readerOut := flag.String("mdoc-reader-ca-out", "mdoc-reader-ca.pem", "where to write the demo's mdoc reader CA certificate, for wallets recognizing the readers that sign its Digital Credentials API (org-iso-mdoc) requests")
	trust := flag.String("trust", "issuer-tls.pem", "comma-separated PEM files of TLS certificates to trust when fetching the issuer's status list (from cmd/issuer)")
	webWallet := flag.String("web-wallet", "https://127.0.0.1:7443", "the demo web wallet's URL, for the request page's \"Open in web wallet\" button (empty to hide it)")
	access := demoaccess.RegisterFlags(flag.CommandLine)
	flag.Parse()

	caPEM, err := os.ReadFile(*issuerCA) // #nosec G304 -- operator-supplied path
	if err != nil {
		log.Fatalf("read issuer CA (start cmd/issuer first): %v", err)
	}
	var issuerCAs []*x509.Certificate
	for block, rest := pem.Decode(caPEM); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			log.Fatalf("%s: %v", *issuerCA, err)
		}
		issuerCAs = append(issuerCAs, cert)
	}
	if len(issuerCAs) == 0 {
		log.Fatalf("%s holds no PEM certificates", *issuerCA)
	}
	cscaPool, err := cms.DefaultMasterList()
	if err != nil {
		log.Fatalf("load CSCA master list: %v", err)
	}
	httpClient, err := demotls.TrustingClient(*trust)
	if err != nil {
		log.Fatal(err)
	}
	app, err := verifierapp.New(verifierapp.Config{
		VerifierURL: *verifierURL, IssuerVCT: *issuerURL + "/vct/passport/1",
		IssuerCAs: issuerCAs, CSCAPool: cscaPool, WebWalletURL: *webWallet,
		HTTP: httpClient, Access: *access,
	})
	if err != nil {
		log.Fatal(err)
	}
	// Keeps the issuer CA's CRL current, so a revoked document signer's
	// credentials are refused.
	go app.RunIssuerCRLRefresh(context.Background())
	go app.SweepEvery(context.Background(), time.Minute)
	writeCertificate(*caOut, app.VerifierCACertificate())
	log.Printf("wrote the demo verifier CA certificate to %s for wallets to trust", *caOut)
	writeCertificate(*registrarOut, app.RegistrarCACertificate())
	writeCertificate(*readerOut, app.ReaderCACertificate())
	cert, err := demotls.Certificate(*certFile, *keyFile, *certOut, "passport-vdc demo verifier (TLS)")
	if err != nil {
		log.Fatal(err)
	}
	srv := demotls.Server(*addr, app, cert, 30*time.Second, *verifierURL)
	log.Printf("passport-vdc verifier on https://%s", *addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

// writeCertificate writes cert to path as PEM, for wallets to trust.
func writeCertificate(path string, cert *x509.Certificate) {
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(path, out, 0o600); err != nil { // #nosec G703 -- operator-supplied path
		log.Fatalf("write %s: %v", path, err)
	}
}
