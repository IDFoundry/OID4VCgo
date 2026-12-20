// Command issuer runs the passport-vdc demo Credential Issuer over
// HTTPS on loopback.
//
//	go run ./cmd/wallet-provider     # first: the Wallet Provider service; writes wallet-provider-ca.pem and wallet-provider-tls.pem
//	go run ./cmd/issuer              # https://127.0.0.1:8543, writes issuer-tls.pem
//
// Without -tls-cert/-tls-key it generates a self-signed certificate for
// 127.0.0.1 and localhost and writes it to -tls-cert-out, for the demo
// wallet (and your browser) to trust. It trusts the Wallet Provider's
// TLS certificate (-wallet-provider-tls) to fetch the status lists its
// attestations name. Passports are verified against
// gmrtd's built-in ICAO CSCA master list. With -db it keeps its
// Authorization Server's and Credential Issuer's stores in a SQLite
// file, sealed under a key in the file beside it (FILE.key), rather
// than in memory.
package main

import (
	"context"
	"encoding/pem"
	"flag"
	"log"
	"os"
	"strings"
	"time"

	"github.com/gmrtd/gmrtd/cms"

	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/internal/demoaccess"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/internal/demotls"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/issuerapp"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8543", "listen address")
	issuerURL := flag.String("issuer", "https://127.0.0.1:8543", "issuer URL")
	certFile := flag.String("tls-cert", "", "TLS certificate PEM (default: generate a self-signed one)")
	keyFile := flag.String("tls-key", "", "TLS private key PEM (with -tls-cert)")
	certOut := flag.String("tls-cert-out", "issuer-tls.pem", "where to write a generated TLS certificate for the wallet to trust")
	caOut := flag.String("issuer-ca-out", "issuer-ca.pem", "where to write the demo CA certificate for verifiers to trust")
	providerCAPath := flag.String("wallet-provider-ca", "wallet-provider-ca.pem", "the demo Wallet Provider's CA certificate (trust anchor for Wallet and Key Attestations)")
	providerIssuer := flag.String("wallet-provider-issuer", "https://wallet-provider.passport-vdc.demo", "the demo Wallet Provider's identifier (Wallet Attestation iss)")
	providerTLS := flag.String("wallet-provider-tls", "wallet-provider-tls.pem", "comma-separated PEM files of TLS certificates to trust when fetching the Wallet Provider's status lists (from cmd/wallet-provider); missing files are skipped")
	clientID := flag.String("wallet-client-id", "passport-vdc-wallet", "the demo wallet's client_id")
	redirectURIs := flag.String("wallet-redirect-uris", "http://127.0.0.1/callback,https://127.0.0.1:7443/callback", "the demo wallets' redirect URIs, comma-separated (CLI wallet, web wallet)")
	allowSample := flag.Bool("allow-sample-document", false, "offer to issue gmrtd's sample passport without checking it, simulating an issuer that skipped Passive Authentication (demo only)")
	webWallet := flag.String("web-wallet", "https://127.0.0.1:7443", "the demo web wallet's URL, for the offer page's \"Open in web wallet\" button (empty to hide it)")
	access := demoaccess.RegisterFlags(flag.CommandLine)
	dbPath := flag.String("db", "", "keep the stores in this SQLite file, sealed under a key in FILE.key (default: in memory)")
	flag.Parse()

	providerCA, err := os.ReadFile(*providerCAPath) // #nosec G304 -- operator-supplied path
	if err != nil {
		log.Fatalf("read wallet provider CA (run cmd/wallet-provider first): %v", err)
	}
	pool, err := cms.DefaultMasterList()
	if err != nil {
		log.Fatalf("load CSCA master list: %v", err)
	}
	httpClient, err := demotls.TrustingClient(*providerTLS)
	if err != nil {
		log.Fatal(err)
	}
	cfg := issuerapp.Config{
		IssuerURL:           *issuerURL,
		CSCAPool:            pool,
		AllowSampleDocument: *allowSample,
		Wallet: issuerapp.WalletClient{
			ClientID: *clientID, RedirectURIs: splitList(*redirectURIs),
			ProviderIssuer: *providerIssuer, ProviderCA: providerCA,
		},
		HTTP:         httpClient,
		WebWalletURL: *webWallet,
		Access:       *access,
	}
	if *dbPath != "" {
		if cfg.Database, cfg.DatabaseSealer, err = issuerapp.OpenDatabase(*dbPath, *dbPath+".key"); err != nil {
			log.Fatal(err)
		}
	}
	app, err := issuerapp.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	go app.SweepEvery(context.Background(), time.Minute) // passport data goes when it expires

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: app.IssuerCACertificate().Raw})
	if err := os.WriteFile(*caOut, caPEM, 0o600); err != nil { // #nosec G703 -- operator-supplied path
		log.Fatalf("write %s: %v", *caOut, err)
	}
	log.Printf("wrote the demo CA certificate to %s for verifiers to trust", *caOut)

	cert, err := demotls.Certificate(*certFile, *keyFile, *certOut, "passport-vdc demo issuer (TLS)")
	if err != nil {
		log.Fatal(err)
	}
	srv := demotls.Server(*addr, app, cert, 30*time.Second, *issuerURL)
	log.Printf("passport-vdc issuer on https://%s (issuer %s)", *addr, *issuerURL)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
