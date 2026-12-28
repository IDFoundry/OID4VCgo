// Command peer runs one side of an issuance and a presentation, so that
// two builds of this module can run them against each other: the
// release before and the commit under test, in both pairings
// (.gitlab/scripts/cross-version.sh). It is the test of what
// COMPATIBILITY.md promises for what is sent: issuers, wallets and
// verifiers on different releases work together.
//
//	peer serve DIR   a Credential Issuer with its Authorization Server,
//	                 and a Verifier (walletflowtest's)
//	peer wallet DIR  a wallet (walletflow's) that receives the issuer's
//	                 credentials and presents them to the Verifier
//
// The two share DIR and nothing else. serve writes server.json there:
// where it listens, what a wallet trusts it by, two credential offers
// and two presentation requests. wallet takes the offers (a
// pre-authorized code with a Transaction Code, and the authorization
// code grant), answers the requests (an SD-JWT VC, then an mdoc) and
// writes wallet.json. serve then looks at what its Verifier verified,
// writes result.json and exits: 0 when every step passed.
//
// The files are the contract between the two builds, so they only grow:
// a field is added, never renamed or given another meaning, and each
// side passes over what it doesn't know.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// How long serve waits for the wallet, and the wallet for each step.
const (
	walletTimeout = 3 * time.Minute
	stepTimeout   = time.Minute
	txCode        = "493536"
)

// server is server.json.
type server struct {
	IssuerURL string `json:"issuer_url"`
	// TLSCertificate is the certificate the issuer and the Verifier
	// serve under; IssuerCA the trust anchor of the credentials' signer;
	// VerifierCA that of the Verifier's requests. PEM.
	TLSCertificate string `json:"tls_certificate"`
	IssuerCA       string `json:"issuer_ca"`
	VerifierCA     string `json:"verifier_ca"`
	// The wallet's registration with the Authorization Server.
	ClientID    string `json:"client_id"`
	RedirectURI string `json:"redirect_uri"`
	// Provider is the Wallet Provider the Authorization Server and the
	// issuer trust: its name, its key (PKCS #8) and its certificate, for
	// the wallet to attest itself with. PEM.
	Provider struct {
		Issuer      string `json:"issuer"`
		Key         string `json:"key"`
		Certificate string `json:"certificate"`
	} `json:"provider"`
	Offers        []offer        `json:"offers"`
	Presentations []presentation `json:"presentations"`
}

// offer is a credential offer: with a TxCode, a pre-authorized code's;
// without, the authorization code grant's.
type offer struct {
	Name   string `json:"name"`
	URI    string `json:"uri"`
	TxCode string `json:"tx_code,omitempty"`
}

// presentation is a request the Verifier began: Link is what a wallet
// opens, Format the format of the credential it asks for.
type presentation struct {
	Name   string `json:"name"`
	ID     string `json:"id"`
	Link   string `json:"link"`
	Format string `json:"format"`
}

// walletReport is wallet.json: the steps the wallet finished, and the
// error that stopped it, if one did.
type walletReport struct {
	Received  []received `json:"received"`
	Presented []string   `json:"presented"`
	Error     string     `json:"error,omitempty"`
}

type received struct {
	Offer     string `json:"offer"`
	Format    string `json:"format"`
	GivenName string `json:"given_name"`
}

// result is result.json: serve's verdict.
type result struct {
	OK     bool     `json:"ok"`
	Passed []string `json:"passed"`
	Failed []string `json:"failed"`
}

func main() {
	if len(os.Args) != 3 || (os.Args[1] != "serve" && os.Args[1] != "wallet") {
		fmt.Fprintln(os.Stderr, "usage: peer serve|wallet DIR")
		os.Exit(2)
	}
	run := serve
	if os.Args[1] == "wallet" {
		run = runWallet
	}
	if err := run(os.Args[2]); err != nil {
		fmt.Fprintf(os.Stderr, "peer %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func serve(dir string) error {
	env, err := walletflowtest.New(walletflowtest.Options{})
	if err != nil {
		return err
	}
	defer env.Close()
	v, err := env.StartVerifier()
	if err != nil {
		return err
	}
	signer, chain := env.Provider.SignerChain()
	key, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return err
	}
	s := server{
		IssuerURL: env.IssuerURL, TLSCertificate: certificatePEM(env.TLSCertificate),
		IssuerCA: certificatePEM(env.IssuerCA), VerifierCA: certificatePEM(v.CA),
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI,
	}
	s.Provider.Issuer = walletflowtest.ProviderIssuer
	s.Provider.Key = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	s.Provider.Certificate = certificatePEM(chain[0])

	preAuthorized, err := env.PreAuthorizedOffer(txCode, walletflowtest.SDJWTConfigurationID)
	if err != nil {
		return err
	}
	authorizationCode, err := env.AuthorizationCodeOffer(walletflowtest.MdocConfigurationID)
	if err != nil {
		return err
	}
	s.Offers = []offer{
		{Name: "pre-authorized code", URI: preAuthorized, TxCode: txCode},
		{Name: "authorization code", URI: authorizationCode},
	}
	sdjwt, err := env.SDJWTQuery("pid", "given_name")
	if err != nil {
		return err
	}
	mdoc, err := walletflowtest.MdocQuery("mdl", "given_name")
	if err != nil {
		return err
	}
	for _, q := range []dcql.CredentialQuery{sdjwt, mdoc} {
		id, link, err := v.Begin(dcql.Query{Credentials: []dcql.CredentialQuery{q}})
		if err != nil {
			return err
		}
		s.Presentations = append(s.Presentations, presentation{Name: q.ID, ID: id, Link: link, Format: q.Format})
	}
	if err := writeJSON(filepath.Join(dir, "server.json"), s); err != nil {
		return err
	}

	var report walletReport
	if err := waitForJSON(filepath.Join(dir, "wallet.json"), walletTimeout, &report); err != nil {
		return err
	}
	verdict := result{Passed: []string{}, Failed: []string{}}
	check := func(step string, err error) {
		if err != nil {
			verdict.Failed = append(verdict.Failed, step+": "+err.Error())
			return
		}
		verdict.Passed = append(verdict.Passed, step)
	}
	if report.Error != "" {
		check("the wallet", errors.New(report.Error))
	}
	for _, o := range s.Offers {
		check("issuance, "+o.Name, receivedBy(report, o.Name))
	}
	for _, p := range s.Presentations {
		check("presentation, "+p.Format, verified(v, p))
	}
	verdict.OK = len(verdict.Failed) == 0
	if err := writeJSON(filepath.Join(dir, "result.json"), verdict); err != nil {
		return err
	}
	for _, step := range verdict.Passed {
		fmt.Println("ok   ", step)
	}
	for _, step := range verdict.Failed {
		fmt.Println("FAIL ", step)
	}
	if !verdict.OK {
		return fmt.Errorf("%d of %d steps failed", len(verdict.Failed), len(verdict.Failed)+len(verdict.Passed))
	}
	return nil
}

// receivedBy checks that the wallet reported the credential of the
// offer named name, with the holder's name as the issuer issued it.
func receivedBy(report walletReport, name string) error {
	for _, r := range report.Received {
		if r.Offer != name {
			continue
		}
		if r.GivenName != walletflowtest.GivenName {
			return fmt.Errorf("the wallet read given_name %q in its credential, issued as %q", r.GivenName, walletflowtest.GivenName)
		}
		return nil
	}
	return errors.New("the wallet reported no credential")
}

// verified checks that v verified an answer to p that discloses the
// holder's given name, as the issuer issued it.
func verified(v *walletflowtest.Verifier, p presentation) error {
	view, err := v.Lookup(p.ID)
	if err != nil {
		return err
	}
	if view.Status != verifier.TransactionDone || view.Result == nil || len(view.Result.Credentials) != 1 {
		return fmt.Errorf("the Verifier's request is %v (%s)", view.Status, view.LastError)
	}
	claims := view.Result.Credentials[0].Claims
	if nameSpace, ok := claims[walletflowtest.NameSpace].(map[string]any); ok {
		claims = nameSpace
	}
	if got := claims["given_name"]; got != walletflowtest.GivenName {
		return fmt.Errorf("the Verifier verified given_name %v, issued as %q", got, walletflowtest.GivenName)
	}
	return nil
}

func runWallet(dir string) error {
	var s server
	if err := waitForJSON(filepath.Join(dir, "server.json"), stepTimeout, &s); err != nil {
		return err
	}
	report, err := useWallet(s)
	if err != nil {
		report.Error = err.Error()
	}
	if writeErr := writeJSON(filepath.Join(dir, "wallet.json"), report); writeErr != nil {
		return writeErr
	}
	return err
}

// useWallet takes s's offers and answers its requests, reporting each
// step it finished.
func useWallet(s server) (walletReport, error) {
	report := walletReport{Received: []received{}, Presented: []string{}}
	tlsRoots, err := pool(s.TLSCertificate)
	if err != nil {
		return report, err
	}
	issuerRoots, err := pool(s.IssuerCA)
	if err != nil {
		return report, err
	}
	verifierRoots, err := pool(s.VerifierCA)
	if err != nil {
		return report, err
	}
	provider, err := newProvider(s)
	if err != nil {
		return report, err
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: tlsRoots, MinVersion: tls.VersionTLS12}}}
	w, err := walletflow.New(walletflow.Config{
		ClientID: s.ClientID, RedirectURI: s.RedirectURI, CredentialIssuers: []string{s.IssuerURL}, IssuerRoots: issuerRoots,
		VerifierTrust: wallet.X5CVerifierRoots{Roots: verifierRoots}, Development: true,
	}, walletflow.Dependencies{
		Keys: walletflow.NewMemoryKeyStore(), Credentials: walletflow.NewMemoryCredentialStore(), Provider: provider, HTTP: hc,
	})
	if err != nil {
		return report, err
	}
	for _, o := range s.Offers {
		credential, err := receive(w, hc, o)
		if err != nil {
			return report, fmt.Errorf("issuance, %s: %w", o.Name, err)
		}
		report.Received = append(report.Received, received{Offer: o.Name, Format: credential.Format, GivenName: givenName(credential)})
	}
	for _, p := range s.Presentations {
		if err := present(w, p); err != nil {
			return report, fmt.Errorf("presentation, %s: %w", p.Format, err)
		}
		report.Presented = append(report.Presented, p.Name)
	}
	return report, nil
}

// receive takes o: with its Transaction Code, or through the
// authorization code grant, which the issuer approves at once.
func receive(w *walletflow.Wallet, hc *http.Client, o offer) (walletflow.StoredCredential, error) {
	ctx, cancel := context.WithTimeout(context.Background(), stepTimeout)
	defer cancel()
	s, err := w.StartIssuance(ctx, o.URI)
	if err != nil {
		return walletflow.StoredCredential{}, err
	}
	defer func() { _ = s.Close(ctx) }()
	if o.TxCode != "" {
		err = s.RedeemPreAuthorizedCode(ctx, o.TxCode)
	} else {
		err = authorize(ctx, s, hc)
	}
	if err != nil {
		return walletflow.StoredCredential{}, err
	}
	issued, err := s.RequestCredentials(ctx)
	if err != nil {
		return walletflow.StoredCredential{}, err
	}
	if len(issued.Credentials) != 1 || len(issued.Failed) != 0 || len(issued.Deferred) != 0 {
		return walletflow.StoredCredential{}, fmt.Errorf("%d credentials issued, %d failed, %d deferred", len(issued.Credentials), len(issued.Failed), len(issued.Deferred))
	}
	return issued.Credentials[0], nil
}

// authorize is the authorization code grant's two steps, opening the
// authorization URL as the holder's browser would.
func authorize(ctx context.Context, s *walletflow.Issuance, hc *http.Client) error {
	authorizationURL, err := s.BeginAuthorization(ctx)
	if err != nil {
		return err
	}
	browser := *hc
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, authorizationURL, nil)
	if err != nil {
		return err
	}
	resp, err := browser.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	redirect, err := resp.Location()
	if err != nil {
		return fmt.Errorf("the authorization endpoint answered %s without a redirect", resp.Status)
	}
	return s.CompleteAuthorization(ctx, redirect.String())
}

// givenName is the holder's given name as the wallet read it in c.
func givenName(c walletflow.StoredCredential) string {
	claims := c.Claims
	if nameSpace, ok := claims[walletflowtest.NameSpace].(map[string]any); ok {
		claims = nameSpace
	}
	name, _ := claims["given_name"].(string)
	return name
}

// present answers p with the credential the wallet picks by default.
func present(w *walletflow.Wallet, p presentation) error {
	ctx, cancel := context.WithTimeout(context.Background(), stepTimeout)
	defer cancel()
	request, err := w.StartPresentation(ctx, p.Link)
	if err != nil {
		return err
	}
	selection, err := request.DefaultSelection(ctx)
	if err != nil {
		return err
	}
	_, err = request.Respond(ctx, selection)
	return err
}

// provider attests the wallet and its keys as the Wallet Provider the
// serving side trusts, with that provider's key.
type provider struct {
	issuer string
	key    crypto.Signer
	header attestation.Header

	mu       sync.Mutex
	attested map[string]bool
}

func newProvider(s server) (*provider, error) {
	block, _ := pem.Decode([]byte(s.Provider.Key))
	if block == nil {
		return nil, errors.New("server.json: the provider's key isn't PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("server.json: the provider's key is a %T", parsed)
	}
	block, _ = pem.Decode([]byte(s.Provider.Certificate))
	if block == nil {
		return nil, errors.New("server.json: the provider's certificate isn't PEM")
	}
	return &provider{
		issuer: s.Provider.Issuer, key: key, attested: map[string]bool{},
		header: attestation.Header{X5C: []string{base64.StdEncoding.EncodeToString(block.Bytes)}},
	}, nil
}

// WalletAttestation implements walletflow.WalletProvider.
func (p *provider) WalletAttestation(_ context.Context, clientID string, instanceKey crypto.PublicKey) (string, error) {
	jwk, err := attestation.AttestedKey(instanceKey)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	p.attested[string(jwk)] = true
	p.mu.Unlock()
	now := time.Now()
	return attestation.IssueWalletAttestation(p.key, oid4vci.ES256, p.header, attestation.WalletAttestationClaims{
		Issuer: p.issuer, Subject: clientID, InstanceKey: instanceKey,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(),
	})
}

// KeyAttestation implements walletflow.WalletProvider.
func (p *provider) KeyAttestation(_ context.Context, instanceKey crypto.PublicKey, keys []*ecdsa.PublicKey, nonce string) (string, error) {
	jwk, err := attestation.AttestedKey(instanceKey)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	known := p.attested[string(jwk)]
	p.mu.Unlock()
	if !known {
		return "", errors.New("the instance key isn't one a Wallet Attestation attested")
	}
	attested := make([]json.RawMessage, 0, len(keys))
	for _, k := range keys {
		raw, err := attestation.AttestedKey(k)
		if err != nil {
			return "", err
		}
		attested = append(attested, raw)
	}
	now := time.Now()
	expires := now.Add(time.Hour).Unix()
	return attestation.Issue(p.key, oid4vci.ES256, p.header, attestation.Claims{
		Issuer: p.issuer, IssuedAt: now.Unix(), ExpiresAt: &expires, Nonce: nonce, AttestedKeys: attested,
	})
}

// AttestsKeyBatches implements walletflow.BatchKeyAttester.
func (p *provider) AttestsKeyBatches() bool { return true }

func certificatePEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func pool(certificate string) (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(certificate)) {
		return nil, errors.New("server.json: a certificate isn't PEM")
	}
	return roots, nil
}

// writeJSON writes v to path in one step, so that the other side never
// reads half of it.
func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// waitForJSON reads path into v once the other side has written it.
func waitForJSON(path string, timeout time.Duration, v any) error {
	deadline := time.Now().Add(timeout)
	for {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: the directory the caller names
		if err == nil {
			return json.Unmarshal(raw, v)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s wasn't written within %v", filepath.Base(path), timeout)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
