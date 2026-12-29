// Command wallet is OID4VCgo's wallet for interop/waltid/run.sh, on
// walletflow at development assurance (or production, -assurance): it
// redeems each of walt.id Issuer2's pre-authorized code offers
// (-offer, repeatable), checking
// each credential as walletflow does, its issuer's chain to
// -issuer-ca among them; then, with -request, answers walt.id
// Verifier2's request with them, trusting Verifiers whose Access
// Certificate chains to -verifier-ca.
//
// The parties' TLS certificates chain to -tls-ca; -resolve HOST=ADDR,
// if given, dials ADDR for HOST.
//
// To redeem OID4VCgo's issuer's offers instead, which take a Wallet
// Attestation (HAIP 1.0 §4.4.1), -attester-config names
// interop/eudi/scripts/setup-issuer's driver.json: its client_id, and
// the keys of a stand-in Wallet Provider the issuer trusts
// (provider.go); or -wallet-provider names OID4VCgo's Wallet Provider
// (interop/walletprovider), whose TLS certificate is
// -wallet-provider-tls, which issues the wallet's attestations for
// -client-id over its protocol (interop/internal/interopwp);
// -mdoc-issuer-ca, its mdocs' IACA. With -revoke, the
// issuer's POST /status, the wallet has the issuer revoke every
// credential it received before it answers -request, as an issuer
// revokes one after issuing it: the result's "revoked" lists the
// status list entries.
//
// interop/credo/run.sh runs it too, against Credo's issuer and
// Verifier: -tx-code redeems each pre-authorized code with that
// Transaction Code, and -haip receives under walletflow.ProfileHAIP,
// which gives a Wallet Attestation at every Token Request;
// -proof-key-by-index names a key-attested jwt proof's key by its index
// in the Key Attestation, rather than in its jwk header; with -tamper, -verifier2-key is then Credo's request object key.
//
// The result, written to -out as JSON, says how far the run got and
// what it saw; run.sh decides whether that's what the case expects.
// Its "observed" records what walt.id sent of what SPECIFICATIONS.md's
// "Known leniencies" concern, read off the wire by the wallet's HTTP
// transport: each Token Response's token_type, each encryption JWK's
// alg and kid in the issuer's credential_request_encryption, and in
// a Verifier's request object's client_metadata.
//
// With -assurance production, walletflow runs as a deployment runs it
// (production.go): its own HTTP client, the system's TLS roots, its
// stores in -store; -tls-ca, -resolve and the observing transport are
// then unused.
//
// With -tamper, the transport changes the presentation on its way to
// Verifier2, for the negative presentations a correct Verifier must
// refuse (tamper.go); the result's "tampered" records the change and
// Verifier2's answer to it.
//
// interop/eudiplo/run.sh runs it against EUDIPLO's Verifier, and with
// -dcapi answers a Digital Credentials API request instead of
// -request, as the platform hands it to the wallet (dcapi.go): the
// result's "dcapi" is what it hands back, which run.sh posts on. It
// runs it against EUDIPLO's issuer too: with -redirect-uri, an offer of
// the authorization code grant is redeemed (authorize.go), the
// issuer's authorization page followed as a browser would, where it
// asks the holder nothing; -check-status checks each credential's
// status once received, -status-issuer naming the Status Issuers that
// may sign an issuer's lists, after -revoke-call has the issuer revoke
// them (status.go); -revoke-instance has the Wallet Provider revoke the
// wallet's instance once it has attested it (provider.go); and
// -tamper-dpop signs each Credential Request's DPoP proof again for
// another endpoint (dpop.go).
//
// interop/protocolsoup/run.sh runs it against ProtocolSoup's Verifier
// and issuer: -accept-x509-san-dns answers an x509_san_dns client as
// well as an x509_hash one; a credential the issuer defers is waited
// for at its Deferred Credential Endpoint, the result's "deferred"
// counting them, and each received credential's "copies" is how many
// the issuer issued.
//
// Usage: go run ./interop/waltid/scripts/wallet -tls-ca FILE -issuer-ca FILE -verifier-ca FILE [-resolve HOST=ADDR] [-attester-config FILE | -wallet-provider URL -wallet-provider-tls FILE -client-id ID [-revoke-instance URL]] [-mdoc-issuer-ca FILE] [-haip] [-proof-key-by-index] [-accept-x509-san-dns] -offer URL [-tx-code CODE | -redirect-uri URI] [-revoke URL | -revoke-call FILE] [-check-status [-status-issuer ISSUER=STATUS_ISSUER]] [-tamper-dpop] [-request URL [-tamper MODE -verifier2-key FILE] | -dcapi FILE] -out FILE
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow"
)

// offers is the repeated -offer flag.
type offers []string

func (o *offers) String() string     { return strings.Join(*o, " ") }
func (o *offers) Set(v string) error { *o = append(*o, v); return nil }

// result is what the run saw: Stage is the last step reached ("done"
// when every step succeeded), Error why the next failed.
type result struct {
	Stage string `json:"stage"`
	Error string `json:"error,omitempty"`
	// ErrorResponse is the OAuth error response the failing request
	// was answered with, "code: description", if it was (errors.go).
	ErrorResponse string     `json:"error_response,omitempty"`
	Received      []received `json:"received"`
	Failed        []string   `json:"failed,omitempty"`
	// Deferred is how many credentials were deferred, then issued
	// from the Deferred Credential Endpoint.
	Deferred int       `json:"deferred,omitempty"`
	QueryIDs []string  `json:"query_ids,omitempty"`
	Observed *observed `json:"observed"`
	Tampered *tampered `json:"tampered,omitempty"`
	Revoked  []string  `json:"revoked,omitempty"`
	// DCAPI is the answer to -dcapi's request, for the page to post on.
	DCAPI *dcapiAnswer `json:"dcapi,omitempty"`
	// Authorization is how the authorization code grant went, for an
	// offer of it (authorize.go).
	Authorization *authorization `json:"authorization,omitempty"`
}

// tampered is what -tamper changed of the presentation, and Verifier2's
// answer to it.
type tampered struct {
	Mode    string `json:"mode"`
	Changed string `json:"changed"`
	Reply   *reply `json:"reply"`
}

// observed is what the transport saw walt.id send: token_types, one per
// Token Response; IssuerMetadata, how many JSON Credential Issuer
// Metadata documents it read, and RequestEncryption whether one had
// credential_request_encryption; RequestEncryptionJWKs, that member's
// jwks keys; VerifierJWKs, the request object's client_metadata.jwks
// keys; and CredentialResponses, each Credential Response's media type
// (application/jwt when encrypted). Each key is {"alg": ..., "kid":
// ...}, "absent" for a member it lacks.
type observed struct {
	mu                    sync.Mutex
	TokenTypes            []string            `json:"token_types"`
	IssuerMetadata        int                 `json:"issuer_metadata"`
	RequestEncryption     bool                `json:"credential_request_encryption"`
	RequestEncryptionJWKs []map[string]string `json:"request_encryption_jwks"`
	VerifierJWKs          []map[string]string `json:"verifier_jwks"`
	CredentialResponses   []string            `json:"credential_responses,omitempty"`
}

// maxRecordedBody bounds what the recorder reads of a response.
const maxRecordedBody = 4 << 20

// recorder is an http.RoundTripper recording into observed what each
// response says.
type recorder struct {
	next http.RoundTripper
	seen *observed
}

func (r recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := r.next.RoundTrip(req)
	if err != nil {
		return res, err
	}
	// One byte past the bound shows a body that exceeds it: an error,
	// not a body cut short and handed on as if whole.
	body, err := io.ReadAll(io.LimitReader(res.Body, maxRecordedBody+1))
	_ = res.Body.Close()
	if err != nil {
		return nil, err
	}
	if len(body) > maxRecordedBody {
		return nil, fmt.Errorf("wallet: the response from %s exceeds %d bytes", req.URL.Redacted(), maxRecordedBody)
	}
	res.Body = io.NopCloser(bytes.NewReader(body))
	r.seen.record(req, res.Header.Get("Content-Type"), body)
	return res, nil
}

// jwkSet is a JWK Set's keys, each as its JSON members.
type jwkSet struct {
	Keys []map[string]any `json:"keys"`
}

func (o *observed) record(req *http.Request, contentType string, body []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, issueEndpointSuffix) {
		o.CredentialResponses = append(o.CredentialResponses, contentType)
	}
	switch {
	case strings.HasPrefix(contentType, "application/oauth-authz-req+jwt"):
		var claims struct {
			ClientMetadata struct {
				JWKS jwkSet `json:"jwks"`
			} `json:"client_metadata"`
		}
		if segments := strings.Split(string(body), "."); len(segments) == 3 {
			if raw, err := base64.RawURLEncoding.DecodeString(segments[1]); err == nil && json.Unmarshal(raw, &claims) == nil {
				o.VerifierJWKs = append(o.VerifierJWKs, members(claims.ClientMetadata.JWKS.Keys)...)
			}
		}
	case strings.Contains(req.URL.Path, "/.well-known/openid-credential-issuer"):
		var meta struct {
			Encryption *struct {
				JWKS jwkSet `json:"jwks"`
			} `json:"credential_request_encryption"`
		}
		if json.Unmarshal(body, &meta) != nil {
			return
		}
		o.IssuerMetadata++
		if meta.Encryption != nil {
			o.RequestEncryption = true
			o.RequestEncryptionJWKs = append(o.RequestEncryptionJWKs, members(meta.Encryption.JWKS.Keys)...)
		}
	default:
		var token struct {
			TokenType *string `json:"token_type"`
		}
		if json.Unmarshal(body, &token) == nil && token.TokenType != nil {
			o.TokenTypes = append(o.TokenTypes, *token.TokenType)
		}
	}
}

// members is each key's alg and kid, "absent" for one it lacks.
func members(keys []map[string]any) []map[string]string {
	out := make([]map[string]string, 0, len(keys))
	for _, k := range keys {
		m := map[string]string{}
		for _, name := range []string{"alg", "kid"} {
			m[name] = "absent"
			if v, ok := k[name]; ok {
				m[name] = fmt.Sprint(v)
			}
		}
		out = append(out, m)
	}
	return out
}

type received struct {
	Format          string   `json:"format"`
	ConfigurationID string   `json:"configuration_id"`
	Claims          []string `json:"claims"`
	// StatusLists are its copies' status list entries, uri#idx.
	StatusLists []string `json:"status_lists,omitempty"`
	// Copies is how many copies of it the issuer issued (a batch).
	Copies int `json:"copies"`
	// MdocSigned is the MSO signing time of each verified mdoc copy.
	MdocSigned []time.Time `json:"mdoc_signed,omitempty"`
	// Status is what -check-status found (status.go).
	Status *checkedStatus `json:"status,omitempty"`
}

// options are the flags that change what the wallet is, beyond the
// parties' trust: OID4VCgo's issuer's Wallet Provider and IACA, and the
// issuer's revocation endpoint.
type options struct {
	attesterConfig, mdocIssuerCA, revoke string
	crlSet                               string
	// walletProvider, walletProviderTLS and clientID: OID4VCgo's
	// Wallet Provider, in place of attesterConfig's stand-in.
	walletProvider, walletProviderTLS, clientID string
	// assurance is "development" or "production" (production.go), and
	// store the directory of production's durable stores.
	assurance, store string
	// allowedPrivateHosts are the hosts production's client may reach
	// at a private address: Issuer2's and Verifier2's, on the run's
	// Docker network.
	allowedPrivateHosts []string
	// txCode is the Transaction Code each offer's pre-authorized code
	// is redeemed with ("" for none).
	txCode string
	// haip is whether issuance follows walletflow.ProfileHAIP: a Wallet
	// Attestation at every Token Request, even where the server allows
	// none (HAIP 1.0 §4.4.1).
	haip bool
	// proofKeyByIndex names a key-attested jwt proof's key by its index
	// in the Key Attestation rather than in its jwk header
	// (walletflow.Config.ProofKeyByIndex).
	proofKeyByIndex bool
	// acceptSANDNS also answers Verifiers whose client_id has the
	// x509_san_dns prefix (walletflow.Config.AcceptX509SANDNS), as
	// ProtocolSoup's can send.
	acceptSANDNS bool
	// dcapi is a file holding a Digital Credentials API request
	// (dcapi.go), answered in place of a -request; "" for none.
	dcapi string
	// redirectURI is walletflow.Config.RedirectURI, for offers of the
	// authorization code grant (authorize.go); "" for none.
	redirectURI string
	// revokeCall is a file naming the issuer's API call that revokes
	// what the wallet received (status.go); "" for none. checkStatus
	// is whether each credential received has its status checked
	// (Wallet.CheckStatus), after any revocation.
	revokeCall  string
	checkStatus bool
	// statusIssuers is walletflow.Config.StatusIssuers: credential
	// issuer → the Status Issuers that may sign its status lists.
	statusIssuers map[string][]string
	// tamperDPoP has every Credential Request's DPoP proof name another
	// endpoint (dpop.go).
	tamperDPoP bool
	// revokeInstance is the Wallet Provider's admin /revoke: revoke the
	// wallet's instance once it's attested (provider.go); "" not to.
	revokeInstance string
}

func main() {
	tlsCA := flag.String("tls-ca", "", "the CA the parties' TLS certificates chain to")
	issuerCA := flag.String("issuer-ca", "", "the CA credential issuers chain to")
	verifierCA := flag.String("verifier-ca", "", "the CA Verifiers' Access Certificates chain to")
	resolve := flag.String("resolve", "", "HOST=ADDR: dial ADDR for HOST")
	var offered offers
	flag.Var(&offered, "offer", "a credential offer to redeem (repeatable)")
	request := flag.String("request", "", "a Verifier's openid4vp request to answer")
	out := flag.String("out", "", "where to write the result")
	tamper := flag.String("tamper", "", "change the presentation on its way to Verifier2: "+strings.Join(tamperModes, ", "))
	verifier2Key := flag.String("verifier2-key", "", "Verifier2's request object key, for -tamper")
	var opts options
	flag.StringVar(&opts.attesterConfig, "attester-config", "", "setup-issuer's driver.json: attest the wallet to OID4VCgo's issuer as its client_id")
	flag.StringVar(&opts.walletProvider, "wallet-provider", "", "OID4VCgo's Wallet Provider's base URL: attest the wallet to OID4VCgo's issuer with its attestations, as -client-id")
	flag.StringVar(&opts.walletProviderTLS, "wallet-provider-tls", "", "the Wallet Provider's TLS certificate, PEM")
	flag.StringVar(&opts.clientID, "client-id", "", "the client_id the Wallet Provider attests the wallet as")
	flag.StringVar(&opts.mdocIssuerCA, "mdoc-issuer-ca", "", "the IACA mdocs chain to, if not -issuer-ca")
	flag.StringVar(&opts.revoke, "revoke", "", "OID4VCgo's issuer's POST /status: revoke every credential received before answering -request")
	flag.StringVar(&opts.crlSet, "crl-set", "current", "the CA's CRL this process publishes, setup's crl-publisher-SET.json in the working directory, which the wallet checks Issuer2's and Verifier2's certificates against: current, revoked-issuer, revoked-verifier or expired; none checks no revocation (OID4VCgo's issuer's CAs publish no CRL)")
	flag.StringVar(&opts.assurance, "assurance", "development", "development, or production: walletflow as a deployment runs it (production.go), its stores in -store; -tls-ca and -resolve are then unused, the TLS roots the system's")
	flag.StringVar(&opts.store, "store", "", "with -assurance production, the directory of the wallet's durable stores")
	flag.Func("allowed-private-host", "with -assurance production, a host the wallet may reach at a private address (repeatable)", func(host string) error {
		opts.allowedPrivateHosts = append(opts.allowedPrivateHosts, host)
		return nil
	})
	flag.StringVar(&opts.txCode, "tx-code", "", "the Transaction Code to redeem each offer's pre-authorized code with")
	flag.BoolVar(&opts.haip, "haip", false, "receive under walletflow.ProfileHAIP: a Wallet Attestation at every Token Request")
	flag.BoolVar(&opts.proofKeyByIndex, "proof-key-by-index", false, "name a key-attested jwt proof's key by its index in the Key Attestation, not in its jwk header (walletflow.Config.ProofKeyByIndex)")
	flag.BoolVar(&opts.acceptSANDNS, "accept-x509-san-dns", false, "answer a Verifier whose client_id has the x509_san_dns prefix too (walletflow.Config.AcceptX509SANDNS)")
	flag.StringVar(&opts.revokeCall, "revoke-call", "", `a file of the issuer's API call that revokes the credentials received, {"url", "token", "body"} (status.go), made before -check-status`)
	flag.StringVar(&opts.revokeInstance, "revoke-instance", "", "with -wallet-provider, its admin /revoke: revoke the wallet's instance once it's attested, so its Wallet Attestation's status reads INVALID (provider.go)")
	flag.BoolVar(&opts.tamperDPoP, "tamper-dpop", false, "sign every Credential Request's DPoP proof again, its htu another endpoint's (dpop.go)")
	flag.Func("status-issuer", "ISSUER=STATUS_ISSUER: a Status Issuer that may sign ISSUER's status lists (walletflow.Config.StatusIssuers; repeatable)", func(v string) error {
		issuer, statusIssuer, ok := strings.Cut(v, "=")
		if !ok {
			return fmt.Errorf("want ISSUER=STATUS_ISSUER, not %q", v)
		}
		if opts.statusIssuers == nil {
			opts.statusIssuers = map[string][]string{}
		}
		opts.statusIssuers[issuer] = append(opts.statusIssuers[issuer], statusIssuer)
		return nil
	})
	flag.BoolVar(&opts.checkStatus, "check-status", false, "check each credential received's status (Wallet.CheckStatus), recording it in the result's received; the result's observed then stays empty")
	flag.StringVar(&opts.redirectURI, "redirect-uri", "", "the wallet's redirect URI: redeem an offer of the authorization code grant, following the issuer's authorization page (authorize.go)")
	flag.StringVar(&opts.dcapi, "dcapi", "", `a Digital Credentials API request to answer instead of -request, as the platform hands it over: {"protocol", "data", "origin"}`)
	flag.Parse()
	if *tamper != "" && (!slices.Contains(tamperModes, *tamper) || *verifier2Key == "") {
		log.Fatal("-tamper takes one of " + strings.Join(tamperModes, ", ") + ", and -verifier2-key")
	}
	if (opts.assurance != "development" && opts.assurance != "production") || (opts.assurance == "production") != (opts.store != "") ||
		(opts.assurance == "production" && *tamper != "") {
		log.Fatal("-assurance is development or production, which needs -store and takes no -tamper (its transport is walletflow's own)")
	}
	if *tlsCA == "" || *issuerCA == "" || *verifierCA == "" || len(offered) == 0 || *out == "" {
		log.Fatal("-tls-ca, -issuer-ca, -verifier-ca, -offer and -out are required")
	}
	res := run(parties{tlsCA: *tlsCA, issuerCA: *issuerCA, verifierCA: *verifierCA, resolve: *resolve}, offered, *request, *tamper, *verifier2Key, opts)
	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, raw, 0o600); err != nil {
		log.Fatal(err)
	}
}

// parties is where the wallet finds the parties, and the CAs their
// TLS, issuer and Verifier certificates chain to.
type parties struct {
	tlsCA, issuerCA, verifierCA string
	// resolve is HOST=ADDR: dial ADDR for HOST; or "".
	resolve string
}

func run(pt parties, offered []string, request, tamper, verifier2Key string, opts options) (res result) {
	res.Stage = "setup"
	res.Observed = &observed{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	fail := func(err error) result {
		res.Error = err.Error()
		res.ErrorResponse = errorResponse(err)
		return res
	}
	tlsRoots, issuerRoots, verifierRoots, err := pt.roots()
	if err != nil {
		return fail(err)
	}
	var transport http.RoundTripper
	if transport, err = pt.transport(tlsRoots, res.Observed); err != nil {
		return fail(err)
	}
	if opts.checkStatus {
		// walletflow's status list fetcher applies its address policy
		// to an *http.Transport alone: with -check-status, nothing is
		// observed.
		transport = transport.(recorder).next
	}
	keys := &keyring{KeyStore: walletflow.NewMemoryKeyStore()}
	var t *tamperer
	if tamper != "" {
		if t, err = newTamperer(transport, tamper, verifier2Key, keys); err != nil {
			return fail(err)
		}
		transport = t
		defer func() { res.Tampered = t.outcome() }()
	}
	if opts.tamperDPoP {
		d := &dpopTamperer{next: transport, keys: keys}
		transport = d
		defer func() { res.Tampered = d.outcome() }()
	}
	client := &http.Client{Transport: transport}
	// Issuer2's and Verifier2's certificates are checked for
	// revocation, against the CA's CRL this process publishes at the
	// distribution point they name (startCRL).
	revocation, err := startCRL(ctx, opts.crlSet)
	if err != nil {
		return fail(err)
	}
	cfg := walletflow.Config{
		IssuerRoots: issuerRoots, IssuerRevocation: revocation, Development: true,
		// The run hands this harness each -offer itself, from walt.id's
		// Issuer2 or OID4VCgo's issuer, under identifiers that depend
		// on the run's ports and hosts: the issuer is open here, as a
		// wallet app's must not be.
		AllowAnyCredentialIssuer: true,
		VerifierTrust:            wallet.X5CVerifierRoots{Roots: verifierRoots, Revocation: revocation},
	}
	deps := walletflow.Dependencies{Keys: keys, Credentials: walletflow.NewMemoryCredentialStore(), HTTP: client}
	if err := configure(ctx, opts, &cfg, &deps); err != nil {
		return fail(err)
	}
	stores, err := assurance(opts, &cfg, &deps, revocation)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = stores.Close() }()
	w, err := walletflow.New(cfg, deps)
	if err != nil {
		return fail(err)
	}

	if err := receive(ctx, w, client, offered, opts, &res); err != nil {
		return fail(err)
	}
	if opts.dcapi != "" {
		if err := presentDCAPI(ctx, w, opts.dcapi, &res); err != nil {
			return fail(err)
		}
		res.Stage = "done"
		return res
	}
	if request == "" {
		res.Stage = "done"
		return res
	}
	if err := present(ctx, w, request, &res); err != nil {
		return fail(err)
	}
	res.Stage = "done"
	return res
}

// roots reads the CAs pt's certificates chain to.
func (pt parties) roots() (tlsRoots, issuerRoots, verifierRoots *x509.CertPool, err error) {
	if tlsRoots, err = pool(pt.tlsCA); err != nil {
		return nil, nil, nil, err
	}
	if issuerRoots, err = pool(pt.issuerCA); err != nil {
		return nil, nil, nil, err
	}
	if verifierRoots, err = pool(pt.verifierCA); err != nil {
		return nil, nil, nil, err
	}
	return tlsRoots, issuerRoots, verifierRoots, nil
}

// transport is the wallet's transport to the parties: TLS to
// tlsRoots, dialing as pt.resolve says, recording into seen what each
// response says.
func (pt parties) transport(tlsRoots *x509.CertPool, seen *observed) (http.RoundTripper, error) {
	host, addr, ok := strings.Cut(pt.resolve, "=")
	if pt.resolve != "" && !ok {
		return nil, fmt.Errorf("-resolve %q isn't HOST=ADDR", pt.resolve)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return recorder{seen: seen, next: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: tlsRoots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if h, port, err := net.SplitHostPort(address); err == nil && ok && h == host {
				address = net.JoinHostPort(addr, port)
			}
			return dialer.DialContext(ctx, network, address)
		},
	}}, nil
}

// configure sets in cfg and deps what opts says beyond the parties'
// trust: the wallet's attestations and client_id, the IACA mdocs chain
// to, and the issuance profile.
func configure(ctx context.Context, opts options, cfg *walletflow.Config, deps *walletflow.Dependencies) error {
	if opts.haip {
		cfg.IssuanceProfile = walletflow.ProfileHAIP
	}
	cfg.RedirectURI, cfg.StatusIssuers = opts.redirectURI, opts.statusIssuers
	cfg.ProofKeyByIndex, cfg.AcceptX509SANDNS = opts.proofKeyByIndex, opts.acceptSANDNS
	if opts.attesterConfig != "" {
		p, err := loadProvider(opts.attesterConfig)
		if err != nil {
			return err
		}
		cfg.ClientID, deps.Provider = p.cfg.ClientID, p
	}
	if opts.walletProvider != "" {
		p, err := registerAtProvider(ctx, opts.walletProvider, opts.walletProviderTLS)
		if err != nil {
			return err
		}
		cfg.ClientID, deps.Provider = opts.clientID, p
		if opts.revokeInstance != "" {
			deps.Provider = &revokingProvider{WalletProvider: p, revokeURL: opts.revokeInstance}
		}
	}
	// An org-iso-mdoc request's reader is recognized under the
	// Verifiers' roots, its revocation unchecked: the reader's
	// certificate is the Verifier's Access Certificate.
	if opts.dcapi != "" && cfg.VerifierTrust != nil {
		if roots, ok := cfg.VerifierTrust.(wallet.X5CVerifierRoots); ok {
			cfg.MdocReaderRoots, cfg.MdocReaderRevocation = roots.Roots, certrevocation.NoCheck{}
		}
	}
	if opts.mdocIssuerCA != "" {
		var err error
		if cfg.MdocIssuerRoots, err = pool(opts.mdocIssuerCA); err != nil {
			return err
		}
	}
	return nil
}

// receive redeems each offer, with opts.txCode, then, with opts.revoke
// or opts.revokeCall, has the issuer revoke every credential received,
// and with opts.checkStatus checks each one's status (status.go),
// recording in res how far it got.
func receive(ctx context.Context, w *walletflow.Wallet, client *http.Client, offered []string, opts options, res *result) error {
	var got []walletflow.StoredCredential
	for _, offer := range offered {
		creds, err := redeem(ctx, w, client, offer, opts, res)
		if err != nil {
			return err
		}
		got = append(got, creds...)
	}
	if opts.revoke != "" {
		res.Stage = "revoke"
		if err := revoke(ctx, opts.revoke, got, res); err != nil {
			return err
		}
	}
	if opts.revokeCall != "" {
		res.Stage = "revoke"
		if err := revokeCall(ctx, client, opts.revokeCall, res); err != nil {
			return err
		}
	}
	if !opts.checkStatus {
		return nil
	}
	res.Stage = "status"
	return checkStatus(ctx, w, got, res)
}

// present answers request with the default selection, recording in res
// how far it got and the queries answered.
func present(ctx context.Context, w *walletflow.Wallet, request string, res *result) error {
	res.Stage = "request"
	p, err := w.StartPresentation(ctx, request)
	if err != nil {
		return err
	}
	res.Stage = "selection"
	sel, err := p.DefaultSelection(ctx)
	if err != nil {
		return err
	}
	res.Stage = "response"
	presented, err := p.Respond(ctx, sel)
	if err != nil {
		return err
	}
	res.QueryIDs = presented.QueryIDs
	return nil
}

// redeem redeems offer, its pre-authorized code with opts.txCode, or by the
// authorization code grant (authorize, over client), recording in res
// how far it got and the credentials it received or refused, which it
// returns.
func redeem(ctx context.Context, w *walletflow.Wallet, client *http.Client, offer string, opts options, res *result) ([]walletflow.StoredCredential, error) {
	res.Stage = "offer"
	s, err := w.StartIssuance(ctx, offer)
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.Close(ctx) }()
	if s.Offer().Grant == walletflow.GrantAuthorizationCode {
		if err := authorize(ctx, s, client, opts.redirectURI, res); err != nil {
			return nil, err
		}
	} else {
		res.Stage = "token"
		if err := s.RedeemPreAuthorizedCode(ctx, opts.txCode); err != nil {
			return nil, err
		}
	}
	res.Stage = "credential"
	got, err := s.RequestCredentials(ctx)
	if err != nil {
		return nil, err
	}
	// A credential the issuer deferred (OpenID4VCI 1.0 §9) is waited
	// for at its Deferred Credential Endpoint, polled as the issuer's
	// interval says.
	for _, d := range got.Deferred {
		res.Stage = "deferred"
		c, err := d.Wait(ctx)
		if err != nil {
			return nil, err
		}
		res.Deferred++
		got.Credentials = append(got.Credentials, c)
	}
	res.Stage = "credential"
	for _, c := range got.Credentials {
		names := make([]string, 0, len(c.Claims))
		for name := range c.Claims {
			names = append(names, name)
		}
		slices.Sort(names)
		copies := c.AllCopies()
		r := received{Format: c.Format, ConfigurationID: c.ConfigurationID, Claims: names, Copies: len(copies)}
		for _, cp := range copies {
			if c.Format == mdoc.CredentialFormat {
				at, err := mdocSigningTime(cp.Credential)
				if err != nil {
					return nil, fmt.Errorf("read received mdoc signing time: %w", err)
				}
				r.MdocSigned = append(r.MdocSigned, at)
			}
			if cp.StatusList != nil {
				r.StatusLists = append(r.StatusLists, fmt.Sprintf("%s#%d", cp.StatusList.URI, cp.StatusList.Idx))
			}
		}
		if len(r.StatusLists) == 0 && c.StatusList != nil {
			r.StatusLists = append(r.StatusLists, fmt.Sprintf("%s#%d", c.StatusList.URI, c.StatusList.Idx))
		}
		res.Received = append(res.Received, r)
	}
	for _, f := range got.Failed {
		res.Failed = append(res.Failed, f.ConfigurationID+": "+f.Err.Error())
	}
	if len(got.Failed) > 0 {
		return nil, errors.New("a credential was refused")
	}
	return got.Credentials, nil
}

// pool is a PEM file's certificates.
func pool(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator's own file
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("%s holds no PEM certificate", path)
	}
	return p, nil
}

// mdocSigningTime reads the MSO of a copy walletflow verified on receipt.
func mdocSigningTime(credential string) (time.Time, error) {
	raw, err := base64.RawURLEncoding.DecodeString(credential)
	if err != nil {
		return time.Time{}, err
	}
	signed, err := mdoc.UnmarshalIssuerSigned(raw)
	if err != nil {
		return time.Time{}, err
	}
	mso, err := mdoc.IssuerAuthMSO(signed)
	if err != nil {
		return time.Time{}, err
	}
	return mso.ValidityInfo.Signed.UTC(), nil
}
