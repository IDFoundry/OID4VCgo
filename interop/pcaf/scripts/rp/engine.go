package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/conformancecert"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// setup is what the adapter configures the Relying Party with: the
// suite's test environment, its trust lists already read into anchors.
type setup struct {
	AccessCertificate       []string            `json:"access_certificate"` // PEM, leaf first
	AccessKey               string              `json:"access_key"`         // PKCS #8 PEM
	RegistrationCertificate string              `json:"registration_certificate"`
	CA                      string              `json:"ca"` // PEM, of the suite's HTTPS services
	PID                     category            `json:"pid"`
	Attestations            map[string]category `json:"attestations"` // by name: qeaa, pub-eaa, eaa
	Queries                 map[string]query    `json:"queries"`

	ClockSkewMS       int64 `json:"clock_skew_ms"`
	KeyBindingAgeMS   int64 `json:"key_binding_age_ms"`
	LifetimeMS        int64 `json:"lifetime_ms"`
	StatusTimeoutMS   int64 `json:"status_timeout_ms"`
	StatusListAgeMS   int64 `json:"status_list_age_ms"`
	RequireIssuerName bool  `json:"require_issuer_name"`
}

// category is a kind of credential and who may issue it.
type category struct {
	VCT     string `json:"vct"`
	DocType string `json:"doctype"`

	// Issuance are the anchors a credential's chain must reach, and
	// Revocation those of its status list's, by the credential's issuer:
	// a list under another listed issuer's anchor isn't its own. All
	// base64 DER.
	Issuance   []string            `json:"issuance"`
	Revocation map[string][]string `json:"revocation"`
}

type query struct {
	Category string     `json:"category"` // the attestation category whose engine answers it
	DCQL     dcql.Query `json:"dcql"`
}

func milliseconds(ms int64) time.Duration { return time.Duration(ms) * time.Millisecond }

// engine is the verifier for PIDs and one category of attestation, whose
// credentials the suite gives the same type whichever category they're
// in: so each category has a verifier, trusting its own issuers alone.
func (rp *relyingParty) engine(name string, s setup) (*verifier.Transactions, error) {
	attestation := s.Attestations[name]
	pidRoots, err := certificates(s.PID.Issuance)
	if err != nil {
		return nil, err
	}
	attestationRoots, err := certificates(attestation.Issuance)
	if err != nil {
		return nil, err
	}
	status, err := rp.statusPolicy(s, attestation)
	if err != nil {
		return nil, err
	}
	v, err := newVerifier(rp.base+"/e/"+name+"/response", s)
	if err != nil {
		return nil, err
	}
	return verifier.NewTransactions(v, rp.store(name), verifier.TransactionsConfig{
		RequestURIBase:       rp.base + "/e/" + name + "/request",
		RequestURIMethodPost: true,
		RedirectURI:          rp.base + "/return",
		Origins:              []string{rp.page},
		Lifetime:             milliseconds(s.LifetimeMS),
		Status:               status,
		Accept:               rp.onAccept,
		OnRefused:            rp.onRefused,
		Verify: verifier.VerifyResponseRequest{
			IssuerKeys: verifier.X5CIssuerKeyResolver{
				RootsByVCT:        map[string]*x509.CertPool{s.PID.VCT: pool(pidRoots), attestation.VCT: pool(attestationRoots)},
				Revocation:        certrevocation.NoCheck{},
				RequireIssuerName: s.RequireIssuerName,
			},
			MdocIssuerKeys: verifier.X5ChainIssuerKeyResolver{
				RootsByDocType: map[string]*x509.CertPool{s.PID.DocType: pool(pidRoots), attestation.DocType: pool(attestationRoots)},
				Revocation:     certrevocation.NoCheck{},
			},
			TrustedAuthorities:  dcql.AKITrustedAuthoritiesChecker{Anchors: slices.Concat(pidRoots, attestationRoots)},
			AnyIssuerForAnyType: true, // each type has its own roots, above
			MaxClockSkew:        milliseconds(s.ClockSkewMS),
			MaxKeyBindingAge:    milliseconds(s.KeyBindingAgeMS),
		},
	})
}

func newVerifier(responseURI string, s setup) (*verifier.Verifier, error) {
	endpoint, err := fapi.ParseEndpointURL(responseURI)
	if err != nil {
		return nil, err
	}
	var chain []*x509.Certificate
	for _, p := range s.AccessCertificate {
		cert, err := conformancecert.ParseCertificatePEM(p)
		if err != nil {
			return nil, err
		}
		chain = append(chain, cert)
	}
	if len(chain) == 0 {
		return nil, errors.New("no access certificate")
	}
	signer, err := privateKey(s.AccessKey)
	if err != nil {
		return nil, err
	}
	formats := verifier.SDJWTVCFormatSupport([]string{"ES256"}, []string{"ES256"})
	maps.Copy(formats, verifier.MdocFormatSupport())
	return verifier.New(verifier.Config{
		Assurance:                 verifier.AssuranceDevelopment,
		ClientCertificate:         chain[0],
		ClientCertificateChain:    chain[1:],
		ResponseURI:               endpoint,
		SigningAlg:                oid4vci.ES256,
		EncValuesSupported:        []oid4vci.JWEEnc{"A128GCM", "A256GCM"},
		VPFormatsSupported:        formats,
		EnforceVPFormatAlgorithms: true,
		VerifierInfo:              []verifier.VerifierInfo{{Format: "registration_cert", Data: s.RegistrationCertificate}},
	}, verifier.Dependencies{Signer: signer})
}

// statusPolicy requires a usable status of every credential valid for 24
// hours or more, its list under a revocation anchor of the credential's
// own issuer.
func (rp *relyingParty) statusPolicy(s setup, attestation category) (*verifier.StatusPolicy, error) {
	byIssuer := map[string][]*x509.Certificate{}
	var roots []*x509.Certificate
	for _, c := range []category{s.PID, attestation} {
		for issuer, anchors := range c.Revocation {
			certs, err := certificates(anchors)
			if err != nil {
				return nil, err
			}
			byIssuer[issuer] = certs
			roots = append(roots, certs...)
		}
	}
	services := x509.NewCertPool()
	if !services.AppendCertsFromPEM([]byte(s.CA)) {
		return nil, errors.New("no CA of the suite's services")
	}
	return &verifier.StatusPolicy{
		Checker: statuslist.Checker{
			Fetcher: statuslist.Fetcher{AllowLoopback: true, HTTP: &http.Client{
				Timeout:   milliseconds(s.StatusTimeoutMS),
				Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: services, MinVersion: tls.VersionTLS12}},
			}},
			Roots: pool(roots),
			Options: statuslist.VerifyOptions{
				Revocation: certrevocation.NoCheck{}, Age: oid4vci.MaxAge(milliseconds(s.StatusListAgeMS)), MaxClockSkew: milliseconds(s.ClockSkewMS),
			},
			Cache: rp.statusCache,
		},
		RequireReference:        true,
		ReferenceOptionalWithin: 24 * time.Hour,
		StatusIssuers: func(issuer string, _ *x509.Certificate, chains [][]*x509.Certificate) error {
			for _, chain := range chains {
				for _, anchor := range byIssuer[issuer] {
					if chain[len(chain)-1].Equal(anchor) {
						return nil
					}
				}
			}
			return fmt.Errorf("the status list isn't under a revocation anchor of %q", issuer)
		},
	}, nil
}

func certificates(ders []string) ([]*x509.Certificate, error) {
	certs := make([]*x509.Certificate, 0, len(ders))
	for _, d := range ders {
		der, err := base64.StdEncoding.DecodeString(d)
		if err != nil {
			return nil, err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func pool(certs []*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

func privateKey(keyPEM string) (crypto.Signer, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("the access key isn't PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("the access key is a %T", key)
	}
	return signer, nil
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// writeTLS writes ca.pem, and server.pem and server.key under it, for the
// Relying Party's and the suite's HTTPS listeners at 127.0.0.1.
func writeTLS(dir string) error {
	ca, caKey, caPEM, _, err := conformancecert.GenerateCA("oid4vcgo-pcaf-interop-ca")
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "oid4vcgo-pcaf-interop"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for name, content := range map[string][]byte{
		"ca.pem":     []byte(caPEM),
		"server.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"server.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			return err
		}
	}
	return nil
}
