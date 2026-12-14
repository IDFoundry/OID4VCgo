package wallet

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// VerifierEndpoints identifies the endpoints of a certificate-authenticated
// presentation. RequestURI is known after a GET or POST fetch. RedirectURI
// is supplied when the verifier returns a destination after direct POST.
// Origin and ExpectedOrigins belong to signed Digital Credentials API requests.
type VerifierEndpoints struct {
	RequestURI, ResponseURI, RedirectURI string
	Origin                               string
	ExpectedOrigins                      []string
}

// VerifierEndpointPolicy checks where a verifier asks a wallet to communicate.
// The leaf is the certificate accepted by VerifierTrust. A nil policy permits
// the endpoints that pass the protocol and the wallet's existing URL checks.
type VerifierEndpointPolicy func(context.Context, *x509.Certificate, VerifierEndpoints) error

// Check applies the policy. A policy refusal is local to the wallet and must
// never be sent to the verifier as a protocol error.
func (p VerifierEndpointPolicy) Check(ctx context.Context, leaf *x509.Certificate, endpoints VerifierEndpoints) error {
	if p == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if leaf == nil {
		return fmt.Errorf("%w: no request-signing certificate", ErrUntrustedVerifier)
	}
	if err := p(ctx, leaf, endpoints); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: endpoint policy: %v", ErrUntrustedVerifier, err)
	}
	return nil
}

// VerifierDNSNames is a policy for issuers of verifier certificates that
// authorize HTTPS endpoints by exact DNS subject alternative name. It also
// checks web origins. An ecosystem using app origins, custom redirect schemes
// or a separate request host can supply its own policy.
func VerifierDNSNames(_ context.Context, leaf *x509.Certificate, ep VerifierEndpoints) error {
	if leaf == nil {
		return errors.New("missing verifier certificate")
	}
	endpoints := []string{ep.RequestURI, ep.ResponseURI, ep.RedirectURI, ep.Origin}
	for _, raw := range append(endpoints, ep.ExpectedOrigins...) {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.User != nil || checkDNSName(u.Hostname()) != nil ||
			!slices.ContainsFunc(leaf.DNSNames, func(name string) bool { return strings.EqualFold(u.Hostname(), name) }) {
			return errors.New("endpoint needs an HTTPS host named by the verifier certificate")
		}
	}
	return nil
}
