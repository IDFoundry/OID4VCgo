package mobile

import (
	"errors"
	"time"

	"context"
	"encoding/json"
	"fmt"

	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/registration"
	"go.idfoundry.dev/oid4vcgo/walletflow"
)

// DisplayURL returns a wallet URL's ASCII label for consent and redirect
// prompts. Pass the original value when opening a link.
func DisplayURL(raw string) (boundResult string) {
	defer recoverTo(nil, &boundResult, "")
	return walletflow.DisplayURL(raw)
}

// Presentation answers one OpenID4VP Authorization Request
// (walletflow.Presentation): show Verifier and Queries, choose a
// selection (or start from DefaultSelection), Preview it, then Respond
// or Decline.
type Presentation struct {
	boundary sessionBoundary
	p        *walletflow.Presentation
}

// bound is p's session boundary; nil for a nil handle.
func (p *Presentation) bound() *sessionBoundary {
	if p == nil {
		return nil
	}
	return &p.boundary
}

// StartPresentation fetches and verifies the request requestLink (an
// openid4vp:// link) from a Verifier the configuration's verifier_roots
// trust, and finds the credentials that can answer it.
func (w *Wallet) StartPresentation(op *Operation, requestLink string) (boundResult *Presentation, boundErr error) {
	defer recoverMobileError(&boundErr)
	p, err := w.w.StartPresentation(op.context(), requestLink)
	w.recordRefusal(op, err)
	if err != nil {
		return nil, classify(err)
	}
	return &Presentation{p: p}, nil
}

// recordRefusal keeps the redirect_uri a StartPresentation under op
// that failed with err was answered with, "" for none, for op's
// TakeRefusalRedirect and the Wallet's.
func (w *Wallet) recordRefusal(op *Operation, err error) {
	var refused *walletflow.RequestRefusedError
	redirect := ""
	if errors.As(err, &refused) {
		redirect = refused.RedirectURI
	}
	op.setRefusalRedirect(redirect)
	w.refusalMu.Lock()
	w.refusalRedirect = redirect
	w.refusalMu.Unlock()
}

// TakeRefusalRedirect returns, once, the redirect_uri the Verifier
// answered the latest refused request with, "" for none and for one the
// wallet doesn't follow (verifier_redirect_schemes). When
// StartPresentation fails with request_refused, open it, as OpenID4VP
// §8.2 has the wallet do for a same-device request: the error itself
// carries no URL. The holder has done no more than open the link, so
// ask them before opening one that isn't https: it opens another app.
// It holds the latest StartPresentation's, whichever call that was:
// with presentations started concurrently, take the call's own from its
// Operation (Operation.TakeRefusalRedirect) instead, or one Verifier's
// redirect may be opened for another's refusal.
func (w *Wallet) TakeRefusalRedirect() (boundResult string) {
	defer recoverTo(nil, &boundResult, "")
	w.refusalMu.Lock()
	defer w.refusalMu.Unlock()
	uri := w.refusalRedirect
	w.refusalRedirect = ""
	return uri
}

// StartDCAPIPresentation parses an OpenID4VP request delivered through
// the Digital Credentials API (OpenID4VP 1.0 Appendix A): protocol and
// requestData as the platform hands them over (on Android, Credential
// Manager's openid4vp-v1-unsigned, -signed or -multisigned request and
// its data), and origin the calling page's or app's origin as the
// platform reports it. A signed request's Verifier must chain to
// verifier_roots. The Presentation is answered as one from
// StartPresentation, but Respond and Decline send nothing: each returns
// the response's data for the platform to hand back, in
// "dcapi_response".
func (w *Wallet) StartDCAPIPresentation(op *Operation, protocol string, requestData []byte, origin string) (boundResult *Presentation, boundErr error) {
	defer recoverMobileError(&boundErr)
	p, err := w.w.StartDCAPIPresentation(op.context(), protocol, requestData, origin)
	if err != nil {
		return nil, classify(err)
	}
	return &Presentation{p: p}, nil
}

// Verifier returns who's asking: {"abi", "client_id", "name",
// "response_uri", "origin", "certificate_der", "registration": {"status", "name", "purpose",
// "privacy_policy", "registrar", "claims", "expires"}}. The registration
// is the Verifier's, from its request's verifier_info, checked against
// registrar_roots: status "verified" (with the rest), "invalid" (it
// didn't verify, so isn't relied on), or "none". origin is set for a DC
// API request: the calling page's or app's origin, all that names the
// Verifier of an unsigned one (no client_id or name), and response_uri
// is empty. For a signed request, certificate_der contains the verified
// leaf certificate in base64 DER.
func (p *Presentation) Verifier() (boundResult string) {
	defer recoverTo(p.bound(), &boundResult, failedResultJSON)
	v := p.p.Verifier()
	reg := p.p.Registration()
	r := registrationJSON{Status: string(reg.Status)}
	if reg.Status == walletflow.RegistrationVerified {
		r.Name, r.Purpose, r.PrivacyPolicy, r.Registrar = reg.Name, reg.Purpose, reg.PrivacyPolicy, reg.Registrar
		r.Claims, r.Expires = reg.Claims, reg.Expires.UTC().Format(time.RFC3339)
		if r.Claims == nil {
			r.Claims = []dcql.Path{}
		}
		r.Credentials = reg.Credentials
	}
	var certificate []byte
	if v.Certificate != nil {
		certificate = v.Certificate.Raw
	}
	text, _ := marshal(struct {
		result
		ClientID     string           `json:"client_id"`
		Name         string           `json:"name"`
		ResponseURI  string           `json:"response_uri"`
		Origin       string           `json:"origin,omitempty"`
		Registration registrationJSON `json:"registration"`
		Certificate  []byte           `json:"certificate_der,omitempty"`
	}{result{ABIVersion}, v.ClientID, v.Name, v.ResponseURI, v.Origin, r, certificate})
	return text
}

type registrationJSON struct {
	Status        string      `json:"status"`
	Name          string      `json:"name,omitempty"`
	Purpose       string      `json:"purpose,omitempty"`
	PrivacyPolicy string      `json:"privacy_policy,omitempty"`
	Registrar     string      `json:"registrar,omitempty"`
	Claims        []dcql.Path `json:"claims,omitempty"`
	// Credentials are the claims it's registered to request from given
	// types of credential.
	Credentials []registration.RegisteredCredential `json:"credentials,omitempty"`
	Expires     string                              `json:"expires,omitempty"`
}

type queryJSON struct {
	QueryID     string              `json:"query_id"`
	Multiple    bool                `json:"multiple"`
	Credentials []credentialSummary `json:"credentials"`
	// Unregistered are the claims it asks for beyond the Verifier's
	// registration, and UnregisteredAll whether it names no claims,
	// flagged in full (registration.Registration.Unregistered).
	Unregistered    []dcql.Path `json:"unregistered"`
	UnregisteredAll bool        `json:"unregistered_all"`
}

type credentialSetJSON struct {
	Options  [][]string `json:"options"`
	Required bool       `json:"required"`
}

// Queries returns the request, for the app to choose what to present:
// {"abi", "queries": [{"query_id", "multiple", "credentials":
// [summary], "unregistered": [path], "unregistered_all"}],
// "credential_sets": [{"options": [[query ID]], "required"}]}. Each
// query is the request's, in its order, with the credentials that can
// answer it (none when nothing can); multiple says whether it takes more
// than one. For a Verifier with a verified registration, unregistered
// are the claims paths the query asks for beyond it, then those its
// credentials would disclose along with them beyond it (the rest of an
// array disclosed as one, say), and unregistered_all whether it names no
// claims, which this library flags in full though OpenID4VP 1.0 §6.4.1
// reads it as asking for no selectively disclosable claims; nothing is
// refused for them. credential_sets are its sets of
// alternatives, each option the query IDs that together answer it, most
// preferred first; none means every query must be answered.
func (p *Presentation) Queries() (boundResult string) {
	defer recoverTo(p.bound(), &boundResult, failedResultJSON)
	out := struct {
		result
		Queries        []queryJSON         `json:"queries"`
		CredentialSets []credentialSetJSON `json:"credential_sets"`
	}{result: result{ABIVersion}, Queries: []queryJSON{}, CredentialSets: []credentialSetJSON{}}
	for _, q := range p.p.Queries() {
		candidates := make([]credentialSummary, 0, len(q.Credentials))
		for _, c := range q.Credentials {
			s := summaryOf(c)
			shown, linkable := p.p.ShownTo(c.ID), p.p.Linkable(c.ID)
			s.ShownToVerifier, s.LinkableHere = &shown, &linkable
			candidates = append(candidates, s)
		}
		qj := queryJSON{QueryID: q.ID, Multiple: q.Multiple, Credentials: candidates, Unregistered: []dcql.Path{}}
		for _, path := range p.p.Registration().Unregistered[q.ID] {
			if path == nil {
				qj.UnregisteredAll = true
				continue
			}
			qj.Unregistered = append(qj.Unregistered, path)
		}
		out.Queries = append(out.Queries, qj)
	}
	for _, cs := range p.p.CredentialSets() {
		out.CredentialSets = append(out.CredentialSets, credentialSetJSON{Options: cs.Options, Required: cs.Required})
	}
	text, _ := marshal(out)
	return text
}

// DefaultSelection returns the selection the wallet would make itself,
// for an app with no policy of its own, or to start from: {"abi",
// "selection": {query ID: [credential ID]}}. A request the wallet can't
// answer is no_matching_credential.
func (p *Presentation) DefaultSelection() (boundResult string, boundErr error) {
	if p == nil || p.boundary.failed.Load() {
		return "", failedSession()
	}
	defer p.boundary.contain(&boundErr)
	sel, err := p.p.DefaultSelection(context.Background())
	if err != nil {
		return "", classify(err)
	}
	return marshal(struct {
		result
		Selection walletflow.Selection `json:"selection"`
	}{result{ABIVersion}, sel})
}

// selection parses a selection: a JSON object of query ID → array of
// credential IDs.
func selection(selectionJSON string) (walletflow.Selection, error) {
	var sel walletflow.Selection
	if err := json.Unmarshal([]byte(selectionJSON), &sel); err != nil {
		return nil, newError(CodeInvalidInput, fmt.Errorf("selection: %w", err))
	}
	return sel, nil
}

// Preview returns what responding with selectionJSON — {query ID:
// [credential ID]}, the app's choice from Queries — would disclose:
// {"abi", "disclosures": [{"query_id", "credential_id", "claims":
// [claim path], "always_disclosed": [claim path], "always_sent_registered":
// [claim name], "retained": [claim
// path]}]}, a claim path being a JSON array of keys (and indexes, or
// null for every element). always_disclosed are the SD-JWT VC claims
// disclosed beyond claims: those its issuer didn't make selectively
// disclosable, and what shares a Disclosure with a claim: the
// plaintext members of a disclosed object or array element a claim
// sits within, and the other elements of an array disclosed as one.
// Each is a leaf (an index counts the credential's elements). Show them
// with claims. always_sent_registered names the signed credential metadata
// shared in every presentation. retained are the claims the
// Verifier says it will keep (an mdoc's intent_to_retain): show that
// with them. A selection that doesn't answer the request as it asks
// is invalid_selection.
func (p *Presentation) Preview(selectionJSON string) (boundResult string, boundErr error) {
	if p == nil || p.boundary.failed.Load() {
		return "", failedSession()
	}
	defer p.boundary.contain(&boundErr)
	sel, err := selection(selectionJSON)
	if err != nil {
		return "", err
	}
	disclosed, err := p.p.Preview(context.Background(), sel)
	if err != nil {
		return "", classify(err)
	}
	type disclosure struct {
		QueryID      string      `json:"query_id"`
		CredentialID string      `json:"credential_id"`
		Claims       []dcql.Path `json:"claims"`
		Always       []dcql.Path `json:"always_disclosed"`
		Retained     []dcql.Path `json:"retained"`
		Registered   []string    `json:"always_sent_registered"`
	}
	out := struct {
		result
		Disclosures []disclosure `json:"disclosures"`
	}{result: result{ABIVersion}, Disclosures: []disclosure{}}
	for _, d := range disclosed {
		always := d.AlwaysDisclosed
		if always == nil {
			always = []dcql.Path{}
		}
		retained := d.Retained
		if retained == nil {
			retained = []dcql.Path{}
		}
		registered := d.AlwaysSentRegistered
		if registered == nil {
			registered = []string{}
		}
		out.Disclosures = append(out.Disclosures, disclosure{
			QueryID: d.QueryID, CredentialID: d.CredentialID, Claims: d.Claims,
			Always: always, Retained: retained, Registered: registered,
		})
	}
	return marshal(out)
}

// Respond presents exactly selectionJSON (as for Preview) — holder keys
// sign here, so a KeyStore requiring user presence prompts now — and
// returns {"abi", "query_ids", "redirect_uri", "dcapi_response"}: when
// redirect_uri is set, open it in the browser. For a DC API request,
// dcapi_response is the response's data, a JSON object as text, for the
// platform to hand back: nothing was sent.
func (p *Presentation) Respond(op *Operation, selectionJSON string) (boundResult string, boundErr error) {
	if p == nil || p.boundary.failed.Load() {
		return "", failedSession()
	}
	defer p.boundary.contain(&boundErr)
	sel, err := selection(selectionJSON)
	if err != nil {
		return "", err
	}
	presented, err := p.p.Respond(op.context(), sel)
	if err != nil {
		return "", classify(err)
	}
	return presentedJSON(presented)
}

// Decline tells the Verifier the holder declined — or, when no query is
// of a format the wallet presents, that it doesn't support the formats
// requested (vp_formats_not_supported, OpenID4VP 1.0 §8.5) — and
// returns the usual presentation result with an empty query_ids list.
// For a DC API request, dcapi_response contains the unencrypted
// Appendix A.4 error, {"error":"access_denied"} or
// {"error":"vp_formats_not_supported"}, for the platform.
func (p *Presentation) Decline(op *Operation) (boundResult string, boundErr error) {
	if p == nil || p.boundary.failed.Load() {
		return "", failedSession()
	}
	defer p.boundary.contain(&boundErr)
	presented, err := p.p.Decline(op.context())
	if err != nil {
		return "", classify(err)
	}
	return presentedJSON(presented)
}

func presentedJSON(p walletflow.Presented) (string, error) {
	queryIDs := p.QueryIDs
	if queryIDs == nil {
		queryIDs = []string{}
	}
	return marshal(struct {
		result
		QueryIDs      []string `json:"query_ids"`
		RedirectURI   string   `json:"redirect_uri,omitempty"`
		DCAPIResponse string   `json:"dcapi_response,omitempty"`
	}{result{ABIVersion}, queryIDs, p.RedirectURI, string(p.DCAPIResponse)})
}
