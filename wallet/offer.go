package wallet

import (
	"context"
	"fmt"
	"net/url"

	"go.idfoundry.dev/fapigo/fapihttp"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// CredentialOfferLink is an offline preview of an untrusted offer link.
// Host is the first authority contacted. Exactly one of Offer and Reference is set.
type CredentialOfferLink struct {
	Host      string
	Offer     *oid4vci.CredentialOffer
	Reference *url.URL
}

// ParseCredentialOfferLink parses a link without making a network request.
// Show Host before asking the holder whether to open the offer.
func ParseCredentialOfferLink(uri string) (CredentialOfferLink, error) {
	link, err := url.Parse(uri)
	if err != nil {
		return CredentialOfferLink{}, fmt.Errorf("wallet: resolve credential offer: parse uri: %w", redactURLs(err, redactedOfferLink))
	}
	q := link.Query()
	var preview CredentialOfferLink
	var target string
	switch {
	case q.Has("credential_offer") && q.Has("credential_offer_uri"):
		return preview, fmt.Errorf("wallet: resolve credential offer: credential_offer and credential_offer_uri must not both be present")
	case q.Has("credential_offer"):
		offer, err := decodeCredentialOffer([]byte(q.Get("credential_offer")))
		if err != nil {
			return preview, err
		}
		preview.Offer, target = &offer, offer.CredentialIssuer
	case q.Has("credential_offer_uri"):
		target = q.Get("credential_offer_uri")
	default:
		return preview, fmt.Errorf("wallet: resolve credential offer: neither credential_offer nor credential_offer_uri is present")
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return CredentialOfferLink{}, fmt.Errorf("wallet: resolve credential offer: invalid offer endpoint")
	}
	preview.Host = u.Host
	if preview.Offer == nil {
		preview.Reference = u
	}
	return preview, nil
}

// ResolveCredentialOffer parses uri's own query parameters (§4.1.2/
// §4.1.3): a credential_offer parameter decodes directly; a
// credential_offer_uri parameter is dereferenced with a hardened,
// SSRF-resistant GET (fapihttp.Fetcher.Fetch), since — per §13.5 — its
// target is untrusted, attacker-reachable input (whatever produced
// uri, such as a scanned QR code). The two parameters are mutually
// exclusive, matching §4.1's own MUST NOT.
//
// The result is not authenticated by this method — see the package
// doc comment's own reminder that a Wallet must never trust an offer
// just because this call succeeded.
func (w *Wallet) ResolveCredentialOffer(ctx context.Context, uri string) (oid4vci.CredentialOffer, error) {
	link, err := ParseCredentialOfferLink(uri)
	if err != nil {
		return oid4vci.CredentialOffer{}, err
	}
	if link.Offer != nil {
		return *link.Offer, nil
	}
	return w.fetchCredentialOffer(ctx, link.Reference)
}

func (w *Wallet) fetchCredentialOffer(ctx context.Context, target *url.URL) (oid4vci.CredentialOffer, error) {
	res, err := w.fetcher.Fetch(ctx, fapihttp.FetchRequest{URL: target, ExpectedContentType: "application/json"})
	if err != nil {
		// A network failure is a *url.Error quoting the reference, which
		// serves the offer, pre-authorized code and all, to whoever reads
		// the logs it ends up in.
		return oid4vci.CredentialOffer{}, fmt.Errorf("wallet: resolve credential offer: fetch credential_offer_uri: %w", redactURLs(err, redactedOfferURI))
	}
	return decodeCredentialOffer(res.Body)
}

func decodeCredentialOffer(raw []byte) (oid4vci.CredentialOffer, error) {
	var offer oid4vci.CredentialOffer
	if err := strictjson.Unmarshal(raw, &offer); err != nil {
		return oid4vci.CredentialOffer{}, fmt.Errorf("wallet: resolve credential offer: decode: %w", err)
	}
	if err := offer.Validate(); err != nil {
		return oid4vci.CredentialOffer{}, fmt.Errorf("wallet: resolve credential offer: %w", err)
	}
	if g := offer.Grants; g != nil && g.AuthorizationCode == nil && g.PreAuthorizedCode == nil {
		// Empty, or only grant types this package doesn't know: as if
		// absent (§4.1.1), so the Wallet determines the grant from the
		// metadata.
		offer.Grants = nil
	}
	return offer, nil
}
