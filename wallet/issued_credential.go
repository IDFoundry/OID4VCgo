package wallet

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/clocks"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/jwtdate"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// IssuerLeafPolicyFor is the leaf policy VerifyIssuedCredential
// checks an issuer certificate of a credential of format with, given
// VerifyIssuedCredentialParams.IssuerLeafPolicy policy: policy when it's
// set, else mdoc.DefaultDocumentSignerPolicy for an mdoc, and for any
// other format verifier.DefaultSDJWTIssuerLeafPolicy itself. A wallet
// re-checking a held credential's issuer chain uses it too, so the
// chain is held to what receipt held it to. Without policy, it returns
// those exported functions themselves, so walletflow.New counts the
// result as the default it is (not as a leaf policy separating
// IssuerRoots from another role's trust pool) wherever it's set.
func IssuerLeafPolicyFor(format string, policy func(*x509.Certificate, [][]*x509.Certificate) error) func(*x509.Certificate, [][]*x509.Certificate) error {
	switch {
	case policy != nil:
		return policy
	case format == mdoc.CredentialFormat:
		return mdoc.DefaultDocumentSignerPolicy
	default:
		return verifier.DefaultSDJWTIssuerLeafPolicy
	}
}

// VerifyIssuedCredentialParams is the input to VerifyIssuedCredential.
type VerifyIssuedCredentialParams struct {
	// Configuration is the Credential Configuration the Wallet
	// requested, from the Credential Issuer Metadata: its Format and,
	// per format, VCT ("dc+sd-jwt") or DocType ("mso_mdoc") are what
	// the credential must be. REQUIRED.
	Configuration oid4vci.CredentialConfigurationMetadata

	// Credential is one credential exactly as the Credential Response
	// returned it: a compact SD-JWT VC, or base64url-encoded mdoc
	// IssuerSigned. REQUIRED.
	Credential string

	// HolderKey is the public key the Wallet proved possession of in
	// its Credential Request. When set, the credential must be bound to
	// it (SD-JWT "cnf.jwk", mdoc DeviceKey). REQUIRED when Configuration
	// declares cryptographic binding methods. Without it (a configuration
	// declaring none, §12.2.4), an SD-JWT VC must be bound to no key: one
	// with "cnf" is refused, since the Wallet proved no key, so a key it
	// names would be someone else's. An mdoc is always bound to a key
	// (its MSO's DeviceKey is required, ISO/IEC 18013-5 §9.1.2.4), so
	// HolderKey is REQUIRED for one whatever Configuration declares:
	// without it, an mdoc is refused.
	HolderKey crypto.PublicKey

	// HolderKeys, instead of HolderKey, are the keys the Wallet proved
	// possession of when the credential may be bound to any of them (one
	// copy of a batch): the credential must be bound to one, which
	// VerifiedIssuedCredential.HolderKey reports, and its issuer is
	// verified once for all of them. Set HolderKey or HolderKeys, not
	// both; HolderKeys is as REQUIRED as HolderKey is.
	HolderKeys []crypto.PublicKey

	// IssuerRoots are the trust anchors for issuer certificates: the
	// credential's signing certificate (SD-JWT "x5c", mdoc "x5chain")
	// must chain to one of them and must not be self-signed (HAIP 1.0
	// §6.1.1). REQUIRED.
	IssuerRoots *x509.CertPool

	// IssuerLeafPolicy, if set, decides whether a certificate under
	// IssuerRoots may sign credentials: an extended key usage or
	// certificate policy the ecosystem marks its issuers' certificates
	// with, so a certificate issued under the same roots for another
	// role, such as a Verifier's, isn't taken for an issuer's. For an
	// SD-JWT VC, nil means the check verifier.X5CIssuerKeyResolver makes
	// by default (verifier.DefaultSDJWTIssuerLeafPolicy), which refuses
	// a certificate whose key usage clearly denotes another role: one
	// whose extended key usage lists only TLS, code signing, email, time
	// stamping or IPsec purposes, or includes mdoc reader
	// authentication, say. It can't tell an issuer's certificate from a
	// Verifier's that carries no extended key usage. For an mdoc, nil
	// means mdoc.DefaultDocumentSignerPolicy, which refuses the
	// certificates an IACA issues for other jobs and requires the mDL
	// document signer's extended key usage. A policy that's set replaces
	// either: one adding a requirement calls the default first, so as
	// not to drop its refusals, and verifier.AnyIssuerLeaf opts out of
	// both explicitly, for IssuerRoots that anchor only issuers'
	// certificates.
	IssuerLeafPolicy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error

	// IssuerRevocation, if set, checks the credential's issuer
	// certificate chain for revocation (a CRL that lists its signing
	// certificate or an intermediate, say): only a verified path that
	// passes both IssuerLeafPolicy and IssuerRevocation is accepted, and
	// the mdoc document signer checks run on those paths. A revoked
	// certificate is refused with an error wrapping
	// certrevocation.ErrRevoked. nil checks no revocation; see
	// certrevocation.
	IssuerRevocation certrevocation.Checker

	// RequireIssuerName refuses an SD-JWT VC whose iss its signing
	// certificate doesn't name, as verifier.X5CIssuerKeyResolver's
	// RequireIssuerName does. SD-JWT VC doesn't require them to
	// correspond (§2.5), and issuers such as the EU reference PID issuer
	// sign from a certificate naming none, so it's off by default: set
	// it where IssuerRoots certify several issuers. It tells them apart
	// only where none of their CAs can certify another's name: a URI
	// iss is confined by uniformResourceIdentifier name constraints, not
	// by dNSName ones (RFC 5280 §4.2.1.10).
	RequireIssuerName bool

	// CredentialIssuer, if set, is the Credential Issuer Identifier the
	// Wallet requested the credential from: an SD-JWT VC that names an
	// issuer (iss) must name exactly this one. IssuerRoots may certify
	// several issuers, and the Credential Endpoint's issuer may have
	// obtained another's credential for the Wallet's keys, so a
	// credential trusted under them isn't the requested issuer's for
	// that alone. OID4VCI 1.0 §14.4 leaves checking this binding to the
	// Wallet, and lets a credential's issuer identifier take another
	// form, so it's off by default. An mdoc names no issuer this could
	// be checked against.
	CredentialIssuer string

	// Clock is the clock validity is checked at, read once; nil means
	// the system clock (walletflow sets its Dependencies.Clock).
	Clock oid4vci.Clock
}

// VerifiedIssuedCredential is what VerifyIssuedCredential established.
type VerifiedIssuedCredential struct {
	// IssuerCertificate is the credential's signing certificate, which
	// chains to IssuerRoots.
	IssuerCertificate *x509.Certificate

	// HolderKey is the key the credential is bound to: HolderKey, or
	// the one of HolderKeys it names. Nil for a credential bound to no
	// key.
	HolderKey crypto.PublicKey

	// Claims are the credential's claims: for "dc+sd-jwt" the Processed
	// SD-JWT Payload with every disclosure resolved; for "mso_mdoc"
	// namespace → element identifier → value.
	Claims map[string]any

	// ValidUntil is when the credential expires — an SD-JWT VC's "exp",
	// an mdoc's validityInfo.validUntil — or zero when it doesn't say.
	ValidUntil time.Time

	// StatusList is where the issuer publishes the credential's
	// revocation status (Token Status List), or nil when it has none;
	// StatusListCWT is whether that list is a CWT, as an mdoc's is.
	StatusList    *statuslist.StatusListRef
	StatusListCWT bool

	// IdentifierList is the mdoc's identifier-list reference, including its
	// optional signer certificate (ISO/IEC 18013-5 second edition §12.3.6.4).
	// An mdoc may carry this reference, StatusList, both, or neither.
	IdentifierList *mdoc.IdentifierListRef

	// UnrecognizedStatus is whether the credential has a status naming
	// no mechanism this package knows: an SD-JWT VC "status" claim
	// that isn't an object or has no status_list, an MSO status with
	// neither status_list nor identifier_list (a mechanism defined
	// elsewhere, or a misspelt key). Its status is then unknown, not
	// absent: that mechanism may revoke it, and nothing here can check
	// it, so don't show it as having no status.
	UnrecognizedStatus bool
}

// issuerClockSkew is how far the wallet's clock may be from the
// issuer's when it checks a credential's validity window on receipt: an
// issuer that makes a credential valid from the moment it signs it
// would otherwise have it refused by a wallet whose clock is a second
// behind.
const issuerClockSkew = time.Minute

// VerifyIssuedCredential checks a credential a Credential Issuer just
// returned, before the Wallet keeps it: that it is signed by a
// certificate chaining to IssuerRoots (HAIP 1.0 §6.1.1 has the Wallet,
// too, support X.509 issuer key resolution), that it is the requested
// type and currently valid, and that it is bound to the key the Wallet
// proved possession of. An mdoc gets ISO/IEC 18013-5's document signer
// checks too (mdoc.CheckDocumentSigner), as a verifier makes them: its
// signer's country matches its IACA's, and an issuing_country it
// discloses matches its signer's. A Credential Offer's issuer is not
// trusted just because it sent the offer (OID4VCI 1.0 §13.5), so
// neither is what it issues.
func VerifyIssuedCredential(ctx context.Context, p VerifyIssuedCredentialParams) (VerifiedIssuedCredential, error) {
	if p.IssuerRoots == nil {
		return VerifiedIssuedCredential{}, errors.New("wallet: verify issued credential: IssuerRoots is required")
	}
	if p.HolderKey != nil && len(p.HolderKeys) > 0 {
		return VerifiedIssuedCredential{}, errors.New("wallet: verify issued credential: set HolderKey or HolderKeys, not both")
	}
	if p.HolderKey != nil {
		p.HolderKeys = []crypto.PublicKey{p.HolderKey}
	}
	if len(p.HolderKeys) == 0 && len(p.Configuration.CryptographicBindingMethodsSupported) > 0 {
		return VerifiedIssuedCredential{}, errors.New("wallet: verify issued credential: HolderKey is required for a credential with cryptographic binding")
	}
	if err := certchain.ValidateRevocation(p.IssuerRevocation); err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("wallet: verify issued credential: IssuerRevocation: %w", err)
	}
	now := clocks.Now(p.Clock)
	var verified VerifiedIssuedCredential
	var err error
	switch p.Configuration.Format {
	case sdjwtvc.CredentialFormat:
		verified, err = verifyIssuedSDJWTVC(ctx, p, now)
	case mdoc.CredentialFormat:
		verified, err = verifyIssuedMdoc(ctx, p, now)
	default:
		err = fmt.Errorf("unsupported format %q", p.Configuration.Format)
	}
	if err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("wallet: verify issued credential: %w", err)
	}
	return verified, nil
}

// verifyIssuedSDJWTVC verifies an issued SD-JWT VC, p.HolderKeys
// holding the keys it may be bound to. Only the Issuer-signed JWT is
// read before the issuer's chain and signature are verified: the
// Disclosures are decoded by sdjwtvc.Verify, after them.
func verifyIssuedSDJWTVC(ctx context.Context, p VerifyIssuedCredentialParams, now time.Time) (VerifiedIssuedCredential, error) {
	if len(p.Credential) > sdjwtvc.MaxBytes {
		return VerifiedIssuedCredential{}, fmt.Errorf("parse: credential is %d bytes, exceeds the %d byte limit", len(p.Credential), sdjwtvc.MaxBytes)
	}
	issuerJWT, _, found := strings.Cut(p.Credential, "~")
	if !found {
		return VerifiedIssuedCredential{}, errors.New("parse: not an SD-JWT (no '~' separator)")
	}
	if !strings.HasSuffix(p.Credential, "~") {
		// An issued SD-JWT ends with "~" (RFC 9901 §4). What follows the
		// last one would be taken for a Key Binding JWT, which Verify
		// doesn't check here: a final Disclosure without its "~" would be
		// dropped unseen, and anything else kept beside the credential.
		return VerifiedIssuedCredential{}, errors.New("parse: an issued SD-JWT must end with '~', not a Key Binding JWT or an unterminated Disclosure")
	}
	header, _, err := jose.DecodeUnverified(issuerJWT)
	if err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("decode issuer JWT: %w", err)
	}
	chain, err := certchain.X5CDERsFromHeader(header)
	if err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("issuer certificate: %w", err)
	}
	policy := IssuerLeafPolicyFor(sdjwtvc.CredentialFormat, p.IssuerLeafPolicy)
	leaf, _, err := certchain.VerifyTrustedX5CAt(ctx, chain, p.IssuerRoots, policy, p.IssuerRevocation, now)
	if err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("issuer certificate: %w", err)
	}
	alg, err := jose.AlgForKeyAndHeader(leaf.PublicKey, header)
	if err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("issuer certificate: %w", err)
	}
	received, err := sdjwtvc.VerifyForHolder(p.Credential, leaf.PublicKey, alg, sdjwtvc.VerifyOptions{
		RequireKeyBinding: sdjwtvc.KeyBindingNotRequired, Clock: clocks.Fixed(now),
		MaxClockSkew: issuerClockSkew,
	})
	if err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("verify: %w", err)
	}
	payload := received.Payload
	if p.RequireIssuerName {
		// Required means present: a credential naming no issuer would
		// pass a check of the one it names.
		iss, ok := payload["iss"].(string)
		if !ok || iss == "" {
			return VerifiedIssuedCredential{}, errors.New("RequireIssuerName: the credential names no issuer (iss)")
		}
		if err := certchain.CheckIssuerName(leaf, iss); err != nil {
			return VerifiedIssuedCredential{}, fmt.Errorf("issuer certificate: %w", err)
		}
	}
	if iss, present := payload["iss"]; present && p.CredentialIssuer != "" {
		if s, _ := iss.(string); s != p.CredentialIssuer {
			return VerifiedIssuedCredential{}, fmt.Errorf("iss is %v, not the Credential Issuer %q", iss, p.CredentialIssuer)
		}
	}
	if vct, _ := payload["vct"].(string); vct != p.Configuration.VCT {
		return VerifiedIssuedCredential{}, fmt.Errorf("vct is %q, want %q", vct, p.Configuration.VCT)
	}
	var holderKey crypto.PublicKey
	if len(p.HolderKeys) > 0 {
		var err error
		for _, k := range p.HolderKeys {
			if err = cnfIsKey(payload["cnf"], k); err == nil {
				holderKey = k
				break
			}
		}
		if err != nil {
			return VerifiedIssuedCredential{}, err
		}
	} else if _, ok := payload["cnf"]; ok {
		// Only a configuration declaring no binding gets here: the
		// Wallet proved no key, so a key the credential names would be
		// someone else's.
		return VerifiedIssuedCredential{}, errors.New("the credential is bound to a key (cnf), but the Wallet proved none")
	}
	verified := VerifiedIssuedCredential{IssuerCertificate: leaf, HolderKey: holderKey, Claims: payload, ValidUntil: numericDate(payload["exp"])}
	if raw, present := payload["status"]; present {
		// Another status mechanism may sit beside, or instead of, a
		// status list (draft-ietf-oauth-status-list §6.1: "Other members
		// of the status object may be defined by other specifications"):
		// only status_list is read, and its absence isn't an error, but
		// leaves the status unknown.
		status, _ := raw.(map[string]any)
		if _, hasList := status["status_list"]; !hasList {
			verified.UnrecognizedStatus = true
			return verified, nil
		}
		ref, err := statuslist.ParseStatusClaim(status)
		if err != nil {
			return VerifiedIssuedCredential{}, fmt.Errorf("status: %w", err)
		}
		verified.StatusList = &ref
	}
	return verified, nil
}

// numericDate is a JWT NumericDate claim's time, or zero when it isn't
// one.
func numericDate(v any) time.Time {
	var secs float64
	switch n := v.(type) {
	case float64:
		secs = n
	case int64:
		secs = float64(n)
	case json.Number:
		f, err := n.Float64()
		if err != nil {
			return time.Time{}
		}
		secs = f
	default:
		return time.Time{}
	}
	t, err := jwtdate.FromFloat(secs)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func verifyIssuedMdoc(ctx context.Context, p VerifyIssuedCredentialParams, now time.Time) (VerifiedIssuedCredential, error) {
	if len(p.HolderKeys) == 0 {
		// Its DeviceKey would be a key the Wallet never proved it holds.
		return VerifiedIssuedCredential{}, errors.New("HolderKey is required for an mdoc, which is always bound to a device key")
	}
	raw, err := base64.RawURLEncoding.DecodeString(p.Credential)
	if err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("decode: %w", err)
	}
	signed, err := mdoc.UnmarshalIssuerSigned(raw)
	if err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("parse: %w", err)
	}
	protected, unprotected, _, err := cose.DecodeUnverified(signed.IssuerAuth)
	if err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("decode issuerAuth: %w", err)
	}
	chain := cose.X5ChainOf(protected, unprotected)
	policy := IssuerLeafPolicyFor(mdoc.CredentialFormat, p.IssuerLeafPolicy)
	// Only the paths the policy approves on their own, and revocation
	// passes: the document signer checks below must pass on one of them.
	leaf, chains, err := certchain.VerifyTrustedChainsAt(ctx, chain, p.IssuerRoots, policy, p.IssuerRevocation, now)
	if err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("issuer certificate: %w", err)
	}
	alg, err := coseAlgForKey(leaf.PublicKey)
	if err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("issuer certificate: %w", err)
	}
	mso, err := mdoc.Verify(signed, p.Configuration.DocType, leaf.PublicKey, alg, mdoc.VerifyOptions{
		Clock: clocks.Fixed(now), MaxClockSkew: issuerClockSkew,
	})
	if err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("verify: %w", err)
	}
	// ISO/IEC 18013-5's document signer checks, the ones a verifier
	// makes (§9.3.1's signing date, §9.3.3's IACA subject, an
	// issuing_country or issuing_jurisdiction matching the signer's
	// subject): a credential a verifier would refuse isn't one to keep
	// and display.
	if _, err := mdoc.CheckDocumentSigner(mso, chains); err != nil {
		return VerifiedIssuedCredential{}, fmt.Errorf("issuer certificate: %w", err)
	}
	var holderKey crypto.PublicKey
	for _, k := range p.HolderKeys {
		if publicKeysEqual(mso.DeviceKey, k) {
			holderKey = k
			break
		}
	}
	if holderKey == nil {
		return VerifiedIssuedCredential{}, errors.New("the MSO's DeviceKey isn't the holder key")
	}
	claims := make(map[string]any, len(mso.NameSpaces))
	for ns, elements := range mso.NameSpaces {
		claims[ns] = elements
	}
	verified := VerifiedIssuedCredential{IssuerCertificate: leaf, HolderKey: holderKey, Claims: claims, ValidUntil: mso.ValidityInfo.ValidUntil.UTC()}
	if status := mso.Status; status != nil {
		verified.IdentifierList = status.IdentifierList
		verified.UnrecognizedStatus = status.StatusList == nil && status.IdentifierList == nil
		if ref := status.StatusList; ref != nil {
			verified.StatusList = &statuslist.StatusListRef{Idx: ref.Idx, URI: ref.URI}
			verified.StatusListCWT = true
		}
	}
	return verified, nil
}

// cnfIsKey checks an SD-JWT VC's "cnf" claim names holderKey as its
// "jwk" (RFC 7800).
func cnfIsKey(cnf any, holderKey crypto.PublicKey) error {
	cnfObj, _ := cnf.(map[string]any)
	rawJWK, ok := cnfObj["jwk"]
	if !ok {
		return errors.New("the credential has no cnf.jwk")
	}
	jwkJSON, err := json.Marshal(rawJWK)
	if err != nil {
		return fmt.Errorf("cnf.jwk: %w", err)
	}
	bound, err := jwk.ParsePublicKey(jwkJSON)
	if err != nil {
		return fmt.Errorf("cnf.jwk: %w", err)
	}
	if !publicKeysEqual(bound, holderKey) {
		return errors.New("cnf.jwk isn't the holder key")
	}
	return nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// coseAlgForKey, like jose.AlgForKey for an SD-JWT VC, picks the
// signature algorithm from the verified certificate's key type, never
// from the credential's own (untrusted) header.
func coseAlgForKey(pub crypto.PublicKey) (cose.Alg, error) {
	alg, err := cose.AlgForKey(pub)
	if err != nil {
		return 0, fmt.Errorf("issuer key: %w", err)
	}
	return alg, nil
}
