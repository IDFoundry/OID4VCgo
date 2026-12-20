package verifier

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/jose"
)

// PreviousRequestSigner retains a previous Verifier built by New. Its
// certificate, key, algorithm and verifier attestations are used for
// request_uri POSTs belonging to that identity. A Digital Credentials
// API request it began is completed by the active Verifier, since
// nothing of a signer's identity verifies such an answer; only Until
// applies to it. Its ResponseURI and assurance level must match the
// active Verifier's.
type PreviousRequestSigner struct {
	Verifier *Verifier
	// Until is an exclusive deadline. It may be at most two transaction
	// lifetimes in the future, covering a request and its result retention.
	// The certificate chain must also be valid at the time of use.
	Until time.Time
}

type previousSigner struct {
	PreviousRequestSigner
	owner string
}

func (t *Transactions) configurePreviousSigners(entries []PreviousRequestSigner) error {
	if len(entries) == 0 {
		return nil
	}
	now := t.now()
	latest := now.Add(t.cfg.Lifetime).Add(t.cfg.Lifetime)
	seen := map[string]bool{t.v.clientID: true}
	for _, entry := range entries {
		v := entry.Verifier
		switch {
		case v == nil || v.cfg.ClientCertificate == nil || v.clientID == "":
			return errors.New("verifier: transactions: a previous request signer requires a Verifier built by New")
		case v.cfg.Assurance != t.v.cfg.Assurance || v.cfg.ResponseURI.String() != t.v.cfg.ResponseURI.String():
			return errors.New("verifier: transactions: a previous request signer must have the same assurance and response URI")
		case entry.Until.IsZero() || entry.Until.After(latest):
			return errors.New("verifier: transactions: previous signer deadline must be set and within two transaction lifetimes")
		case seen[v.clientID]:
			return fmt.Errorf("verifier: transactions: duplicate request signer %q", v.clientID)
		}
		seen[v.clientID] = true
		owner, _ := ownerScope(v, t.cfg)
		t.previous = append(t.previous, previousSigner{PreviousRequestSigner: entry, owner: owner})
	}
	return nil
}

// transactionVerifier selects from configured identities using the stored
// transaction. The wallet's response supplies no part of this decision.
func (t *Transactions) transactionVerifier(tx Transaction) *Verifier {
	currentOwner := subtle.ConstantTimeCompare([]byte(tx.Owner), []byte(t.owner)) == 1
	if tx.Owner == "" {
		// Only the existing development-only derived scope reads ownerless records.
		if t.derived && t.v.cfg.Assurance != AssuranceProduction && len(t.previous) == 0 {
			return t.v
		}
		return nil
	}
	if tx.Origin != "" {
		// A Digital Credentials API answer is verified against the
		// request's origin and nonce, never its signer's identity: the
		// Key Binding JWT's aud is the origin (OpenID4VP 1.0 Appendix
		// A.4), as is the mdoc handover's (Appendix B.2.6.2). So the
		// active Verifier completes a request a previous signer began,
		// within that signer's deadline.
		if currentOwner || t.previousOwner(tx.Owner) {
			return t.v
		}
		return nil
	}
	if !t.derived && !currentOwner {
		return nil
	}
	if currentOwner {
		// A derived owner already binds the original client ID. With an
		// explicit scope, the persisted signed Request Object binds it.
		if t.derived {
			return t.v
		}
		// Before the codec bound the JAR, an explicit scope alone could
		// identify its current signer only while no overlap was in use.
		if tx.RequestObject == "" {
			if len(t.previous) == 0 {
				return t.v
			}
			return nil
		}
		if t.v.issuedRequest(tx.RequestObject) {
			return t.v
		}
	}
	now := t.now()
	for _, prev := range t.previous {
		if subtle.ConstantTimeCompare([]byte(prev.owner), []byte(tx.Owner)) != 1 || !now.Before(prev.Until) || prev.Verifier.CheckSigningCertificate(now) != nil {
			continue
		}
		if t.derived || prev.Verifier.issuedRequest(tx.RequestObject) {
			return prev.Verifier
		}
	}
	return nil
}

// previousOwner is whether owner is a configured previous signer's,
// within its deadline. The signer's certificate isn't checked: nothing
// of its identity is used for the transactions this decides.
func (t *Transactions) previousOwner(owner string) bool {
	now := t.now()
	for _, prev := range t.previous {
		if subtle.ConstantTimeCompare([]byte(prev.owner), []byte(owner)) == 1 && now.Before(prev.Until) {
			return true
		}
	}
	return false
}

// issuedRequest checks the saved JAR against a configured signer. The
// client ID distinguishes certificates renewed with the same public key.
func (v *Verifier) issuedRequest(object string) bool {
	_, payload, err := jose.Verify(v.cfg.SigningAlg, v.cfg.ClientCertificate.PublicKey, object)
	if err != nil {
		return false
	}
	var claims struct {
		ClientID string `json:"client_id"`
	}
	return json.Unmarshal(payload, &claims) == nil && claims.ClientID == v.clientID
}
