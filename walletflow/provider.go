package walletflow

import (
	"context"
	"crypto"
	"crypto/ecdsa"
)

// WalletProvider is the Wallet Provider's backend, as the wallet asks it
// for attestations (HAIP 1.0 §4.4.1, §4.5.1). A real one attests only
// after checking platform evidence that the request comes from a genuine
// instance of its wallet, holding the keys in secure hardware.
// The walletprovider/flowclient package adapts walletprovider.Client to this
// interface with application-provided key custody, registration and evidence.
type WalletProvider interface {
	// WalletAttestation returns a Wallet Attestation binding
	// instanceKey to clientID: the wallet's client authentication at
	// the Authorization Server.
	WalletAttestation(ctx context.Context, clientID string, instanceKey crypto.PublicKey) (string, error)
	// KeyAttestation returns a Key Attestation over keys carrying the
	// Credential Issuer's nonce: the attestation proof the wallet sends
	// in a Credential Request, or the key_attestation its jwt proofs
	// carry. It must have an exp, which the jwt proof type requires
	// (OpenID4VCI 1.0 Appendix D.1). keys is one holder key, unless the
	// provider is a BatchKeyAttester reporting true: then all of an
	// issuance's holder keys, to attest together. instanceKey is the instance key of
	// the issuance the keys are for, which WalletAttestation was asked to
	// attest first: a provider that records its instance keys
	// (oid4vcgo/walletprovider) gives the Key Attestation that key's
	// status, so suspending or revoking the instance withdraws it too.
	KeyAttestation(ctx context.Context, instanceKey crypto.PublicKey, keys []*ecdsa.PublicKey, nonce string) (string, error)
}

// BatchKeyAttester is a WalletProvider that says whether one Key
// Attestation may cover all of an issuance's holder keys. A Wallet
// Provider attests several keys together only when their platform
// evidence shows they share one key-storage component
// (walletprovider's AttestedKey.StorageComponent), which Android Key
// Attestation chains and App Attest assertions don't show: so
// oid4vcgo/walletprovider with its built-in verifiers refuses a Key
// Attestation request over several keys. An issuance proving its keys
// with a Key Attestation sends one, alone as the attestation proof type
// or in one jwt proof's key_attestation header (Appendix F.1), so from a
// WalletProvider that isn't a BatchKeyAttester, or reports false — the
// mobile module's native providers, and walletprovider/flowclient unless
// its EvidenceSource says otherwise — it requests one copy, attesting
// one key; from one reporting true, Config.BatchSize copies, their keys
// attested together.
type BatchKeyAttester interface {
	AttestsKeyBatches() bool
}

// attestsKeyBatches reports whether p attests all of an issuance's
// holder keys in one Key Attestation, so the issuance may request a
// batch of copies.
func attestsKeyBatches(p WalletProvider) bool {
	b, ok := p.(BatchKeyAttester)
	return ok && b.AttestsKeyBatches()
}
