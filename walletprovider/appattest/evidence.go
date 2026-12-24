package appattest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"fmt"
	"math"
	"slices"

	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

// EvidenceKind is the walletprovider.Evidence Kind an EvidenceVerifier
// reads.
const EvidenceKind = "apple-app-attest"

// Evidence is the walletprovider.Evidence for an attestation object
// (at registration) or an assertion (after it), the bytes
// DCAppAttestService returned, unchanged.
func Evidence(data []byte) walletprovider.Evidence {
	return walletprovider.Evidence{Kind: EvidenceKind, Data: data}
}

// EvidenceVerifier makes a Verifier a walletprovider.EvidenceVerifier
// for evidence of EvidenceKind. App Attest attests the app, not the
// wallet's keys, so the evidence binds the keys through its client
// data (ClientData) instead:
//
//   - at registration (walletprovider.PurposeRegistration), the
//     evidence is an attestation object of a new App Attest key, over
//     ClientDataHash of the registration challenge and the registration
//     key. Verify runs Verifier.VerifyAttestation and returns the
//     attested App Attest key, and its environment, as
//     VerifiedEvidence.Credential, with Counter 0, and its key ID
//     (base64, as DCAppAttestService gives it) as CredentialID, which
//     the provider stores in the Instance: it refuses a key ID another
//     instance registered with, so one App Attest key is one instance;
//   - after it — an instance key's first Wallet Attestation
//     (PurposeInstance), a Key Attestation (PurposeHolder) — the
//     evidence is an assertion by that App Attest key, over
//     ClientDataHash of the request's challenge and every key it
//     names, in its order. Verify runs Verifier.VerifyAssertion
//     against the Instance's Credential and Counter and returns the
//     assertion's counter, which the provider stores with a
//     compare-and-swap, so each assertion is accepted once.
//
// Either way it reports walletprovider.PlatformIOS, the App ID as
// AppID, no app version (App Attest has none: a Policy MinAppVersion
// refuses iOS evidence), no boot state, and every key of the request
// at SecurityLevelSecureEnclave with KeyBindingAppAssertion: a genuine
// copy of the app vouches for them, which proves nothing about where
// the keys themselves are. The provider's Policy claims key_storage
// for such a key only by a KeyStorageRule naming KeyBindingAppAssertion.
//
// It's a walletprovider.EvidenceRechecker too (Recheck), so a change to
// Verifier.AllowDevelopment or Verifier.Apps applies to the instances
// registered before it, at their next Wallet or Key Attestation.
type EvidenceVerifier struct {
	// Verifier checks the attestation and assertions. REQUIRED.
	Verifier *Verifier
}

// noVerifier is ErrConfig's text for an EvidenceVerifier without one.
const noVerifier = "EvidenceVerifier has no Verifier"

var (
	_ walletprovider.EvidenceRechecker  = EvidenceVerifier{}
	_ walletprovider.ConfigurationCheck = EvidenceVerifier{}
)

// Kind implements walletprovider.EvidenceVerifier: EvidenceKind.
func (EvidenceVerifier) Kind() string { return EvidenceKind }

// CheckConfiguration implements walletprovider.ConfigurationCheck:
// under walletprovider.AssuranceProduction it refuses, with ErrConfig, a
// Verifier that sets AllowDevelopment, which registers development
// builds too.
func (e EvidenceVerifier) CheckConfiguration(assurance walletprovider.AssuranceLevel) error {
	if assurance != walletprovider.AssuranceProduction {
		return nil
	}
	if e.Verifier == nil {
		return fail(ErrConfig, noVerifier)
	}
	if e.Verifier.AllowDevelopment {
		return fail(ErrConfig, "the Verifier sets AllowDevelopment, which walletprovider.AssuranceProduction refuses")
	}
	return e.Verifier.checkApps()
}

// Verify implements walletprovider.EvidenceVerifier.
func (e EvidenceVerifier) Verify(_ context.Context, in walletprovider.EvidenceInput) (walletprovider.VerifiedEvidence, error) {
	if e.Verifier == nil {
		return walletprovider.VerifiedEvidence{}, fail(ErrConfig, noVerifier)
	}
	hash, err := ClientDataHash(in.Purpose, base64.RawURLEncoding.EncodeToString(in.Challenge), in.Keys)
	if err != nil {
		return walletprovider.VerifiedEvidence{}, err
	}
	out := walletprovider.VerifiedEvidence{Platform: walletprovider.PlatformIOS}
	for _, k := range in.Keys {
		out.Keys = append(out.Keys, walletprovider.AttestedKey{
			Key: k, SecurityLevel: walletprovider.SecurityLevelSecureEnclave, Binding: walletprovider.KeyBindingAppAssertion,
		})
	}
	var counter uint64
	if in.Instance == nil {
		if in.Purpose != walletprovider.PurposeRegistration {
			return walletprovider.VerifiedEvidence{}, fail(ErrConfig, "an attestation for purpose %q, without a registered instance", in.Purpose)
		}
		att, err := e.Verifier.VerifyAttestation(in.Evidence.Data, hash)
		if err != nil {
			return walletprovider.VerifiedEvidence{}, err
		}
		if out.Credential, err = encodeCredential(att.PublicKey, att.Environment); err != nil {
			return walletprovider.VerifiedEvidence{}, err
		}
		out.AppID, out.CredentialID = att.AppID, base64.StdEncoding.EncodeToString(att.KeyID)
	} else {
		if in.Purpose == walletprovider.PurposeRegistration {
			return walletprovider.VerifiedEvidence{}, fail(ErrConfig, "an assertion for registration")
		}
		pub, env, err := decodeCredential(in.Instance.Credential)
		if err != nil {
			return walletprovider.VerifiedEvidence{}, err
		}
		// The Verifier's setting now, not at registration, decides: a
		// provider that stops accepting development keys stops their
		// instances too.
		if err := e.Verifier.acceptsEnvironment(env); err != nil {
			return walletprovider.VerifiedEvidence{}, err
		}
		if in.Instance.Counter > math.MaxUint32 {
			return walletprovider.VerifiedEvidence{}, fail(ErrCounter, "the instance's counter %d is beyond App Attest's", in.Instance.Counter)
		}
		a, err := e.Verifier.VerifyAssertion(in.Evidence.Data, hash, pub, uint32(in.Instance.Counter))
		if err != nil {
			return walletprovider.VerifiedEvidence{}, err
		}
		out.AppID, counter = a.AppID, uint64(a.Counter)
	}
	out.Counter = &counter
	return out, nil
}

// Recheck implements walletprovider.EvidenceRechecker: it judges the
// instance's registration, as stored, by the Verifier as it is now.
// The instance's App Attest key must be from an environment the
// Verifier accepts (development only with AllowDevelopment), and its
// App ID (Instance.Evidence.AppID) one of Apps. Both are checked when
// evidence is verified, but an instance key the provider has recorded
// gets Wallet Attestations without evidence, so without Recheck a
// production cutover (AllowDevelopment unset) or an app withdrawn
// from Apps would never reach the instances registered before it. The
// provider calls Recheck before every Wallet Attestation and Key
// Attestation, so the change applies to each existing instance at its
// next one.
//
// A refusal wraps walletprovider.ErrPolicy (and ErrEnvironment or
// ErrAppNotAllowed): the provider refuses the request and reports it to
// Config.OnRecheckRefused, but leaves the instance active, since it's
// the operator's configuration that changed, not Apple's verdict on the
// key; restoring the setting lets the instance through again. To make
// such instances' attestations INVALID, revoke them
// (Provider.RevokeWhere). A misconfigured Verifier, or an instance whose
// stored Credential isn't an App Attest key's, is returned wrapping
// ErrConfig alone, for the provider to fail the request as its own
// failure.
//
// EvidenceVerifier isn't an InstanceKeyRechecker, and needn't be: an
// instance key's evidence is an assertion by the instance's own App
// Attest key, so what it rests on — the key's environment and the App
// ID — is the registration's, which Recheck judges before the provider
// relies on any recorded instance key; Verify keeps no facts of its own
// for an instance key (VerifiedEvidence.Facts is empty) to recheck.
func (e EvidenceVerifier) Recheck(_ context.Context, in walletprovider.Instance) error {
	if e.Verifier == nil {
		return fail(ErrConfig, noVerifier)
	}
	if err := e.Verifier.checkApps(); err != nil {
		return err
	}
	_, env, err := decodeCredential(in.Credential)
	if err != nil {
		return err
	}
	if err := e.Verifier.acceptsEnvironment(env); err != nil {
		return fmt.Errorf("%w: %w", walletprovider.ErrPolicy, err)
	}
	if !slices.Contains(e.Verifier.Apps, in.Evidence.AppID) {
		return fmt.Errorf("%w: %w", walletprovider.ErrPolicy, fail(ErrAppNotAllowed, "the instance's app %q is no longer one of the %d allowed apps", in.Evidence.AppID, len(e.Verifier.Apps)))
	}
	return nil
}

// The Credential an EvidenceVerifier stores: a version byte, the
// environment (credentialProduction or credentialDevelopment) and the
// App Attest key's 65-byte uncompressed point.
const (
	credentialVersion     = 1
	credentialProduction  = 0
	credentialDevelopment = 1
	credentialBytes       = 2 + 65
)

func encodeCredential(pub *ecdsa.PublicKey, env Environment) ([]byte, error) {
	point, err := pub.Bytes()
	if err != nil {
		return nil, fail(ErrMalformed, "the attested key: %v", err)
	}
	e := byte(credentialProduction)
	if env == EnvironmentDevelopment {
		e = credentialDevelopment
	}
	return append([]byte{credentialVersion, e}, point...), nil
}

func decodeCredential(b []byte) (*ecdsa.PublicKey, Environment, error) {
	if len(b) != credentialBytes || b[0] != credentialVersion || b[1] > credentialDevelopment {
		return nil, "", fail(ErrConfig, "the instance holds no App Attest key: was it registered with %q evidence?", EvidenceKind)
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b[2:])
	if err != nil {
		return nil, "", fail(ErrConfig, "the instance's App Attest key: %v", err)
	}
	env := EnvironmentProduction
	if b[1] == credentialDevelopment {
		env = EnvironmentDevelopment
	}
	return pub, env, nil
}
