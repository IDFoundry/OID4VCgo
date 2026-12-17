// Package mdocauth checks an mdoc's device authentication and the issuer's
// authorization for each device-signed element. Each reader constructs its
// own session transcript and chooses the permitted authentication method.
package mdocauth

import (
	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
)

// AuthenticationError means that the device proof did not verify against
// the session transcript. OpenID4VP uses this distinction to decide whether
// a response belongs to its pending request.
type AuthenticationError struct{ cause error }

// Error returns the device proof's diagnostic.
func (e *AuthenticationError) Error() string { return e.cause.Error() }

// Unwrap returns the original proof error.
func (e *AuthenticationError) Unwrap() error { return e.cause }

// VerifySignature checks the signature and the device-signed elements using
// the device key and authorizations from the same verified MSO.
func VerifySignature(signed mdoc.DeviceSigned, mso mdoc.VerifiedMSO, alg oid4vci.COSEAlg, transcript []byte) error {
	return Verify(signed, mso, func() error {
		return mdoc.VerifyDeviceSignature(signed, mso.DeviceKey, alg, transcript, mso.DocType)
	})
}

// Verify checks the device proof and then the MSO permissions. The proximity
// reader supplies its own proof check for sessions using a DeviceMAC.
func Verify(signed mdoc.DeviceSigned, mso mdoc.VerifiedMSO, verifyProof func() error) error {
	if err := verifyProof(); err != nil {
		return &AuthenticationError{cause: err}
	}
	return mdoc.CheckKeyAuthorizations(signed.NameSpaces, mso.KeyAuthorizations)
}
