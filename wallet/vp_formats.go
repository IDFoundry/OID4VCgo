package wallet

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/idfoundry/oid4vcgo/credential/mdoc"
	"github.com/idfoundry/oid4vcgo/credential/sdjwtvc"
	"github.com/idfoundry/oid4vcgo/internal/cose"
	"github.com/idfoundry/oid4vcgo/internal/jose"
	"github.com/idfoundry/oid4vcgo/internal/strictjson"
)

// VPFormats is a Verifier's vp_formats_supported (OpenID4VP 1.0 §11.1,
// Appendix B): the Credential Formats it accepts, each with the
// algorithms it verifies. nil, when the request carries none, accepts
// every format.
type VPFormats map[string]VPFormat

// VPFormat is one format's entry in VPFormats. An empty list accepts
// any algorithm.
type VPFormat struct {
	// SDJWTAlgValues and KBJWTAlgValues are a dc+sd-jwt credential's
	// Issuer-signed JWT and Key Binding JWT algorithms (Appendix B.3).
	SDJWTAlgValues []string `json:"sd-jwt_alg_values,omitempty"`
	KBJWTAlgValues []string `json:"kb-jwt_alg_values,omitempty"`
	// IssuerAuthAlgValues and DeviceAuthAlgValues are an mso_mdoc
	// credential's IssuerAuth and DeviceSignature COSE algorithms
	// (Appendix B.2).
	IssuerAuthAlgValues []int64 `json:"issuerauth_alg_values,omitempty"`
	DeviceAuthAlgValues []int64 `json:"deviceauth_alg_values,omitempty"`
}

// parseVPFormats is client_metadata's vp_formats_supported, nil when
// it has none.
func parseVPFormats(clientMetadata json.RawMessage) (VPFormats, error) {
	var meta struct {
		VPFormats VPFormats `json:"vp_formats_supported"`
	}
	if len(clientMetadata) == 0 {
		return nil, nil
	}
	if err := strictjson.Unmarshal(clientMetadata, &meta); err != nil {
		return nil, fmt.Errorf("client_metadata.vp_formats_supported: %w", err)
	}
	return meta.VPFormats, nil
}

// Accepts reports whether the Verifier can take held: its format is
// listed, and the algorithms it's signed with, and the wallet signs its
// presentation with, are among the format's. For an mdoc, the MSO
// supplies the device public key even before the wallet opens its signer.
func (f VPFormats) Accepts(held HeldCredential) bool {
	if f == nil {
		return true
	}
	format, ok := f[held.Format]
	if !ok {
		return false
	}
	switch held.Format {
	case sdjwtvc.CredentialFormat:
		return format.acceptsSDJWTVC(held)
	case mdoc.CredentialFormat:
		return format.acceptsMdoc(held)
	}
	return true
}

func (f VPFormat) acceptsSDJWTVC(held HeldCredential) bool {
	if len(f.SDJWTAlgValues) > 0 {
		pres, err := sdjwtvc.Parse(held.Credential)
		if err != nil {
			return false
		}
		header, _, err := jose.DecodeUnverified(pres.IssuerJWT)
		if err != nil {
			return false
		}
		alg, _ := header["alg"].(string)
		if !slices.Contains(f.SDJWTAlgValues, alg) {
			return false
		}
	}
	if len(f.KBJWTAlgValues) > 0 && sdjwtvcBound(held.Credential) {
		alg := string(held.HolderKeyAlg)
		if alg == "" {
			alg = string(jose.ES256)
		}
		return slices.Contains(f.KBJWTAlgValues, alg)
	}
	return true
}

func (f VPFormat) acceptsMdoc(held HeldCredential) bool {
	if len(f.IssuerAuthAlgValues) == 0 && len(f.DeviceAuthAlgValues) == 0 {
		return true
	}
	raw, err := base64.RawURLEncoding.DecodeString(held.Credential)
	if err != nil {
		return false
	}
	signed, err := mdoc.UnmarshalIssuerSigned(raw)
	if err != nil {
		return false
	}
	return f.acceptsIssuerAuth(signed) && f.acceptsDeviceAuth(signed, held.HolderKey)
}

func (f VPFormat) acceptsIssuerAuth(signed mdoc.IssuerSigned) bool {
	if len(f.IssuerAuthAlgValues) == 0 {
		return true
	}
	protected, unprotected, _, err := cose.DecodeUnverified(signed.IssuerAuth)
	if err != nil {
		return false
	}
	if slices.Contains(f.IssuerAuthAlgValues, int64(protected.Alg)) {
		return true
	}
	// An alias also requires the issuer's signing curve (OpenID4VP B.2.2).
	chain := cose.X5ChainOf(protected, unprotected)
	if len(chain) == 0 || !listsFullySpecifiedAlg(f.IssuerAuthAlgValues, protected.Alg) {
		return false
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return false
	}
	alg, err := cose.AlgForKey(leaf.PublicKey)
	return err == nil && alg == protected.Alg
}

func (f VPFormat) acceptsDeviceAuth(signed mdoc.IssuerSigned, signer crypto.Signer) bool {
	if len(f.DeviceAuthAlgValues) == 0 {
		return true
	}
	mso, err := mdoc.IssuerAuthMSO(signed)
	if err != nil {
		return false
	}
	key, err := mso.DeviceKeyInfo.DeviceKey.PublicKey()
	if err != nil || (signer != nil && !publicKeysEqual(key, signer.Public())) {
		return false
	}
	alg, err := mdocDeviceAlgForKey(key)
	if err != nil {
		return false
	}
	return slices.Contains(f.DeviceAuthAlgValues, int64(alg)) || listsFullySpecifiedAlg(f.DeviceAuthAlgValues, alg)
}

// RFC 9864 identifies each algorithm together with the signing curve.
var fullySpecifiedAlgs = map[cose.Alg]int64{
	cose.ES256: -9, cose.ES384: -51, cose.ES512: -52, cose.EdDSA: -19,
}

func listsFullySpecifiedAlg(allowed []int64, alg cose.Alg) bool {
	value, ok := fullySpecifiedAlgs[alg]
	return ok && slices.Contains(allowed, value)
}
