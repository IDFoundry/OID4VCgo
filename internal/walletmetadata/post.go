// Package walletmetadata builds OpenID4VP wallet metadata for Request URI POSTs.
package walletmetadata

import (
	"encoding/json"

	"github.com/idfoundry/oid4vcgo/internal/jose"
	"github.com/idfoundry/oid4vcgo/internal/jwe"
	"github.com/idfoundry/oid4vcgo/wallet"
)

// ForPost describes the credential formats this wallet presents, the signatures
// it verifies on a Request Object, and the encryption it uses for direct_post.jwt
// (OpenID4VP 1.0 §5.10). Both supported client ID prefixes permit signed requests.
// The issuer matches the wallet's static-discovery audience (§5.8). A DC API
// presentation uses its own response mode and does not fetch a Request URI.
func ForPost(formats wallet.VPFormats, acceptX509SANDNS bool) (json.RawMessage, error) {
	prefixes := []string{"x509_hash"}
	if acceptX509SANDNS {
		prefixes = append(prefixes, "x509_san_dns")
	}
	return json.Marshal(struct {
		Formats           wallet.VPFormats `json:"vp_formats_supported"`
		Prefixes          []string         `json:"client_id_prefixes_supported"`
		ResponseTypes     []string         `json:"response_types_supported"`
		ResponseModes     []string         `json:"response_modes_supported"`
		Issuer            string           `json:"issuer"`
		RequestSigning    []jose.Alg       `json:"request_object_signing_alg_values_supported"`
		ResponseKeyAlgs   []jwe.Alg        `json:"authorization_encryption_alg_values_supported"`
		ResponseEncValues []jwe.Enc        `json:"authorization_encryption_enc_values_supported"`
	}{
		Formats: formats, Prefixes: prefixes,
		ResponseTypes: []string{"vp_token"}, ResponseModes: []string{"direct_post.jwt"},
		Issuer: "https://self-issued.me/v2", RequestSigning: jose.VerificationAlgorithms(),
		ResponseKeyAlgs: []jwe.Alg{jwe.ECDHES}, ResponseEncValues: jwe.ContentEncryptionPreference(),
	})
}

// ForWallet describes walletflow's supported credential signing algorithms.
// The wallet accepts the issuer algorithms below on receipt and uses an ES256
// holder key for both the Key Binding JWT and mdoc DeviceSignature.
func ForWallet(acceptX509SANDNS bool) (json.RawMessage, error) {
	return ForPost(wallet.VPFormats{
		"dc+sd-jwt": {SDJWTAlgValues: []string{"ES256", "ES384", "ES512", "EdDSA"}, KBJWTAlgValues: []string{"ES256"}},
		"mso_mdoc":  {IssuerAuthAlgValues: []int64{-7, -35, -36, -8}, DeviceAuthAlgValues: []int64{-7}},
	}, acceptX509SANDNS)
}
