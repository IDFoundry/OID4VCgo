package verifier

import (
	"crypto"
	"encoding/json"
	"fmt"
	"slices"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// MdocFormatSupportWithAlgorithms advertises the issuer and device COSE
// algorithms supported by an OpenID4VP verifier. An empty argument omits its list.
func MdocFormatSupportWithAlgorithms(issuer, device []int64) map[string]any {
	entry := map[string]any{}
	if len(issuer) > 0 {
		entry["issuerauth_alg_values"] = slices.Clone(issuer)
	}
	if len(device) > 0 {
		entry["deviceauth_alg_values"] = slices.Clone(device)
	}
	return map[string]any{mdoc.CredentialFormat: entry}
}

type formatAlgorithms struct {
	sd, kb         []string
	issuer, device []int64
}

// Keep the enforced policy and the advertised metadata on the same immutable
// snapshot, including unknown format members which still go on the wire.
func advertisedAlgorithms(formats map[string]any) (map[string]any, map[string]formatAlgorithms, error) {
	snapshot := make(map[string]any, len(formats))
	policy := make(map[string]formatAlgorithms, len(formats))
	for format, entry := range formats {
		raw, err := json.Marshal(entry)
		if err != nil {
			return nil, nil, err
		}
		snapshot[format] = json.RawMessage(raw)
		if format != sdjwtvc.CredentialFormat && format != mdoc.CredentialFormat {
			continue
		}
		var fields map[string]json.RawMessage
		if err := strictjson.Unmarshal(raw, &fields); err != nil || fields == nil {
			return nil, nil, fmt.Errorf("%s requires an object", format)
		}
		var f formatAlgorithms
		if format == sdjwtvc.CredentialFormat {
			f.sd, err = algorithmList[string](fields, "sd-jwt_alg_values")
			if err == nil {
				f.kb, err = algorithmList[string](fields, "kb-jwt_alg_values")
			}
		} else {
			f.issuer, err = algorithmList[int64](fields, "issuerauth_alg_values")
			if err == nil {
				f.device, err = algorithmList[int64](fields, "deviceauth_alg_values")
			}
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", format, err)
		}
		policy[format] = f
	}
	return snapshot, policy, nil
}

func algorithmList[T string | int64](fields map[string]json.RawMessage, name string) ([]T, error) {
	raw, ok := fields[name]
	if !ok {
		return nil, nil
	}
	var values []T
	if err := strictjson.Unmarshal(raw, &values); err != nil || len(values) == 0 {
		return nil, fmt.Errorf("%s requires a nonempty algorithm list", name)
	}
	var zero T
	if slices.Contains(values, zero) {
		return nil, fmt.Errorf("%s contains an empty algorithm", name)
	}
	return values, nil
}

func allowsJOSE(list []string, alg jose.Alg) bool {
	return len(list) == 0 || jose.ListsSignatureAlg(list, alg)
}

func (v *Verifier) checkSDJWTAlgorithms(issuer, holder jose.Alg) error {
	if v.formatAlgorithms == nil {
		return nil
	}
	f, ok := v.formatAlgorithms[sdjwtvc.CredentialFormat]
	if !ok || !allowsJOSE(f.sd, issuer) {
		return newError(ReasonInvalidCredential, "issuer signature algorithm is outside the verifier's advertised policy", nil)
	}
	if holder != "" && !allowsJOSE(f.kb, holder) {
		return newError(ReasonHolderBinding, "holder signature algorithm is outside the verifier's advertised policy", nil)
	}
	return nil
}

func allowsCOSE(list []int64, alg cose.Alg, key crypto.PublicKey) bool {
	if len(list) == 0 || slices.Contains(list, int64(alg)) {
		return true
	}
	keyAlg, err := cose.AlgForKey(key)
	return err == nil && cose.MatchesAlgorithm(alg, keyAlg) && cose.ListsAlgorithmAlias(list, alg)
}

func (v *Verifier) checkMdocAlgorithms(issuer, device cose.Alg, issuerKey, deviceKey crypto.PublicKey) error {
	if v.formatAlgorithms == nil {
		return nil
	}
	f, ok := v.formatAlgorithms[mdoc.CredentialFormat]
	if !ok || !allowsCOSE(f.issuer, issuer, issuerKey) {
		return newError(ReasonInvalidCredential, "issuer signature algorithm is outside the verifier's advertised policy", nil)
	}
	if !allowsCOSE(f.device, device, deviceKey) {
		return newError(ReasonHolderBinding, "device signature algorithm is outside the verifier's advertised policy", nil)
	}
	return nil
}
