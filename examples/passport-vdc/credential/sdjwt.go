package credential

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"time"

	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/passport"
)

// SDJWTClaims encodes e as dc+sd-jwt content under vct (the URL this
// demo serves its SD-JWT VC type metadata at). Every claim except the
// registered ones (vct, exp) is selectively disclosable; each age
// threshold is its own disclosure, with a decoy digest for each one
// left out (ageDecoys), and the passport file is one. CNF is left
// unset: issuer.RequestCredential binds each issued instance to the
// Wallet's own key.
//
// exp is ValidUntil: the start of a UTC day, the same for every
// credential issued that day. nbf isn't set.
//
// iss and iat are deliberately omitted. The issuer is conveyed by the
// x5c end-entity certificate (HAIP requires x5c; SD-JWT VC draft-13
// §3.2.2.2 and §3.5), and an HTTPS iss would instead point verifiers at
// JWT VC Issuer Metadata, which this demo doesn't serve. iat is
// optional.
func SDJWTClaims(e passport.Evidence, vct string, o Options) (*sdjwtvc.Claims, error) {
	if vct == "" {
		return nil, fmt.Errorf("credential: vct is required")
	}
	validUntil, err := ValidUntil(e, o)
	if err != nil {
		return nil, err
	}
	if len(e.File) == 0 {
		return nil, fmt.Errorf("credential: evidence is missing the passport file")
	}

	id := e.Identity
	claims := map[string]any{
		FamilyName:         sdjwtvc.SD(id.FamilyName),
		GivenName:          sdjwtvc.SD(id.GivenNames),
		NamesFromMRZ:       sdjwtvc.SD(id.NamesFromMRZ),
		Sex:                sdjwtvc.SD(id.Sex),
		SDJWTNationalities: sdjwtvc.SD([]any{id.Nationality}),
		IssuingCountry:     sdjwtvc.SD(id.IssuingCountry),
		DocumentNumber:     sdjwtvc.SD(id.DocumentNumber),
		ExpiryDate:         sdjwtvc.SD(id.ExpiryDate.Format(time.DateOnly)),

		PassportFile: sdjwtvc.SD(b64(e.File)),
	}
	if id.BirthDate.Known() {
		claims[SDJWTBirthDate] = sdjwtvc.SD(id.BirthDate.Date.Format(time.DateOnly))
	}
	if len(e.Portrait) > 0 {
		claims[SDJWTPicture] = sdjwtvc.SD(portraitDataURI(e.Portrait))
	}
	if ages := ageClaims(e, o, validUntil); ages != nil {
		over := make(map[string]any, len(ages))
		for threshold, v := range ages {
			over[strconv.Itoa(threshold)] = sdjwtvc.SD(v)
		}
		claims[SDJWTAgeEqualOrOver] = sdjwtvc.WithDecoys(over, ageDecoys(o, ages))
	}

	exp := validUntil.Unix()
	return &sdjwtvc.Claims{
		VCT:        vct,
		Exp:        &exp,
		Additional: claims,
	}, nil
}

// b64 is base64url without padding — the encoding SD-JWT itself uses —
// for carrying the passport file's bytes in a JSON claim.
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
