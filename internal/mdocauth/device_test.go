package mdocauth

import (
	"errors"
	"testing"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
)

func TestAuthenticationPrecedesKeyAuthorizations(t *testing.T) {
	signed := mdoc.DeviceSigned{NameSpaces: map[string]map[string]any{"example": {"language": "en"}}}
	mso := mdoc.VerifiedMSO{}
	proofErr := errors.New("device proof did not verify")
	err := Verify(signed, mso, func() error { return proofErr })
	var authErr *AuthenticationError
	if !errors.As(err, &authErr) || !errors.Is(err, proofErr) || err.Error() != proofErr.Error() {
		t.Fatalf("failed proof with unauthorized elements returned %v", err)
	}
	err = Verify(signed, mso, func() error { return nil })
	if err == nil || errors.As(err, &authErr) {
		t.Fatalf("verified proof with unauthorized elements returned %v", err)
	}
}
