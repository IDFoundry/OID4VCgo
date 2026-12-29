package wallet_test

import (
	"reflect"
	"testing"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// An mDL or a Photo ID without the age_over_NN asked for presents the one that
// settles the question, alone and under its own name, and the preview
// shows that one, as kept when the Verifier says it keeps the answer.
func TestPresentMdoc_AgeAnsweredByAnotherThreshold(t *testing.T) {
	t.Run("mDL", func(t *testing.T) { testPresentAgeAnswer(t, "org.iso.18013.5.1.mDL", "org.iso.18013.5.1") })
	t.Run("Photo ID", func(t *testing.T) { testPresentAgeAnswer(t, "org.iso.23220.photoid.1", "org.iso.23220.1") })
}

func testPresentAgeAnswer(t *testing.T, docType, namespace string) {
	held := heldMdoc(t, testmdoc.IssueWith(t, func(c *mdoc.Claims) {
		c.DocType = docType
		c.NameSpaces = map[string]map[string]any{namespace: {"given_name": "Alice", "family_name": "Doe", "age_over_21": true, "age_over_25": true}}
	}))
	held.MdocDocType = docType
	keep := true
	query := testmdoc.QueryFor(t, docType,
		dcql.ClaimsQuery{Path: dcql.KeyPath(namespace, "given_name")},
		dcql.ClaimsQuery{Path: dcql.KeyPath(namespace, "age_over_18"), Values: []any{true}, IntentToRetain: &keep},
		dcql.ClaimsQuery{Path: dcql.KeyPath(namespace, "age_over_18")},
	)

	preview, err := wallet.PreviewPresentation(t.Context(), query, []wallet.HeldCredential{held}, nil)
	if err != nil {
		t.Fatal(err)
	}
	answer := dcql.KeyPath(namespace, "age_over_21")
	if want := []dcql.Path{dcql.KeyPath(namespace, "given_name"), answer}; len(preview) != 1 || !reflect.DeepEqual(preview[0].Claims, want) {
		t.Fatalf("preview = %+v, want claims %v", preview, want)
	}
	if want := []dcql.Path{answer}; !reflect.DeepEqual(preview[0].Retained, want) {
		t.Errorf("Retained = %v, want %v", preview[0].Retained, want)
	}

	params := mdocSelectiveParams(t)
	vpToken, err := wallet.PresentCredentials(t.Context(), wallet.PresentationRequest{
		Query: query, Credentials: []wallet.HeldCredential{held},
		Audience: params.Audience, Nonce: params.Nonce, ResponseURI: params.ResponseURI, ResponseEncryptionKey: params.ResponseEncryptionKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	got := decodePresentedMdocNameSpaces(t, vpToken["mdl"][0])[namespace]
	if len(got) != 2 || !reflect.DeepEqual(map[string]bool{got[0]: true, got[1]: true}, map[string]bool{"given_name": true, "age_over_21": true}) {
		t.Errorf("presented %v, want given_name and age_over_21 alone", got)
	}
}
