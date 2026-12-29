package wallet_test

import (
	"reflect"
	"testing"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// An mDL without the age_over_NN asked for presents the one that
// settles the question, alone and under its own name, and the preview
// shows that one, as kept when the Verifier says it keeps the answer.
func TestPresentMdoc_AgeAnsweredByAnotherThreshold(t *testing.T) {
	held := heldMdoc(t, testmdoc.IssueWith(t, func(c *mdoc.Claims) {
		c.NameSpaces[testmdoc.Namespace]["age_over_21"] = true
		c.NameSpaces[testmdoc.Namespace]["age_over_25"] = true
	}))
	keep := true
	query := testmdoc.Query(t)
	query.Credentials[0].Claims = []dcql.ClaimsQuery{
		{Path: dcql.KeyPath(testmdoc.Namespace, "given_name")},
		{Path: dcql.KeyPath(testmdoc.Namespace, "age_over_18"), Values: []any{true}, IntentToRetain: &keep},
		{Path: dcql.KeyPath(testmdoc.Namespace, "age_over_18")},
	}

	preview, err := wallet.PreviewPresentation(t.Context(), query, []wallet.HeldCredential{held}, nil)
	if err != nil {
		t.Fatal(err)
	}
	answer := dcql.KeyPath(testmdoc.Namespace, "age_over_21")
	if want := []dcql.Path{dcql.KeyPath(testmdoc.Namespace, "given_name"), answer}; len(preview) != 1 || !reflect.DeepEqual(preview[0].Claims, want) {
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
	got := decodePresentedMdocNameSpaces(t, vpToken["mdl"][0])[testmdoc.Namespace]
	if len(got) != 2 || !reflect.DeepEqual(map[string]bool{got[0]: true, got[1]: true}, map[string]bool{"given_name": true, "age_over_21": true}) {
		t.Errorf("presented %v, want given_name and age_over_21 alone", got)
	}
}
