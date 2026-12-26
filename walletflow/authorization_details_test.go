package walletflow_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// A configuration with no scope is requested by authorization_details
// in the authorization code flow (OpenID4VCI 1.0 §5.1.1). The
// Authorization Server's consent mints its credential_identifier
// (§6.2), which reaches the Token Response, and the Credential Request
// names it at the Credential Endpoint, whose Prepare finds it among
// those minted for the holder.
func TestIssuance_CredentialAuthorizationDetails(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{MdocUnscoped: true, CredentialAuthorizationDetails: true})
	ctx := context.Background()
	s, err := f.w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.MdocConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close(ctx) }()
	authorize(t, f, s)
	result, err := s.RequestCredentials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Credentials) != 1 {
		t.Fatalf("result = %+v", result)
	}
	minted, presented := f.env.CredentialIdentifiers()
	if len(minted) != 1 || len(presented) == 0 {
		t.Fatalf("minted %v, presented %v; want one minted and presented", minted, presented)
	}
	for _, id := range presented {
		if !slices.Contains(minted, id) {
			t.Errorf("presented %q, which the Authorization Server didn't mint", id)
		}
	}
}

// grantedIdentifiers serves the fixture's normal token response with the
// given credential identifiers for its SD-JWT configuration.
func grantedIdentifiers(next http.RoundTripper, ids []string) http.RoundTripper {
	return editedTokens{next, func(token map[string]any) {
		token["authorization_details"] = []oid4vci.AuthorizationDetail{{
			Type: oid4vci.AuthorizationDetailsTypeOpenIDCredential, CredentialConfigurationID: walletflowtest.SDJWTConfigurationID, CredentialIdentifiers: ids,
		}}
	}}
}

// editedTokens serves the fixture's successful token responses as edit
// leaves them.
type editedTokens struct {
	http.RoundTripper
	edit func(token map[string]any)
}

func (e editedTokens) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := e.RoundTripper.RoundTrip(req)
	if err != nil || req.URL.Path != "/token" || resp.StatusCode != http.StatusOK {
		return resp, err
	}
	var token map[string]any
	err = json.NewDecoder(resp.Body).Decode(&token)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	e.edit(token)
	body, err := json.Marshal(token)
	if err != nil {
		return nil, err
	}
	resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	resp.Header.Del("Content-Length")
	return resp, nil
}

func (f fixture) serveOversizedGrant() *countingTransport {
	ids := make([]string, 17)
	for i := range ids {
		ids[i] = fmt.Sprintf("dataset-%d", i)
	}
	httpClient := *f.env.HTTP
	requests := &countingTransport{next: httpClient.Transport, path: "/credential"}
	httpClient.Transport = grantedIdentifiers(requests, ids)
	f.env.HTTP = &httpClient
	return requests
}

func TestIssuance_RefusesOversizedGrantBeforeAnyCredentialRequest(t *testing.T) {
	for _, grant := range []string{"authorization_code", "pre-authorized_code"} {
		t.Run(grant, func(t *testing.T) {
			f := newFixture(t, walletflowtest.Options{})
			requests := f.serveOversizedGrant()
			w := f.newWallet(t, f.env.IssuerRoots)
			ctx := t.Context()
			var offer string
			if grant == "authorization_code" {
				offer = f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID)
			} else {
				offer = f.env.PreAuthorizedOffer(t, "", walletflowtest.SDJWTConfigurationID)
			}
			s, err := w.StartIssuance(ctx, offer)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close(ctx) }()
			if grant == "authorization_code" {
				authURL, beginErr := s.BeginAuthorization(ctx)
				if beginErr != nil {
					t.Fatal(beginErr)
				}
				redirect, approveErr := f.env.Approve(ctx, authURL)
				if approveErr != nil {
					t.Fatal(approveErr)
				}
				err = s.CompleteAuthorization(ctx, redirect)
			} else {
				err = s.RedeemPreAuthorizedCode(ctx, "")
			}
			if err == nil || !strings.Contains(err.Error(), "16 credential identifiers") {
				t.Fatalf("grant = %v, want the identifier limit", err)
			}
			if _, err := s.RequestCredentials(ctx); !errors.Is(err, walletflow.ErrWrongStep) || requests.count.Load() != 0 {
				t.Fatalf("RequestCredentials = %v, credential requests = %d", err, requests.count.Load())
			}
		})
	}
}

func TestRefreshCredential_OversizedGrantKeepsRotatedRefreshToken(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	grants := walletflow.NewMemoryGrantStore()
	w := f.newRefreshingWallet(t, nil, grants)
	held := receive(t, f, w, walletflowtest.SDJWTConfigurationID)[0]
	requests := f.serveOversizedGrant()
	withLimit := f.newRefreshingWallet(t, nil, grants)
	if _, _, err := withLimit.RefreshCredential(t.Context(), held.ID); err == nil || !strings.Contains(err.Error(), "16 credential identifiers") {
		t.Fatalf("RefreshCredential = %v, want the identifier limit", err)
	}
	if n := requests.count.Load(); n != 0 {
		t.Fatalf("oversized refresh made %d credential requests", n)
	}
	if _, _, err := w.RefreshCredential(t.Context(), held.ID); err != nil {
		t.Fatalf("refresh with the rotated token: %v", err)
	}
}
