package mobile

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/keys"
)

// doFunc is an HTTP client that answers with a function.
type doFunc func(*http.Request) (*http.Response, error)

func (f doFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }

// A token request that gets no answer is a network error, which an app
// offers to retry, whatever the transport's own error is: a connection
// dropped while the response was read is neither a url.Error nor a
// net.Error, which are classified before fapigo/client's error. An
// answer the wallet can't use, and the Authorization Server's own
// refusal, are still protocol errors.
func TestClassify_TokenRequestWithoutAnswer(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	km, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.DPoPProofSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(key)},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The Authorization Server answers as the request's path says.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/cut-off":
			// More promised than sent: the connection closes mid-body.
			w.Header().Set("Content-Length", "4096")
			_, _ = w.Write([]byte(`{"access_token":"`))
		case "/not-a-token-response":
			_, _ = w.Write([]byte(`{"token_type":"DPoP"}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		}
	}))
	defer srv.Close()
	issuer, err := fapi.ParseIssuerURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		path string
		http interface {
			Do(*http.Request) (*http.Response, error)
		}
		wantCode client.ErrorCode
		code     string
		detail   string
	}{
		"not sent": {
			"/token", doFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("the radio is off") }),
			client.ErrorTransport, CodeNetwork, "",
		},
		"the response cut off":                  {"/cut-off", srv.Client(), client.ErrorTransport, CodeNetwork, ""},
		"an answer that isn't a token response": {"/not-a-token-response", srv.Client(), client.ErrorInvalidResponse, CodeProtocol, ""},
		"refused by the server":                 {"/token", srv.Client(), client.ErrorServerResponse, CodeProtocol, "invalid_grant"},
	} {
		t.Run(name, func(t *testing.T) {
			token, err := fapi.ParseEndpointURL(srv.URL + tc.path)
			if err != nil {
				t.Fatal(err)
			}
			public, err := client.NewPublicClient(client.PublicClientConfig{
				Issuer: issuer, Endpoints: client.Endpoints{Token: token}, Algorithms: client.Algorithms{DPoP: fapi.ES256},
				BearerTokens: client.BearerTokensRefused, Limits: client.RecommendedLimits(), Assurance: client.AssuranceDevelopment,
			}, client.PublicClientDependencies{Keys: km, HTTP: tc.http, Clock: client.SystemClock{}, Random: rand.Reader})
			if err != nil {
				t.Fatal(err)
			}
			_, err = public.ExchangePreAuthorizedCode(context.Background(), client.PreAuthorizedCodeRequest{PreAuthorizedCode: fapi.NewSecret("code")})
			var clientErr *client.Error
			if !errors.As(err, &clientErr) || clientErr.Code() != tc.wantCode {
				t.Fatalf("ExchangePreAuthorizedCode = %v, want fapigo/client's %s", err, tc.wantCode)
			}
			var got *Error
			if !errors.As(classify(err), &got) {
				t.Fatalf("classify = %T", classify(err))
			}
			if got.Code != tc.code || got.Detail != tc.detail {
				t.Errorf("classify = [%s:%s] %s, want [%s:%s]", got.Code, got.Detail, got.Message, tc.code, tc.detail)
			}
			if strings.Contains(got.Message, srv.URL) || strings.Contains(got.Message, "radio") {
				t.Errorf("the message carries the URL or the transport's text: %s", got.Message)
			}
		})
	}
}
