package verifier_test

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/verifier"
)

// A request its Verify configuration can't verify an answer to is
// refused when it's made, not left to fail every answer.
func TestTransactions_BeginChecksVerify(t *testing.T) {
	for name, tweak := range map[string]func(*verifier.TransactionsConfig){
		"no issuer keys": func(c *verifier.TransactionsConfig) { c.Verify.IssuerKeys = nil },
	} {
		f := newTxFixture(t, tweak)
		if _, err := f.txs.Begin(context.Background(), f.query, "browser-binding-A-0123456789abcdef", false); err == nil || !strings.Contains(err.Error(), "Verify") {
			t.Errorf("%s: Begin = %v, want refused", name, err)
		}
	}
}

func TestTransactionsChecksConfiguredKeyBindingAge(t *testing.T) {
	f := newTxFixture(t, nil)
	cfg := verifier.TransactionsConfig{Verify: f.verify}
	cfg.Verify.MaxKeyBindingAge = 0
	if _, err := verifier.NewTransactions(f.v, f.store, cfg); err == nil || !strings.Contains(err.Error(), "MaxKeyBindingAge") {
		t.Fatalf("missing key binding age: %v", err)
	}
	cfg.Verify.IssuerKeys = nil
	if _, err := verifier.NewTransactions(f.v, f.store, cfg); err != nil {
		t.Fatalf("no SD-JWT issuer keys: %v", err)
	}
}

type failingStore struct {
	verifier.TransactionStore
	readErr, updateErr error
}

func (s failingStore) Get(ctx context.Context, id string) (verifier.Transaction, error) {
	if s.readErr != nil {
		return verifier.Transaction{}, s.readErr
	}
	return s.TransactionStore.Get(ctx, id)
}

func (s failingStore) IDByKeyID(ctx context.Context, kid string) (string, error) {
	if s.readErr != nil {
		return "", s.readErr
	}
	return s.TransactionStore.IDByKeyID(ctx, kid)
}

func (s failingStore) Update(ctx context.Context, id string, fn func(*verifier.Transaction) error) error {
	if s.updateErr != nil {
		return s.updateErr
	}
	return s.TransactionStore.Update(ctx, id, fn)
}

type failingRequestSigner struct {
	crypto.Signer
	err error
}

func (s failingRequestSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, s.err
}

func TestTransactions_StoreFaultIs500(t *testing.T) {
	f := newTxFixture(t, nil)
	begun := f.begin(testBinding, false)
	answer := url.Values{"response": {f.answer(begun, nil)}}
	requestURI := txBase + "/" + begun.ID
	storeErr, signerErr := errors.New("store unavailable"), errors.New("signer unavailable")
	deps := f.vdeps
	deps.Signer = failingRequestSigner{deps.Signer, signerErr}
	v, err := verifier.New(f.vcfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, target string
		form                 url.Values
		handler              func(*verifier.Transactions) http.Handler
		read, update, want   error
	}{
		{"request object lookup", http.MethodGet, requestURI, nil, (*verifier.Transactions).RequestObjectHandler, storeErr, nil, storeErr},
		{"request object signing", http.MethodPost, requestURI, nil, (*verifier.Transactions).RequestObjectHandler, nil, nil, signerErr},
		{"response lookup", http.MethodPost, "/response", answer, (*verifier.Transactions).ResponseHandler, storeErr, nil, storeErr},
		{"response completion", http.MethodPost, "/response", answer, (*verifier.Transactions).ResponseHandler, nil, storeErr, storeErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const body = "{\"error\":\"server_error\"}\n"
			r := httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, strings.NewReader(tc.form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			calls := 0
			txs, err := verifier.NewTransactions(v, failingStore{f.store, tc.read, tc.update}, verifier.TransactionsConfig{
				RequestURIBase: txBase, RequestURIMethodPost: true, Verify: f.verify,
				OnError: func(ctx context.Context, err error) {
					calls++
					if ctx != r.Context() || !errors.Is(err, tc.want) {
						t.Errorf("callback context or error differed from the request: %v", err)
					}
					if w.Code != http.StatusInternalServerError || w.Body.String() != body {
						t.Errorf("response at callback = %d %q", w.Code, w.Body)
					}
				},
				OnRefused: func(context.Context, string, error) { t.Error("server error reported as a refused answer") },
			})
			if err != nil {
				t.Fatal(err)
			}
			tc.handler(txs).ServeHTTP(w, r)
			if calls != 1 {
				t.Errorf("OnError called %d times, want 1", calls)
			}
			if w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("response headers = %v", w.Header())
			}
		})
	}
}

func TestTransactions_RefusalDiagnostics(t *testing.T) {
	f := newTxFixture(t, nil)
	begun := f.begin(testBinding, false)
	presentation := url.Values{"response": {f.answer(begun, nil)}}
	declined := url.Values{"error": {"access_denied"}, "state": {f.stateOf(begun)}}
	storeErr := errors.New("store unavailable")
	refusal := errors.New("application declined")
	const invalid = "{\"error\":\"invalid_request\",\"error_description\":\"the response was not accepted\"}\n"
	for _, tc := range []struct {
		name             string
		form             url.Values
		read, update     error
		status           int
		body             string
		faults, refusals int
	}{
		{"refused presentation write", presentation, nil, storeErr, 400, invalid, 1, 1},
		{"wallet error write", declined, nil, storeErr, 200, "{}\n", 1, 1},
		{"wallet error lookup", declined, storeErr, nil, 200, "{}\n", 1, 0},
		{"unknown transaction", declined, fmt.Errorf("lookup: %w", verifier.ErrTransactionUnknown), nil, 200, "{}\n", 0, 0},
		{"concurrent completion", declined, nil, fmt.Errorf("update: %w", verifier.ErrTransactionAnswered), 200, "{}\n", 0, 1},
		{"ordinary wallet refusal", declined, nil, nil, 200, "{}\n", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			faults, refusals := 0, 0
			txs, err := verifier.NewTransactions(f.v, failingStore{f.store, tc.read, tc.update}, verifier.TransactionsConfig{
				RequestURIBase: txBase, Verify: f.verify,
				Accept: func(context.Context, string, verifier.VerifyResponseResult) error { return refusal },
				OnError: func(ctx context.Context, err error) {
					faults++
					if ctx != t.Context() || !errors.Is(err, storeErr) {
						t.Errorf("unexpected store diagnostic %v", err)
					}
				},
				OnRefused: func(_ context.Context, id string, err error) {
					refusals++
					if id != begun.ID {
						t.Errorf("refusal ID = %q, want %q", id, begun.ID)
					}
					if tc.form.Has("response") {
						if !errors.Is(err, refusal) {
							t.Errorf("presentation refusal = %v, want application decline", err)
						}
						return
					}
					var walletErr *verifier.ResponseError
					if !errors.As(err, &walletErr) || walletErr.Code != "access_denied" {
						t.Errorf("wallet refusal = %v, want access_denied", err)
					}
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/response", strings.NewReader(tc.form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			txs.ResponseHandler().ServeHTTP(w, r)
			if w.Code != tc.status || w.Body.String() != tc.body || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("response = %d %v %q", w.Code, w.Header(), w.Body)
			}
			if faults != tc.faults || refusals != tc.refusals {
				t.Errorf("OnError/OnRefused calls = %d/%d, want %d/%d", faults, refusals, tc.faults, tc.refusals)
			}
		})
	}
}

func TestTransactions_DCAPIRefusalWriteError(t *testing.T) {
	f := newTxFixture(t, nil)
	begun := f.beginDCAPI(testBinding)
	storeErr := errors.New("store unavailable")
	refusal := errors.New("application declined")
	var diagnostics []error
	txs, err := verifier.NewTransactions(f.v, failingStore{TransactionStore: f.store, updateErr: storeErr}, verifier.TransactionsConfig{
		RequestURIBase: txBase, Verify: f.verify,
		Accept: func(context.Context, string, verifier.VerifyResponseResult) error { return refusal },
		OnError: func(ctx context.Context, err error) {
			if ctx != t.Context() {
				t.Error("callback received a different operation context")
			}
			diagnostics = append(diagnostics, err)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = txs.HandleDCAPIResponse(t.Context(), begun.ID, testBinding, f.dcapiAnswer(begun, dcapiOrigin))
	if !errors.Is(err, refusal) {
		t.Errorf("HandleDCAPIResponse = %v, want application decline", err)
	}
	if len(diagnostics) != 1 || !errors.Is(diagnostics[0], storeErr) {
		t.Errorf("OnError received %v, want one store error", diagnostics)
	}
}
