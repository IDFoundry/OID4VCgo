package verifier_test

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/internal/teststatuslist"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// productionStatus is a StatusPolicy AssuranceProduction accepts: a
// hardened Fetcher (the zero one), a Cache, an explicit revocation
// choice and a bound on a list's age.
func productionStatus() *verifier.StatusPolicy {
	return &verifier.StatusPolicy{Checker: statuslist.Checker{
		Roots:   x509.NewCertPool(),
		Options: statuslist.VerifyOptions{Revocation: certrevocation.NoCheck{}, Age: oid4vci.MaxAge(24 * time.Hour)},
		Cache:   statuslist.NewCache(statuslist.CacheOptions{}),
	}}
}

// The status decision is Status or NoStatusCheck, never both; under
// AssuranceProduction one of them is required, and Status's Fetcher
// must be hardened, have a Cache, its list signers' revocation decided
// and a list's age limit decided (its Options.Age, oid4vci.MaxAge or
// oid4vci.AnyAge); a negative bound is refused at every level.
func TestCheckStatusDecision(t *testing.T) {
	loopback := productionStatus()
	loopback.Checker.Fetcher.AllowLoopback = true
	noRevocation := productionStatus()
	noRevocation.Checker.Options.Revocation = nil
	noRoots := productionStatus()
	noRoots.Checker.Roots = nil
	weakKey := productionStatus()
	weakKey.Checker.Cache = statuslist.NewCache(statuslist.CacheOptions{StoreKey: []byte(strings.Repeat("demo", 8))})
	noCache := productionStatus()
	noCache.Checker.Cache = nil
	zeroCache := productionStatus()
	zeroCache.Checker.Cache = &statuslist.Cache{}
	anyAge := productionStatus()
	anyAge.Checker.Options.Age = oid4vci.AnyAge()
	noMaxAge := productionStatus()
	noMaxAge.Checker.Options.Age = oid4vci.AgeLimit{}
	negativeMaxAge := productionStatus()
	negativeMaxAge.Checker.Options.Age = oid4vci.MaxAge(-time.Hour)
	shortLived := productionStatus()
	shortLived.RequireReference, shortLived.ReferenceOptionalWithin = true, 24*time.Hour
	noRequirement := productionStatus()
	noRequirement.ReferenceOptionalWithin = 24 * time.Hour
	negativePeriod := productionStatus()
	negativePeriod.RequireReference, negativePeriod.ReferenceOptionalWithin = true, -time.Hour
	for name, tc := range map[string]struct {
		assurance     verifier.AssuranceLevel
		status        *verifier.StatusPolicy
		noStatusCheck bool
		refuse        string
	}{
		"production, Status":                 {verifier.AssuranceProduction, productionStatus(), false, ""},
		"production, NoStatusCheck":          {verifier.AssuranceProduction, nil, true, ""},
		"production, neither":                {verifier.AssuranceProduction, nil, false, "NoStatusCheck"},
		"production, both":                   {verifier.AssuranceProduction, productionStatus(), true, "not both"},
		"production, loopback fetcher":       {verifier.AssuranceProduction, loopback, false, "HardenedForProduction"},
		"production, no revocation decision": {verifier.AssuranceProduction, noRevocation, false, "Revocation is required"},
		"production, no roots":               {verifier.AssuranceProduction, noRoots, false, "Roots"},
		"predictable persistent cache key":   {verifier.AssuranceProduction, weakKey, false, "StoreKey"},
		"production, no cache":               {verifier.AssuranceProduction, noCache, false, "Cache is required"},
		"production, zero cache":             {verifier.AssuranceProduction, zeroCache, false, "statuslist.NewCache"},
		"production, any list age":           {verifier.AssuranceProduction, anyAge, false, ""},
		"production, no max age":             {verifier.AssuranceProduction, noMaxAge, false, "Status.Checker.Options.Age is required"},
		"production, negative max age":       {verifier.AssuranceProduction, negativeMaxAge, false, "Status.Checker.Options.Age is -1h0m0s: it must be positive"},
		"production, short-lived exempt":     {verifier.AssuranceProduction, shortLived, false, ""},
		"production, nothing to exempt":      {verifier.AssuranceProduction, noRequirement, false, "without RequireReference"},
		"production, negative period":        {verifier.AssuranceProduction, negativePeriod, false, "ReferenceOptionalWithin is -1h0m0s"},
		"development, nothing to exempt":     {verifier.AssuranceDevelopment, noRequirement, false, "without RequireReference"},
		"development, negative period":       {verifier.AssuranceDevelopment, negativePeriod, false, "ReferenceOptionalWithin is -1h0m0s"},
		"development, no max age":            {verifier.AssuranceDevelopment, noMaxAge, false, ""},
		"development, negative max age":      {verifier.AssuranceDevelopment, negativeMaxAge, false, "must be positive"},
		"development, no cache":              {verifier.AssuranceDevelopment, noCache, false, ""},
		"development, zero cache":            {verifier.AssuranceDevelopment, zeroCache, false, "statuslist.NewCache"},
		"development, neither":               {verifier.AssuranceDevelopment, nil, false, ""},
		"development, loopback fetcher":      {verifier.AssuranceDevelopment, loopback, false, ""},
		"development, both":                  {verifier.AssuranceDevelopment, productionStatus(), true, "not both"},
		"development, no roots":              {verifier.AssuranceDevelopment, noRoots, false, "Roots"},
	} {
		err := verifier.CheckStatusDecision(tc.assurance, tc.status, tc.noStatusCheck)
		switch {
		case tc.refuse == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.refuse != "" && (err == nil || !strings.Contains(err.Error(), tc.refuse)):
			t.Errorf("%s: %v, want refused naming %s", name, err, tc.refuse)
		}
	}
}

func TestProductionStatusClocks(t *testing.T) {
	offset := func() time.Time { return time.Now().Add(3 * time.Minute) }
	for _, name := range []string{"list verification", "cache"} {
		t.Run(name, func(t *testing.T) {
			policy := productionStatus()
			if name == "cache" {
				policy.Checker.Cache = statuslist.NewCache(statuslist.CacheOptions{Clock: oid4vci.ClockFunc(offset)})
			} else {
				policy.Checker.Options.Clock = oid4vci.ClockFunc(offset)
			}
			if err := verifier.CheckStatusDecision(verifier.AssuranceProduction, policy, false); err == nil || !strings.Contains(err.Error(), "clock") {
				t.Fatalf("production status clock: %v", err)
			}
			policy.AllowClockOffset = true
			if err := verifier.CheckStatusDecision(verifier.AssuranceProduction, policy, false); err != nil {
				t.Fatalf("managed status clock: %v", err)
			}
		})
	}
}

// Transactions runs Status before Accept, and its refusal is recorded
// as LastError, with the request left open: here, a credential with no
// status reference under RequireReference.
func TestTransactions_StatusRunsBeforeAccept(t *testing.T) {
	ctx := context.Background()
	accepted := 0
	f := newTxFixture(t, func(c *verifier.TransactionsConfig) {
		c.Status = &verifier.StatusPolicy{Checker: statuslist.Checker{Roots: x509.NewCertPool()}, RequireReference: true}
		c.Accept = func(context.Context, string, verifier.VerifyResponseResult) error {
			accepted++
			return nil
		}
	})
	begun := f.begin("browser-binding-A", false)
	if _, err := f.txs.HandleResponse(ctx, f.answer(begun, nil)); err == nil || !strings.Contains(err.Error(), "status reference") {
		t.Fatalf("HandleResponse = %v, want refused by Status", err)
	}
	if accepted != 0 {
		t.Errorf("Accept ran %d times after Status refused the answer", accepted)
	}
	view, err := f.txs.Lookup(ctx, begun.ID, "browser-binding-A")
	if err != nil || view.Status != verifier.TransactionPending || !strings.Contains(view.LastError, "status reference") {
		t.Errorf("after the refusal: %+v, %v; want still pending, with Status's reason", view, err)
	}
}

func TestTransactions_StatusRefusalReasons(t *testing.T) {
	list := teststatuslist.ServeJWT(t)
	signer := teststatuslist.NewSigner(t)
	roots := x509.NewCertPool()
	roots.AddCert(signer.CA)
	var refused error
	var refusedID string
	f := newTxFixtureWithStatus(t, list.Claim(0), func(c *verifier.TransactionsConfig) {
		c.Status = &verifier.StatusPolicy{
			Checker: statuslist.Checker{Roots: roots, Fetcher: list.Fetcher}, StatusIssuers: verifier.AnyStatusListSigner,
		}
		c.OnRefused = func(_ context.Context, id string, err error) { refusedID, refused = id, err }
	})
	const binding = "browser-binding-A"
	begun := f.begin(binding, false)
	form := url.Values{"response": {f.answer(begun, nil)}}.Encode()
	post := func() *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/response", strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		f.txs.ResponseHandler().ServeHTTP(w, r)
		return w
	}
	// The unpublished list answers 503. Then the same issuer publishes
	// each signed decision for the same credential and transaction.
	for _, tc := range []struct {
		value  statuslist.StatusType
		reason verifier.Reason
	}{
		{0, verifier.ReasonStatusUnavailable},
		{statuslist.StatusInvalid, verifier.ReasonRevoked},
		{statuslist.StatusSuspended, verifier.ReasonSuspended},
		{3, verifier.ReasonStatusNotValid},
	} {
		if tc.reason != verifier.ReasonStatusUnavailable {
			list.Publish(t, signer.Key, signer.Chain, uint8(tc.value))
		}
		refusedID, refused = "", nil
		w := post()
		const body = `{"error":"invalid_request","error_description":"the response was not accepted"}` + "\n"
		if w.Code != http.StatusBadRequest || w.Body.String() != body || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%s: response = %d %v %q", tc.reason, w.Code, w.Header(), w.Body)
		}
		var verr *verifier.Error
		if refusedID != begun.ID || !errors.As(refused, &verr) || verr.Reason() != tc.reason {
			t.Fatalf("%s: OnRefused(%q, %v)", tc.reason, refusedID, refused)
		}
		var entry *statuslist.NotValidError
		if tc.reason == verifier.ReasonStatusUnavailable {
			var fetch *statuslist.FetchError
			if errors.As(refused, &entry) || !errors.As(refused, &fetch) || fetch.HTTPStatus != 503 || !fetch.Retryable() {
				t.Errorf("list outage: %v, want the HTTP failure", refused)
			}
		} else if !errors.As(refused, &entry) || entry.Status != tc.value {
			t.Errorf("%s: %v, want NotValidError with status %d", tc.reason, refused, tc.value)
		}
		view, err := f.txs.Lookup(t.Context(), begun.ID, binding)
		if err != nil || view.Status != verifier.TransactionPending || view.LastError == "" {
			t.Fatalf("%s: status = %v, LastError = %q, err = %v", tc.reason, view.Status, view.LastError, err)
		}
	}
	list.Publish(t, signer.Key, signer.Chain, uint8(statuslist.StatusValid))
	refused = nil
	w := post()
	view, err := f.txs.Lookup(t.Context(), begun.ID, binding)
	if w.Code != http.StatusOK || err != nil || view.Status != verifier.TransactionDone || refused != nil {
		t.Errorf("valid: HTTP %d, status %v, err %v, refusal %v", w.Code, view.Status, err, refused)
	}
}

// A direct VerifyResponse runs Status, then Accept, on what verified.
func TestVerifyResponse_StatusRunsBeforeAccept(t *testing.T) {
	ctx := context.Background()
	f := newTxFixture(t, nil)
	begun := f.begin("browser-binding-A", false)
	tx, err := f.store.Get(ctx, begun.ID)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := f.v.ParseDirectPostJWTResponse(f.answer(begun, nil), tx.ResponseDecryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	req := f.verify
	req.Query, req.Response, req.ExpectedNonce, req.ResponseEncryptionKey = tx.Query, parsed, tx.Nonce, tx.ResponseDecryptionKey.PublicKey()
	cause := errors.New("application policy")
	req.Accept = func(context.Context, string, verifier.VerifyResponseResult) error { return cause }
	_, err = f.v.VerifyResponse(ctx, req)
	var refusal *verifier.Error
	if !errors.Is(err, cause) || !errors.As(err, &refusal) || refusal.Reason() != verifier.ReasonRefused {
		t.Fatalf("application refusal: %v", err)
	}
	req.Status = &verifier.StatusPolicy{Checker: statuslist.Checker{Roots: x509.NewCertPool()}}
	req.Accept = verifier.Chain(
		func(context.Context, string, verifier.VerifyResponseResult) error {
			order = append(order, "first")
			return nil
		},
		nil,
		func(context.Context, string, verifier.VerifyResponseResult) error {
			order = append(order, "second")
			return nil
		},
	)
	if _, err := f.v.VerifyResponse(ctx, req); err != nil || strings.Join(order, ",") != "first,second" {
		t.Fatalf("VerifyResponse = %v, Accept ran %v; want accepted, both in order", err, order)
	}
	order = nil
	req.Status.RequireReference = true
	if _, err := f.v.VerifyResponse(ctx, req); err == nil || len(order) != 0 {
		t.Errorf("VerifyResponse = %v, Accept ran %v; want refused by Status before Accept", err, order)
	}
}

// Chain stops at the first refusal.
func TestChain(t *testing.T) {
	refusal := errors.New("refused")
	ran := 0
	count := func(context.Context, string, verifier.VerifyResponseResult) error { ran++; return nil }
	refuse := func(context.Context, string, verifier.VerifyResponseResult) error { return refusal }
	if err := verifier.Chain(count, refuse, count)(context.Background(), "id", verifier.VerifyResponseResult{}); !errors.Is(err, refusal) || ran != 1 {
		t.Errorf("Chain = %v after %d, want the refusal after 1", err, ran)
	}
	if err := verifier.Chain()(context.Background(), "id", verifier.VerifyResponseResult{}); err != nil {
		t.Errorf("an empty Chain: %v", err)
	}
}

func TestAcceptPreservesStatusReason(t *testing.T) {
	list := teststatuslist.ServeJWT(t)
	signer := teststatuslist.NewSigner(t)
	list.Publish(t, signer.Key, signer.Chain, uint8(statuslist.StatusInvalid))
	roots := x509.NewCertPool()
	roots.AddCert(signer.CA)
	check := verifier.RequireValidStatusFrom(statuslist.Checker{Roots: roots, Fetcher: list.Fetcher}, verifier.AnyStatusListSigner)
	var hookErr error
	hook := func(ctx context.Context, id string, result verifier.VerifyResponseResult) error {
		if err := check(ctx, id, result); err != nil {
			hookErr = fmt.Errorf("site status policy: %w", err)
			return hookErr
		}
		return nil
	}
	f := newTxFixtureWithStatus(t, list.Claim(0), func(cfg *verifier.TransactionsConfig) { cfg.Accept = hook })
	begun := f.begin("browser-binding-A", false)
	answer := f.answer(begun, nil)
	checkRefusal := func(t *testing.T, err error) {
		t.Helper()
		var typed *verifier.Error
		var entry *statuslist.NotValidError
		if hookErr == nil || !errors.Is(err, hookErr) || !errors.As(err, &typed) || typed.Reason() != verifier.ReasonRevoked ||
			!errors.As(err, &entry) || entry.Status != statuslist.StatusInvalid {
			t.Fatalf("got %v, want the hook error with a revoked status reason and its signed list decision", err)
		}
	}
	t.Run("transaction", func(t *testing.T) {
		_, err := f.txs.HandleResponse(t.Context(), answer)
		checkRefusal(t, err)
	})
	t.Run("direct", func(t *testing.T) {
		tx, err := f.store.Get(t.Context(), begun.ID)
		if err != nil {
			t.Fatal(err)
		}
		req := f.verify
		req.Query, req.ExpectedNonce, req.ResponseEncryptionKey, req.Accept = tx.Query, tx.Nonce, tx.ResponseDecryptionKey.PublicKey(), hook
		req.Response, err = f.v.ParseDirectPostJWTResponse(answer, tx.ResponseDecryptionKey)
		if err != nil {
			t.Fatal(err)
		}
		hookErr = nil
		_, err = f.v.VerifyResponse(t.Context(), req)
		checkRefusal(t, err)
	})
}

func TestApplicationRefusalKeepsPublicResponseGeneric(t *testing.T) {
	cause := &verifier.ResponseError{Code: "access_denied"}
	var observed error
	f := newTxFixture(t, func(cfg *verifier.TransactionsConfig) {
		cfg.Accept = func(context.Context, string, verifier.VerifyResponseResult) error { return cause }
		cfg.OnRefused = func(_ context.Context, _ string, err error) { observed = err }
	})
	tx := f.begin("browser-binding-A", true)
	answer := f.answer(tx, nil)
	r := httptest.NewRequest(http.MethodPost, "/response", strings.NewReader(url.Values{"response": {answer}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.txs.ResponseHandler().ServeHTTP(w, r)
	var typed *verifier.Error
	if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "access_denied") ||
		!errors.As(observed, &typed) || typed.Reason() != verifier.ReasonRefused || !errors.Is(observed, cause) {
		t.Fatalf("HTTP %d %s, application refusal %v", w.Code, w.Body, observed)
	}
}
