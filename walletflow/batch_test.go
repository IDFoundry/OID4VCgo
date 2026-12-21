package walletflow_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// An issuer offering batches issues the wallet several copies of a
// credential, each bound to its own key; each presentation uses a copy
// no Verifier has seen, until none is left.
func TestBatch(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{BatchSize: 3})
	v := f.env.StartVerifier(t)
	w := f.newWalletTrusting(t, f.env.IssuerRoots, v.Trust)
	c := receive(t, f, w, walletflowtest.SDJWTConfigurationID)[0]
	if len(c.Copies) != 3 || c.CopiesLeft() != 3 || f.keys.Len() != 3 {
		t.Fatalf("copies = %d (%d left), keys = %d; want 3 of each", len(c.Copies), c.CopiesLeft(), f.keys.Len())
	}
	assertDistinct(t, c.Copies)

	presented := map[string]bool{}
	for i := range 4 {
		stored := presentOnce(t, f, v, w, c.ID)
		if want := max(0, 2-i); stored.CopiesLeft() != want {
			t.Errorf("after presentation %d: %d copies left, want %d", i, stored.CopiesLeft(), want)
		}
		if k := presentedCopy(stored, presented); k != "" {
			presented[k] = true
		}
	}
	// Three presentations used the three copies; the fourth reused one.
	if len(presented) != 3 {
		t.Errorf("presentations used %d distinct copies, want all 3", len(presented))
	}

	ctx := context.Background()
	if inUse, err := w.KeysInUse(ctx); err != nil || len(inUse) != 3 {
		t.Errorf("KeysInUse = %v, %v; want every copy's key", inUse, err)
	}
	if err := w.DeleteCredential(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if f.keys.Len() != 0 {
		t.Errorf("keys held after deleting = %d, want none", f.keys.Len())
	}
}

// assertDistinct checks no two copies share a key or a credential.
func assertDistinct(t *testing.T, copies []walletflow.CredentialCopy) {
	t.Helper()
	seen := map[string]bool{}
	for _, cp := range copies {
		if seen[cp.HolderKeyID] || seen[cp.Credential] {
			t.Fatal("two copies share a key or a credential")
		}
		seen[cp.HolderKeyID], seen[cp.Credential] = true, true
	}
}

// presentOnce answers a fresh request for the SD-JWT VC and returns the
// stored credential id names afterwards.
func presentOnce(t *testing.T, f fixture, v testVerifier, w *walletflow.Wallet, id string) walletflow.StoredCredential {
	t.Helper()
	ctx := context.Background()
	txID, link := v.Begin(t, dcql.Query{Credentials: []dcql.CredentialQuery{f.env.SDJWTQuery(t, "pid", "given_name")}})
	p, err := w.StartPresentation(ctx, link)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Respond(ctx, walletflow.Selection{"pid": {id}}); err != nil {
		t.Fatal(err)
	}
	if view := v.Lookup(t, txID); len(view.Result.Credentials) != 1 {
		t.Fatalf("verifier = %+v", view)
	}
	stored, err := f.store.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// presentedCopy is the key of a copy stored marks presented that isn't
// in seen yet, or "" — so each presentation's copy can be counted.
func presentedCopy(stored walletflow.StoredCredential, seen map[string]bool) string {
	for _, cp := range stored.Copies {
		if cp.Presented && !seen[cp.HolderKeyID] {
			return cp.HolderKeyID
		}
	}
	return ""
}

// Config.BatchSize caps the copies requested; 1 requests one.
func TestBatch_Size(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{BatchSize: 5})
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots,
		Development: true, BatchSize: 1,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP})
	if err != nil {
		t.Fatal(err)
	}
	held := receive(t, f, w, walletflowtest.MdocConfigurationID)
	if len(held[0].Copies) != 1 || f.keys.Len() != 1 {
		t.Errorf("copies = %d, keys = %d; want 1", len(held[0].Copies), f.keys.Len())
	}
}

// A deferred batch keeps every copy's key until it's issued.
func TestBatch_Deferred(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{BatchSize: 3, Defer: true})
	ctx := context.Background()
	s, err := f.w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.MdocConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	authorize(t, f, s)
	result, err := s.RequestCredentials(ctx)
	if err != nil || len(result.Deferred) != 1 {
		t.Fatalf("RequestCredentials = %+v, %v", result, err)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if inUse, _ := f.w.KeysInUse(ctx); len(inUse) != 4 {
		t.Errorf("keys in use while deferred = %d, want 3 holder keys and the DPoP key", len(inUse))
	}
	f.env.Decide(true)
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stored, err := result.Deferred[0].Wait(waitCtx)
	if err != nil || len(stored.Copies) != 3 {
		t.Fatalf("Wait = %d copies, %v", len(stored.Copies), err)
	}
	if f.keys.Len() != 3 {
		t.Errorf("keys held = %d, want the 3 copies' keys", f.keys.Len())
	}
}

// Two presentations open at once each present a copy the other doesn't:
// copies are chosen from the store when answering, not when the request
// arrived. A response refused before it's sent leaves its copy unused.
func TestBatch_ConcurrentPresentationsUseDistinctCopies(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{BatchSize: 3})
	v := f.env.StartVerifier(t)
	w := f.newWalletTrusting(t, f.env.IssuerRoots, v.Trust)
	c := receive(t, f, w, walletflowtest.SDJWTConfigurationID)[0]
	ctx := context.Background()
	start := func() *walletflow.Presentation {
		_, link := v.Begin(t, dcql.Query{Credentials: []dcql.CredentialQuery{f.env.SDJWTQuery(t, "pid", "given_name")}})
		p, err := w.StartPresentation(ctx, link)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p1, p2 := start(), start()
	if _, err := p2.Respond(ctx, walletflow.Selection{"pid": {c.ID, c.ID}}); !errors.Is(err, walletflow.ErrInvalidSelection) {
		t.Fatalf("Respond with the credential twice = %v, want ErrInvalidSelection", err)
	}
	// Refused after its copy was reserved: the copy is released.
	if _, err := p2.Respond(ctx, walletflow.Selection{"other": {c.ID}}); !errors.Is(err, walletflow.ErrInvalidSelection) {
		t.Fatalf("Respond for an unknown query = %v, want ErrInvalidSelection", err)
	}
	if kept, _ := w.Credentials(ctx); len(kept) != 1 || kept[0].CopiesLeft() != 3 {
		t.Fatalf("after a refused response: %+v; want every copy unused", kept)
	}
	for _, p := range []*walletflow.Presentation{p1, p2} {
		if _, err := p.Respond(ctx, walletflow.Selection{"pid": {c.ID}}); err != nil {
			t.Fatal(err)
		}
	}
	stored, err := w.Credentials(ctx)
	if err != nil || len(stored) != 1 {
		t.Fatal(stored, err)
	}
	presented := 0
	for _, cp := range stored[0].Copies {
		if cp.Presented {
			presented++
		}
	}
	if presented != 2 || stored[0].CopiesLeft() != 1 {
		t.Errorf("%d copies presented, %d left; want 2 distinct presented and 1 left", presented, stored[0].CopiesLeft())
	}
}

// twoVerifiersWallet is a wallet, with copyPolicy, trusting two
// Verifiers with different client_ids.
func twoVerifiersWallet(t *testing.T, f fixture, policy walletflow.CopyPolicy) (*walletflow.Wallet, testVerifier, testVerifier) {
	t.Helper()
	v1, v2 := f.env.StartVerifier(t), f.env.StartVerifier(t)
	roots := x509.NewCertPool()
	roots.AddCert(v1.CA)
	roots.AddCert(v2.CA)
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots,
		VerifierTrust: wallet.X5CVerifierRoots{Roots: roots}, Development: true, CopyPolicy: policy,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP})
	if err != nil {
		t.Fatal(err)
	}
	return w, v1, v2
}

// Per presentation, every presentation uses a new copy, even to the same
// Verifier; per Verifier, a Verifier sees the same copy each time, and
// another Verifier a different one. Either way, each copy records which
// Verifiers saw it.
func TestCopyPolicy(t *testing.T) {
	for _, tc := range []struct {
		policy           walletflow.CopyPolicy
		leftAfterSameTwo int
		leftAfterOther   int
	}{
		{walletflow.CopyPerPresentation, 1, 0},
		{walletflow.CopyPerVerifier, 2, 1},
	} {
		f := newFixture(t, walletflowtest.Options{BatchSize: 3})
		w, v1, v2 := twoVerifiersWallet(t, f, tc.policy)
		c := receive(t, f, w, walletflowtest.SDJWTConfigurationID)[0]
		presentOnce(t, f, v1, w, c.ID)
		second := presentOnce(t, f, v1, w, c.ID)
		if second.CopiesLeft() != tc.leftAfterSameTwo {
			t.Errorf("policy %d: after two presentations to one Verifier, %d copies left, want %d", tc.policy, second.CopiesLeft(), tc.leftAfterSameTwo)
		}
		if !second.ShownTo(v1.ClientID) || second.ShownTo(v2.ClientID) {
			t.Errorf("policy %d: ShownTo v1 %v, v2 %v; want v1 only", tc.policy, second.ShownTo(v1.ClientID), second.ShownTo(v2.ClientID))
		}
		other := presentOnce(t, f, v2, w, c.ID)
		if other.CopiesLeft() != tc.leftAfterOther || !other.ShownTo(v2.ClientID) {
			t.Errorf("policy %d: after another Verifier, %d copies left (want %d), ShownTo v2 %v", tc.policy, other.CopiesLeft(), tc.leftAfterOther, other.ShownTo(v2.ClientID))
		}
		// The second Verifier never saw the first's copy.
		for _, cp := range other.Copies {
			if slices.Contains(cp.ShownTo, walletflow.VerifierHash(v1.ClientID)) && slices.Contains(cp.ShownTo, walletflow.VerifierHash(v2.ClientID)) {
				t.Errorf("policy %d: one copy was shown to both Verifiers", tc.policy)
			}
		}
	}
}

// Per Verifier, a response refused before it's sent leaves a reused
// copy as it was: still presented, still shown to that Verifier.
func TestCopyPolicy_PerVerifierReleaseKeepsAReusedCopy(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{BatchSize: 3})
	w, v1, _ := twoVerifiersWallet(t, f, walletflow.CopyPerVerifier)
	c := receive(t, f, w, walletflowtest.SDJWTConfigurationID)[0]
	presentOnce(t, f, v1, w, c.ID)
	ctx := context.Background()
	_, link := v1.Begin(t, dcql.Query{Credentials: []dcql.CredentialQuery{f.env.SDJWTQuery(t, "pid", "given_name")}})
	p, err := w.StartPresentation(ctx, link)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Respond(ctx, walletflow.Selection{"other": {c.ID}}); !errors.Is(err, walletflow.ErrInvalidSelection) {
		t.Fatalf("Respond for an unknown query = %v, want ErrInvalidSelection", err)
	}
	kept, _ := w.Credentials(ctx)
	if len(kept) != 1 || kept[0].CopiesLeft() != 2 || !kept[0].ShownTo(v1.ClientID) {
		t.Errorf("after a refused response: %d left, ShownTo %v; want the reused copy kept as it was", kept[0].CopiesLeft(), kept[0].ShownTo(v1.ClientID))
	}
}

// Once every copy has been presented, the copy shown to the fewest
// Verifiers is reused, spreading Verifiers across copies rather than
// piling them all onto one.
func TestCopyPolicy_ReusesTheLeastShownCopy(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{BatchSize: 2})
	vs := make([]testVerifier, 4)
	roots := x509.NewCertPool()
	for i := range vs {
		vs[i] = f.env.StartVerifier(t)
		roots.AddCert(vs[i].CA)
	}
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots,
		VerifierTrust: wallet.X5CVerifierRoots{Roots: roots}, Development: true,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP})
	if err != nil {
		t.Fatal(err)
	}
	c := receive(t, f, w, walletflowtest.SDJWTConfigurationID)[0]
	var last walletflow.StoredCredential
	for _, v := range vs {
		last = presentOnce(t, f, v, w, c.ID)
	}
	if n0, n1 := len(last.Copies[0].ShownTo), len(last.Copies[1].ShownTo); n0 != 2 || n1 != 2 {
		t.Errorf("four Verifiers across two copies: shown to %d and %d, want 2 and 2", n0, n1)
	}
}

// A credential is linkable once a copy has been shown to two Verifiers,
// and a presentation would be once it can only hand this Verifier a copy
// another has seen.
func TestCopyPolicy_Linkable(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{BatchSize: 1})
	w, v1, v2 := twoVerifiersWallet(t, f, walletflow.CopyPerPresentation)
	c := receive(t, f, w, walletflowtest.SDJWTConfigurationID)[0]
	ctx := context.Background()
	linkableTo := func(v testVerifier) bool {
		_, link := v.Begin(t, dcql.Query{Credentials: []dcql.CredentialQuery{f.env.SDJWTQuery(t, "pid", "given_name")}})
		p, err := w.StartPresentation(ctx, link)
		if err != nil {
			t.Fatal(err)
		}
		return p.Linkable(c.ID)
	}
	if linkableTo(v1) {
		t.Error("an unused copy is linkable")
	}
	if got := presentOnce(t, f, v1, w, c.ID); got.Linkable() || linkableTo(v1) {
		t.Errorf("one Verifier: Linkable %v, to v1 again %v; want neither", got.Linkable(), linkableTo(v1))
	}
	if !linkableTo(v2) {
		t.Error("presenting the only copy, seen by v1, to v2 isn't linkable")
	}
	if got := presentOnce(t, f, v2, w, c.ID); !got.Linkable() {
		t.Error("a copy shown to two Verifiers isn't linkable")
	}
}

// TestRespond_RefusesACopyThatBecameLinkable: with one unused copy left
// and two presentations open, both report the credential as not
// linkable. Once the first takes that copy, the second's Respond would
// present a copy the first Verifier has seen: it refuses with
// ErrLinkable instead, sending nothing, and Linkable then says so. A
// Respond the holder made knowing it's linkable reports it in
// Presented.
func TestRespond_RefusesACopyThatBecameLinkable(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{BatchSize: 2})
	w, v1, v2 := twoVerifiersWallet(t, f, walletflow.CopyPerPresentation)
	ctx := context.Background()
	c := receive(t, f, w, walletflowtest.SDJWTConfigurationID)[0]
	presentOnce(t, f, v1, w, c.ID) // one copy left

	query := dcql.Query{Credentials: []dcql.CredentialQuery{f.env.SDJWTQuery(t, "pid", "given_name")}}
	_, link1 := v1.Begin(t, query)
	id2, link2 := v2.Begin(t, query)
	p1, err := w.StartPresentation(ctx, link1)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := w.StartPresentation(ctx, link2)
	if err != nil {
		t.Fatal(err)
	}
	if p1.Linkable(c.ID) || p2.Linkable(c.ID) {
		t.Fatal("a credential with an unused copy reads as linkable")
	}
	if _, err := p1.Respond(ctx, walletflow.Selection{"pid": {c.ID}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p2.Respond(ctx, walletflow.Selection{"pid": {c.ID}}); !errors.Is(err, walletflow.ErrLinkable) {
		t.Fatalf("Respond after the last copy went: %v, want ErrLinkable", err)
	}
	if v2.Lookup(t, id2).Result != nil {
		t.Error("the second Verifier got a response")
	}

	// Started now, the holder sees it's linkable; presenting anyway is
	// reported.
	_, link3 := v2.Begin(t, query)
	p3, err := w.StartPresentation(ctx, link3)
	if err != nil {
		t.Fatal(err)
	}
	if !p3.Linkable(c.ID) {
		t.Fatal("Linkable doesn't say the credential is now linkable")
	}
	presented, err := p3.Respond(ctx, walletflow.Selection{"pid": {c.ID}})
	if err != nil || !slices.Equal(presented.Linkable, []string{c.ID}) {
		t.Errorf("Respond knowing it's linkable = %+v, %v; want it reported", presented, err)
	}
}

// An issuer taking only jwt proofs with a key attestation (HAIP 1.0
// §4.5.1's "jwt proof type using key_attestation") is sent, from a
// Wallet Provider that attests batches (walletflowtest's), one jwt
// proof carrying one Key Attestation of the whole batch, and issues a
// copy bound to each attested key (Appendix F.1): one holder key signs,
// so a key asking for user presence asks once per credential. A
// provider attesting one key at a time: TestBatch_OneCopyFromSingleKeyProvider.
func TestBatch_JWTProofsWithKeyAttestation(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{BatchSize: 3, JWTKeyAttestation: true})
	before := f.env.Provider.KeyAttestations()
	keys := &countingKeyStore{MemoryKeyStore: f.keys}
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots, Development: true,
	}, walletflow.Dependencies{Keys: keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP})
	if err != nil {
		t.Fatal(err)
	}
	c := receive(t, f, w, walletflowtest.SDJWTConfigurationID)[0]
	if len(c.Copies) != 3 || f.keys.Len() != 3 {
		t.Fatalf("copies = %d, keys = %d; want 3 of each", len(c.Copies), f.keys.Len())
	}
	assertDistinct(t, c.Copies)
	if n := f.env.Provider.KeyAttestations() - before; n != 1 {
		t.Errorf("key attestations = %d, want one for the batch", n)
	}
	if n := keys.holderSigns.Load(); n != 1 {
		t.Errorf("holder key signatures = %d, want one for the batch", n)
	}
}

// countingKeyStore counts the signatures its holder keys make.
type countingKeyStore struct {
	*walletflow.MemoryKeyStore
	holderSigns atomic.Int32
}

func (s *countingKeyStore) NewKey(ctx context.Context, purpose walletflow.KeyPurpose) (walletflow.Key, error) {
	k, err := s.MemoryKeyStore.NewKey(ctx, purpose)
	if err != nil || purpose != walletflow.KeyPurposeHolder {
		return k, err
	}
	return countingKey{k, &s.holderSigns}, nil
}

type countingKey struct {
	walletflow.Key
	n *atomic.Int32
}

func (k countingKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	k.n.Add(1)
	return k.Key.Sign(rand, digest, opts)
}

// Copies an issuer gave the same jti are kept, but don't keep
// presentations unlinkable: once one Verifier has seen a copy,
// presenting another copy to a second Verifier is linkable.
func TestCopiesCorrelated(t *testing.T) {
	for name, tc := range map[string]struct {
		plain      map[string]any
		correlated bool
	}{
		"distinct copies": {nil, false},
		"one jti":         {map[string]any{"jti": "urn:example:one"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, walletflowtest.Options{BatchSize: 2, PlainClaims: tc.plain})
			w, v1, v2 := twoVerifiersWallet(t, f, walletflow.CopyPerPresentation)
			c := receive(t, f, w, walletflowtest.SDJWTConfigurationID)[0]
			if len(c.Copies) != 2 || c.CopiesCorrelated != tc.correlated {
				t.Fatalf("%d copies, CopiesCorrelated %v; want 2, %v", len(c.Copies), c.CopiesCorrelated, tc.correlated)
			}
			presentOnce(t, f, v1, w, c.ID)
			ctx := context.Background()
			_, link := v2.Begin(t, dcql.Query{Credentials: []dcql.CredentialQuery{f.env.SDJWTQuery(t, "pid", "given_name")}})
			p, err := w.StartPresentation(ctx, link)
			if err != nil {
				t.Fatal(err)
			}
			if p.Linkable(c.ID) != tc.correlated {
				t.Errorf("presenting the unused copy to v2: Linkable %v, want %v", p.Linkable(c.ID), tc.correlated)
			}
			presented, err := p.Respond(ctx, walletflow.Selection{"pid": {c.ID}})
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.Contains(presented.Linkable, c.ID); got != tc.correlated {
				t.Errorf("Presented.Linkable has it %v, want %v", got, tc.correlated)
			}
			stored, err := f.store.Get(ctx, c.ID)
			if err != nil {
				t.Fatal(err)
			}
			if stored.Linkable() != tc.correlated {
				t.Errorf("after both Verifiers: Linkable %v, want %v", stored.Linkable(), tc.correlated)
			}
		})
	}
}

// An issuer's batch of copies, with their own digests and validity
// rounded to the day, isn't correlated: neither an SD-JWT VC's nor an
// mdoc's.
func TestCopiesCorrelated_DistinctBatch(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{BatchSize: 2})
	for _, c := range receive(t, f, f.w, walletflowtest.SDJWTConfigurationID, walletflowtest.MdocConfigurationID) {
		if len(c.Copies) != 2 || c.CopiesCorrelated {
			t.Errorf("%s: %d copies, CopiesCorrelated %v; want 2, false", c.Format, len(c.Copies), c.CopiesCorrelated)
		}
	}
}

// By default, and under the deprecated ProofKeyByIndex, the one jwt
// proof names its key by its index in the Key Attestation's
// attested_keys, kid "0", with no jwk (as ETSI TS 119 472-3 issuers
// require); under ProofKeyByJWK it names it in jwk, with no kid. Either
// way the issuer binds a copy to each attested key.
func TestBatch_JWTProofsWithKeyAttestation_KeyNaming(t *testing.T) {
	for _, tc := range []struct {
		name         string
		byJWK, index bool
	}{{name: "default"}, {name: "ProofKeyByIndex", index: true}, {name: "ProofKeyByJWK", byJWK: true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, walletflowtest.Options{BatchSize: 3, JWTKeyAttestation: true})
			headers := &proofHeaders{base: f.env.HTTP.Transport}
			httpClient := *f.env.HTTP
			httpClient.Transport = headers
			w, err := walletflow.New(walletflow.Config{
				ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots, Development: true,
				ProofKeyByJWK: tc.byJWK, ProofKeyByIndex: tc.index,
			}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: &httpClient})
			if err != nil {
				t.Fatal(err)
			}
			c := receive(t, f, w, walletflowtest.SDJWTConfigurationID)[0]
			if len(c.Copies) != 3 {
				t.Fatalf("copies = %d, want 3", len(c.Copies))
			}
			assertDistinct(t, c.Copies)
			got := headers.all()
			if len(got) != 1 {
				t.Fatalf("jwt proofs = %d, want one", len(got))
			}
			h := got[0]
			switch {
			case h["key_attestation"] == nil:
				t.Errorf("proof header = %v, want a key_attestation", h)
			case tc.byJWK && (h["jwk"] == nil || h["kid"] != nil):
				t.Errorf("proof header = %v, want a jwk and no kid", h)
			case !tc.byJWK && (h["kid"] != "0" || h["jwk"] != nil):
				t.Errorf("proof header = %v, want kid 0 and no jwk", h)
			}
		})
	}
}

// New refuses ProofKeyByJWK with the deprecated ProofKeyByIndex: they
// name a proof's key in two ways.
func TestNew_ProofKeyByJWKAndIndex(t *testing.T) {
	_, err := walletflow.New(walletflow.Config{Development: true, ProofKeyByJWK: true, ProofKeyByIndex: true},
		walletflow.Dependencies{Keys: walletflow.NewMemoryKeyStore(), Credentials: walletflow.NewMemoryCredentialStore()})
	if err == nil || !strings.Contains(err.Error(), "ProofKeyByJWK") {
		t.Errorf("New = %v, want ProofKeyByJWK with ProofKeyByIndex refused", err)
	}
}

// proofHeaders records the headers of the jwt proofs Credential
// Requests carry.
type proofHeaders struct {
	base http.RoundTripper
	mu   sync.Mutex
	got  []map[string]any
}

func (p *proofHeaders) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil && strings.HasSuffix(req.URL.Path, "/credential") {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		var cr struct {
			Proofs struct {
				JWT []string `json:"jwt"`
			} `json:"proofs"`
		}
		if json.Unmarshal(body, &cr) == nil {
			for _, proof := range cr.Proofs.JWT {
				raw, _, _ := strings.Cut(proof, ".")
				var h map[string]any
				if b, err := base64.RawURLEncoding.DecodeString(raw); err == nil && json.Unmarshal(b, &h) == nil {
					p.mu.Lock()
					p.got = append(p.got, h)
					p.mu.Unlock()
				}
			}
		}
	}
	return p.base.RoundTrip(req)
}

func (p *proofHeaders) all() []map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.got)
}
