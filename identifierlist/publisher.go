package identifierlist

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/clocks"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/listhttp"
	"go.idfoundry.dev/oid4vcgo/statuslist"
)

// Publisher signs an identifier list from the current identifiers:
// Token signs one now, and ServeHTTP serves one over HTTP at its uri.
// The signing algorithm follows the signer's key: ES256, ES384 or
// ES512 for P-256, P-384 or P-521, EdDSA for Ed25519.
//
// An issuer that pre-signs the list and serves it as a static file
// calls Token (or IssueToken) on its own schedule and needs nothing
// else here; see IssueToken for the Content-Type the host must serve.
// ServeHTTP signs a token once and serves it for CacheFor, so requests
// — which anyone can make — don't each cost a signature, and
// concurrent requests wait on one signature. Canceling a request ends its
// wait while the shared signature continues. Invalidate drops the cached
// token after a revocation. A response carries a strong ETag, and a request whose
// If-None-Match names it is answered 304 Not Modified. A Publisher
// must not be copied after first use; use it by pointer. Replicas
// serving one list can share its tokens through Tokens, as
// statuslist.Publisher's do.
type Publisher struct {
	// URI is the list's uri: every token's sub, and the uri MSOs name.
	// REQUIRED.
	URI string

	// Signer signs the tokens, and Chain is its certificate chain, leaf
	// first, without the trust anchor. REQUIRED.
	Signer crypto.Signer
	Chain  []*x509.Certificate

	// Identifiers supplies the IDs of revoked MSOs covered by this list.
	// The callback is required. Keep returning each revoked ID through
	// the MSO's validUntil. Removing it earlier would make the MSO appear
	// valid again (ISO/IEC 18013-5 2nd-ed CD §12.3.6.1).
	Identifiers func(ctx context.Context) ([][]byte, error)

	// Lifetime is how long a token is valid (its exp); zero means one
	// hour. It must be at least a second.
	Lifetime time.Duration

	// TTL, if positive, is how long a Relying Party may cache a token:
	// its ttl claim, in whole seconds, and the bound on ServeHTTP's
	// Cache-Control max-age. It must be at least a second, and no
	// longer than Lifetime.
	TTL time.Duration

	// CacheFor is how long ServeHTTP serves a token before signing a
	// new one. Zero means TTL when TTL is set, and 30 seconds
	// otherwise; negative means sign a new token for every request. It
	// is capped at half of Lifetime so a refresh normally starts while
	// at least half the lifetime remains.
	CacheFor time.Duration

	// Typ is the tokens' COSE typ header, as IssueOptions.Typ.
	Typ string

	// MaxTokenBytes is the largest token Token signs, as
	// IssueOptions.MaxTokenBytes: zero means DefaultMaxTokenBytes, the
	// largest a Checker reads by default.
	MaxTokenBytes int

	// MaxStale permits serving a signed list while a single refresh runs
	// or fails, for this long after its effective CacheFor. The deadline
	// counts from signing, including on other replicas. Token and signing
	// certificate expiry, Invalidate and a known newer list version end
	// reuse sooner. Zero preserves waiting for refresh and falling back on
	// error until expiry. A negative CacheFor disables reuse.
	MaxStale time.Duration

	// OnError, if set, is called with the request and the error when
	// ServeHTTP can't sign a token: when it answers 500, and when it
	// answers with the cached token instead, still within its exp,
	// because signing a new one failed. The response doesn't carry the
	// error. A background failure is reported with a detached copy of the
	// request that used the cached token.
	OnError func(r *http.Request, err error)

	// Tokens, if set, shares the tokens between the replicas serving
	// the list, as statuslist.Publisher.Tokens does, the tokens stored
	// as the list's statuslist.FormCWT. An identifier list has no
	// version a store keeps, so a revocation is served once the token's
	// CacheFor has passed, or at once by the replica whose Invalidate is
	// called, and by the others from their next check, provided no
	// replica's clock runs ahead of that one's (statuslist.TokenStore:
	// keep the replicas' clocks synchronised); while another
	// replica holds the lease to sign it, CacheFor and 35 seconds. As there, a
	// stored token is served only by a replica with the same leaf
	// certificate in Chain. With MaxStale enabled, replicas also match the
	// intermediates and apply their configured grace period to a leased token.
	Tokens statuslist.TokenStore

	// TokensCheck is how often a replica asks Tokens for a newer token.
	// Zero means statuslist.DefaultTokensCheck; it's at most CacheFor's
	// effective value.
	TokensCheck time.Duration

	// Clock supplies the time tokens are signed and served at; nil means
	// the system clock.
	Clock oid4vci.Clock

	cached listhttp.Cache
	holder listhttp.Holder
}

// Token signs a new identifier list from the current identifiers. It
// never caches.
func (p *Publisher) Token(ctx context.Context) ([]byte, error) {
	token, _, err := p.sign(ctx, p.now())
	return token, err
}

// sign signs a token issued at now, and returns its exp.
func (p *Publisher) sign(ctx context.Context, now time.Time) ([]byte, time.Time, error) {
	alg, err := p.validate()
	if err != nil {
		return nil, time.Time{}, err
	}
	identifiers, err := p.Identifiers(ctx)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("identifierlist: load identifiers: %w", err)
	}
	exp := now.Add(p.lifetime()).Unix()
	claims := TokenClaims{Sub: p.URI, Iat: now.Unix(), Exp: &exp, Identifiers: identifiers}
	if p.TTL > 0 {
		ttl := int64(p.TTL / time.Second)
		claims.TTL = &ttl
	}
	token, err := IssueToken(p.Signer, alg, claims, p.Chain, IssueOptions{Typ: p.Typ, MaxTokenBytes: p.MaxTokenBytes})
	if err != nil {
		return nil, time.Time{}, err
	}
	return token, time.Unix(exp, 0), nil
}

// validate checks p's configuration, and returns the algorithm its
// signer's key signs with.
func (p *Publisher) validate() (cose.Alg, error) {
	switch {
	case p.URI == "" || p.Signer == nil || len(p.Chain) == 0 || p.Identifiers == nil:
		return 0, errors.New("identifierlist: Publisher.URI, Signer, Chain and Identifiers are required")
	case p.MaxStale < 0:
		return 0, errors.New("identifierlist: Publisher.MaxStale must be nonnegative")
	case p.Lifetime > 0 && p.Lifetime < time.Second:
		return 0, fmt.Errorf("identifierlist: Publisher.Lifetime is %s, under the one second a token's exp can express", p.Lifetime)
	case p.TTL > 0 && p.TTL < time.Second:
		return 0, fmt.Errorf("identifierlist: Publisher.TTL is %s, under the one second a ttl claim can express", p.TTL)
	case p.TTL > p.lifetime():
		return 0, fmt.Errorf("identifierlist: Publisher.TTL (%s) is longer than its Lifetime (%s)", p.TTL, p.lifetime())
	}
	alg, err := cose.AlgForKey(p.Signer.Public())
	if err != nil {
		return 0, fmt.Errorf("identifierlist: Publisher.Signer: %w", err)
	}
	return alg, nil
}

// ServeHTTP implements http.Handler: a GET or HEAD is answered with a
// token as MediaType, cached as CacheFor says.
func (p *Publisher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	refresh := listhttp.RequestRefresh(r, p.cacheWindow(), p.MaxStale, p.OnError)
	var served listhttp.Served
	var signErr error
	bounded := p.MaxStale > 0 && refresh.Fresh > 0
	var validity certchain.ValidityPeriod
	if bounded && len(p.Chain) > 0 {
		validity = certchain.SigningValidity(p.Chain[0], p.Chain[1:])
	}
	if bounded {
		signErr = validity.Check(p.now())
	}
	if signErr == nil {
		if p.Tokens != nil {
			check := p.TokensCheck
			if check <= 0 {
				check = statuslist.DefaultTokensCheck
			}
			served, signErr = p.cached.GetShared(r.Context(), listhttp.Shared{
				Store:  listhttp.StoreOf[statuslist.Form, statuslist.StoredToken, statuslist.TokenHead](p.Tokens, p.URI, statuslist.FormCWT),
				Holder: p.holder.Name(), Refresh: refresh, Check: check,
				Signer: p.signer(),
			}, p.now, p.sign)
		} else {
			served, signErr = p.cached.Get(r.Context(), refresh, p.now, p.sign)
		}
	}
	if bounded && served.Token != nil {
		served.Now = p.now()
		if err := validity.Check(served.Now); err != nil {
			served, signErr = listhttp.Served{}, err
		} else if !served.ValidAt(served.Now) {
			served, signErr = listhttp.Served{}, errors.New("identifierlist: token expired before serving")
		} else {
			served.LimitCache(validity.NotAfter())
		}
	}
	if signErr != nil && p.OnError != nil {
		p.OnError(r, signErr)
	}
	if served.Token == nil {
		http.Error(w, "the identifier list is unavailable", http.StatusInternalServerError)
		return
	}
	// Uncompressed, Write can't fail.
	_ = listhttp.Write(w, r, served, MediaType, p.TTL, false)
}

// Invalidate drops the cached token, so the next request is signed
// from the current identifiers: call it after a revocation. Until one
// is, ServeHTTP has no token to fall back on.
func (p *Publisher) Invalidate() {
	p.cached.Invalidate()
}

// signer names this Publisher's signer to Tokens: its leaf
// certificate's SHA-256, or its full chain for bounded reuse.
func (p *Publisher) signer() []byte {
	if len(p.Chain) == 0 || p.Chain[0] == nil {
		return nil
	}
	if p.MaxStale > 0 && p.cacheWindow() > 0 {
		// A different intermediate can expire earlier even with the same leaf.
		h := sha256.New()
		_, _ = h.Write([]byte("bounded-identifier-list\x00"))
		for _, cert := range p.Chain {
			_, _ = h.Write(cert.Raw)
		}
		return h.Sum(nil)
	}
	return listhttp.SignerOf(p.Chain[0].Raw)
}

func (p *Publisher) cacheWindow() time.Duration {
	window := p.CacheFor
	switch {
	case window < 0:
		return 0
	case window == 0 && p.TTL > 0:
		window = p.TTL
	case window == 0:
		window = 30 * time.Second
	}
	return min(window, p.lifetime()/2)
}

func (p *Publisher) lifetime() time.Duration {
	if p.Lifetime <= 0 {
		return time.Hour
	}
	return p.Lifetime
}

func (p *Publisher) now() time.Time {
	return clocks.Now(p.Clock)
}
