package issuer

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// signed starts at most one refresh per handler. The signer has its own
// lifetime, so a slow signer does not hold the cache lock or a canceled request.
func (h *metadataHandler) signed(r *http.Request) (string, error) {
	ctx := r.Context()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	jws, done, err := h.startRefresh(r)
	if jws != "" || err != nil {
		return jws, err
	}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-done:
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cached(h.iss.deps.Clock.Now())
}

func (h *metadataHandler) startRefresh(r *http.Request) (string, <-chan struct{}, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.iss.deps.Clock.Now()
	jws, err := h.cached(now)
	if err == nil && now.Sub(h.signedAt) < h.signer.Refresh {
		return jws, nil, nil
	}
	if h.lastErr != nil && !now.Before(h.failedAt) && now.Sub(h.failedAt) < min(5*time.Second, h.signer.Refresh) {
		return jws, nil, err
	}
	if h.refreshing == nil {
		h.refreshing = make(chan struct{})
		var origin *http.Request
		if h.signer.OnError != nil {
			origin = r.Clone(context.WithoutCancel(r.Context()))
			origin.Body, origin.GetBody = http.NoBody, nil
		}
		go h.refresh(now, origin)
	}
	return jws, h.refreshing, nil
}

// cached is called with mu held. Report the underlying signer failure when
// there is no usable copy to serve.
func (h *metadataHandler) cached(now time.Time) (string, error) {
	if err := h.checkServingTime(h.signedAt, now); err != nil {
		if h.lastErr != nil {
			return "", h.lastErr
		}
		return "", err
	}
	return h.jws, nil
}

func (h *metadataHandler) refresh(at time.Time, origin *http.Request) {
	jws, err := h.sign(at)
	h.mu.Lock()
	h.lastErr = err
	if err == nil {
		h.jws, h.signedAt = jws, at
	} else {
		h.failedAt = h.iss.deps.Clock.Now()
	}
	close(h.refreshing)
	h.refreshing = nil
	h.mu.Unlock()
	if err != nil {
		reportError(h.signer.OnError, origin, err)
	}
}

func (h *metadataHandler) sign(at time.Time) (jws string, err error) {
	// A panic from an application signer on the refresh goroutine must also
	// complete the attempt and wake callers.
	defer func() {
		if recover() != nil {
			jws, err = "", errors.New("issuer: metadata signer panicked")
		}
	}()
	s := h.signer
	jws, err = signMetadataJWSAt(at, s.Lifetime, h.iss.Metadata(), s.Signer, s.Alg, s.Certificate, s.Intermediates...)
	if err != nil {
		return "", err
	}
	if err := h.checkServingTime(at, h.iss.deps.Clock.Now()); err != nil {
		return "", err
	}
	return jws, nil
}

func (h *metadataHandler) checkServingTime(at, now time.Time) error {
	if err := h.validity.Check(now); err != nil {
		return err
	}
	switch {
	case now.Before(at):
		return errors.New("issuer: signed metadata is dated in the future")
	case now.Unix() >= at.Add(h.signer.Lifetime).Unix():
		return errors.New("issuer: signed metadata expired before serving")
	case now.Sub(at) >= h.signer.Refresh && now.Sub(at.Truncate(time.Second))-h.signer.Refresh >= h.signer.MaxStale:
		return errors.New("issuer: signed metadata exceeded its freshness limit")
	}
	return nil
}
