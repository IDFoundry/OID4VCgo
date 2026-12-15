package walletprovider

import (
	"context"
	"errors"
	"fmt"
)

// Memory providers sharing the instance store use its lock. SQL stores check
// competing writes in their own transactions. Holder keys are never indexed.
func (p *Provider) withKeyRoles(fn func() error) error {
	if s, ok := p.deps.Instances.(interface{ withKeyRoles(func() error) error }); ok {
		return s.withKeyRoles(fn)
	}
	return fn()
}

func (p *Provider) requireUnusedInstanceKey(ctx context.Context, tp string) error {
	_, err := p.deps.InstanceKeys.Get(ctx, tp)
	switch {
	case err == nil:
		return fmt.Errorf("%w: key is a recorded instance key", ErrInstanceKeyRegistered)
	case errors.Is(err, ErrNotFound):
		return nil
	default:
		return fmt.Errorf("walletprovider: reading instance key: %w", err)
	}
}

func (p *Provider) requireUnusedRegistrationKey(ctx context.Context, tp string) error {
	s, ok := p.deps.Instances.(RegistrationKeyLookup)
	if !ok {
		return nil
	}
	used, err := s.HasRegistrationKey(ctx, tp)
	if err != nil {
		return fmt.Errorf("walletprovider: reading registration key: %w", err)
	}
	if used {
		return fmt.Errorf("%w: key is a registration key", ErrInstanceKeyRegistered)
	}
	return nil
}
