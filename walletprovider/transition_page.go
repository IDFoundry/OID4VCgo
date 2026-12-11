package walletprovider

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// TransitionPage is the progress of a FinishTransitionsPage call.
type TransitionPage struct {
	// After is the last instance successfully examined. Save it even on
	// error to resume at the first unfinished instance.
	After string
	// Finished counts suspensions and revocations finished in this call.
	Finished int
	// Done reports that the page reached the end of the store.
	Done bool
}

// FinishTransitionsPage performs FinishTransitions on one page in instance
// ID order. An empty after starts a sweep. A zero limit reads 100 instances,
// and the maximum is 1,000. A store failure is retried twice, subject to ctx.
// On error the page stops at the first unfinished instance. Resume using
// the returned After. Once Done, start the next periodic sweep with an empty
// cursor to revisit instances whose state changed behind it.
func (p *Provider) FinishTransitionsPage(ctx context.Context, after string, limit int) (out TransitionPage, outcomeErr error) {
	defer func() { p.deps.Audit.Emit(ctx, "provider.finish_page", "", p.now(), out.Finished, outcomeErr == nil) }()
	result := TransitionPage{After: after}
	if limit == 0 {
		limit = listPageSize
	}
	if limit < 1 || limit > 1000 {
		return result, errors.New("walletprovider: FinishTransitionsPage needs a limit of 1–1000")
	}
	instances, err := p.listInstancePage(ctx, after, limit)
	if err != nil {
		return result, fmt.Errorf("walletprovider: listing instances: %w", err)
	}
	now := p.now()
	for _, in := range instances {
		finished, err := p.finishTransition(ctx, in, now)
		if err != nil {
			return result, fmt.Errorf("walletprovider: finishing instance %q: %w", in.ID, err)
		}
		if finished {
			result.Finished++
		}
		result.After = in.ID
	}
	result.Done = len(instances) < limit
	return result, nil
}

func (p *Provider) listInstancePage(ctx context.Context, after string, limit int) ([]Instance, error) {
	return retryCleanupStore(ctx, func() ([]Instance, error) {
		return p.deps.Instances.List(ctx, after, limit)
	})
}

func (p *Provider) finishTransition(ctx context.Context, in Instance, now time.Time) (out bool, outcomeErr error) {
	defer func() {
		if out || outcomeErr != nil {
			p.deps.Audit.Emit(ctx, "provider.finish_transition", in.ID, p.now(), 0, outcomeErr == nil)
		}
	}()
	return retryCleanupStore(ctx, func() (bool, error) {
		if in.State == StateActive || p.statusesFinished(ctx, in, now) {
			return false, nil
		}
		switch fresh, err := p.getInstance(ctx, in.ID); {
		case errors.Is(err, ErrInstanceNotFound):
			return false, nil
		case err != nil:
			return false, err
		case fresh.State == StateActive:
			return false, nil
		default:
			return true, p.settle(ctx, in.ID, fresh.State)
		}
	})
}

// The store interfaces don't classify transient failures. Retry only the
// idempotent reads and reconciliation, stopping on known terminal errors.
// The two waits are bounded
// by 100 ms and 200 ms, so a persistent failure returns to the operator.
func retryCleanupStore[T any](ctx context.Context, op func() (T, error), terminal ...error) (T, error) {
	var zero T
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		value, err := op()
		if err == nil || attempt == 3 || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
			slices.ContainsFunc(terminal, func(target error) bool { return errors.Is(err, target) }) {
			return value, err
		}
		if err := waitTransitionRetry(ctx, time.Duration(attempt)*100*time.Millisecond); err != nil {
			return zero, err
		}
	}
}
