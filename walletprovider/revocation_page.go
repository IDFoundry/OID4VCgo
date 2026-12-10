package walletprovider

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// RevocationBatch sets the starting cursor and bounds one RevokeWherePage call.
// An empty After starts at the beginning. Limit defaults to 100 and is at most
// 1,000. Workers defaults to 4 and is at most 16.
type RevocationBatch struct {
	After   string
	Limit   int
	Workers int
}

// RevocationPage records completed work. After is safe to checkpoint even on
// error. Revoked includes every revocation completed by this call. Done is
// true when a successful page reached the end of the store.
type RevocationPage struct {
	After   string
	Revoked int
	Done    bool
}

// RevokeWherePage reads one page of instances in ID order and calls match
// serially. A failed page read is retried up to twice, subject to ctx.
// Matching instances are revoked with bounded concurrency. On a
// failure, retry from the returned After to include the first failed instance.
// Completed revocations keep their reason. A persistent refusal rule covers
// registrations made behind the cursor while a job is running.
func (p *Provider) RevokeWherePage(ctx context.Context, batch RevocationBatch, match func(Instance) bool, reason string) (RevocationPage, error) {
	result := RevocationPage{After: batch.After}
	if batch.Limit == 0 {
		batch.Limit = listPageSize
	}
	if batch.Workers == 0 {
		batch.Workers = 4
	}
	if match == nil || batch.Limit < 1 || batch.Limit > 1000 || batch.Workers < 1 || batch.Workers > 16 {
		return result, errors.New("walletprovider: RevokeWherePage needs a matcher, limit of 1–1000 and worker count of 1–16")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	page, err := p.listInstancePage(ctx, batch.After, batch.Limit)
	if err != nil {
		return result, fmt.Errorf("walletprovider: listing instances: %w", err)
	}
	jobs := make(chan int, len(page))
	for i, in := range page {
		if match(in) {
			jobs <- i
		}
	}
	close(jobs)
	now := p.now()
	type outcome struct {
		revoked bool
		err     error
	}
	outcomes := make([]outcome, len(page))
	var wg sync.WaitGroup
	for range min(batch.Workers, len(jobs)) {
		wg.Go(func() {
			for i := range jobs {
				in := page[i]
				switch {
				case ctx.Err() != nil:
					outcomes[i].err = ctx.Err()
				case in.State == StateRevoked && p.statusesFinished(ctx, in, now):
				default:
					outcomes[i].err = p.Revoke(ctx, in.ID, reason)
					outcomes[i].revoked = outcomes[i].err == nil
				}
			}
		})
	}
	wg.Wait()
	for i, outcome := range outcomes {
		if outcome.revoked {
			result.Revoked++
		}
		if err != nil {
			continue
		}
		if outcome.err != nil {
			err = fmt.Errorf("walletprovider: revoking instance %q: %w", page[i].ID, outcome.err)
		} else {
			result.After = page[i].ID
		}
	}
	result.Done = err == nil && len(page) < batch.Limit
	return result, err
}
